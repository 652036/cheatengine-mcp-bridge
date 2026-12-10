#!/usr/bin/env python3
"""Standalone diagnostic & zero-MCP-dependency Win32 named-pipe transport for CE MCP bridge.

    python check_pipe.py --ping | --summary | --status | --lua-file PATH | --call METHOD [--params JSON]

Requires only stdlib + pywin32 (deliberately not the `mcp` package).
"""
import argparse, json, os, stat, struct, sys, time
from pathlib import Path

try:
    import pywintypes, win32api, win32con, win32event, win32file, win32pipe
except ImportError:
    print("pywin32 is required: pip install pywin32", file=sys.stderr)
    sys.exit(2)

DEFAULT_PIPE_NAME = "CE_MCP_Bridge_v99"
DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS = 15000, 1000
MAX_REQUEST_BYTES, DEFAULT_MAX_LOCAL_FILE_BYTES = 100 * 1024 * 1024, 16 * 1024 * 1024
ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_OPERATION_ABORTED = 2, 231, 995
_IO_CHUNK_CAP, _FIRST_READ_CAP = 1 << 20, 65536
_U32_STRUCT = struct.Struct("<I")
_PACK_U32, _UNPACK_U32 = _U32_STRUCT.pack, _U32_STRUCT.unpack
_ENCODE_JSON = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False).encode
_DECODE_JSON = json.JSONDecoder().decode


def _read_int_env(name, default, on_invalid=None):
    raw_value = os.getenv(name)
    if raw_value is None:
        return default
    try:
        return int(raw_value)
    except ValueError:
        if on_invalid is not None:
            on_invalid(name, raw_value, default)
        return default


MAX_RESPONSE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_RESPONSE_BYTES", 64 * 1024 * 1024))
MAX_LOCAL_FILE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_LOCAL_FILE_BYTES", DEFAULT_MAX_LOCAL_FILE_BYTES))


def normalize_pipe_name(name=None):
    """Resolve explicit pipe name, CE_MCP_PIPE_NAME fallback, or default pipe path."""
    resolved = name.strip() if isinstance(name, str) else name
    if not resolved:
        resolved = (os.getenv("CE_MCP_PIPE_NAME") or "").strip() or DEFAULT_PIPE_NAME
    return resolved if resolved[:9].lower() == "\\\\.\\pipe\\" else rf"\\.\pipe\{resolved}"


def decode_text_bytes(raw, encoding="auto"):
    """Decode raw bytes with explicit encoding or UTF-16/UTF-8/GB18030 auto-detection."""
    if encoding and encoding.lower() != "auto":
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError as exc:
            raise UnicodeDecodeError(
                exc.encoding, exc.object, exc.start, exc.end,
                f"{exc.reason}. Use encoding='auto' or provide the correct encoding.",
            ) from exc
    likely_utf16 = raw.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw
    candidates = ("utf-16", "utf-16-le", "utf-16-be", "utf-8-sig", "utf-8", "gb18030", "cp936") if likely_utf16 else ("utf-8-sig", "utf-8", "gb18030", "cp936")
    for enc in candidates:
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            continue
    raise UnicodeDecodeError("unknown", raw, 0, min(len(raw), 1), "Unable to decode file. Try passing encoding explicitly, e.g. 'utf-8' or 'gb18030'.")


def read_text_file(path, max_bytes=None, encoding="auto"):
    """Read and auto-decode a local text file within the configured size limit."""
    p = path if isinstance(path, Path) else Path(path)
    limit = MAX_LOCAL_FILE_BYTES if max_bytes is None else max(1, int(max_bytes))
    try:
        st = p.stat()
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"File not found: {p}") from exc
    st_mode = getattr(st, "st_mode", None)
    if isinstance(st_mode, int) and not stat.S_ISREG(st_mode):
        raise IsADirectoryError(f"Path is not a file: {p}")
    if st.st_size > limit:
        raise ValueError(f"File too large: {st.st_size} bytes (limit {limit} bytes) for {p}")
    with p.open("rb") as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"File too large: exceeded limit of {limit} bytes while reading {p}")
    return decode_text_bytes(raw, encoding)


class PipeClient:
    """Overlapped Win32 named-pipe client for direct CE bridge communication."""

    def __init__(self, pipe_name=None, connect_wait_ms=3000, timeout_ms=DEFAULT_TIMEOUT_MS, auth_token=None):
        self.pipe_name = normalize_pipe_name(pipe_name)
        self.connect_wait_ms = max(1, int(connect_wait_ms))
        self.timeout_ms = max(1, int(timeout_ms))
        self.auth_token = auth_token if auth_token is not None else (os.getenv("CE_MCP_AUTH_TOKEN") or None)
        self.handle = self.last_connect_error = self._io_event = self._overlapped = None
        self._next_request_id = 0

    def _get_io_event(self):
        if self._io_event is None:
            self._io_event = win32event.CreateEvent(None, True, False, None)
        else:
            win32event.ResetEvent(self._io_event)
        return self._io_event

    def _get_overlapped(self):
        ov = self._overlapped
        if ov is None or self._io_event is None:
            ov = pywintypes.OVERLAPPED()
            ov.hEvent = self._get_io_event()
            self._overlapped = ov
        else:
            win32event.ResetEvent(self._io_event)
        return ov

    def _deadline(self, timeout_ms, deadline):
        return deadline if deadline is not None else time.monotonic() + (self.timeout_ms if timeout_ms is None else max(1, int(timeout_ms))) / 1000.0

    def _discard_io_event(self):
        self._overlapped = None
        ev = self._io_event
        if ev is not None:
            self._io_event = None
            try:
                win32api.CloseHandle(ev)
            except Exception:
                pass

    def connect(self, *, deadline=None, pipe_name=None, connect_wait_ms=None, missing_grace_ms=None, retry_delay_ms=50):
        """Connect using CreateFile-first deadline loop with FILE_FLAG_OVERLAPPED."""
        self.last_connect_error = None
        if self.handle:
            self.close()
        target = normalize_pipe_name(self.pipe_name if pipe_name is None else pipe_name)
        wait_ms = self.connect_wait_ms if connect_wait_ms is None else connect_wait_ms
        grace_ms = min(wait_ms, 1000) if missing_grace_ms is None else missing_grace_ms
        connect_deadline = time.monotonic() + wait_ms / 1000.0
        if deadline is not None:
            connect_deadline = min(connect_deadline, deadline)
        missing_deadline = None

        while time.monotonic() < connect_deadline:
            try:
                self.handle = win32file.CreateFile(
                    target, win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0, None, win32file.OPEN_EXISTING, win32con.FILE_FLAG_OVERLAPPED, None,
                )
                return True
            except pywintypes.error as exc:
                now = time.monotonic()
                remaining_ms = int((connect_deadline - now) * 1000)
                if exc.winerror == ERROR_PIPE_BUSY:
                    missing_deadline = None
                    self.last_connect_error = f"pipe is busy (held by another MCP client or tool); wait for idle disconnect or close the other client ({exc})"
                    if remaining_ms <= 0:
                        return False
                    try:
                        win32pipe.WaitNamedPipe(target, min(remaining_ms, 1000))
                    except pywintypes.error:
                        pass
                elif exc.winerror == ERROR_FILE_NOT_FOUND:
                    self.last_connect_error = f"pipe does not exist - is ce_mcp_bridge.lua running in CE? ({exc})"
                    if missing_deadline is None:
                        missing_deadline = min(connect_deadline, now + grace_ms / 1000.0)
                    if now >= missing_deadline or remaining_ms <= 0:
                        return False
                    time.sleep(min(0.05, missing_deadline - now))
                else:
                    self.last_connect_error = f"CreateFile failed: {exc}"
                    if remaining_ms <= 0:
                        return False
                    time.sleep(min(retry_delay_ms, remaining_ms) / 1000.0)

        self.last_connect_error = self.last_connect_error or "connection deadline elapsed"
        return False

    def close(self):
        if self.handle:
            try:
                win32file.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None
        self._discard_io_event()

    def _cancel_pending_io(self, overlapped):
        try:
            win32file.CancelIo(self.handle)
        finally:
            try:
                win32file.GetOverlappedResult(self.handle, overlapped, True)
            except pywintypes.error as exc:
                if exc.winerror != ERROR_OPERATION_ABORTED:
                    raise

    def _wait_for_io(self, overlapped, deadline, timeout_message):
        remaining_ms = max(0, int((deadline - time.monotonic()) * 1000))
        try:
            result = win32event.WaitForSingleObject(overlapped.hEvent, remaining_ms)
        except BaseException:
            try:
                self._cancel_pending_io(overlapped)
            finally:
                self._discard_io_event()
            raise
        if result != win32con.WAIT_OBJECT_0:
            self._cancel_pending_io(overlapped)
            self._discard_io_event()
            if result == win32con.WAIT_TIMEOUT:
                raise TimeoutError(timeout_message)
            raise ConnectionError(f"Overlapped pipe I/O wait failed (status={result})")
        return win32file.GetOverlappedResult(self.handle, overlapped, False)

    def _io_step(self, io_fn, buf, overlapped, deadline, timeout_msg, eof_msg):
        try:
            io_fn(self.handle, buf, overlapped)
            n = self._wait_for_io(overlapped, deadline, timeout_msg)
        except BaseException:
            self._discard_io_event()
            raise
        if not n or n < 0:
            raise ConnectionError(eof_msg)
        return n

    def _write(self, data, timeout_ms=None, *, deadline=None):
        """Overlapped write using zero-copy memoryview slices until every byte is sent."""
        deadline = self._deadline(timeout_ms, deadline)
        view = memoryview(data)
        total = len(view)
        if total == 0:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("Write to CE timed out")
        overlapped = self._get_overlapped()
        ev, direct_ok, sent = overlapped.hEvent, total <= _IO_CHUNK_CAP and isinstance(data, (bytes, bytearray)), 0
        while sent < total:
            if sent:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Write to CE timed out")
                win32event.ResetEvent(ev)
            chunk = data if (sent == 0 and direct_ok) else view[sent : min(total, sent + _IO_CHUNK_CAP)]
            sent += self._io_step(win32file.WriteFile, chunk, overlapped, deadline, "Write to CE timed out", "CE closed the pipe during write")

    def _write_exact(self, data, deadline=None, timeout_ms=None):
        return self._write(data, timeout_ms=timeout_ms, deadline=deadline)

    def _read(self, size, timeout_ms=None, *, deadline=None):
        """Overlapped read into a single buffer until `size` bytes arrive."""
        if size == 0:
            return b""
        deadline = self._deadline(timeout_ms, deadline)
        timeout_msg = "Read from CE timed out (CE main thread may be busy)"
        if time.monotonic() >= deadline:
            raise TimeoutError(timeout_msg)
        overlapped = self._get_overlapped()
        ev, out, out_view, received = overlapped.hEvent, None, None, 0
        while received < size:
            if received:
                if time.monotonic() >= deadline:
                    raise TimeoutError(timeout_msg)
                win32event.ResetEvent(ev)
                target = out_view[received : min(size, received + _IO_CHUNK_CAP)]
            else:
                target = win32file.AllocateReadBuffer(min(size, _FIRST_READ_CAP))
            n = self._io_step(win32file.ReadFile, target, overlapped, deadline, timeout_msg, "CE closed the pipe mid-response")
            if received == 0:
                if n >= size:
                    return bytes(target[:size])
                out = bytearray(size)
                out_view = memoryview(out)
                out_view[:n] = target[:n]
            received += n
        out_view.release()
        return out

    def _read_exact(self, size, deadline=None, timeout_ms=None):
        return self._read(size, timeout_ms=timeout_ms, deadline=deadline)

    def _encode_frame(self, request_id, method, params, *, auth_token=None, max_request_bytes=None):
        request = {"jsonrpc": "2.0", "method": method, "params": params, "id": request_id}
        token = self.auth_token if auth_token is None else auth_token
        if token:
            request["auth_token"] = token
        req_json = _ENCODE_JSON(request).encode("utf-8")
        max_req = MAX_REQUEST_BYTES if max_request_bytes is None else max_request_bytes
        if len(req_json) >= max_req:
            raise ValueError(f"Request too large: {len(req_json)} bytes (limit < {max_req} bytes)")
        return _PACK_U32(len(req_json)) + req_json

    def _exchange_frame(self, frame, expected_id, deadline, *, max_response_bytes=None):
        self._write(frame, deadline=deadline)
        resp_len = _UNPACK_U32(self._read(4, deadline=deadline))[0]
        if resp_len == 0:
            raise ConnectionError("Empty response frame received from CE")
        max_resp = MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes
        if resp_len > max_resp:
            raise ConnectionError(f"Response too large: {resp_len} bytes (limit {max_resp}). Ask for less data, e.g. a smaller 'max'/'count'/'size'.")
        raw = self._read(resp_len, deadline=deadline)
        try:
            response = _DECODE_JSON(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise ConnectionError(f"Invalid JSON received from CE: {exc}") from exc
        if not isinstance(response, dict):
            raise ConnectionError(f"Invalid JSON-RPC response from CE: expected object, got {type(response).__name__}")
        has_error = response.get("error") is not None
        resp_id = response.get("id")
        if not ((type(resp_id) is int and resp_id == expected_id) or (has_error and resp_id is None)):
            raise ConnectionError(f"Mismatched response id from CE (expected {expected_id}, got {resp_id})")
        return response, has_error

    def call(self, method, params=None, timeout_ms=None):
        deadline = time.monotonic() + (self.timeout_ms if timeout_ms is None else max(1, int(timeout_ms))) / 1000.0
        self._next_request_id += 1
        expected_id = self._next_request_id
        frame = self._encode_frame(expected_id, method, params or {})
        try:
            response, has_error = self._exchange_frame(frame, expected_id, deadline)
        except (pywintypes.error, TimeoutError, ConnectionError):
            self.close()
            raise
        if has_error:
            raise RuntimeError(f"CE error: {response['error']}")
        return response.get("result", response)


def dump(label, value):
    print(f"\n=== {label} ===\n{json.dumps(value, indent=2, ensure_ascii=False)}")

def print_summary(client):
    st = client.call("status")
    g = st.get
    def _emit(title, rows):
        print(f"\n--- {title} ---")
        for label, val in rows:
            print(f"  {label:<22}: {val}")
    for title, rows in (
        ("Bridge", (("version", g("version")), ("pipe", g("pipe_name")), ("auth required", g("auth_required")), ("worker running", g("worker_running")), ("worker hot reload", g("worker_hot_reload")), ("idle kick ms", g("idle_kick_ms")))),
        ("Target", (("process id", g("process_id")), ("attached", g("process_attached")), ("architecture", g("architecture")), ("debugger started", g("debugger_started")))),
        ("Capabilities", (("DBK driver loaded", g("dbk_loaded")), ("DBVM active", g("dbvm_active")))),
        ("Resources", (("hw bp slots used", f"{g('hw_breakpoint_slots_used')}/{g('hw_breakpoint_slots_total')}"), ("breakpoints", len(g("breakpoints") or ())), ("completed breakpoints", len(g("completed_breakpoints") or ())), ("dbvm watches", len(g("dbvm_watches") or ())), ("AA scripts stored", len(g("auto_assemble_scripts") or ())), ("scan results held", g("scan_results_available")))),
    ):
        _emit(title, rows)
    if g("process_attached"):
        info = client.call("get_process_info")
        _emit("Process info", (("name", info.get("process_name")), ("name resolved", info.get("process_name_resolved")), ("modules", info.get("total_modules"))))

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Cheat Engine MCP bridge pipe diagnostic")
    p.add_argument("--pipe", default=None, help="pipe name or full \\\\.\\pipe\\... path (fallback: CE_MCP_PIPE_NAME)")
    p.add_argument("--connect-wait-ms", type=int, default=3000)
    p.add_argument("--timeout-ms", type=int, default=DEFAULT_TIMEOUT_MS, help="request I/O timeout in ms (default: 15000, min: 1000)")
    p.add_argument("--auth-token", default=None, help="optional shared-secret token (fallback: CE_MCP_AUTH_TOKEN)")
    p.add_argument("--ping", action="store_true", help="round-trip a ping")
    p.add_argument("--status", action="store_true", help="dump raw bridge status")
    p.add_argument("--summary", action="store_true", help="human-readable health summary")
    p.add_argument("--call", metavar="METHOD", help="invoke an arbitrary bridge method")
    p.add_argument("--params", default="{}", help="JSON params for --call")
    p.add_argument("--lua-file", metavar="PATH", help="run a local Lua file in CE")
    p.add_argument("--repeat", type=int, default=1, help="repeat the action N times")
    args = p.parse_args(argv)
    args.timeout_ms = max(MIN_TIMEOUT_MS, args.timeout_ms)
    return args

def main(argv=None):
    args = parse_args(argv)
    if not any((args.ping, args.status, args.summary, args.call, args.lua_file)):
        args.summary = True
    pipe_name = normalize_pipe_name(args.pipe)
    client = PipeClient(pipe_name, connect_wait_ms=args.connect_wait_ms, timeout_ms=args.timeout_ms, auth_token=args.auth_token)
    print(f"Connecting to {pipe_name} ...")
    try:
        connected = client.connect()
    except pywintypes.error as exc:
        connected, client.last_connect_error = False, str(exc)
    if not connected:
        print(f"\nFAILED to connect: {client.last_connect_error or 'connection failed'}\n\nChecklist:\n  1. Is Cheat Engine running?\n  2. Was ce_mcp_bridge.lua executed (Table -> Show Cheat Table Lua Script -> Execute)?\n  3. Does the CE console show 'MCP Server Listening on: {pipe_name}'?\n  4. If you changed the pipe name, pass --pipe or set CE_MCP_PIPE_NAME with the same value.", file=sys.stderr)
        return 1
    print("Connected.")
    try:
        for i in range(max(1, args.repeat)):
            if args.repeat > 1:
                print(f"\n########## iteration {i + 1}/{args.repeat} ##########")
            if args.ping:
                t0 = time.monotonic()
                res = client.call("ping")
                dump(f"ping ({(time.monotonic() - t0) * 1000:.1f} ms)", res)
            if args.summary:
                print_summary(client)
            if args.status:
                dump("status", client.call("status"))
            if args.lua_file:
                code, enc = read_text_file(args.lua_file)
                print(f"\nLoaded {args.lua_file} ({len(code)} chars, {enc})")
                dump("evaluate_lua", client.call("evaluate_lua", {"code": code, "serialize_result": False}))
            if args.call:
                try:
                    params = json.loads(args.params)
                except json.JSONDecodeError as exc:
                    print(f"--params is not valid JSON: {exc}", file=sys.stderr)
                    return 2
                dump(args.call, client.call(args.call, params))
        return 0
    except Exception as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()

if __name__ == "__main__":
    sys.exit(main())
