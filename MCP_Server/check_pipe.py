#!/usr/bin/env python3
"""Standalone diagnostic & zero-MCP-dependency Win32 named-pipe transport for CE MCP bridge.

    python check_pipe.py --ping | --summary | --status | --lua-file PATH | --call METHOD [--params JSON]

Requires only stdlib + pywin32 (deliberately not the `mcp` package).
"""
import argparse, json, os, re, stat, struct, sys, time
from pathlib import Path

try:
    import pywintypes, win32api, win32con, win32event, win32file, win32pipe
except ImportError:
    if __name__ == "__main__":
        print("pywin32 is required: pip install pywin32", file=sys.stderr)
        sys.exit(2)
    raise

DEFAULT_PIPE_NAME = "CE_MCP_Bridge_v99"
DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS = 15000, 1000
DEFAULT_MAX_REQUEST_BYTES, HARD_MAX_REQUEST_BYTES = 32 * 1024 * 1024, 100 * 1024 * 1024
DEFAULT_PRE_AUTH_MAX_REQUEST_BYTES, MIN_PRE_AUTH_MAX_REQUEST_BYTES = 65536, 4096
DEFAULT_MAX_LOCAL_FILE_BYTES = 16 * 1024 * 1024
MAX_AUTH_TOKEN_BYTES = 4096
MAX_REPEAT_COUNT = 1000
MAX_PIPE_SHORT_NAME_LEN = 247
_PIPE_SHORT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_OPERATION_ABORTED = 2, 231, 995
_PIPE_OPEN_FLAGS = (
    win32con.FILE_FLAG_OVERLAPPED
    | getattr(win32con, "SECURITY_SQOS_PRESENT", 0x00100000)
    | getattr(win32con, "SECURITY_ANONYMOUS", 0x00000000)
)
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


def _resolve_pre_auth_max_request_bytes(max_request_bytes=None, on_invalid=None):
    cap = MAX_REQUEST_BYTES if max_request_bytes is None else max(MIN_PRE_AUTH_MAX_REQUEST_BYTES, int(max_request_bytes))
    raw = _read_int_env("CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES", DEFAULT_PRE_AUTH_MAX_REQUEST_BYTES, on_invalid=on_invalid)
    return max(MIN_PRE_AUTH_MAX_REQUEST_BYTES, min(cap, raw))


MAX_REQUEST_BYTES = max(65536, min(HARD_MAX_REQUEST_BYTES, _read_int_env("CE_MCP_MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES)))
PRE_AUTH_MAX_REQUEST_BYTES = _resolve_pre_auth_max_request_bytes(MAX_REQUEST_BYTES)
MAX_RESPONSE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_RESPONSE_BYTES", 64 * 1024 * 1024))
MAX_LOCAL_FILE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_LOCAL_FILE_BYTES", DEFAULT_MAX_LOCAL_FILE_BYTES))


def redact_secret(text, secret):
    """Replace any occurrence of secret in text with '[REDACTED]'."""
    s = str(text)
    if secret and isinstance(secret, str):
        return s.replace(secret, "[REDACTED]")
    return s


def redact_rpc_error(value, secret):
    """Scrub JSON error fields before formatting or exposing structured details."""
    if not secret:
        return value
    if isinstance(value, str):
        return redact_secret(value, secret)
    if isinstance(value, dict):
        return {redact_secret(k, secret): redact_rpc_error(v, secret) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_rpc_error(v, secret) for v in value]
    return value


def normalize_pipe_name(name=None):
    """Validate and resolve explicit pipe name, CE_MCP_PIPE_NAME fallback, or default local pipe path."""
    if name is not None and not isinstance(name, str):
        raise ValueError(f"Invalid pipe name: expected string, got {type(name).__name__}")
    resolved = name.strip() if isinstance(name, str) else ""
    if not resolved:
        resolved = (os.getenv("CE_MCP_PIPE_NAME") or "").strip() or DEFAULT_PIPE_NAME
    if resolved[:9].lower() == "\\\\.\\pipe\\":
        prefix, short_name = resolved[:9], resolved[9:]
    else:
        prefix, short_name = "\\\\.\\pipe\\", resolved
    if (
        not short_name
        or len(short_name) > MAX_PIPE_SHORT_NAME_LEN
        or short_name in (".", "..")
        or ".." in short_name
        or not _PIPE_SHORT_NAME_RE.fullmatch(short_name)
    ):
        raise ValueError(
            f"Invalid pipe name {resolved!r}: must be a local pipe name matching [A-Za-z0-9._-] "
            f"(1..{MAX_PIPE_SHORT_NAME_LEN} chars, no path traversal or remote host)"
        )
    return f"{prefix}{short_name}"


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


def _is_unc_or_device_path(raw_path):
    """Return True if raw_path looks like a UNC share or Windows device namespace path."""
    return raw_path.strip().replace("/", "\\").startswith("\\\\")


def _check_local_path(path):
    raw = str(path)
    if "\x00" in raw or _is_unc_or_device_path(raw):
        raise ValueError("UNC, device paths, and NUL characters are not permitted")
    if sys.platform == "win32":
        if ":" in os.path.splitdrive(raw)[1]:
            raise ValueError("Windows alternate data streams are not permitted")
        is_reserved = getattr(os.path, "isreserved", None)
        reserved = is_reserved(raw) if is_reserved else path.is_reserved()
        if reserved:
            raise ValueError("Reserved Windows file names are not permitted")
        drive_type = win32file.GetDriveType(path.anchor)
        if drive_type not in (win32con.DRIVE_FIXED, win32con.DRIVE_REMOVABLE, win32con.DRIVE_CDROM, win32con.DRIVE_RAMDISK):
            raise PermissionError("Path must be on a local Windows drive")


def _resolve_local_path(raw):
    if "\x00" in raw or _is_unc_or_device_path(raw):
        raise ValueError("UNC, device paths, and NUL characters are not permitted")
    path = Path(raw).expanduser().absolute()
    _check_local_path(path)
    resolved = path.resolve()
    _check_local_path(resolved)
    return resolved


def parse_allowed_roots(raw=None):
    """Parse CE_MCP_ALLOWED_FILE_ROOTS (os.pathsep-delimited) into resolved local directory Paths."""
    if raw is None:
        raw = os.getenv("CE_MCP_ALLOWED_FILE_ROOTS") or ""
    if isinstance(raw, (list, tuple, set, frozenset)):
        entries = [str(item).strip() for item in raw if str(item).strip()]
    elif isinstance(raw, Path):
        entries = [str(raw).strip()] if str(raw).strip() else []
    elif isinstance(raw, str):
        entries = [part.strip() for part in raw.split(os.pathsep) if part.strip()]
    else:
        raise ValueError(f"allowed_roots must be a string or sequence of paths, got {type(raw).__name__}")
    return tuple(_resolve_local_path(entry) for entry in entries)


def _path_is_within_root(target_path, root_path):
    """Return True if resolved target_path is equal to or inside resolved root_path."""
    t_norm = os.path.normcase(str(target_path))
    r_norm = os.path.normcase(str(root_path))
    try:
        return os.path.commonpath([t_norm, r_norm]) == r_norm
    except ValueError:
        return False


def _validate_local_file_path(path, roots, require_allowed_roots):
    if isinstance(path, Path):
        raw = str(path)
    elif isinstance(path, str):
        raw = path.strip()
    else:
        raise ValueError("file_path must be a non-empty string or Path")
    if not raw:
        raise ValueError("file_path must be a non-empty string")
    if require_allowed_roots and not roots:
        raise PermissionError(
            "Local file access is disabled until CE_MCP_ALLOWED_FILE_ROOTS is configured "
            "with one or more allowed local directories."
        )
    resolved = _resolve_local_path(raw)
    _check_allowed_root(resolved, roots)
    return resolved


def _check_allowed_root(path, roots):
    if roots and not any(_path_is_within_root(path, root) for root in roots):
        raise PermissionError(f"Access denied: {path} is outside CE_MCP_ALLOWED_FILE_ROOTS")


def validate_local_file_path(path, *, allowed_roots=None, require_allowed_roots=False):
    """Validate a local file path and any configured root-directory limits."""
    roots = parse_allowed_roots(allowed_roots) if allowed_roots is not None else ()
    return _validate_local_file_path(path, roots, require_allowed_roots)


def _opened_local_file_path(file, path):
    if sys.platform != "win32":
        return path
    import msvcrt

    handle = msvcrt.get_osfhandle(file.fileno())
    if win32file.GetFileType(handle) != win32con.FILE_TYPE_DISK:
        raise PermissionError("Opened file is not on a Windows disk")
    resolved = win32file.GetFinalPathNameByHandle(handle, 0)
    # This Win32 API returns local drive-letter paths with the extended-length prefix.
    if not re.match(r"^\\\\\?\\[A-Za-z]:\\", resolved):
        raise PermissionError("Opened file has no local Windows drive path")
    final_path = Path(resolved[4:])
    _check_local_path(final_path)
    return final_path


def read_text_file_with_path(path, max_bytes=None, encoding="auto", *, allowed_roots=None, require_allowed_roots=False):
    """Return decoded text, encoding, and the verified opened file path."""
    roots = parse_allowed_roots(allowed_roots) if allowed_roots is not None else ()
    p = _validate_local_file_path(path, roots, require_allowed_roots)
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
        fd_stat = os.fstat(f.fileno())
        if not stat.S_ISREG(fd_stat.st_mode):
            raise IsADirectoryError(f"Path is not a regular file: {p}")
        final_path = _opened_local_file_path(f, p)
        _check_allowed_root(final_path, roots)
        if fd_stat.st_size > limit:
            raise ValueError(f"File too large: exceeded limit of {limit} bytes for {final_path}")
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"File too large: exceeded limit of {limit} bytes while reading {final_path}")
    text, used_encoding = decode_text_bytes(raw, encoding)
    return text, used_encoding, final_path


def read_text_file(path, max_bytes=None, encoding="auto", *, allowed_roots=None, require_allowed_roots=False):
    """Read and auto-decode a local text file within size and optional root-directory limits."""
    text, used_encoding, _ = read_text_file_with_path(
        path, max_bytes, encoding, allowed_roots=allowed_roots, require_allowed_roots=require_allowed_roots,
    )
    return text, used_encoding


def load_auth_token_from_file(path):
    """Read a shared-secret auth token from a local file without exposing it in process argv."""
    text, _ = read_text_file(path, max_bytes=MAX_AUTH_TOKEN_BYTES, encoding="utf-8")
    token = text.strip()
    if not token:
        raise ValueError("Auth token file is empty")
    if "\r" in token or "\n" in token or "\x00" in token:
        raise ValueError("Auth token file must contain a single-line secret without NUL bytes")
    return token


def load_auth_token_from_stdin(stream=None):
    """Read a shared-secret auth token from stdin (bounded to MAX_AUTH_TOKEN_BYTES)."""
    src = sys.stdin if stream is None else stream
    raw = src.read(MAX_AUTH_TOKEN_BYTES + 1)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if len(raw) > MAX_AUTH_TOKEN_BYTES:
        raise ValueError(f"Auth token from stdin exceeds {MAX_AUTH_TOKEN_BYTES} bytes")
    token = raw.strip()
    if not token:
        raise ValueError("No auth token received on stdin")
    if "\r" in token or "\n" in token or "\x00" in token:
        raise ValueError("Auth token from stdin must be a single line without NUL bytes")
    return token


class PipeClient:
    """Overlapped Win32 named-pipe client for direct CE bridge communication."""

    def __init__(self, pipe_name=None, connect_wait_ms=3000, timeout_ms=DEFAULT_TIMEOUT_MS, auth_token=None):
        self.pipe_name = normalize_pipe_name(pipe_name)
        self.connect_wait_ms = max(1, int(connect_wait_ms))
        self.timeout_ms = max(1, int(timeout_ms))
        self.auth_token = auth_token if auth_token is not None else (os.getenv("CE_MCP_AUTH_TOKEN") or None)
        self.handle = self.last_connect_error = self._io_event = self._overlapped = None
        self._conn_authenticated = False
        self._next_request_id = 0

    def __repr__(self):
        return (
            f"{type(self).__name__}(pipe_name={self.pipe_name!r}, "
            f"connected={self.handle is not None}, auth_configured={bool(self.auth_token)})"
        )

    @staticmethod
    def _get_pipe_server_pid(handle):
        return win32pipe.GetNamedPipeServerProcessId(handle)

    @staticmethod
    def _get_process_user_sid(pid):
        """Return the Windows user SID string for pid (or current process when pid is None)."""
        import win32security

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        proc_handle = win32api.GetCurrentProcess() if pid is None else win32api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        try:
            tok_handle = win32security.OpenProcessToken(proc_handle, win32con.TOKEN_QUERY)
            try:
                sid, _ = win32security.GetTokenInformation(tok_handle, win32security.TokenUser)
                return win32security.ConvertSidToStringSid(sid)
            finally:
                win32api.CloseHandle(tok_handle)
        finally:
            if pid is not None:
                win32api.CloseHandle(proc_handle)

    def _verify_pipe_server_identity(self, handle):
        """Verify the connected named-pipe server belongs to the expected PID / current Windows user."""
        if sys.platform != "win32":
            return True
        expected_pid_raw = (os.getenv("CE_MCP_EXPECTED_SERVER_PID") or "").strip()
        allow_cross_user = (os.getenv("CE_MCP_ALLOW_CROSS_USER_PIPE") or "").strip().lower() in ("1", "true", "yes")
        if allow_cross_user and not expected_pid_raw:
            self.last_connect_error = "CE_MCP_ALLOW_CROSS_USER_PIPE requires CE_MCP_EXPECTED_SERVER_PID"
            return False
        try:
            server_pid = self._get_pipe_server_pid(handle)
        except (AttributeError, OSError, TypeError, pywintypes.error) as exc:
            self.last_connect_error = f"pipe server identity check failed: {exc}"
            return False
        if expected_pid_raw:
            try:
                expected_pid = int(expected_pid_raw)
            except ValueError:
                self.last_connect_error = f"invalid CE_MCP_EXPECTED_SERVER_PID: {expected_pid_raw!r}"
                return False
            if server_pid != expected_pid:
                self.last_connect_error = f"pipe server PID mismatch (expected {expected_pid}, got {server_pid})"
                return False
        if not allow_cross_user:
            try:
                current_sid = self._get_process_user_sid(None)
                server_sid = self._get_process_user_sid(server_pid)
            except (ImportError, OSError, pywintypes.error) as exc:
                self.last_connect_error = (
                    f"pipe server owner verification failed for PID {server_pid} ({exc}); "
                    "set CE_MCP_ALLOW_CROSS_USER_PIPE=1 only if Cheat Engine intentionally runs under another account"
                )
                return False
            if not current_sid or server_sid != current_sid:
                self.last_connect_error = (
                    f"refused pipe server owned by a different Windows account (PID {server_pid}); "
                    "set CE_MCP_ALLOW_CROSS_USER_PIPE=1 and CE_MCP_EXPECTED_SERVER_PID only if intentional"
                )
                return False
        return True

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

    def connect(self, *, deadline=None, pipe_name=None, connect_wait_ms=None, missing_grace_ms=None, retry_delay_ms=50, cancel_event=None):
        """Connect using CreateFile-first deadline loop with capped exponential backoff and FILE_FLAG_OVERLAPPED."""
        self.last_connect_error = None
        self._conn_authenticated = False
        if self.handle:
            self.close()
        target = normalize_pipe_name(self.pipe_name if pipe_name is None else pipe_name)
        wait_ms = self.connect_wait_ms if connect_wait_ms is None else connect_wait_ms
        grace_ms = min(wait_ms, 1000) if missing_grace_ms is None else missing_grace_ms
        connect_deadline = time.monotonic() + wait_ms / 1000.0
        if deadline is not None:
            connect_deadline = min(connect_deadline, deadline)
        missing_deadline = None
        busy_slice_ms = 50
        missing_slice_ms = 10
        other_cap_ms = min(max(int(retry_delay_ms), 50), 200)
        other_slice_ms = min(max(int(retry_delay_ms), 1), 25)

        def _sleep_cancellable(delay_s):
            if delay_s <= 0:
                return cancel_event is not None and cancel_event.is_set()
            if cancel_event is not None:
                return cancel_event.wait(delay_s)
            time.sleep(delay_s)
            return False

        while time.monotonic() < connect_deadline:
            if cancel_event is not None and cancel_event.is_set():
                self.last_connect_error = "connection cancelled"
                return False
            try:
                self.handle = win32file.CreateFile(
                    target, win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0, None, win32file.OPEN_EXISTING, _PIPE_OPEN_FLAGS, None,
                )
                if not self._verify_pipe_server_identity(self.handle):
                    self.close()
                    return False
                return True
            except pywintypes.error as exc:
                now = time.monotonic()
                remaining_ms = int((connect_deadline - now) * 1000)
                if exc.winerror == ERROR_PIPE_BUSY:
                    missing_deadline = None
                    missing_slice_ms = 10
                    self.last_connect_error = f"pipe is busy (held by another MCP client or tool); wait for idle disconnect or close the other client ({exc})"
                    if remaining_ms <= 0:
                        return False
                    try:
                        win32pipe.WaitNamedPipe(target, min(remaining_ms, busy_slice_ms))
                    except pywintypes.error:
                        pass
                    busy_slice_ms = min(busy_slice_ms * 2, 200)
                elif exc.winerror == ERROR_FILE_NOT_FOUND:
                    busy_slice_ms = 50
                    self.last_connect_error = f"pipe does not exist - is ce_mcp_bridge.lua running in CE? ({exc})"
                    if missing_deadline is None:
                        missing_deadline = min(connect_deadline, now + grace_ms / 1000.0)
                    if now >= missing_deadline or remaining_ms <= 0:
                        return False
                    if _sleep_cancellable(min(missing_slice_ms / 1000.0, missing_deadline - now)):
                        self.last_connect_error = "connection cancelled"
                        return False
                    missing_slice_ms = min(missing_slice_ms * 2, 50)
                else:
                    busy_slice_ms = 50
                    missing_slice_ms = 10
                    self.last_connect_error = f"CreateFile failed: {exc}"
                    if remaining_ms <= 0:
                        return False
                    if _sleep_cancellable(min(other_slice_ms, remaining_ms) / 1000.0):
                        self.last_connect_error = "connection cancelled"
                        return False
                    other_slice_ms = min(other_slice_ms * 2, other_cap_ms)

        self.last_connect_error = self.last_connect_error or "connection deadline elapsed"
        return False

    def close(self):
        self._conn_authenticated = False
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

    def _exchange_raw_frame(self, frame, deadline, *, max_response_bytes=None):
        """Send a framed request and read the length-prefixed raw response payload bytes."""
        self._write(frame, deadline=deadline)
        resp_len = _UNPACK_U32(self._read(4, deadline=deadline))[0]
        if resp_len == 0:
            raise ConnectionError("Empty response frame received from CE")
        max_resp = MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes
        if resp_len > max_resp:
            raise ConnectionError(f"Response too large: {resp_len} bytes (limit {max_resp}). Ask for less data, e.g. a smaller 'max'/'count'/'size'.")
        return self._read(resp_len, deadline=deadline)

    @staticmethod
    def _decode_response_frame(raw, expected_id):
        """Decode and validate a raw JSON-RPC response frame into (response_dict, has_error)."""
        text = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
        try:
            response = _DECODE_JSON(text)
        except json.JSONDecodeError as exc:
            raise ConnectionError(f"Invalid JSON received from CE: {exc}") from exc
        if not isinstance(response, dict):
            raise ConnectionError(f"Invalid JSON-RPC response from CE: expected object, got {type(response).__name__}")
        has_error = response.get("error") is not None
        resp_id = response.get("id")
        if not ((type(resp_id) is int and resp_id == expected_id) or (has_error and resp_id is None)):
            raise ConnectionError(f"Mismatched response id from CE (expected {expected_id}, got {resp_id})")
        return response, has_error

    @classmethod
    def _extract_raw_result(cls, raw, expected_id):
        """O(1) raw JSON 'result' slice extraction for canonical JSON-RPC 2.0 envelopes.

        Returns (raw_result_str, None, False) on canonical fast-path hit, or falls back to
        _DECODE_JSON for error envelopes, non-canonical key orders, or invalid frames,
        returning (None, response_dict, has_error).
        """
        text = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
        if type(expected_id) is int:
            prefix = f'{{"jsonrpc":"2.0","id":{expected_id},"result":'
            if text.startswith(prefix) and text.endswith("}") and ',"error":' not in text:
                start = len(prefix)
                end = len(text) - 1
                if end > start:
                    first, last = text[start], text[end - 1]
                    if (
                        (first == "{" and last == "}")
                        or (first == "[" and last == "]")
                        or (first == '"' and last == '"' and (end - start) >= 2)
                        or text[start:end] in ("true", "false", "null")
                    ):
                        return text[start:end], None, False
        response, has_error = cls._decode_response_frame(text, expected_id)
        return None, response, has_error

    def _exchange_frame(self, frame, expected_id, deadline, *, max_response_bytes=None):
        raw = self._exchange_raw_frame(frame, deadline, max_response_bytes=max_response_bytes)
        return self._decode_response_frame(raw, expected_id)

    _MALFORMED_REQUEST_ERROR_CODES = frozenset((-32700, -32600))

    @staticmethod
    def _is_unauthorized_error(response):
        err = response.get("error") if isinstance(response, dict) else None
        return isinstance(err, dict) and err.get("code") == -32001

    @classmethod
    def _is_malformed_request_error(cls, response):
        err = response.get("error") if isinstance(response, dict) else None
        return isinstance(err, dict) and err.get("code") in cls._MALFORMED_REQUEST_ERROR_CODES

    def _raise_rpc_error(self, response, *, auth_token=None):
        token = self.auth_token if auth_token is None else auth_token
        detail = redact_rpc_error(response["error"], token)
        raise RuntimeError(f"CE error: {detail}")

    def _ensure_authenticated_for_frame(
        self,
        frame,
        deadline,
        *,
        auth_token=None,
        max_request_bytes=None,
        max_response_bytes=None,
        pre_auth_max_request_bytes=None,
    ):
        """Run a lightweight authenticated ping handshake before sending large frames on an unauthenticated pipe."""
        pre_auth_limit = PRE_AUTH_MAX_REQUEST_BYTES if pre_auth_max_request_bytes is None else pre_auth_max_request_bytes
        if self._conn_authenticated or (len(frame) - 4) < pre_auth_limit:
            return False
        if time.monotonic() >= deadline:
            raise TimeoutError("CE request deadline elapsed before authentication handshake")
        self._next_request_id += 1
        ping_id = self._next_request_id
        ping_frame = self._encode_frame(
            ping_id,
            "ping",
            {},
            auth_token=auth_token,
            max_request_bytes=max_request_bytes,
        )
        response, has_error = self._exchange_frame(
            ping_frame,
            ping_id,
            deadline,
            max_response_bytes=max_response_bytes,
        )
        if has_error:
            if self._is_unauthorized_error(response):
                self.close()
            self._raise_rpc_error(response, auth_token=auth_token)
        self._conn_authenticated = True
        return True

    def call(self, method, params=None, timeout_ms=None):
        deadline = time.monotonic() + (self.timeout_ms if timeout_ms is None else max(1, int(timeout_ms))) / 1000.0
        self._next_request_id += 1
        expected_id = self._next_request_id
        frame = self._encode_frame(expected_id, method, params or {})
        try:
            self._ensure_authenticated_for_frame(frame, deadline)
            response, has_error = self._exchange_frame(frame, expected_id, deadline)
        except (pywintypes.error, TimeoutError, ConnectionError):
            self.close()
            raise
        if has_error:
            if self._is_unauthorized_error(response):
                self.close()
            elif not self._is_malformed_request_error(response):
                self._conn_authenticated = True
            self._raise_rpc_error(response)
        self._conn_authenticated = True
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
    p.add_argument("--auth-token", dest="deprecated_auth_token", default=None, help=argparse.SUPPRESS)
    auth_group = p.add_mutually_exclusive_group()
    auth_group.add_argument("--auth-token-file", metavar="PATH", default=None, help="read shared-secret auth token from a local file (fallback: CE_MCP_AUTH_TOKEN)")
    auth_group.add_argument("--auth-token-stdin", action="store_true", help="read shared-secret auth token from stdin (fallback: CE_MCP_AUTH_TOKEN)")
    p.add_argument("--ping", action="store_true", help="round-trip a ping")
    p.add_argument("--status", action="store_true", help="dump raw bridge status")
    p.add_argument("--summary", action="store_true", help="human-readable health summary")
    p.add_argument("--call", metavar="METHOD", help="invoke an arbitrary bridge method")
    p.add_argument("--params", default="{}", help="JSON params for --call")
    p.add_argument("--lua-file", metavar="PATH", help="run a local Lua file in CE")
    p.add_argument("--repeat", type=int, default=1, help=f"repeat the action N times (1..{MAX_REPEAT_COUNT})")
    args = p.parse_args(argv)
    if args.deprecated_auth_token is not None:
        p.error("--auth-token was removed to avoid exposing secrets in process command lines (CWE-214). Use CE_MCP_AUTH_TOKEN, --auth-token-file, or --auth-token-stdin instead.")
    args.timeout_ms = max(MIN_TIMEOUT_MS, args.timeout_ms)
    args.repeat = max(1, min(MAX_REPEAT_COUNT, args.repeat))
    return args

def main(argv=None):
    args = parse_args(argv)
    if not any((args.ping, args.status, args.summary, args.call, args.lua_file)):
        args.summary = True
    auth_token = None
    try:
        if args.auth_token_file:
            auth_token = load_auth_token_from_file(args.auth_token_file)
        elif args.auth_token_stdin:
            auth_token = load_auth_token_from_stdin()
    except Exception as exc:
        print(f"Failed to load auth token: {exc}", file=sys.stderr)
        return 2
    try:
        pipe_name = normalize_pipe_name(args.pipe)
    except ValueError as exc:
        print(f"Invalid pipe name: {exc}", file=sys.stderr)
        return 2
    client = PipeClient(pipe_name, connect_wait_ms=args.connect_wait_ms, timeout_ms=args.timeout_ms, auth_token=auth_token)
    print(f"Connecting to {pipe_name} ...")
    try:
        connected = client.connect()
    except pywintypes.error as exc:
        connected, client.last_connect_error = False, str(exc)
    if not connected:
        print(f"\nFAILED to connect: {redact_secret(client.last_connect_error or 'connection failed', client.auth_token)}\n\nChecklist:\n  1. Is Cheat Engine running?\n  2. Was ce_mcp_bridge.lua executed (Table -> Show Cheat Table Lua Script -> Execute)?\n  3. Does the CE console show 'MCP Server Listening on: {pipe_name}'?\n  4. If you changed the pipe name, pass --pipe or set CE_MCP_PIPE_NAME with the same value.", file=sys.stderr)
        return 1
    print("Connected.")
    try:
        for i in range(args.repeat):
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
                allowed_roots = parse_allowed_roots()
                code, enc = read_text_file(args.lua_file, allowed_roots=allowed_roots or None)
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
        print(f"\nERROR: {redact_secret(exc, client.auth_token)}", file=sys.stderr)
        return 1
    finally:
        client.close()

if __name__ == "__main__":
    sys.exit(main())
