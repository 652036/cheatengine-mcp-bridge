import inspect, io, os, sys

# Patch MCP SDK's stdio_server on Windows BEFORE importing FastMCP so TextIOWrapper uses LF ("\n").
if sys.platform == "win32":
    import msvcrt
    from contextlib import asynccontextmanager
    from io import TextIOWrapper

    def _set_binary_mode(stream) -> bool:
        """Enable binary mode on a stdio stream when it exposes a real OS fd."""
        if stream is None:
            return False
        try:
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
            return True
        except (AttributeError, io.UnsupportedOperation, OSError, ValueError):
            return False

    _set_binary_mode(sys.stdin)
    _set_binary_mode(sys.stdout)

    import anyio, anyio.lowlevel
    import mcp.server.stdio as mcp_stdio
    import mcp.types as types
    from mcp.shared.message import SessionMessage

    @asynccontextmanager
    async def _patched_stdio_server(stdin: "anyio.AsyncFile[str] | None" = None, stdout: "anyio.AsyncFile[str] | None" = None):
        """Patched stdio_server with proper Windows LF newline handling."""
        if not stdin:
            stdin = anyio.wrap_file(TextIOWrapper(sys.stdin.buffer, encoding="utf-8", newline="\n"))
        if not stdout:
            raw_stdout = TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="\n", write_through=True)
            stdout = anyio.wrap_file(raw_stdout)
        else:
            raw_stdout = None
        read_writer, read_stream = anyio.create_memory_object_stream(0)
        write_stream, write_reader = anyio.create_memory_object_stream(0)

        async def stdin_reader():
            try:
                async with read_writer:
                    async for line in stdin:
                        try:
                            msg = types.JSONRPCMessage.model_validate_json(line)
                        except Exception as exc:
                            await read_writer.send(exc)
                            continue
                        await read_writer.send(SessionMessage(msg))
            except anyio.ClosedResourceError:
                await anyio.lowlevel.checkpoint()

        def _write_and_flush(text: str) -> None:
            raw_stdout.write(text)
            raw_stdout.flush()

        async def stdout_writer():
            try:
                async with write_reader:
                    async for session_msg in write_reader:
                        payload = session_msg.message.model_dump_json(by_alias=True, exclude_none=True) + "\n"
                        if raw_stdout is not None:
                            await anyio.to_thread.run_sync(_write_and_flush, payload)
                        else:
                            await stdout.write(payload)
                            await stdout.flush()
            except anyio.ClosedResourceError:
                await anyio.lowlevel.checkpoint()

        async with anyio.create_task_group() as tg:
            tg.start_soon(stdin_reader)
            tg.start_soon(stdout_writer)
            yield read_stream, write_stream

    mcp_stdio.stdio_server = _patched_stdio_server

_mcp_stdout = sys.stdout
sys.stdout = sys.stderr

import json, struct, threading, time, traceback
from collections.abc import Sequence
from contextlib import contextmanager
from functools import partial, wraps
from pathlib import Path
import anyio

try:
    try:
        import check_pipe as _pipe
    except ImportError:
        _mcp_dir = str(Path(__file__).resolve().parent)
        if _mcp_dir not in sys.path:
            sys.path.insert(0, _mcp_dir)
        import check_pipe as _pipe

    win32file, win32pipe, win32con = _pipe.win32file, _pipe.win32pipe, _pipe.win32con
    win32event, win32api, pywintypes = _pipe.win32event, _pipe.win32api, _pipe.pywintypes
    from mcp.server.fastmcp import FastMCP
    from pydantic import StrictInt

    if sys.platform == "win32":
        import mcp.server.fastmcp.server as fastmcp_server
        fastmcp_server.stdio_server = _patched_stdio_server
except ImportError as e:
    print(f"[MCP CE] Import Error: {e}", file=sys.stderr, flush=True)
    sys.exit(1)

sys.stdout = _mcp_stdout

_ENCODE_JSON, _INT_TYPE_SET, _EMPTY = _pipe._ENCODE_JSON, {int}, inspect.Parameter.empty
_VALID_ALIGNMENTS = frozenset((1, 2, 4, 8, 16))
DEFAULT_PIPE_NAME, _normalize_pipe_name = _pipe.DEFAULT_PIPE_NAME, _pipe.normalize_pipe_name
ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY = _pipe.ERROR_FILE_NOT_FOUND, _pipe.ERROR_PIPE_BUSY


def debug_log(msg):
    token = globals().get("CE_AUTH_TOKEN")
    print(f"[MCP CE] {_pipe.redact_secret(msg, token)}", file=sys.stderr, flush=True)


def format_result(result):
    """Format CE Bridge result as a compact JSON string for AI consumption."""
    return result if isinstance(result, str) else _ENCODE_JSON(result)


def _read_int_env(name: str, default: int) -> int:
    return _pipe._read_int_env(name, default, on_invalid=lambda n, v, d: debug_log(f"Invalid integer for {n}: {v!r}. Falling back to {d}."))


def _read_cli_arg(name: str) -> str | None:
    try:
        idx = sys.argv.index(name)
    except ValueError:
        return None
    return sys.argv[idx + 1] if idx + 1 < len(sys.argv) else None


PIPE_NAME = _normalize_pipe_name(_read_cli_arg("--pipe"))
MCP_SERVER_NAME = os.getenv("CE_MCP_SERVER_NAME", "cheatengine")
CE_AUTH_TOKEN = os.getenv("CE_MCP_AUTH_TOKEN") or None
CE_READ_TIMEOUT_MS = max(1000, _read_int_env("CE_MCP_TIMEOUT_MS", 120000))
CE_BREAKPOINT_TIMEOUT_MS = max(1000, _read_int_env("CE_MCP_BREAKPOINT_TIMEOUT_MS", 10000))
CE_LOCK_TIMEOUT_MS = max(1, _read_int_env("CE_MCP_LOCK_TIMEOUT_MS", 15000))
CE_CONNECT_WAIT_MS = max(100, _read_int_env("CE_MCP_CONNECT_WAIT_MS", 3000))
CE_CONNECT_RETRIES = max(1, _read_int_env("CE_MCP_CONNECT_RETRIES", 3))
CE_CONNECT_RETRY_DELAY_MS = max(0, _read_int_env("CE_MCP_CONNECT_RETRY_DELAY_MS", 250))
MAX_SCAN_BUDGET = min(max(1, _read_int_env("CE_MCP_MAX_SCAN_BUDGET", 200000)), 200000)
MAX_REQUEST_BYTES, MAX_WRITE_MEMORY_BYTES, MAX_WRITE_STRING_BYTES = _pipe.MAX_REQUEST_BYTES, 65536, 65536
MAX_POINTER_CHAIN_DEPTH, MAX_BP_STACK_DEPTH, MAX_BP_CONDITIONS = 64, 64, 32
MAX_RESPONSE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_RESPONSE_BYTES", 64 * 1024 * 1024))
MAX_LOCAL_FILE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_LOCAL_FILE_BYTES", 16 * 1024 * 1024))
CE_IDLE_DISCONNECT_MS = _read_int_env("CE_MCP_IDLE_DISCONNECT_MS", 3000)
CE_PIPE_MISSING_GRACE_MS = max(0, _read_int_env("CE_MCP_PIPE_MISSING_GRACE_MS", 1000))
RETRY_SAFE_METHODS = frozenset(
    "ping status get_status get_process_info enum_modules get_thread_list get_symbol_address "
    "get_address_info get_rtti_classname read_memory read_bytes read_integer read_string "
    "read_pointer read_pointer_chain checksum_memory get_scan_results poll_mem_scan "
    "scan_objects aob_scan pattern_scan search_string generate_signature get_memory_regions "
    "enum_memory_regions_full disassemble get_instruction_info find_function_boundaries "
    "analyze_function find_references find_call_references dissect_structure list_breakpoints "
    "get_physical_address".split()
)


def _clamp_int(value, low: int, high: int | None = None) -> int:
    if type(value) is not int:
        if isinstance(value, bool):
            raise ValueError(f"Expected integer, got bool: {value!r}")
        value = int(value)
    return low if value < low else (high if high is not None and value > high else value)


_clamp_min_int = _clamp_int


def _validate_alignment(alignment: int | None, allow_none: bool = True) -> int | None:
    if type(alignment) is int and alignment in _VALID_ALIGNMENTS:
        return alignment
    if alignment is None:
        if allow_none:
            return None
        raise ValueError("alignment must be one of 1, 2, 4, 8, 16")
    if isinstance(alignment, bool) or not isinstance(alignment, int):
        raise ValueError(f"alignment must be an integer in (1, 2, 4, 8, 16), got {alignment!r}")
    if alignment not in _VALID_ALIGNMENTS:
        raise ValueError(f"alignment must be one of 1, 2, 4, 8, 16 (got {alignment})")
    return alignment


def _clamp_scan_budget(value, default=MAX_SCAN_BUDGET):
    try:
        return _clamp_int(value, 1, MAX_SCAN_BUDGET)
    except (TypeError, ValueError):
        return default


def _validate_write_bytes(data) -> list[int]:
    if not isinstance(data, Sequence) or isinstance(data, (str, bytes, bytearray)):
        raise ValueError("bytes must be a non-empty sequence of integers (0..255)")
    n = len(data)
    if n == 0:
        raise ValueError("bytes must not be empty")
    if n > MAX_WRITE_MEMORY_BYTES:
        raise ValueError(f"bytes length {n} exceeds maximum of {MAX_WRITE_MEMORY_BYTES}")
    if type(data) in (list, tuple) and set(map(type, data)) == _INT_TYPE_SET:
        try:
            bytes(data)
            return list(data)
        except ValueError:
            pass
    validated: list[int] = []
    for idx, value in enumerate(data):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 255:
            raise ValueError(f"bytes[{idx}] must be an integer between 0 and 255, got {value!r}")
        validated.append(value)
    return validated


def _validate_pointer_offsets(offsets) -> list[int]:
    if not isinstance(offsets, Sequence) or isinstance(offsets, (str, bytes, bytearray)):
        raise ValueError("offsets must be a sequence of integers")
    if len(offsets) > MAX_POINTER_CHAIN_DEPTH:
        raise ValueError(f"offsets length {len(offsets)} exceeds maximum of {MAX_POINTER_CHAIN_DEPTH}")
    validated: list[int] = []
    for idx, value in enumerate(offsets):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"offsets[{idx}] must be an integer, got {value!r}")
        validated.append(value)
    return validated


def _validate_write_string(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"value must be a string, got {type(value).__name__}")
    encoded_len = len(value.encode("utf-8"))
    if encoded_len > MAX_WRITE_STRING_BYTES:
        raise ValueError(f"string length {encoded_len} bytes exceeds maximum of {MAX_WRITE_STRING_BYTES}")
    return value


def _get_allowed_file_roots() -> tuple[Path, ...]:
    return _pipe.parse_allowed_roots()


def _read_text_file_robust(file_path: str, encoding: str = "auto", *, allowed_roots=None, require_allowed_roots: bool = False) -> tuple[str, str, str]:
    roots = os.getenv("CE_MCP_ALLOWED_FILE_ROOTS", "") if allowed_roots is None else allowed_roots
    text, used_encoding, resolved = _pipe.read_text_file_with_path(
        file_path, max_bytes=MAX_LOCAL_FILE_BYTES, encoding=encoding,
        allowed_roots=roots, require_allowed_roots=require_allowed_roots,
    )
    return text, used_encoding, str(resolved)


def _attach_source_metadata(result, source_path: str, source_encoding: str, source_size: int):
    payload = dict(result) if isinstance(result, dict) else {"success": True, "result": result}
    payload.update(source_file=source_path, source_encoding=source_encoding, source_length=source_size)
    return payload


class CEBridgeClient(_pipe.PipeClient):
    """Thread-safe CE pipe client with idle auto-release, inheriting check_pipe.PipeClient."""

    def __init__(self):
        super().__init__(timeout_ms=CE_READ_TIMEOUT_MS)
        self._lock = threading.Lock()
        self._last_used = 0.0
        self._idle_deadline = self._idle_thread = None
        self._idle_cond = threading.Condition()

    def connect(self, *, deadline=None):
        return super().connect(
            deadline=deadline, pipe_name=PIPE_NAME, connect_wait_ms=CE_CONNECT_WAIT_MS * CE_CONNECT_RETRIES,
            missing_grace_ms=CE_PIPE_MISSING_GRACE_MS, retry_delay_ms=max(CE_CONNECT_RETRY_DELAY_MS, 50),
        )

    def _ensure_idle_reaper_locked(self):
        if self._idle_thread is None or not self._idle_thread.is_alive():
            self._idle_thread = threading.Thread(target=self._idle_reaper_loop, name="ce-idle-reaper", daemon=True)
            self._idle_thread.start()

    def _idle_reaper_loop(self):
        while True:
            with self._idle_cond:
                while self._idle_deadline is None:
                    self._idle_cond.wait()
                remaining = self._idle_deadline - time.monotonic()
                if remaining > 0:
                    self._idle_cond.wait(timeout=remaining)
                    continue
                self._idle_deadline = None
            self._release_if_idle()

    def _schedule_idle_release(self):
        if not self.handle or CE_IDLE_DISCONNECT_MS < 0:
            if self._idle_deadline is not None:
                with self._idle_cond:
                    self._idle_deadline = None
            return
        if CE_IDLE_DISCONNECT_MS == 0:
            self.close()
            return
        with self._idle_cond:
            self._ensure_idle_reaper_locked()
            self._idle_deadline = time.monotonic() + CE_IDLE_DISCONNECT_MS / 1000.0
            self._idle_cond.notify()

    def _release_if_idle(self):
        if not self._lock.acquire(blocking=False):
            return
        try:
            idle_s = time.monotonic() - self._last_used
            threshold_s = CE_IDLE_DISCONNECT_MS / 1000.0 - min(0.01, CE_IDLE_DISCONNECT_MS / 2000.0)
            if self.handle and CE_IDLE_DISCONNECT_MS > 0 and idle_s >= threshold_s:
                debug_log(f"Releasing CE pipe after {idle_s:.1f}s idle")
                self.close()
        finally:
            self._lock.release()

    def _acquire_lock(self, timeout_ms=None, *, deadline=None):
        wait_s = max(1, CE_LOCK_TIMEOUT_MS if timeout_ms is None else timeout_ms) / 1000.0
        if deadline is not None:
            wait_s = min(wait_s, deadline - time.monotonic())
        if wait_s <= 0 or not self._lock.acquire(timeout=wait_s):
            raise ConnectionError("CE pipe is busy with another command; this request was not sent")

    def _release_lock(self):
        try:
            self._last_used = time.monotonic()
            self._schedule_idle_release()
        finally:
            self._lock.release()

    @contextmanager
    def command_lock(self, timeout_ms=None, *, deadline=None):
        self._acquire_lock(timeout_ms, deadline=deadline)
        try:
            yield
        finally:
            self._release_lock()

    def disconnect(self):
        self._acquire_lock(min(CE_LOCK_TIMEOUT_MS, 1000))
        try:
            self.close()
        finally:
            self._release_lock()

    def close(self):
        if self._idle_deadline is not None:
            with self._idle_cond:
                self._idle_deadline = None
        super().close()

    def send_command(self, method, params=None, timeout_ms=None, max_retries=2, *, raw: bool = False):
        """Send command to CE Bridge with one shared deadline and replay-safety guarantees."""
        attempts = max(1, int(max_retries))
        budget_ms = CE_READ_TIMEOUT_MS if timeout_ms is None else timeout_ms
        deadline = time.monotonic() + budget_ms / 1000.0
        request_params = params or {}
        replay_safe = method in RETRY_SAFE_METHODS and not (method == "get_process_info" and bool(request_params.get("refresh_symbols")))
        last_error = None
        attempt = 0
        while attempt < attempts:
            if time.monotonic() >= deadline:
                break
            raw_frame = request_id = used_handle = None
            may_have_been_sent = False
            self._acquire_lock(deadline=deadline)
            try:
                while attempt < attempts:
                    if time.monotonic() >= deadline:
                        break
                    if not self.handle and not self.connect(deadline=deadline):
                        raise ConnectionError(f"Cheat Engine Bridge is not reachable on {PIPE_NAME}: {self.last_connect_error or 'connection deadline elapsed'}")
                    self._next_request_id += 1
                    request_id, used_handle, may_have_been_sent = self._next_request_id, self.handle, False
                    try:
                        frame = self._encode_frame(request_id, method, request_params, auth_token=CE_AUTH_TOKEN, max_request_bytes=MAX_REQUEST_BYTES)
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"CE request deadline elapsed ({budget_ms} ms)")
                        may_have_been_sent = True
                        raw_frame = self._exchange_frame_raw(frame, deadline, max_response_bytes=MAX_RESPONSE_BYTES)
                        break
                    except (pywintypes.error, TimeoutError, ConnectionError) as e:
                        self.close()
                        last_error = e if isinstance(e, ConnectionError) else ConnectionError(f"Pipe Communication failed: {e}")
                        if may_have_been_sent and not replay_safe:
                            raise ConnectionError(f"{last_error} - '{method}' may have reached CE and is not safe to retry automatically. Verify the target state before repeating it.") from e
                        attempt += 1
                        if attempt >= attempts:
                            break
            finally:
                self._release_lock()

            if raw_frame is None:
                break

            try:
                if raw:
                    raw_result = self._extract_raw_result(raw_frame, request_id)
                    if raw_result is not None:
                        return raw_result
                response, has_error = self._parse_response_frame(raw_frame, request_id)
            except ConnectionError as e:
                self._acquire_lock(min(CE_LOCK_TIMEOUT_MS, 1000))
                try:
                    if self.handle is used_handle:
                        self.close()
                finally:
                    self._release_lock()
                last_error = e
                if may_have_been_sent and not replay_safe:
                    raise ConnectionError(f"{last_error} - '{method}' may have reached CE and is not safe to retry automatically. Verify the target state before repeating it.") from e
                attempt += 1
                continue

            if has_error:
                err_obj = response["error"]
                if isinstance(err_obj, dict):
                    return {"success": False, "error": err_obj.get("message", "Unknown CE error"), "error_code": err_obj.get("code"), "error_data": err_obj.get("data")}
                return {"success": False, "error": str(err_obj)}
            return response["result"] if "result" in response else response
        raise last_error or ConnectionError(f"CE request deadline elapsed ({budget_ms} ms)")


ce_client = CEBridgeClient()
mcp = FastMCP(MCP_SERVER_NAME)


def threaded_tool():
    """Run blocking Win32 pipe I/O off FastMCP's event loop while preserving tool signatures."""
    def register(fn):
        @wraps(fn)
        async def run(*args, **kwargs):
            return await anyio.to_thread.run_sync(partial(fn, *args, **kwargs))
        mcp.add_tool(run)
        return fn
    return register


def _reg_simple(name: str, doc: str, specs=(), *, max_retries: int | None = None, timeout_clamp: tuple[int, int] | None = None):
    """Register a forwarding/clamping MCP tool with exact Python signature & FastMCP schema."""
    send_kw = {"raw": True} if max_retries is None else {"max_retries": max_retries, "raw": True}
    if not specs:
        def tool_fn() -> str:
            return format_result(ce_client.send_command(name, **send_kw))
        sig_params, ann = [], {"return": str}
    else:
        sig_params, ann, items = [], {"return": str}, []
        for idx, s in enumerate(specs):
            pn, pt = s[0], s[1]
            d = s[2] if len(s) > 2 else _EMPTY
            c = s[3] if len(s) > 3 else None
            omit_falsy = s[4] if len(s) > 4 else False
            sig_params.append(inspect.Parameter(pn, inspect.Parameter.POSITIONAL_OR_KEYWORD, default=d, annotation=pt))
            ann[pn] = pt
            items.append((idx, pn, d, c, omit_falsy))
        items_t = tuple(items)
        param_names = frozenset(pn for _, pn, _, _, _ in items_t)
        n_params = len(items_t)

        def tool_fn(*args, **kwargs) -> str:
            n_pos = len(args)
            if n_pos > n_params:
                raise TypeError(f"{name}() takes at most {n_params} positional arguments ({n_pos} given)")
            payload, used_kw, call_kw = {}, 0, send_kw
            for i, k, d, c, omit_falsy in items_t:
                if i < n_pos:
                    if kwargs and k in kwargs:
                        raise TypeError(f"{name}() got multiple values for argument {k!r}")
                    v = args[i]
                elif kwargs and k in kwargs:
                    v = kwargs[k]
                    used_kw += 1
                elif d is not _EMPTY:
                    v = d
                else:
                    raise TypeError(f"{name}() missing required argument: {k!r}")
                if c is bool:
                    v = bool(v)
                elif type(c) is tuple:
                    v = _clamp_int(v, c[0], c[1])
                elif c is not None:
                    v = c(v)
                if timeout_clamp is not None and k == "timeout_ms":
                    call_kw = {**send_kw, "timeout_ms": _clamp_int(v, timeout_clamp[0], timeout_clamp[1])}
                elif not (omit_falsy and not v):
                    payload[k] = v
            if used_kw != len(kwargs):
                bad = next(k for k in kwargs if k not in param_names)
                raise TypeError(f"{name}() got an unexpected keyword argument {bad!r}")
            return format_result(ce_client.send_command(name, payload, **call_kw))

    tool_fn.__name__ = tool_fn.__qualname__ = name
    tool_fn.__doc__ = doc
    tool_fn.__annotations__ = ann
    tool_fn.__signature__ = inspect.Signature(sig_params, return_annotation=str)
    globals()[name] = threaded_tool()(tool_fn)


# --- DECLARATIVE FORWARDING & CLAMPING TOOLS (35 tools) ---
for _name, _doc, _specs, _kw in (
    ("get_process_info", "Get current process ID, name, modules count and architecture. Set refresh_symbols=True only to reload symbols.", (("refresh_symbols", bool, False, bool),), {}),
    ("enum_modules", "List all loaded modules (DLLs) with their base addresses and sizes.", (), {}),
    ("get_thread_list", "Get list of threads in the attached process.", (), {}),
    ("get_symbol_address", "Resolve a symbol name (e.g., 'Engine.GameEngine') to an address.", (("symbol", str),), {}),
    ("get_address_info", "Get symbolic name and module info for an address (Reverse of get_symbol_address).", (("address", str), ("include_modules", bool, True), ("include_symbols", bool, True), ("include_sections", bool, False)), {}),
    ("get_rtti_classname", "Try to identify the class name of an object at address using Run-Time Type Information.", (("address", str),), {}),
    ("read_memory", "Read raw bytes from memory. Set include_bytes=False for hex string only.", (("address", str), ("size", int, 256, (1, 65536)), ("include_bytes", bool, True, bool)), {}),
    ("read_integer", "Read a number from memory. Types: byte, word, dword, qword, float, double.", (("address", str), ("type", str, "dword")), {}),
    ("read_string", "Read a string from memory (ASCII or Wide/UTF-16).", (("address", str), ("max_length", int, 256, (1, 65536)), ("wide", bool, False)), {}),
    ("read_pointer_chain", "Follow a multi-level pointer chain and return analysis of every step.", (("base", str), ("offsets", list[int], _EMPTY, _validate_pointer_offsets)), {}),
    ("checksum_memory", "Calculate MD5 checksum of a memory region to detect changes.", (("address", str), ("size", int, _EMPTY, (1, 16777216))), {}),
    ("get_scan_results", "Get paginated results from the last 'scan_all' or 'start_mem_scan' under time_budget_ms. Narrow with next_scan or pass force_initialize=True if matches exceed auto_init_limit.", (("max", int, 100, (1, 10000)), ("offset", int, 0, (0, None)), ("force_initialize", bool, False, bool), ("auto_init_limit", int, 500000, (0, 5000000)), ("time_budget_ms", int, 3000, (100, 10000))), {}),
    ("poll_mem_scan", "Poll the background MemScan started by start_mem_scan ('running', 'done', or 'idle').", (("wait_ms", int, 0, (0, 10000)), ("force_initialize", bool, False, bool), ("auto_init_limit", int, 500000, (0, 5000000)), ("timeout_ms", int, 30000)), {"max_retries": 1, "timeout_clamp": (1000, 60000)}),
    ("cancel_mem_scan", "Safely cancel or release any active or retained MemScan/FoundList without freezing CE.", (), {"max_retries": 1}),
    ("write_integer", "Write a number to memory. Types: byte, word, dword, qword, float, double.", (("address", str), ("value", int | float), ("type", str, "dword")), {}),
    ("write_memory", "Write raw bytes to memory.", (("address", str), ("bytes", list[StrictInt], _EMPTY, _validate_write_bytes)), {}),
    ("write_string", "Write a string to memory (ASCII or Wide/UTF-16).", (("address", str), ("value", str, _EMPTY, _validate_write_string), ("wide", bool, False)), {}),
    ("generate_signature", "Generate a unique AOB signature that can find this specific address again.", (("address", str),), {}),
    ("get_memory_regions", "List committed, readable memory regions. Optional filter like '+X', '+W-C'.", (("max", int, 100, (1, 5000)), ("protection", str, "", None, True), ("refresh", bool, False, bool, True)), {}),
    ("enum_memory_regions_full", "Enumerate ALL memory regions in the process (Native EnumMemoryRegions).", (("max", int, 500, (1, 5000)), ("refresh", bool, False, bool, True)), {}),
    ("disassemble", "Disassemble instructions starting at an address.", (("address", str), ("count", int, 20, (1, 1000))), {}),
    ("get_instruction_info", "Get detailed info about a single instruction (size, bytes, opcode).", (("address", str),), {}),
    ("find_function_boundaries", "Attempt to find the start and end of a function containing the address.", (("address", str), ("max_search", int, 4096, (0, 1048576))), {}),
    ("analyze_function", "Analyze a function and list the CALL instructions it makes (direct and indirect).", (("address", str), ("max_instructions", int, 2000, (1, 20000)), ("max_bytes", int, 0x2000, (0x100, 0x10000))), {}),
    ("dissect_structure", "Use CE's auto-guess feature to interpret memory at address as a structure.", (("address", str), ("size", int, 256, (1, 65536))), {}),
    ("remove_breakpoint", "Remove a breakpoint by its ID.", (("id", str),), {}),
    ("list_breakpoints", "List all active breakpoints.", (), {}),
    ("clear_all_breakpoints", "Remove ALL breakpoints.", (), {}),
    ("get_breakpoint_hits", "Get hits and auto-retirement state for one breakpoint (or all if None). Set clear=True to flush.", (("id", str | None, None), ("clear", bool, False)), {}),
    ("get_physical_address", "Translate Virtual Address to Physical Address (requires DBVM).", (("address", str),), {}),
    ("start_dbvm_watch", "Start invisible DBVM hypervisor watch. Modes: 'w' (writes), 'r' (reads), 'x' (execute).", (("address", str), ("mode", str, "w"), ("max_entries", int, 1000, (1, 100000))), {}),
    ("stop_dbvm_watch", "Stop DBVM watch and return bounded results.", (("address", str), ("max_results", int, 1000, (1, 10000)), ("offset", int, 0, (0, None))), {}),
    ("poll_dbvm_watch", "Poll DBVM watch logs WITHOUT stopping. Set clear=False for sticky logs between polls.", (("address", str), ("max_results", int, 1000, (1, 10000)), ("clear", bool, True)), {}),
    ("ping", "Check connectivity and get version info.", (), {}),
    ("cleanup", "Release all breakpoints, DBVM watches and scan objects without reloading CE Lua (keeps AA scripts).", (), {}),
):
    _reg_simple(_name, _doc, _specs, **_kw)


# --- SPECIALIZED & MULTI-OPTION TOOLS (17 tools) ---
def _put_opt(params: dict, truthy=(), not_none=(), bool_opt=()):
    for k, v in truthy:
        if v: params[k] = v
    for k, v in not_none:
        if v is not None: params[k] = v
    for k, v in bool_opt:
        if v is not None: params[k] = bool(v)

def _window_scan(method: str, base: dict, limit: int, max_limit: int, start_address: str, size: int, max_scan: int, time_budget_ms: int, max_windows: int, timeout_ms: int) -> str:
    base.update(limit=_clamp_int(limit, 1, max_limit), max_scan=_clamp_scan_budget(max_scan), time_budget_ms=_clamp_int(time_budget_ms, 100, 10000), max_windows=_clamp_int(max_windows, 1, 64))
    _put_opt(base, truthy=(("start_address", start_address), ("size", _clamp_scan_budget(size) if size else 0)))
    return format_result(ce_client.send_command(method, base, timeout_ms=_clamp_int(timeout_ms, 1000, 60000), max_retries=1, raw=True))

def _bp_call(method: str, address: str, id: str | None, capture_registers: bool, capture_stack: bool, stack_depth: int, one_shot: bool, max_hits: int | None, max_triggers: int, conditions: list[dict] | None, **extra) -> str:
    _check_list_limit("conditions", conditions, MAX_BP_CONDITIONS)
    _check_membership_limits("conditions", conditions, 256)
    params = {
        "address": address, "id": id, **extra,
        "capture_registers": bool(capture_registers), "capture_stack": bool(capture_stack),
        "stack_depth": _clamp_int(stack_depth, 1, MAX_BP_STACK_DEPTH),
        "one_shot": bool(one_shot), "max_triggers": _clamp_int(max_triggers, 0, 10000),
        "conditions": conditions or [],
    }
    if max_hits is not None:
        params["max_hits"] = _clamp_int(max_hits, 0, 500)
    return format_result(ce_client.send_command(method, params, timeout_ms=CE_BREAKPOINT_TIMEOUT_MS, max_retries=1, raw=True))


def _check_list_limit(name: str, values, limit: int) -> None:
    if values is not None and len(values) > limit:
        raise ValueError(f"{name} length {len(values)} exceeds maximum of {limit}")


def _check_membership_limits(name: str, entries: list[dict] | None, limit: int) -> None:
    for index, entry in enumerate(entries or []):
        operator = entry.get("op", entry.get("operator"))
        if isinstance(operator, str) and operator.lower() == "in":
            values = entry.get("values")
            if not isinstance(values, (list, tuple)):
                raise ValueError(f"{name}[{index}].values must be an array")
            _check_list_limit(f"{name}[{index}].values", values, limit)


def _eval_lua_cmd(code: str, structured: bool, time_budget_ms: int, *, raw: bool = False):
    budget = _clamp_int(time_budget_ms, 0, 300000)
    return ce_client.send_command("evaluate_lua", {"code": code, "serialize_result": structured, "time_budget_ms": budget}, timeout_ms=max(CE_READ_TIMEOUT_MS, budget + 10000) if budget > 0 else None, raw=raw)

@threaded_tool()
def read_pointer(address: str, offsets: list[int] | None = None) -> str:
    """Read one pointer at address, or follow a pointer chain if offsets are provided."""
    if offsets:
        return format_result(ce_client.send_command("read_pointer_chain", {"base": address, "offsets": _validate_pointer_offsets(offsets)}, raw=True))
    return format_result(ce_client.send_command("read_pointer", {"address": address}, raw=True))
@threaded_tool()
def scan_all(value: str | int | float, type: str = "dword", protection: str = "+W-C", start_address: str = "", size: int = 0, max_scan: int = MAX_SCAN_BUDGET) -> str:
    """Unified memory scanner capped to one 200,000-address window per call."""
    params = {"value": value, "type": type, "protection": protection, "max_scan": _clamp_scan_budget(max_scan)}
    _put_opt(params, truthy=(("start_address", start_address), ("size", _clamp_scan_budget(size) if size else 0)))
    return format_result(ce_client.send_command("scan_all", params, raw=True))
@threaded_tool()
def next_scan(value: str | int | float | None = None, scan_type: str = "exact", value2: str | int | float | None = None, hex: bool = False, wait_ms: int = 2000, auto_init_limit: int = 500000, force_initialize: bool = False, timeout_ms: int = 30000) -> str:
    """Filter active MemScan results (exact, increased, decreased, changed, unchanged, bigger, smaller, between).
    Pass value=None for changed/unchanged/increased/decreased, value2 for between. Runs async with wait_ms."""
    params: dict = {"scan_type": scan_type, "hex": bool(hex), "wait_ms": _clamp_int(wait_ms, 0, 10000), "auto_init_limit": _clamp_int(auto_init_limit, 0, 5000000), "force_initialize": bool(force_initialize)}
    _put_opt(params, not_none=(("value", value), ("value2", value2)))
    return format_result(ce_client.send_command("next_scan", params, timeout_ms=_clamp_int(timeout_ms, 1000, 60000), max_retries=1, raw=True))
@threaded_tool()
def start_mem_scan(
    value: str | int | float | None = None, type: str = "dword", scan_option: str = "exact", value2: str | int | float | None = None,
    protection: str = "+W-C", start_address: str = "", end_address: str = "", size: int = 0, alignment: int | None = None,
    hex: bool = False, case_sensitive: bool = False, only_one: bool = False, mem_private: bool | None = None,
    mem_image: bool | None = None, mem_mapped: bool | None = None, wait_ms: int = 2000, auto_init_limit: int = 500000,
    force_initialize: bool = False, replace: bool = False, timeout_ms: int = 30000,
) -> str:
    """Start a full-process native multi-threaded Cheat Engine MemScan without freezing CE.
    Waits up to wait_ms; if still running, returns status='running' for poll_mem_scan/cancel_mem_scan."""
    valid_align = _validate_alignment(alignment, allow_none=True)
    params: dict = {
        "type": type, "scan_option": scan_option, "protection": protection, "hex": bool(hex),
        "case_sensitive": bool(case_sensitive), "only_one": bool(only_one), "wait_ms": _clamp_int(wait_ms, 0, 10000),
        "auto_init_limit": _clamp_int(auto_init_limit, 0, 5000000), "force_initialize": bool(force_initialize), "replace": bool(replace),
    }
    _put_opt(
        params,
        truthy=(("start_address", start_address), ("end_address", end_address), ("size", _clamp_int(size, 1, 0x7FFFFFFFFFFF) if size else 0)),
        not_none=(("value", value), ("value2", value2), ("alignment", valid_align)),
        bool_opt=(("mem_private", mem_private), ("mem_image", mem_image), ("mem_mapped", mem_mapped)),
    )
    return format_result(ce_client.send_command("start_mem_scan", params, timeout_ms=_clamp_int(timeout_ms, 1000, 60000), max_retries=1, raw=True))
@threaded_tool()
def scan_objects(
    mode: str = "table", table_address: str = "", chunks_address: str = "", count: int = 0, chunk_elements: int = 65536,
    stride: int = 0, pointer_offset: int = 0, deref: bool | None = None, base_offset: int = 0, addresses: list[str] | None = None,
    start_address: str = "", size: int = 0, protection: str | None = None, alignment: int | None = None, max_windows: int = 16,
    window_size: int = 1048576, cursor: int | str | None = None, vtable_offset: int = 0, vtable_values: list[str] | None = None,
    rtti_contains: str = "", rtti_exact: str = "", include_rtti: bool = False, filters: list[dict] | None = None,
    extract: list[dict] | None = None, limit: int = 100, max_entries: int = 500000, time_budget_ms: int = 1500,
    refresh: bool = False, refresh_modules: bool = False, timeout_ms: int = 30000,
) -> str:
    """High-throughput anti-freeze object scanner with resumable next_cursor pagination.
    Modes: 'table', 'chunked_table', 'foundlist', 'memory' (requires constraint; defaults '+W' unbounded or '+R' bounded), 'addresses' (up to 10,000).
    Filter: {"offset": 0x10, "type": "dword|int32|float|double|qword|pointer|string|wstring|byte|word",
    "op": "eq|ne|lt|le|gt|ge|between|in|mask_eq|contains|prefix|valid_ptr", "value": ..., "value2": ..., "values": [...], "mask": ...}.
    Extract: {"name": "hp", "offset": 0x10, "type": "float"}."""
    valid_align = _validate_alignment(alignment, allow_none=True)
    _check_list_limit("addresses", addresses, 10000)
    _check_list_limit("vtable_values", vtable_values, 4096)
    _check_list_limit("filters", filters, 32)
    _check_list_limit("extract", extract, 32)
    _check_membership_limits("filters", filters, 4096)
    params: dict = {
        "mode": mode, "chunk_elements": _clamp_int(chunk_elements, 1, 1048576), "pointer_offset": _clamp_int(pointer_offset, 0, 65536),
        "base_offset": _clamp_int(base_offset, -16777216, 16777216), "max_windows": _clamp_int(max_windows, 1, 256),
        "window_size": _clamp_int(window_size, 4096, 4194304), "vtable_offset": _clamp_int(vtable_offset, -65536, 65536),
        "include_rtti": bool(include_rtti), "limit": _clamp_int(limit, 1, 2000), "max_entries": _clamp_int(max_entries, 1, 5000000),
        "time_budget_ms": _clamp_int(time_budget_ms, 100, 10000), "max_response_bytes": max(4096, min(MAX_RESPONSE_BYTES - 65536, 16 * 1024 * 1024)),
        "refresh": bool(refresh), "refresh_modules": bool(refresh_modules),
    }
    _put_opt(
        params,
        truthy=(("table_address", table_address), ("chunks_address", chunks_address), ("start_address", start_address), ("rtti_contains", rtti_contains), ("rtti_exact", rtti_exact),
                ("count", _clamp_int(count, 1, 10000000) if count else 0), ("stride", _clamp_int(stride, 1, 65536) if stride else 0), ("size", _clamp_int(size, 1, 16777216) if size else 0)),
        not_none=(("addresses", addresses), ("protection", protection), ("alignment", valid_align), ("vtable_values", vtable_values), ("filters", filters), ("extract", extract)),
        bool_opt=(("deref", deref),),
    )
    if cursor is not None and cursor != "":
        params["cursor"] = cursor
    return format_result(ce_client.send_command("scan_objects", params, timeout_ms=_clamp_int(timeout_ms, 1000, 60000), max_retries=1, raw=True))
@threaded_tool()
def aob_scan(pattern: str, protection: str = "+X", limit: int = 100, start_address: str = "", size: int = 0, time_budget_ms: int = 1500, max_windows: int = 1, allow_unsafe_global: bool = False, alignment: int = 1, timeout_ms: int = 30000) -> str:
    """Scan for an AOB pattern (e.g. "48 8B 05 ?? ?? ?? ??") across 200,000-address windows (up to 64).
    Low-entropy unbounded scans require allow_unsafe_global=True. alignment must be 1, 2, 4, 8, or 16."""
    params = {
        "pattern": pattern, "protection": protection, "limit": _clamp_int(limit, 1, 1000), "time_budget_ms": _clamp_int(time_budget_ms, 100, 10000),
        "max_windows": _clamp_int(max_windows, 1, 64), "allow_unsafe_global": bool(allow_unsafe_global), "alignment": _validate_alignment(alignment, allow_none=False),
    }
    _put_opt(params, truthy=(("start_address", start_address), ("size", _clamp_int(size, 1, MAX_SCAN_BUDGET) if size else 0)))
    return format_result(ce_client.send_command("aob_scan", params, timeout_ms=_clamp_int(timeout_ms, 1000, 60000), max_retries=1, raw=True))
@threaded_tool()
def search_string(string: str, wide: bool = False, limit: int = 100, start_address: str = "", size: int = 0, max_scan: int = MAX_SCAN_BUDGET, time_budget_ms: int = 1500, max_windows: int = 1, timeout_ms: int = 30000) -> str:
    """Search for a text string in memory across up to 64 200,000-address windows per call."""
    return _window_scan("search_string", {"string": string, "wide": wide}, limit, 1000, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)
@threaded_tool()
def find_references(address: str, limit: int = 50, start_address: str = "", size: int = 0, max_scan: int = MAX_SCAN_BUDGET, time_budget_ms: int = 1500, max_windows: int = 1, timeout_ms: int = 30000) -> str:
    """Find instructions whose bytes embed this address (executable regions only, up to 64 windows)."""
    return _window_scan("find_references", {"address": address, "protection": "+X"}, limit, 1000, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)
@threaded_tool()
def find_call_references(function_address: str, start_address: str = "", size: int = 0, limit: int = 20, max_scan: int = MAX_SCAN_BUDGET, time_budget_ms: int = 1500, max_windows: int = 1, timeout_ms: int = 30000) -> str:
    """Find CALL references inside capped executable scan windows (up to 64 windows)."""
    return _window_scan("find_call_references", {"address": function_address, "protection": "+X"}, limit, 50, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)
@threaded_tool()
def set_breakpoint(address: str, id: str | None = None, capture_registers: bool = True, capture_stack: bool = False, stack_depth: int = 16, one_shot: bool = True, max_hits: int | None = None, max_triggers: int = 256, conditions: list[dict] | None = None) -> str:
    """Set a bounded hardware execution breakpoint (requires status.debugger_started=True).
    Defaults to one-shot. Conditions (ANDed): register {"kind":"register","register":"R8","operator":"in","values":[42]}
    or memory {"kind":"memory","base_register":"RDX","offset":0,"size":1,"operator":"eq","value":1}.
    Operators: eq, ne, lt, le, gt, ge, in, mask_eq. max_triggers caps total stops including misses."""
    return _bp_call("set_breakpoint", address, id, capture_registers, capture_stack, stack_depth, one_shot, max_hits, max_triggers, conditions)
@threaded_tool()
def set_data_breakpoint(address: str, id: str | None = None, access_type: str = "w", size: int = 4, capture_registers: bool = True, capture_stack: bool = False, stack_depth: int = 16, one_shot: bool = True, max_hits: int | None = None, max_triggers: int = 256, conditions: list[dict] | None = None) -> str:
    """Set a bounded hardware data breakpoint ('r', 'w', or 'rw'; requires status.debugger_started=True).
    Supports the same condition, one_shot, max_hits, and max_triggers controls as set_breakpoint."""
    return _bp_call("set_data_breakpoint", address, id, capture_registers, capture_stack, stack_depth, one_shot, max_hits, max_triggers, conditions, access_type=access_type, size=size)
@threaded_tool()
def evaluate_lua(code: str, structured: bool = False, time_budget_ms: int = 30000) -> str:
    """Execute Lua code in Cheat Engine with an anti-freeze watchdog (time_budget_ms 0..300000, 0 disables).
    Set structured=True to preserve table results; blocking native C calls report overrun upon return."""
    return format_result(_eval_lua_cmd(code, structured, time_budget_ms, raw=True))
@threaded_tool()
def auto_assemble(script: str = "", id: str = "last", disable: bool = False) -> str:
    """Run an AutoAssembler script stored under `id`. Call with disable=True and the same id to revert [DISABLE]."""
    params: dict = {"id": id, "disable": bool(disable)}
    if not disable:
        if not script:
            return format_result({"success": False, "error": "script is required unless disable=True"})
        params["script"] = script
    return format_result(ce_client.send_command("auto_assemble", params, raw=True))
@threaded_tool()
def evaluate_lua_file(file_path: str, encoding: str = "auto", structured: bool = False, time_budget_ms: int = 30000) -> str:
    """Load Lua code from a local file inside CE_MCP_ALLOWED_FILE_ROOTS and execute it in Cheat Engine with an anti-freeze watchdog."""
    code, used_encoding, resolved_path = _read_text_file_robust(file_path, encoding, require_allowed_roots=True)
    return format_result(_attach_source_metadata(_eval_lua_cmd(code, structured, time_budget_ms), resolved_path, used_encoding, len(code)))
@threaded_tool()
def auto_assemble_file(file_path: str, encoding: str = "auto", id: str = "last") -> str:
    """Load an AutoAssembler script from a local file inside CE_MCP_ALLOWED_FILE_ROOTS and execute it."""
    script, used_encoding, resolved_path = _read_text_file_robust(file_path, encoding, require_allowed_roots=True)
    result = ce_client.send_command("auto_assemble", {"script": script, "id": id, "disable": False})
    return format_result(_attach_source_metadata(result, resolved_path, used_encoding, len(script)))
@threaded_tool()
def status() -> str:
    """Full bridge state: process, architecture, DBK/DBVM, breakpoints, DBVM watches, AA scripts, and scan state."""
    result = ce_client.send_command("status")
    if isinstance(result, dict):
        result = dict(result)
        result["mcp_client"] = {
            "pipe": PIPE_NAME, "idle_disconnect_ms": CE_IDLE_DISCONNECT_MS, "timeout_ms": CE_READ_TIMEOUT_MS,
            "lock_timeout_ms": CE_LOCK_TIMEOUT_MS, "auth_configured": bool(CE_AUTH_TOKEN),
            "allowed_file_roots_configured": bool(_get_allowed_file_roots()),
        }
    return format_result(result)
@threaded_tool()
def disconnect() -> str:
    """Close this MCP server's CE named-pipe handle immediately (normally auto-released after idle timeout)."""
    ce_client.disconnect()
    return format_result({"success": True, "message": "CE MCP client handle closed", "pipe": PIPE_NAME, "idle_disconnect_ms": CE_IDLE_DISCONNECT_MS})


if __name__ == "__main__":
    try:
        debug_log("Starting FastMCP server (v11/v99 compatible)...")
        mcp.run()
    except Exception as e:
        debug_log(f"Fatal Crash: {e}")
        traceback.print_exc(file=sys.stderr)
