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

import asyncio, json, struct, threading, time, traceback, weakref
from collections import deque
from collections.abc import Sequence
from contextlib import contextmanager
from functools import partial, wraps
from pathlib import Path
from typing import Annotated, Any, Literal, TypedDict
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
    try:
        from mcp.types import ToolAnnotations
    except ImportError:
        ToolAnnotations = None
    from pydantic import Field, StrictInt

    if sys.platform == "win32":
        import mcp.server.fastmcp.server as fastmcp_server
        fastmcp_server.stdio_server = _patched_stdio_server
except ImportError as e:
    print(f"[MCP CE] Import Error: {e}", file=sys.stderr, flush=True)
    sys.exit(1)

sys.stdout = _mcp_stdout

_ENCODE_JSON, _INT_TYPE_SET, _EMPTY = _pipe._ENCODE_JSON, {int}, inspect.Parameter.empty
_VALID_ALIGNMENTS = frozenset((1, 2, 4, 8, 16))
_VALID_DATA_BP_SIZES = frozenset((1, 2, 4, 8))
DEFAULT_PIPE_NAME, _normalize_pipe_name = _pipe.DEFAULT_PIPE_NAME, _pipe.normalize_pipe_name
ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY = _pipe.ERROR_FILE_NOT_FOUND, _pipe.ERROR_PIPE_BUSY


class CEBridgeError(RuntimeError):
    """Error returned by the Cheat Engine bridge (JSON-RPC error or tool failure)."""

    _REDUNDANT_ERROR_KEYS = frozenset(("success", "error", "message", "error_code"))
    MAX_ERROR_DATA_CHARS = 2048
    _TRUNCATION_SUFFIX = "...(truncated)"

    def __init__(self, message: str, *, error_code: Any = None, error_data: Any = None):
        super().__init__(message)
        self.error_code = error_code
        self.error_data = error_data

    def __str__(self) -> str:
        msg = super().__str__()
        if self.error_code is not None and self.error_code != "":
            msg = f"{msg} (code {self.error_code})" if msg else f"(code {self.error_code})"

        data = self.error_data
        if data is None:
            return msg

        if isinstance(data, dict):
            payload: Any = {k: v for k, v in data.items() if k not in self._REDUNDANT_ERROR_KEYS}
            if not payload:
                return msg
        else:
            payload = data

        try:
            serialized = _ENCODE_JSON(payload)
        except Exception:
            serialized = repr(payload)

        max_chars = self.MAX_ERROR_DATA_CHARS
        if len(serialized) > max_chars:
            suffix = self._TRUNCATION_SUFFIX
            keep = max(0, max_chars - len(suffix))
            serialized = serialized[:keep] + suffix

        return f"{msg} | {serialized}" if msg else serialized


def debug_log(msg):
    token = globals().get("CE_AUTH_TOKEN")
    print(f"[MCP CE] {_pipe.redact_secret(msg, token)}", file=sys.stderr, flush=True)


def format_result(result):
    """Format CE Bridge result as a compact JSON string, raising CEBridgeError on tool failure."""
    if isinstance(result, str):
        if '"success":false' in result or '"success": false' in result:
            try:
                decoded = _pipe._DECODE_JSON(result)
            except json.JSONDecodeError:
                decoded = None
            if isinstance(decoded, dict) and decoded.get("success") is False:
                msg = decoded.get("error") or decoded.get("message") or "Cheat Engine command failed"
                raise CEBridgeError(str(msg), error_code=decoded.get("error_code"), error_data=decoded)
        return result
    if isinstance(result, dict) and result.get("success") is False:
        msg = result.get("error") or result.get("message") or "Cheat Engine command failed"
        raise CEBridgeError(str(msg), error_code=result.get("error_code"), error_data=result)
    return _ENCODE_JSON(result)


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
PRE_AUTH_MAX_REQUEST_BYTES = _pipe._resolve_pre_auth_max_request_bytes(
    MAX_REQUEST_BYTES,
    on_invalid=lambda n, v, d: debug_log(f"Invalid integer for {n}: {v!r}. Falling back to {d}."),
)
MAX_POINTER_CHAIN_DEPTH, MAX_BP_STACK_DEPTH, MAX_BP_CONDITIONS = 64, 64, 32
MAX_RESPONSE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_RESPONSE_BYTES", 64 * 1024 * 1024))
MAX_LOCAL_FILE_BYTES = max(1024 * 1024, _read_int_env("CE_MCP_MAX_LOCAL_FILE_BYTES", 16 * 1024 * 1024))
CE_IDLE_DISCONNECT_MS = _read_int_env("CE_MCP_IDLE_DISCONNECT_MS", 30000)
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


# --- STRUCTURED PARAMETER SCHEMAS ---
ReadIntegerType = Literal["byte", "word", "dword", "qword", "float", "double"]
WriteIntegerType = Literal["byte", "word", "2bytes", "dword", "4bytes", "qword", "8bytes", "float", "double"]
DbvmWatchMode = Literal["r", "w", "x", "rw"]
ScanAllType = Literal["byte", "word", "dword", "qword", "float", "double", "string"]
NextScanType = Literal["exact", "increased", "decreased", "changed", "unchanged", "bigger", "smaller", "between"]
MemScanVarType = Literal[
    "byte", "word", "2bytes", "dword", "4bytes", "qword", "8bytes",
    "float", "single", "double", "string", "wstring", "unicode", "aob", "bytearray", "pointer",
]
MemScanOption = Literal["exact", "unknown", "bigger", "smaller", "between"]
ScanObjectsMode = Literal["table", "chunked_table", "foundlist", "addresses", "memory"]
DataBreakpointAccess = Literal["r", "w", "rw"]
AlignmentValue = Literal[1, 2, 4, 8, 16]


class ScanObjectFilter(TypedDict, total=False):
    offset: Annotated[int, Field(description="Signed byte offset from the candidate object address.")]
    type: Annotated[
        Literal["byte", "int8", "word", "int16", "dword", "int32", "qword", "int64", "pointer", "float", "double", "string", "wstring"],
        Field(description="Field data type to read at offset."),
    ]
    op: Annotated[
        Literal["eq", "ne", "lt", "le", "gt", "ge", "between", "in", "mask_eq", "contains", "prefix", "valid_ptr"],
        Field(description="Comparison operator."),
    ]
    value: Annotated[int | float | str, Field(description="Comparison target value (or lower bound for 'between').")]
    value2: Annotated[int | float | str, Field(description="Upper bound for 'between' operator.")]
    min: Annotated[int | float | str, Field(description="Alias for lower bound in 'between' operator.")]
    max: Annotated[int | float | str, Field(description="Alias for upper bound in 'between' operator.")]
    values: Annotated[list[int | float | str], Field(max_length=4096, description="Allowed values for 'in' operator.")]
    mask: Annotated[int | str, Field(description="Bitmask for 'mask_eq' operator.")]
    case_sensitive: Annotated[bool, Field(description="Whether string/wstring comparisons are case-sensitive.")]
    max_length: Annotated[int, Field(ge=1, le=4096, description="Maximum characters to read for string/wstring filters.")]


class ScanObjectExtract(TypedDict, total=False):
    name: Annotated[str, Field(description="Output field name for the extracted value.")]
    offset: Annotated[int, Field(description="Signed byte offset from the matched object address.")]
    type: Annotated[
        Literal["byte", "int8", "word", "int16", "dword", "int32", "qword", "int64", "pointer", "float", "double", "string", "wstring"],
        Field(description="Field data type to extract."),
    ]
    max_length: Annotated[int, Field(ge=1, le=4096, description="Maximum characters to read for string/wstring fields.")]


class BreakpointCondition(TypedDict, total=False):
    kind: Annotated[Literal["register", "memory"], Field(description="Condition target kind ('register' or 'memory').")]
    register: Annotated[str, Field(description="CPU register name (e.g. 'RAX', 'R8', 'RDX').")]
    base_register: Annotated[str, Field(description="Base CPU register for memory-kind conditions.")]
    address: Annotated[str | int, Field(description="Absolute memory address for memory-kind conditions.")]
    offset: Annotated[int, Field(description="Signed byte offset added to base_register or address.")]
    size: Annotated[Literal[1, 2, 4, 8], Field(description="Memory read width in bytes (1, 2, 4, or 8).")]
    operator: Annotated[Literal["eq", "ne", "lt", "le", "gt", "ge", "in", "mask_eq"], Field(description="Comparison operator.")]
    value: Annotated[int | str, Field(description="Expected numeric or hex comparison value.")]
    equals: Annotated[int | str, Field(description="Alias for value.")]
    values: Annotated[list[int | str], Field(max_length=256, description="Allowed values for 'in' operator.")]
    mask: Annotated[int | str, Field(description="Bitmask for 'mask_eq' operator.")]


def _validate_int_range(value, name: str, low: int, high: int | None = None, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer, got {value!r}")
    if allow_zero and value == 0:
        return 0
    if value < low or (high is not None and value > high):
        bound = f"[{low}, {high}]" if high is not None else f">= {low}"
        zero_note = " or 0" if allow_zero else ""
        raise ValueError(f"{name} must be {bound}{zero_note}, got {value}")
    return value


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


def _validate_scan_budget(value, name: str = "max_scan", *, allow_zero: bool = False) -> int:
    return _validate_int_range(value, name, 1, MAX_SCAN_BUDGET, allow_zero=allow_zero)


def _validate_data_bp_size(size: int) -> int:
    if isinstance(size, bool) or not isinstance(size, int) or size not in _VALID_DATA_BP_SIZES:
        raise ValueError(f"size must be one of 1, 2, 4, 8, got {size!r}")
    return size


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


class _AsyncFifoGate:
    """Cooperative FIFO queue in the event loop so queued calls do not tie up worker threads."""

    def __init__(self):
        self._busy = False
        self._waiters: deque[anyio.Event] = deque()

    async def acquire(self, wait_s: float) -> None:
        if not self._busy and not self._waiters:
            self._busy = True
            return
        if wait_s <= 0:
            raise ConnectionError("CE pipe is busy with another command; this request was not sent")
        ev = anyio.Event()
        self._waiters.append(ev)
        try:
            with anyio.fail_after(wait_s):
                await ev.wait()
        except TimeoutError:
            try:
                self._waiters.remove(ev)
            except ValueError:
                self.release()
            raise ConnectionError("CE pipe is busy with another command; this request was not sent") from None
        except BaseException:
            try:
                self._waiters.remove(ev)
            except ValueError:
                self.release()
            raise

    def release(self) -> None:
        if self._waiters:
            self._waiters.popleft().set()
        else:
            self._busy = False


class CEBridgeClient(_pipe.PipeClient):
    """Thread-safe CE pipe client with cooperative async queuing and idle auto-release."""

    def __init__(self):
        super().__init__(timeout_ms=CE_READ_TIMEOUT_MS)
        self._lock = threading.Lock()
        self._last_used = 0.0
        self._idle_deadline = self._idle_thread = None
        self._idle_cond = threading.Condition()
        self._async_gates: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()

    def _get_async_gate(self) -> _AsyncFifoGate:
        try:
            loop_key = asyncio.get_running_loop()
        except RuntimeError:
            loop_key = anyio.lowlevel.current_token()
        gate = self._async_gates.get(loop_key)
        if gate is None:
            gate = _AsyncFifoGate()
            self._async_gates[loop_key] = gate
        return gate

    async def run_serialized_async(self, fn, *, lock_timeout_ms: int | None = None):
        wait_ms = CE_LOCK_TIMEOUT_MS if lock_timeout_ms is None else min(CE_LOCK_TIMEOUT_MS, max(1, int(lock_timeout_ms)))
        gate = self._get_async_gate()
        await gate.acquire(wait_ms / 1000.0)
        try:
            return await anyio.to_thread.run_sync(fn)
        finally:
            gate.release()

    def connect(self, *, deadline=None, cancel_event=None):
        return super().connect(
            deadline=deadline, pipe_name=PIPE_NAME, connect_wait_ms=CE_CONNECT_WAIT_MS * CE_CONNECT_RETRIES,
            missing_grace_ms=CE_PIPE_MISSING_GRACE_MS, retry_delay_ms=max(CE_CONNECT_RETRY_DELAY_MS, 50),
            cancel_event=cancel_event,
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

    def _raise_rpc_error(self, response, *, auth_token=None):
        token = CE_AUTH_TOKEN if auth_token is None else auth_token
        err_obj = _pipe.redact_rpc_error(response["error"], token)
        if isinstance(err_obj, dict):
            raise CEBridgeError(
                str(err_obj.get("message", "Unknown CE error")),
                error_code=err_obj.get("code"),
                error_data=err_obj.get("data"),
            )
        raise CEBridgeError(str(err_obj))

    def _mark_authenticated_for_handle(self, used_handle):
        # Decode runs outside the pipe lock. A newer connection may now own it.
        # If busy, leave the connection unmarked instead of waiting on another call.
        if not self._lock.acquire(blocking=False):
            return
        try:
            if used_handle is not None and self.handle is used_handle:
                self._conn_authenticated = True
        finally:
            self._lock.release()

    def _close_if_same_handle(self, used_handle, deadline):
        wait_s = max(0.05, min(1.0, deadline - time.monotonic()))
        if self._lock.acquire(timeout=wait_s):
            try:
                if self.handle is used_handle and self.handle is not None:
                    self.close()
                elif self.handle is None:
                    self._conn_authenticated = False
            finally:
                self._lock.release()

    def send_command(self, method, params=None, timeout_ms=None, max_retries=2, raw=False):
        """Send command to CE Bridge with one shared deadline and replay-safety guarantees."""
        attempts = max(1, int(max_retries))
        budget_ms = CE_READ_TIMEOUT_MS if timeout_ms is None else timeout_ms
        deadline = time.monotonic() + budget_ms / 1000.0
        request_params = params or {}
        replay_safe = method in RETRY_SAFE_METHODS and not (method == "get_process_info" and bool(request_params.get("refresh_symbols")))
        attempt = 0
        last_error = None
        while attempt < attempts:
            raw_frame = None
            request_id = 0
            used_handle = None
            may_have_been_sent = False
            self._acquire_lock(deadline=deadline)
            try:
                while attempt < attempts:
                    if time.monotonic() >= deadline:
                        break
                    if not self.handle and not self.connect(deadline=deadline):
                        raise ConnectionError(f"Cheat Engine Bridge is not reachable on {PIPE_NAME}: {self.last_connect_error or 'connection deadline elapsed'}")
                    used_handle = self.handle
                    self._next_request_id += 1
                    request_id, may_have_been_sent = self._next_request_id, False
                    try:
                        frame = self._encode_frame(request_id, method, request_params, auth_token=CE_AUTH_TOKEN, max_request_bytes=MAX_REQUEST_BYTES)
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"CE request deadline elapsed ({budget_ms} ms)")
                        self._ensure_authenticated_for_frame(
                            frame,
                            deadline,
                            auth_token=CE_AUTH_TOKEN,
                            max_request_bytes=MAX_REQUEST_BYTES,
                            max_response_bytes=MAX_RESPONSE_BYTES,
                            pre_auth_max_request_bytes=PRE_AUTH_MAX_REQUEST_BYTES,
                        )
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"CE request deadline elapsed ({budget_ms} ms)")
                        may_have_been_sent = True
                        raw_frame = self._exchange_raw_frame(frame, deadline, max_response_bytes=MAX_RESPONSE_BYTES)
                        break
                    except (pywintypes.error, TimeoutError, ConnectionError) as e:
                        self.close()
                        last_error = e if isinstance(e, ConnectionError) else ConnectionError(f"Pipe Communication failed: {e}")
                        if may_have_been_sent and not replay_safe:
                            raise ConnectionError(f"{last_error} - '{method}' may have reached CE and is not safe to retry automatically. Verify the target state before repeating it.") from e
                        attempt += 1
                if raw_frame is None:
                    raise last_error or ConnectionError(f"CE request deadline elapsed ({budget_ms} ms)")
            finally:
                self._release_lock()

            try:
                if raw:
                    raw_result, response, has_error = self._extract_raw_result(raw_frame, request_id)
                else:
                    raw_result = None
                    response, has_error = self._decode_response_frame(raw_frame, request_id)
                break
            except ConnectionError as e:
                wait_s = max(0.05, min(1.0, deadline - time.monotonic()))
                if self._lock.acquire(timeout=wait_s):
                    try:
                        if self.handle is used_handle and self.handle is not None:
                            self.close()
                    finally:
                        self._lock.release()
                if may_have_been_sent and not replay_safe:
                    raise ConnectionError(f"{e} - '{method}' may have reached CE and is not safe to retry automatically. Verify the target state before repeating it.") from e
                last_error = e
                attempt += 1
                if attempt >= attempts or time.monotonic() >= deadline:
                    raise

        if raw_result is not None:
            self._mark_authenticated_for_handle(used_handle)
            return raw_result
        if has_error:
            if self._is_unauthorized_error(response):
                self._close_if_same_handle(used_handle, deadline)
            elif not self._is_malformed_request_error(response):
                self._mark_authenticated_for_handle(used_handle)
            self._raise_rpc_error(response, auth_token=CE_AUTH_TOKEN)
        self._mark_authenticated_for_handle(used_handle)
        result_val = response["result"] if "result" in response else response
        return _ENCODE_JSON(result_val) if raw else result_val


ce_client = CEBridgeClient()
mcp = FastMCP(MCP_SERVER_NAME)


def _tool_annotations(
    *,
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool = False,
) -> dict[str, bool]:
    return {
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }


_ANN_READ_ONLY = _tool_annotations(read_only=True, destructive=False, idempotent=True, open_world=False)
_ANN_WRITE_MEMORY = _tool_annotations(read_only=False, destructive=True, idempotent=True, open_world=False)
_ANN_DESTRUCTIVE_EXEC = _tool_annotations(read_only=False, destructive=True, idempotent=False, open_world=False)
_ANN_DESTRUCTIVE_OPEN_EXEC = _tool_annotations(read_only=False, destructive=True, idempotent=False, open_world=True)
_ANN_STATEFUL_IDEMPOTENT = _tool_annotations(read_only=False, destructive=False, idempotent=True, open_world=False)
_ANN_STATEFUL_MUTATING = _tool_annotations(read_only=False, destructive=False, idempotent=False, open_world=False)


def _build_tool_annotations(annotations):
    if annotations is None or ToolAnnotations is None:
        return None
    if isinstance(annotations, ToolAnnotations):
        return annotations
    if isinstance(annotations, dict):
        return ToolAnnotations(**annotations)
    return annotations


def _add_tool_accepts_annotations(add_tool_fn) -> bool:
    try:
        sig = inspect.signature(add_tool_fn)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    return "annotations" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def threaded_tool(annotations=None):
    """Run blocking Win32 pipe I/O off FastMCP's event loop with cooperative FIFO queuing."""
    def register(fn):
        @wraps(fn)
        async def run(*args, **kwargs):
            lock_timeout_ms = kwargs.get("timeout_ms")
            if isinstance(lock_timeout_ms, bool) or not isinstance(lock_timeout_ms, int):
                lock_timeout_ms = None
            if fn.__name__ == "disconnect":
                lock_timeout_ms = min(CE_LOCK_TIMEOUT_MS, 1000)
            elif fn.__name__ in ("set_breakpoint", "set_data_breakpoint"):
                lock_timeout_ms = CE_BREAKPOINT_TIMEOUT_MS
            return await ce_client.run_serialized_async(partial(fn, *args, **kwargs), lock_timeout_ms=lock_timeout_ms)
        tool_annotations = _build_tool_annotations(annotations)
        if tool_annotations is not None and _add_tool_accepts_annotations(mcp.add_tool):
            mcp.add_tool(run, annotations=tool_annotations)
        else:
            mcp.add_tool(run)
        return fn
    return register


def _p(name: str, typ: Any, desc: str, default: Any = _EMPTY, bounds: Any = None, *, omit_falsy: bool = False, field_kw: dict[str, Any] | None = None):
    return (name, typ, default, bounds, omit_falsy, desc, field_kw or {})


def _reg_simple(name: str, doc: str, specs=(), *, max_retries: int | None = None, timeout_clamp: tuple[int, int] | None = None, annotations=None):
    """Register a forwarding/validating MCP tool with exact Python signature & FastMCP JSON Schema."""
    send_kw = {"raw": True} if max_retries is None else {"max_retries": max_retries, "raw": True}
    if not specs:
        def tool_fn() -> str:
            return format_result(ce_client.send_command(name, **send_kw))
        sig_params, ann = [], {"return": str}
    else:
        sig_params, ann, items = [], {"return": str}, []
        for idx, s in enumerate(specs):
            pn, pt, d, c, omit_falsy, desc, fkw = s
            field_args: dict[str, Any] = {"description": desc, **fkw}
            if type(c) is tuple:
                field_args.setdefault("ge", c[0])
                if c[1] is not None:
                    field_args.setdefault("le", c[1])
            elif timeout_clamp is not None and pn == "timeout_ms":
                field_args.setdefault("ge", timeout_clamp[0])
                field_args.setdefault("le", timeout_clamp[1])
            annotated_pt = Annotated[pt, Field(**field_args)]
            sig_params.append(inspect.Parameter(pn, inspect.Parameter.POSITIONAL_OR_KEYWORD, default=d, annotation=annotated_pt))
            ann[pn] = annotated_pt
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
                    v = _validate_int_range(v, k, c[0], c[1])
                elif c is not None:
                    v = c(v)
                if timeout_clamp is not None and k == "timeout_ms":
                    call_kw = {**send_kw, "timeout_ms": _validate_int_range(v, k, timeout_clamp[0], timeout_clamp[1])}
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
    globals()[name] = threaded_tool(annotations=annotations)(tool_fn)


# --- DECLARATIVE FORWARDING & VALIDATING TOOLS (35 tools) ---
for _name, _doc, _specs, _kw in (
    (
        "get_process_info",
        "Get current process ID, name, modules count and architecture. Set refresh_symbols=True only to reload symbols.",
        (_p("refresh_symbols", bool, "Reinitialize CE symbol handler before querying process info.", False, bool),),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "enum_modules",
        "List loaded modules (DLLs) with their base addresses and sizes (paginated).",
        (
            _p("max", int, "Maximum number of modules to return.", 200, (1, 2000)),
            _p("offset", int, "Zero-based starting module index for pagination.", 0, (0, None)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_thread_list",
        "Get list of threads in the attached process (paginated).",
        (
            _p("max", int, "Maximum number of threads to return.", 200, (1, 2000)),
            _p("offset", int, "Zero-based starting thread index for pagination.", 0, (0, None)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_symbol_address",
        "Resolve a symbol name (e.g., 'Engine.GameEngine') to an address.",
        (_p("symbol", str, "Symbol or module expression to resolve (e.g. 'game.exe+0x1000')."),),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_address_info",
        "Get symbolic name and module info for an address (Reverse of get_symbol_address).",
        (
            _p("address", str, "Target memory address (hex string or CE symbol expression)."),
            _p("include_modules", bool, "Include module name resolution.", True),
            _p("include_symbols", bool, "Include debug/export symbol resolution.", True),
            _p("include_sections", bool, "Include PE section names.", False),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_rtti_classname",
        "Try to identify the class name of an object at address using Run-Time Type Information.",
        (_p("address", str, "Object address to inspect for RTTI metadata."),),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "read_memory",
        "Read raw bytes from memory as a hex string. Set include_bytes=True to also return an integer byte array.",
        (
            _p("address", str, "Starting memory address (hex string or CE symbol expression)."),
            _p("size", int, "Number of bytes to read.", 256, (1, 65536)),
            _p("include_bytes", bool, "Also include an integer byte array alongside hex 'data'.", False, bool),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "read_integer",
        "Read a number from memory. Types: byte, word, dword, qword, float, double.",
        (
            _p("address", str, "Memory address to read from."),
            _p("type", ReadIntegerType, "Numeric value type to read.", "dword"),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "read_string",
        "Read a string from memory (ASCII or Wide/UTF-16).",
        (
            _p("address", str, "Memory address of the string."),
            _p("max_length", int, "Maximum number of characters to read.", 256, (1, 65536)),
            _p("wide", bool, "Read UTF-16LE wide string instead of ASCII/UTF-8.", False),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "read_pointer_chain",
        "Follow a multi-level pointer chain and return analysis of every step.",
        (
            _p("base", str, "Base address where the pointer chain starts."),
            _p("offsets", list[int], "Ordered list of signed byte offsets to dereference.", _EMPTY, _validate_pointer_offsets, field_kw={"max_length": MAX_POINTER_CHAIN_DEPTH}),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "checksum_memory",
        "Calculate MD5 checksum of a memory region to detect changes.",
        (
            _p("address", str, "Starting address of the memory region."),
            _p("size", int, "Number of bytes to hash.", _EMPTY, (1, 16777216)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_scan_results",
        "Get paginated results from the last 'scan_all' or 'start_mem_scan' under time_budget_ms. Narrow with next_scan or pass force_initialize=True if matches exceed auto_init_limit.",
        (
            _p("max", int, "Maximum number of scan results to return.", 100, (1, 10000)),
            _p("offset", int, "Zero-based starting index into scan results.", 0, (0, None)),
            _p("force_initialize", bool, "Initialize FoundList even when match count exceeds auto_init_limit.", False, bool),
            _p("auto_init_limit", int, "Maximum matches to auto-initialize without force_initialize (0 disables limit).", 500000, (0, 5000000)),
            _p("time_budget_ms", int, "Time budget in milliseconds for reading results.", 3000, (100, 10000)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "poll_mem_scan",
        "Poll the background MemScan started by start_mem_scan ('running', 'done', or 'idle').",
        (
            _p("wait_ms", int, "Milliseconds to wait for completion before returning.", 0, (0, 10000)),
            _p("force_initialize", bool, "Initialize FoundList even when match count exceeds auto_init_limit.", False, bool),
            _p("auto_init_limit", int, "Maximum matches to auto-initialize without force_initialize.", 500000, (0, 5000000)),
            _p("timeout_ms", int, "Pipe RPC timeout in milliseconds.", 30000),
        ),
        {"max_retries": 1, "timeout_clamp": (1000, 60000), "annotations": _ANN_READ_ONLY},
    ),
    ("cancel_mem_scan", "Safely cancel or release any active or retained MemScan/FoundList without freezing CE.", (), {"max_retries": 1, "annotations": _ANN_STATEFUL_IDEMPOTENT}),
    (
        "write_integer",
        "Write a number to memory. Types: byte, word, dword, qword, float, double.",
        (
            _p("address", str, "Target memory address to write."),
            _p("value", int | float, "Numeric value to write."),
            _p("type", WriteIntegerType, "Numeric value type to write.", "dword"),
        ),
        {"annotations": _ANN_WRITE_MEMORY},
    ),
    (
        "write_memory",
        "Write raw bytes to memory.",
        (
            _p("address", str, "Starting memory address to write."),
            _p("bytes", list[Annotated[StrictInt, Field(ge=0, le=255)]], "Non-empty list of byte values (0..255) to write.", _EMPTY, _validate_write_bytes, field_kw={"min_length": 1, "max_length": MAX_WRITE_MEMORY_BYTES}),
        ),
        {"annotations": _ANN_WRITE_MEMORY},
    ),
    (
        "write_string",
        "Write a string to memory (ASCII or Wide/UTF-16).",
        (
            _p("address", str, "Target memory address to write."),
            _p("value", str, "String text to write into target memory.", _EMPTY, _validate_write_string, field_kw={"max_length": MAX_WRITE_STRING_BYTES}),
            _p("wide", bool, "Write UTF-16LE wide string instead of ASCII/UTF-8.", False),
        ),
        {"annotations": _ANN_WRITE_MEMORY},
    ),
    (
        "generate_signature",
        "Generate a unique AOB signature that can find this specific address again (time-budgeted and UI-pumping by default).",
        (
            _p("address", str, "Target address to generate a unique AOB signature for."),
            _p("time_budget_ms", int, "Time budget in milliseconds for budgeted uniqueness search.", 3000, (100, 10000)),
            _p("max_bytes", int, "Maximum signature length in bytes.", 64, (4, 256)),
            _p("min_bytes", int, "Minimum starting signature length in bytes.", 8, (4, 64)),
            _p("use_native", bool, "Invoke CE's blocking native getUniqueAOB instead of the budgeted scanner.", False, bool),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_memory_regions",
        "List committed, readable memory regions. Optional filter like '+X', '+W-C'.",
        (
            _p("max", int, "Maximum number of memory regions to return.", 100, (1, 5000)),
            _p("protection", str, "Optional protection filter such as '+X', '+W', or '+W-C'.", "", None, omit_falsy=True),
            _p("refresh", bool, "Bypass cached region list and re-enumerate memory regions.", False, bool, omit_falsy=True),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "enum_memory_regions_full",
        "Enumerate ALL memory regions in the process (Native EnumMemoryRegions).",
        (
            _p("max", int, "Maximum number of memory regions to return.", 500, (1, 5000)),
            _p("refresh", bool, "Bypass cached region list and re-enumerate memory regions.", False, bool, omit_falsy=True),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "disassemble",
        "Disassemble instructions starting at an address.",
        (
            _p("address", str, "Starting address for disassembly."),
            _p("count", int, "Number of instructions to disassemble.", 20, (1, 1000)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "get_instruction_info",
        "Get detailed info about a single instruction (size, bytes, opcode).",
        (_p("address", str, "Address of the instruction to inspect."),),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "find_function_boundaries",
        "Attempt to find the start and end of a function containing the address.",
        (
            _p("address", str, "Address inside the target function."),
            _p("max_search", int, "Maximum bytes to scan backward/forward for prologue and epilogue.", 4096, (0, 1048576)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "analyze_function",
        "Analyze a function and list the CALL instructions it makes (direct and indirect).",
        (
            _p("address", str, "Address inside or at the start of the target function."),
            _p("max_instructions", int, "Maximum instructions to analyze.", 2000, (1, 20000)),
            _p("max_bytes", int, "Maximum function body size in bytes to read.", 0x2000, (0x100, 0x10000)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "dissect_structure",
        "Use CE's auto-guess feature to interpret memory at address as a structure (paginated).",
        (
            _p("address", str, "Base address of the structure to dissect."),
            _p("size", int, "Number of bytes to analyze.", 256, (1, 65536)),
            _p("max_elements", int, "Maximum number of dissected structure elements to return.", 256, (1, 2000)),
            _p("offset", int, "Zero-based starting element index for pagination.", 0, (0, None)),
        ),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "remove_breakpoint",
        "Remove a breakpoint by its ID.",
        (_p("id", str, "Breakpoint identifier to remove."),),
        {"annotations": _ANN_STATEFUL_IDEMPOTENT},
    ),
    ("list_breakpoints", "List all active breakpoints.", (), {"annotations": _ANN_READ_ONLY}),
    ("clear_all_breakpoints", "Remove ALL breakpoints.", (), {"annotations": _ANN_STATEFUL_IDEMPOTENT}),
    (
        "get_breakpoint_hits",
        "Get hits and auto-retirement state for one breakpoint (or all if None). Set clear=True to flush.",
        (
            _p("id", str | None, "Breakpoint ID to query, or None to aggregate hits across all breakpoints.", None),
            _p("clear", bool, "Clear buffered hits after reading.", False),
            _p("max_hits", int, "Maximum number of hits to return.", 200, (1, 2000)),
            _p("offset", int, "Zero-based starting hit index for pagination.", 0, (0, None)),
        ),
        {"annotations": _ANN_STATEFUL_MUTATING},
    ),
    (
        "get_physical_address",
        "Translate Virtual Address to Physical Address (requires DBVM).",
        (_p("address", str, "Virtual address to translate to a physical address."),),
        {"annotations": _ANN_READ_ONLY},
    ),
    (
        "start_dbvm_watch",
        "Start invisible DBVM hypervisor watch. Modes: 'w' (writes), 'r' (reads), 'rw' (read/write), 'x' (execute).",
        (
            _p("address", str, "Virtual address to watch with DBVM."),
            _p("mode", DbvmWatchMode, "Watch trigger mode ('r', 'w', 'rw', or 'x').", "w"),
            _p("max_entries", int, "Maximum DBVM log entries to buffer in kernel.", 1000, (1, 100000)),
        ),
        {"annotations": _ANN_STATEFUL_MUTATING},
    ),
    (
        "stop_dbvm_watch",
        "Stop DBVM watch and return bounded results.",
        (
            _p("address", str, "Virtual address of the active DBVM watch to stop."),
            _p("max_results", int, "Maximum number of watch hits to disassemble and return.", 1000, (1, 10000)),
        ),
        {"annotations": _ANN_STATEFUL_IDEMPOTENT},
    ),
    (
        "poll_dbvm_watch",
        "Poll DBVM watch logs WITHOUT stopping. Set clear=False for sticky logs between polls.",
        (
            _p("address", str, "Virtual address of the active DBVM watch."),
            _p("max_results", int, "Maximum number of hits to return.", 1000, (1, 10000)),
            _p("clear", bool, "Clear buffered watch logs after polling.", True),
        ),
        {"annotations": _ANN_STATEFUL_MUTATING},
    ),
    ("ping", "Check connectivity and get version info.", (), {"annotations": _ANN_READ_ONLY}),
    ("cleanup", "Release all breakpoints, DBVM watches and scan objects without reloading CE Lua (keeps AA scripts).", (), {"annotations": _ANN_STATEFUL_IDEMPOTENT}),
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
    base.update(
        limit=_validate_int_range(limit, "limit", 1, max_limit),
        max_scan=_validate_scan_budget(max_scan, "max_scan"),
        time_budget_ms=_validate_int_range(time_budget_ms, "time_budget_ms", 100, 10000),
        max_windows=_validate_int_range(max_windows, "max_windows", 1, 64),
    )
    valid_size = _validate_scan_budget(size, "size", allow_zero=True)
    _put_opt(base, truthy=(("start_address", start_address), ("size", valid_size)))
    return format_result(ce_client.send_command(method, base, timeout_ms=_validate_int_range(timeout_ms, "timeout_ms", 1000, 60000), max_retries=1, raw=True))


def _bp_call(method: str, address: str, id: str | None, capture_registers: bool, capture_stack: bool, stack_depth: int, one_shot: bool, max_hits: int | None, max_triggers: int, conditions: list[BreakpointCondition] | None, **extra) -> str:
    if "size" in extra:
        extra["size"] = _validate_data_bp_size(extra["size"])
    _check_list_limit("conditions", conditions, MAX_BP_CONDITIONS)
    _check_membership_limits("conditions", conditions, 256)
    params = {
        "address": address, "id": id, **extra,
        "capture_registers": bool(capture_registers), "capture_stack": bool(capture_stack),
        "stack_depth": _validate_int_range(stack_depth, "stack_depth", 1, MAX_BP_STACK_DEPTH),
        "one_shot": bool(one_shot), "max_triggers": _validate_int_range(max_triggers, "max_triggers", 0, 10000),
        "conditions": conditions or [],
    }
    if max_hits is not None:
        params["max_hits"] = _validate_int_range(max_hits, "max_hits", 0, 500)
    return format_result(ce_client.send_command(method, params, timeout_ms=CE_BREAKPOINT_TIMEOUT_MS, max_retries=1, raw=True))


def _check_list_limit(name: str, values, limit: int) -> None:
    if values is not None and len(values) > limit:
        raise ValueError(f"{name} length {len(values)} exceeds maximum of {limit}")


def _check_membership_limits(name: str, entries: Sequence[dict[str, Any]] | None, limit: int) -> None:
    for index, entry in enumerate(entries or []):
        operator = entry.get("op", entry.get("operator"))
        if isinstance(operator, str) and operator.lower() == "in":
            values = entry.get("values")
            if not isinstance(values, (list, tuple)):
                raise ValueError(f"{name}[{index}].values must be an array")
            _check_list_limit(f"{name}[{index}].values", values, limit)


def _eval_lua_cmd(code: str, structured: bool, time_budget_ms: int, max_result_bytes: int = 65536, *, raw: bool = False):
    budget = _validate_int_range(time_budget_ms, "time_budget_ms", 0, 300000)
    cap_bytes = _validate_int_range(max_result_bytes, "max_result_bytes", 1024, 1048576)
    return ce_client.send_command(
        "evaluate_lua",
        {"code": code, "serialize_result": structured, "time_budget_ms": budget, "max_result_bytes": cap_bytes},
        timeout_ms=max(CE_READ_TIMEOUT_MS, budget + 10000) if budget > 0 else None,
        raw=raw,
    )


@threaded_tool(annotations=_ANN_READ_ONLY)
def read_pointer(
    address: Annotated[str, Field(description="Base memory address of the pointer.")],
    offsets: Annotated[list[int] | None, Field(max_length=MAX_POINTER_CHAIN_DEPTH, description="Optional list of signed byte offsets for multi-level dereferencing.")] = None,
) -> str:
    """Read one pointer at address, or follow a pointer chain if offsets are provided."""
    if offsets:
        return format_result(ce_client.send_command("read_pointer_chain", {"base": address, "offsets": _validate_pointer_offsets(offsets)}, raw=True))
    return format_result(ce_client.send_command("read_pointer", {"address": address}, raw=True))


@threaded_tool(annotations=_ANN_STATEFUL_MUTATING)
def scan_all(
    value: Annotated[str | int | float, Field(description="Target value or string to search for.")],
    type: Annotated[ScanAllType, Field(description="Value type to scan for.")] = "dword",
    protection: Annotated[str, Field(description="Memory protection filter (e.g. '+W-C').")] = "+W-C",
    start_address: Annotated[str, Field(description="Optional starting address for the scan window.")] = "",
    size: Annotated[int, Field(ge=0, le=MAX_SCAN_BUDGET, description="Explicit scan window size in bytes (0 for automatic window).")] = 0,
    max_scan: Annotated[int, Field(ge=1, le=MAX_SCAN_BUDGET, description="Maximum bytes to scan in this window.")] = MAX_SCAN_BUDGET,
) -> str:
    """Unified memory scanner capped to one 200,000-address window per call."""
    params = {"value": value, "type": type, "protection": protection, "max_scan": _validate_scan_budget(max_scan, "max_scan")}
    valid_size = _validate_scan_budget(size, "size", allow_zero=True)
    _put_opt(params, truthy=(("start_address", start_address), ("size", valid_size)))
    return format_result(ce_client.send_command("scan_all", params, raw=True))


@threaded_tool(annotations=_ANN_STATEFUL_MUTATING)
def next_scan(
    value: Annotated[str | int | float | None, Field(description="Target value (omit for changed/unchanged/increased/decreased).")] = None,
    scan_type: Annotated[NextScanType, Field(description="Comparison mode for narrowing active scan results.")] = "exact",
    value2: Annotated[str | int | float | None, Field(description="Upper bound value when scan_type='between'.")] = None,
    hex: Annotated[bool, Field(description="Interpret string value inputs as hexadecimal.")] = False,
    wait_ms: Annotated[int, Field(ge=0, le=10000, description="Milliseconds to wait for completion before returning.")] = 2000,
    auto_init_limit: Annotated[int, Field(ge=0, le=5000000, description="Maximum matches to auto-initialize without force_initialize.")] = 500000,
    force_initialize: Annotated[bool, Field(description="Initialize FoundList even when matches exceed auto_init_limit.")] = False,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Filter active MemScan results (exact, increased, decreased, changed, unchanged, bigger, smaller, between).
    Pass value=None for changed/unchanged/increased/decreased, value2 for between. Runs async with wait_ms."""
    params: dict = {
        "scan_type": scan_type, "hex": bool(hex),
        "wait_ms": _validate_int_range(wait_ms, "wait_ms", 0, 10000),
        "auto_init_limit": _validate_int_range(auto_init_limit, "auto_init_limit", 0, 5000000),
        "force_initialize": bool(force_initialize),
    }
    _put_opt(params, not_none=(("value", value), ("value2", value2)))
    return format_result(ce_client.send_command("next_scan", params, timeout_ms=_validate_int_range(timeout_ms, "timeout_ms", 1000, 60000), max_retries=1, raw=True))


@threaded_tool(annotations=_ANN_STATEFUL_MUTATING)
def start_mem_scan(
    value: Annotated[str | int | float | None, Field(description="Target value to search for (omit for scan_option='unknown').")] = None,
    type: Annotated[MemScanVarType, Field(description="Cheat Engine variable type to scan.")] = "dword",
    scan_option: Annotated[MemScanOption, Field(description="Initial scan comparison mode.")] = "exact",
    value2: Annotated[str | int | float | None, Field(description="Upper bound value when scan_option='between'.")] = None,
    protection: Annotated[str, Field(description="Memory protection filter (e.g. '+W-C').")] = "+W-C",
    start_address: Annotated[str, Field(description="Optional lower bound address for scan range.")] = "",
    end_address: Annotated[str, Field(description="Optional upper bound address for scan range.")] = "",
    size: Annotated[int, Field(ge=0, le=0x7FFFFFFFFFFF, description="Optional byte length from start_address (0 omits size).")] = 0,
    alignment: Annotated[AlignmentValue | None, Field(description="Optional byte alignment (1, 2, 4, 8, or 16).")] = None,
    hex: Annotated[bool, Field(description="Interpret string value inputs as hexadecimal.")] = False,
    case_sensitive: Annotated[bool, Field(description="Case-sensitive matching for string scans.")] = False,
    only_one: Annotated[bool, Field(description="Stop after finding the first match.")] = False,
    mem_private: Annotated[bool | None, Field(description="Include private memory pages.")] = None,
    mem_image: Annotated[bool | None, Field(description="Include image (module) memory pages.")] = None,
    mem_mapped: Annotated[bool | None, Field(description="Include mapped memory pages.")] = None,
    wait_ms: Annotated[int, Field(ge=0, le=10000, description="Milliseconds to wait for completion before returning.")] = 2000,
    auto_init_limit: Annotated[int, Field(ge=0, le=5000000, description="Maximum matches to auto-initialize without force_initialize.")] = 500000,
    force_initialize: Annotated[bool, Field(description="Initialize FoundList even when matches exceed auto_init_limit.")] = False,
    replace: Annotated[bool, Field(description="Cancel and replace any currently running MemScan.")] = False,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Start a full-process native multi-threaded Cheat Engine MemScan without freezing CE.
    Waits up to wait_ms; if still running, returns status='running' for poll_mem_scan/cancel_mem_scan."""
    valid_align = _validate_alignment(alignment, allow_none=True)
    valid_size = _validate_int_range(size, "size", 1, 0x7FFFFFFFFFFF, allow_zero=True)
    params: dict = {
        "type": type, "scan_option": scan_option, "protection": protection, "hex": bool(hex),
        "case_sensitive": bool(case_sensitive), "only_one": bool(only_one),
        "wait_ms": _validate_int_range(wait_ms, "wait_ms", 0, 10000),
        "auto_init_limit": _validate_int_range(auto_init_limit, "auto_init_limit", 0, 5000000),
        "force_initialize": bool(force_initialize), "replace": bool(replace),
    }
    _put_opt(
        params,
        truthy=(("start_address", start_address), ("end_address", end_address), ("size", valid_size)),
        not_none=(("value", value), ("value2", value2), ("alignment", valid_align)),
        bool_opt=(("mem_private", mem_private), ("mem_image", mem_image), ("mem_mapped", mem_mapped)),
    )
    return format_result(ce_client.send_command("start_mem_scan", params, timeout_ms=_validate_int_range(timeout_ms, "timeout_ms", 1000, 60000), max_retries=1, raw=True))


@threaded_tool(annotations=_ANN_READ_ONLY)
def scan_objects(
    mode: Annotated[ScanObjectsMode, Field(description="Object source mode ('table', 'chunked_table', 'foundlist', 'addresses', or 'memory').")] = "table",
    table_address: Annotated[str, Field(description="Base address of the object table (for mode='table').")] = "",
    chunks_address: Annotated[str, Field(description="Base address of chunk pointer array (for mode='chunked_table').")] = "",
    count: Annotated[int, Field(ge=0, le=10000000, description="Total entries in table/chunked_table (0 omits explicit count).")] = 0,
    chunk_elements: Annotated[int, Field(ge=1, le=1048576, description="Number of elements per chunk in chunked_table mode.")] = 65536,
    stride: Annotated[int, Field(ge=0, le=65536, description="Byte stride between table entries (0 uses pointer size).")] = 0,
    pointer_offset: Annotated[int, Field(ge=0, le=65536, description="Byte offset of the object pointer inside each table entry.")] = 0,
    deref: Annotated[bool | None, Field(description="Whether to dereference each entry pointer to reach the object.")] = None,
    base_offset: Annotated[int, Field(ge=-16777216, le=16777216, description="Signed offset added to each candidate object address.")] = 0,
    addresses: Annotated[list[str] | None, Field(max_length=10000, description="Explicit list of candidate object addresses (for mode='addresses').")] = None,
    start_address: Annotated[str, Field(description="Optional starting address for mode='memory'.")] = "",
    size: Annotated[int, Field(ge=0, le=16777216, description="Optional byte size for bounded mode='memory' (0 omits explicit size).")] = 0,
    protection: Annotated[str | None, Field(description="Optional memory protection filter for mode='memory'.")] = None,
    alignment: Annotated[AlignmentValue | None, Field(description="Candidate address alignment (1, 2, 4, 8, or 16) for mode='memory'.")] = None,
    max_windows: Annotated[int, Field(ge=1, le=256, description="Maximum memory windows to scan per call in mode='memory'.")] = 16,
    window_size: Annotated[int, Field(ge=4096, le=4194304, description="Window size in bytes for mode='memory'.")] = 1048576,
    cursor: Annotated[int | str | None, Field(description="Opaque pagination cursor returned by a previous scan_objects call.")] = None,
    vtable_offset: Annotated[int, Field(ge=-65536, le=65536, description="Signed byte offset of the vtable pointer in each object.")] = 0,
    vtable_values: Annotated[list[str] | None, Field(max_length=4096, description="Allowed vtable pointer addresses (hex strings).")] = None,
    rtti_contains: Annotated[str, Field(description="Case-insensitive substring required in object RTTI class name.")] = "",
    rtti_exact: Annotated[str, Field(description="Exact RTTI class name required on matching objects.")] = "",
    include_rtti: Annotated[bool, Field(description="Include resolved RTTI class name in each returned match.")] = False,
    filters: Annotated[list[ScanObjectFilter] | None, Field(max_length=32, description="Structured field predicates ANDed against each candidate object.")] = None,
    extract: Annotated[list[ScanObjectExtract] | None, Field(max_length=32, description="Structured field definitions to extract from each matched object.")] = None,
    limit: Annotated[int, Field(ge=1, le=2000, description="Maximum matched objects to return in this page.")] = 100,
    max_entries: Annotated[int, Field(ge=1, le=5000000, description="Maximum candidate entries to inspect per call.")] = 500000,
    time_budget_ms: Annotated[int, Field(ge=100, le=10000, description="Time budget in milliseconds for this scan call.")] = 1500,
    refresh: Annotated[bool, Field(description="Force refresh of cached memory region metadata.")] = False,
    refresh_modules: Annotated[bool, Field(description="Force refresh of cached module ranges.")] = False,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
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
    valid_count = _validate_int_range(count, "count", 1, 10000000, allow_zero=True)
    valid_stride = _validate_int_range(stride, "stride", 1, 65536, allow_zero=True)
    valid_size = _validate_int_range(size, "size", 1, 16777216, allow_zero=True)
    params: dict = {
        "mode": mode,
        "chunk_elements": _validate_int_range(chunk_elements, "chunk_elements", 1, 1048576),
        "pointer_offset": _validate_int_range(pointer_offset, "pointer_offset", 0, 65536),
        "base_offset": _validate_int_range(base_offset, "base_offset", -16777216, 16777216),
        "max_windows": _validate_int_range(max_windows, "max_windows", 1, 256),
        "window_size": _validate_int_range(window_size, "window_size", 4096, 4194304),
        "vtable_offset": _validate_int_range(vtable_offset, "vtable_offset", -65536, 65536),
        "include_rtti": bool(include_rtti),
        "limit": _validate_int_range(limit, "limit", 1, 2000),
        "max_entries": _validate_int_range(max_entries, "max_entries", 1, 5000000),
        "time_budget_ms": _validate_int_range(time_budget_ms, "time_budget_ms", 100, 10000),
        "max_response_bytes": max(4096, min(MAX_RESPONSE_BYTES - 65536, 16 * 1024 * 1024)),
        "refresh": bool(refresh), "refresh_modules": bool(refresh_modules),
    }
    _put_opt(
        params,
        truthy=(("table_address", table_address), ("chunks_address", chunks_address), ("start_address", start_address), ("rtti_contains", rtti_contains), ("rtti_exact", rtti_exact),
                ("count", valid_count), ("stride", valid_stride), ("size", valid_size)),
        not_none=(("addresses", addresses), ("protection", protection), ("alignment", valid_align), ("vtable_values", vtable_values), ("filters", filters), ("extract", extract)),
        bool_opt=(("deref", deref),),
    )
    if cursor is not None and cursor != "":
        params["cursor"] = cursor
    return format_result(ce_client.send_command("scan_objects", params, timeout_ms=_validate_int_range(timeout_ms, "timeout_ms", 1000, 60000), max_retries=1, raw=True))


@threaded_tool(annotations=_ANN_READ_ONLY)
def aob_scan(
    pattern: Annotated[str, Field(description="Space-separated hex byte pattern with optional '?'/'??' wildcards.")],
    protection: Annotated[str, Field(description="Memory protection filter (default '+X').")] = "+X",
    limit: Annotated[int, Field(ge=1, le=1000, description="Maximum matching addresses to return.")] = 100,
    start_address: Annotated[str, Field(description="Optional starting address for scan window.")] = "",
    size: Annotated[int, Field(ge=0, le=MAX_SCAN_BUDGET, description="Explicit scan window size in bytes (0 for automatic window).")] = 0,
    time_budget_ms: Annotated[int, Field(ge=100, le=10000, description="Time budget in milliseconds for this scan call.")] = 1500,
    max_windows: Annotated[int, Field(ge=1, le=64, description="Maximum 200,000-byte windows to scan per call.")] = 1,
    allow_unsafe_global: Annotated[bool, Field(description="Allow unbounded scans for low-entropy AOB patterns.")] = False,
    alignment: Annotated[AlignmentValue, Field(description="Match address alignment in bytes (1, 2, 4, 8, or 16).")] = 1,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Scan for an AOB pattern (e.g. "48 8B 05 ?? ?? ?? ??") across 200,000-address windows (up to 64).
    Low-entropy unbounded scans require allow_unsafe_global=True. alignment must be 1, 2, 4, 8, or 16."""
    params = {
        "pattern": pattern, "protection": protection,
        "limit": _validate_int_range(limit, "limit", 1, 1000),
        "time_budget_ms": _validate_int_range(time_budget_ms, "time_budget_ms", 100, 10000),
        "max_windows": _validate_int_range(max_windows, "max_windows", 1, 64),
        "allow_unsafe_global": bool(allow_unsafe_global),
        "alignment": _validate_alignment(alignment, allow_none=False),
    }
    valid_size = _validate_scan_budget(size, "size", allow_zero=True)
    _put_opt(params, truthy=(("start_address", start_address), ("size", valid_size)))
    return format_result(ce_client.send_command("aob_scan", params, timeout_ms=_validate_int_range(timeout_ms, "timeout_ms", 1000, 60000), max_retries=1, raw=True))


@threaded_tool(annotations=_ANN_READ_ONLY)
def search_string(
    string: Annotated[str, Field(description="Text string to search for in memory.")],
    wide: Annotated[bool, Field(description="Search for UTF-16LE wide string instead of ASCII/UTF-8.")] = False,
    limit: Annotated[int, Field(ge=1, le=1000, description="Maximum matching addresses to return.")] = 100,
    start_address: Annotated[str, Field(description="Optional starting address for scan window.")] = "",
    size: Annotated[int, Field(ge=0, le=MAX_SCAN_BUDGET, description="Explicit scan window size in bytes (0 for automatic window).")] = 0,
    max_scan: Annotated[int, Field(ge=1, le=MAX_SCAN_BUDGET, description="Maximum bytes to scan per window.")] = MAX_SCAN_BUDGET,
    time_budget_ms: Annotated[int, Field(ge=100, le=10000, description="Time budget in milliseconds for this scan call.")] = 1500,
    max_windows: Annotated[int, Field(ge=1, le=64, description="Maximum windows to scan per call.")] = 1,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Search for a text string in memory across up to 64 200,000-address windows per call."""
    return _window_scan("search_string", {"string": string, "wide": wide}, limit, 1000, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)


@threaded_tool(annotations=_ANN_READ_ONLY)
def find_references(
    address: Annotated[str, Field(description="Target address whose embedded references should be located.")],
    limit: Annotated[int, Field(ge=1, le=1000, description="Maximum references to return.")] = 50,
    start_address: Annotated[str, Field(description="Optional starting address for scan window.")] = "",
    size: Annotated[int, Field(ge=0, le=MAX_SCAN_BUDGET, description="Explicit scan window size in bytes (0 for automatic window).")] = 0,
    max_scan: Annotated[int, Field(ge=1, le=MAX_SCAN_BUDGET, description="Maximum bytes to scan per window.")] = MAX_SCAN_BUDGET,
    time_budget_ms: Annotated[int, Field(ge=100, le=10000, description="Time budget in milliseconds for this scan call.")] = 1500,
    max_windows: Annotated[int, Field(ge=1, le=64, description="Maximum windows to scan per call.")] = 1,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Find instructions whose bytes embed this address (executable regions only, up to 64 windows)."""
    return _window_scan("find_references", {"address": address, "protection": "+X"}, limit, 1000, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)


@threaded_tool(annotations=_ANN_READ_ONLY)
def find_call_references(
    function_address: Annotated[str, Field(description="Target function entry address to find CALL instructions to.")],
    start_address: Annotated[str, Field(description="Optional starting address for scan window.")] = "",
    size: Annotated[int, Field(ge=0, le=MAX_SCAN_BUDGET, description="Explicit scan window size in bytes (0 for automatic window).")] = 0,
    limit: Annotated[int, Field(ge=1, le=50, description="Maximum CALL sites to return.")] = 20,
    max_scan: Annotated[int, Field(ge=1, le=MAX_SCAN_BUDGET, description="Maximum bytes to scan per window.")] = MAX_SCAN_BUDGET,
    time_budget_ms: Annotated[int, Field(ge=100, le=10000, description="Time budget in milliseconds for this scan call.")] = 1500,
    max_windows: Annotated[int, Field(ge=1, le=64, description="Maximum windows to scan per call.")] = 1,
    timeout_ms: Annotated[int, Field(ge=1000, le=60000, description="Pipe RPC timeout in milliseconds.")] = 30000,
) -> str:
    """Find CALL references inside capped executable scan windows (up to 64 windows)."""
    return _window_scan("find_call_references", {"address": function_address, "protection": "+X"}, limit, 50, start_address, size, max_scan, time_budget_ms, max_windows, timeout_ms)


@threaded_tool(annotations=_ANN_STATEFUL_MUTATING)
def set_breakpoint(
    address: Annotated[str, Field(description="Target instruction address for the hardware execution breakpoint.")],
    id: Annotated[str | None, Field(description="Optional custom identifier for this breakpoint.")] = None,
    capture_registers: Annotated[bool, Field(description="Capture CPU register state on each matched hit.")] = True,
    capture_stack: Annotated[bool, Field(description="Capture stack words on each matched hit.")] = False,
    stack_depth: Annotated[int, Field(ge=1, le=MAX_BP_STACK_DEPTH, description="Number of stack slots to capture when capture_stack=True.")] = 16,
    one_shot: Annotated[bool, Field(description="Automatically retire the breakpoint after the first matched hit.")] = True,
    max_hits: Annotated[int | None, Field(ge=0, le=500, description="Maximum matched hits before auto-retirement (0 = unlimited, None = default).")] = None,
    max_triggers: Annotated[int, Field(ge=0, le=10000, description="Maximum total stops including condition misses before auto-retirement (0 = unlimited).")] = 256,
    conditions: Annotated[list[BreakpointCondition] | None, Field(max_length=MAX_BP_CONDITIONS, description="Optional ANDed register/memory filter conditions.")] = None,
) -> str:
    """Set a bounded hardware execution breakpoint (requires status.debugger_started=True).
    Defaults to one-shot. Conditions (ANDed): register {"kind":"register","register":"R8","operator":"in","values":[42]}
    or memory {"kind":"memory","base_register":"RDX","offset":0,"size":1,"operator":"eq","value":1}.
    Operators: eq, ne, lt, le, gt, ge, in, mask_eq. max_triggers caps total stops including misses."""
    return _bp_call("set_breakpoint", address, id, capture_registers, capture_stack, stack_depth, one_shot, max_hits, max_triggers, conditions)


@threaded_tool(annotations=_ANN_STATEFUL_MUTATING)
def set_data_breakpoint(
    address: Annotated[str, Field(description="Target data address (must be aligned to size).")],
    id: Annotated[str | None, Field(description="Optional custom identifier for this breakpoint.")] = None,
    access_type: Annotated[DataBreakpointAccess, Field(description="Access mode to watch ('r', 'w', or 'rw').")] = "w",
    size: Annotated[Literal[1, 2, 4, 8], Field(description="Watch width in bytes (must be 1, 2, 4, or 8).")] = 4,
    capture_registers: Annotated[bool, Field(description="Capture CPU register state on each matched hit.")] = True,
    capture_stack: Annotated[bool, Field(description="Capture stack words on each matched hit.")] = False,
    stack_depth: Annotated[int, Field(ge=1, le=MAX_BP_STACK_DEPTH, description="Number of stack slots to capture when capture_stack=True.")] = 16,
    one_shot: Annotated[bool, Field(description="Automatically retire the breakpoint after the first matched hit.")] = True,
    max_hits: Annotated[int | None, Field(ge=0, le=500, description="Maximum matched hits before auto-retirement (0 = unlimited, None = default).")] = None,
    max_triggers: Annotated[int, Field(ge=0, le=10000, description="Maximum total stops including condition misses before auto-retirement (0 = unlimited).")] = 256,
    conditions: Annotated[list[BreakpointCondition] | None, Field(max_length=MAX_BP_CONDITIONS, description="Optional ANDed register/memory filter conditions.")] = None,
) -> str:
    """Set a bounded hardware data breakpoint ('r', 'w', or 'rw'; requires status.debugger_started=True).
    Supports the same condition, one_shot, max_hits, and max_triggers controls as set_breakpoint."""
    return _bp_call("set_data_breakpoint", address, id, capture_registers, capture_stack, stack_depth, one_shot, max_hits, max_triggers, conditions, access_type=access_type, size=size)


@threaded_tool(annotations=_ANN_DESTRUCTIVE_OPEN_EXEC)
def evaluate_lua(
    code: Annotated[str, Field(description="Lua source code to execute in Cheat Engine.")],
    structured: Annotated[bool, Field(description="Serialize returned Lua tables as structured JSON instead of tostring().")] = False,
    time_budget_ms: Annotated[int, Field(ge=0, le=300000, description="Watchdog execution budget in milliseconds (0 disables watchdog).")] = 30000,
    max_result_bytes: Annotated[int, Field(ge=1024, le=1048576, description="Maximum serialized result size in bytes before truncation.")] = 65536,
) -> str:
    """Execute Lua code in Cheat Engine with an anti-freeze watchdog (time_budget_ms 0..300000, 0 disables).
    Set structured=True to preserve table results; blocking native C calls report overrun upon return."""
    return format_result(_eval_lua_cmd(code, structured, time_budget_ms, max_result_bytes, raw=True))


@threaded_tool(annotations=_ANN_DESTRUCTIVE_EXEC)
def auto_assemble(
    script: Annotated[str, Field(description="AutoAssembler script source (required unless disable=True).")] = "",
    id: Annotated[str, Field(description="Identifier used to store/retrieve the script's [DISABLE] metadata.")] = "last",
    disable: Annotated[bool, Field(description="Revert a previously enabled AutoAssembler script stored under id.")] = False,
) -> str:
    """Run an AutoAssembler script stored under `id`. Call with disable=True and the same id to revert [DISABLE]."""
    params: dict = {"id": id, "disable": bool(disable)}
    if not disable:
        if not script:
            raise ValueError("script is required unless disable=True")
        params["script"] = script
    return format_result(ce_client.send_command("auto_assemble", params, raw=True))


@threaded_tool(annotations=_ANN_DESTRUCTIVE_OPEN_EXEC)
def evaluate_lua_file(
    file_path: Annotated[str, Field(description="Local file path inside CE_MCP_ALLOWED_FILE_ROOTS containing Lua code.")],
    encoding: Annotated[str, Field(description="File text encoding or 'auto' for BOM/UTF-8/GB18030 detection.")] = "auto",
    structured: Annotated[bool, Field(description="Serialize returned Lua tables as structured JSON instead of tostring().")] = False,
    time_budget_ms: Annotated[int, Field(ge=0, le=300000, description="Watchdog execution budget in milliseconds (0 disables watchdog).")] = 30000,
    max_result_bytes: Annotated[int, Field(ge=1024, le=1048576, description="Maximum serialized result size in bytes before truncation.")] = 65536,
) -> str:
    """Load Lua code from a local file inside CE_MCP_ALLOWED_FILE_ROOTS and execute it in Cheat Engine with an anti-freeze watchdog."""
    code, used_encoding, resolved_path = _read_text_file_robust(file_path, encoding, require_allowed_roots=True)
    return format_result(_attach_source_metadata(_eval_lua_cmd(code, structured, time_budget_ms, max_result_bytes), resolved_path, used_encoding, len(code)))


@threaded_tool(annotations=_ANN_DESTRUCTIVE_EXEC)
def auto_assemble_file(
    file_path: Annotated[str, Field(description="Local file path inside CE_MCP_ALLOWED_FILE_ROOTS containing an AutoAssembler script.")],
    encoding: Annotated[str, Field(description="File text encoding or 'auto' for BOM/UTF-8/GB18030 detection.")] = "auto",
    id: Annotated[str, Field(description="Identifier used to store the script's [DISABLE] metadata.")] = "last",
) -> str:
    """Load an AutoAssembler script from a local file inside CE_MCP_ALLOWED_FILE_ROOTS and execute it."""
    script, used_encoding, resolved_path = _read_text_file_robust(file_path, encoding, require_allowed_roots=True)
    result = ce_client.send_command("auto_assemble", {"script": script, "id": id, "disable": False})
    return format_result(_attach_source_metadata(result, resolved_path, used_encoding, len(script)))


@threaded_tool(annotations=_ANN_READ_ONLY)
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


@threaded_tool(annotations=_ANN_STATEFUL_IDEMPOTENT)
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
