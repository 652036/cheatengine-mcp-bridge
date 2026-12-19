# Cheat Engine MCP Bridge (Hardened Edition)

[![Version](https://img.shields.io/badge/bridge-v11.7.0--hardened-blue.svg)](#)
[![Platform](https://img.shields.io/badge/platform-Windows-0078D6.svg)](#)
[![Python](https://img.shields.io/badge/python-3.10%2B-green.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A hardened, high-throughput **Model Context Protocol (MCP)** server and Cheat Engine Lua bridge for Windows reverse engineering, memory inspection, disassembly, bounded hardware breakpoint sampling, and optional DBVM hypervisor tracing.

> [!NOTE]
> Standalone hardened edition derived from [miscusi-peek/cheatengine-mcp-bridge](https://github.com/miscusi-peek/cheatengine-mcp-bridge) (MIT License).

---

## Key Improvements in This Edition

- **Non-blocking MCP event loop & safe Win32 overlapped I/O**: Every tool runs blocking named-pipe I/O off FastMCP's event loop, reuses a single Win32 event handle, shares one monotonic request deadline across queue/connect/read/write/retries, cancels and drains pending overlapped I/O before releasing buffers, and never replays ambiguous side-effecting writes.
- **No multi-session pipe lockouts**: Cheat Engine serves one pipe client at a time. The Python client automatically releases idle pipe handles (`CE_MCP_IDLE_DISCONNECT_MS`, default 3 s) and transparently reconnects with a `CreateFile`-first retry loop; the Lua bridge enforces a 60 s idle watchdog as a server-side safety net.
- **Shared-host authentication & pipe identity controls (`CE_MCP_AUTH_TOKEN`)**: The Lua dispatcher requires a shared secret. The Python clients verify the same-user pipe server SID and use Win32 `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` to prevent client token impersonation.
- **Hot-reloadable Lua dispatcher**: Re-executing `ce_mcp_bridge.lua` updates handlers in place without stopping an active pipe worker or deadlocking Cheat Engine.
- **Safe bounded hardware breakpoints**: Refuses implicit debugger auto-start from synchronous pipe dispatch, verifies native install/remove state against CE's breakpoint list, defaults to `one_shot=True` + `max_triggers=256`, supports register/memory pre-capture conditions, and captures stack frames via single bulk reads while preserving `[RSP + i*ptrSize]` offsets.
- **Large x64 process & multi-million-object scanning (`scan_objects`, async `MemScan`)**: Built for full-heap and multi-million-object workloads (e.g. Unreal `FUObjectArray`/`GObjects`, strided pointer/inline arrays, huge `FoundList` filtering, and full-heap vtable/RTTI/field scans) using bulk 128–256 KB reads, cached `vtable -> RTTI` resolution + module-range pre-filtering, throttled UI message pumping (~25 ms), strict `time_budget_ms` + `next_cursor` pagination, native multi-threaded async `MemScan` (`start_mem_scan`/`poll_mem_scan`/`cancel_mem_scan`) with `auto_init_limit` freeze guards, and a coroutine-isolated `evaluate_lua` watchdog that aborts runaway loops without freezing Cheat Engine.
- **Standalone diagnostics & 358 offline checks**: Includes `check_pipe.py` (zero `mcp` dependency) plus offline Lua 5.3/5.4 (303 checks) and Python/isolated-pipe (55 tests, 41 subtests) regression suites.

---

## Architecture

```mermaid
flowchart LR
    AI["AI Client (Claude / Codex / Cursor / IDE)"]
    MCP["mcp_cheatengine.py\nFastMCP + Worker Threads"]
    PIPE["\\\\.\\pipe\\CE_MCP_Bridge_v99\nLength-Prefixed JSON-RPC 2.0"]
    WORKER["ce_mcp_bridge.lua\nPipeWorker Thread"]
    MAIN["Cheat Engine Main Thread\nHot-Reloadable Dispatcher"]
    TARGET["Attached Target Process"]

    AI <-->|"MCP over stdio (LF)"| MCP
    MCP <-->|"Win32 Overlapped I/O"| PIPE
    PIPE <-->|"Blocking Pipe I/O"| WORKER
    WORKER <-->|"thread.synchronize"| MAIN
    MAIN <-->|"Read / Write / Debug / DBVM"| TARGET
```

---

## Requirements & Installation

- **OS**: Windows (uses Win32 Named Pipes via `pywin32`)
- **Python**: 3.10+
- **Cheat Engine**: 7.5+ / 7.6 (64-bit recommended)

Install dependencies:

```bash
pip install -r MCP_Server/requirements.txt
```

Or manually:

```bash
pip install "mcp>=1.2.0,<2.0" pywin32
```

> [!IMPORTANT]
> Keep `mcp` pinned to `>=1.2.0,<2.0`. Versions `1.0.x`–`1.1.x` lack `FastMCP` / `mcp.shared.message`, and `2.x` removed `FastMCP`.

---

## Quick Start

### 1. Start the Bridge in Cheat Engine

1. Choose a unique random, single-line shared secret. Set the process environment variable `CE_MCP_AUTH_TOKEN` for Cheat Engine before starting it. Alternatively, set the Lua global of the same name in the CE console before loading the bridge.
2. Open Cheat Engine and attach to your target process. Open **File → Execute Script** (or **Table → Show Cheat Table Lua Script**), load `MCP_Server/ce_mcp_bridge.lua`, and execute it.
3. Confirm the Lua console prints:

```text
[MCP v11.7.0] MCP Server Listening on: CE_MCP_Bridge_v99
```

Re-running `ce_mcp_bridge.lua` hot-swaps command handlers when the running pipe worker uses the same transport version. When upgrading from an older bridge, configure the token first and restart Cheat Engine once to replace the active worker.

### 2. Configure Your MCP Client

Add an entry to your IDE / agent MCP config (e.g. `mcp_config.json`):

```json
{
  "servers": {
    "cheatengine": {
      "command": "python",
      "args": ["C:/path/to/MCP_Server/mcp_cheatengine.py"]
    }
  }
}
```

Set the matching `CE_MCP_AUTH_TOKEN` in the environment passed to the MCP server. Restart your IDE or MCP host, then call `ping` or `status` to verify connectivity.

### 3. Verify Directly with `check_pipe.py`

`check_pipe.py` speaks directly to the named pipe using only `pywin32` (no `mcp` SDK), making it easy to separate CE bridge issues from MCP client configuration issues:

```bash
python MCP_Server/check_pipe.py --summary
python MCP_Server/check_pipe.py --ping --repeat 5 --timeout-ms 30000
python MCP_Server/check_pipe.py --lua-file "C:/path/to/helper.lua"
python MCP_Server/check_pipe.py --call read_integer --params "{\"address\":\"game.exe+1000\"}"
```

---

## Configuration & Security

### Environment Variables (`mcp_cheatengine.py` / `check_pipe.py`)

| Variable | Default | Description |
|---|---|---|
| `CE_MCP_PIPE_NAME` | `CE_MCP_Bridge_v99` | Local pipe name (`[A-Za-z0-9._-]`, 1–247 chars, no traversal/remote host) or full `\\.\pipe\...` path (also via `--pipe`) |
| `CE_MCP_SERVER_NAME` | `cheatengine` | FastMCP server name exposed to the MCP host |
| `CE_MCP_AUTH_TOKEN` | *(unset)* | Required matching shared secret, attached to every pipe request. The diagnostic CLI also accepts `--auth-token-file` and `--auth-token-stdin`. |
| `CE_MCP_ALLOWED_FILE_ROOTS` | *(unset)* | `os.pathsep`-delimited (`;` on Windows) list of allowed local directories for `evaluate_lua_file`, `auto_assemble_file`, and optionally `check_pipe.py --lua-file` (required for MCP file tools) |
| `CE_MCP_EXPECTED_SERVER_PID` | *(unset)* | Optional expected Cheat Engine process ID verified on the connected named pipe before sending requests |
| `CE_MCP_ALLOW_CROSS_USER_PIPE` | `0` | Set to `1` with `CE_MCP_EXPECTED_SERVER_PID` if Cheat Engine runs under a different Windows account than the Python client |
| `CE_MCP_TIMEOUT_MS` | `120000` | Total monotonic budget (ms) shared by queue, connect, I/O, and safe retries |
| `CE_MCP_BREAKPOINT_TIMEOUT_MS` | `10000` | Total request budget (ms) for breakpoint install calls (never retried) |
| `CE_MCP_LOCK_TIMEOUT_MS` | `15000` | Max time (ms) a concurrent request waits for the serialized pipe lock |
| `CE_MCP_CONNECT_WAIT_MS` | `3000` | Base wait per connect attempt (multiplied by `CE_MCP_CONNECT_RETRIES`, default `3`) |
| `CE_MCP_CONNECT_RETRY_DELAY_MS` | `250` | Delay (ms) between retries on unexpected connection errors |
| `CE_MCP_PIPE_MISSING_GRACE_MS` | `1000` | Grace window (ms) to ride out CE's ~50 ms pipe recreation gap |
| `CE_MCP_IDLE_DISCONNECT_MS` | `3000` | Idle time (ms) before releasing the pipe handle (`0` = every call, `< 0` = never) |
| `CE_MCP_MAX_REQUEST_BYTES` | `33554432` (32 MB) | Hard limit on a single request frame (clamped 64 KB–100 MB) |
| `CE_MCP_MAX_RESPONSE_BYTES` | `67108864` (64 MB) | Hard limit on a single CE response frame |
| `CE_MCP_MAX_LOCAL_FILE_BYTES` | `16777216` (16 MB) | Hard limit for `evaluate_lua_file`, `auto_assemble_file`, and `check_pipe.py --lua-file` (min 1 MB) |
| `CE_MCP_MAX_SCAN_BUDGET` | `200000` | Max address budget per scan window |

### Lua-Side Overrides (Set in CE Console Before Executing Script)

```lua
CE_MCP_PIPE_NAME = "CE_MCP_Bridge_alt"       -- pair with --pipe CE_MCP_Bridge_alt (must match [A-Za-z0-9._-]); randomize per session on shared hosts
CE_MCP_IDLE_KICK_MS = 60000                  -- kick silent authenticated client after 60s (0 disables)
CE_MCP_PRE_AUTH_KICK_MS = 2500               -- kick silent unauthenticated client after 2.5s (clamped 500..IDLE_KICK_MS)
CE_MCP_MAX_REQUEST_BYTES = 33554432          -- max incoming authenticated JSON-RPC frame size (64 KB..100 MB)
CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES = 65536    -- max incoming unauthenticated JSON-RPC frame size (4 KB..MAX_REQUEST_BYTES)
CE_MCP_MAX_JSON_NODES = 80000                -- max total JSON values decoded per request (1024..2000000)
CE_MCP_AUTH_TOKEN = "replace-with-a-secret"  -- require matching auth_token on every request
```

### Security & Local Pipe Trust Boundary

Cheat Engine's built-in `createPipe()` uses a default Windows pipe security descriptor (without exposing a native Win32 handle for custom owner-only DACLs or `PIPE_REJECT_REMOTE_CLIENTS` across CE versions). The bridge requires authentication before dispatch. Authenticated callers have the Lua and debugger permissions of the Cheat Engine process.

- Configure `CE_MCP_AUTH_TOKEN` for Cheat Engine and your MCP client before updating. The Lua bridge requires a non-empty token before startup. Unauthenticated connections are capped at `CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES` (default 64 KB), validated on the pipe worker thread before marshaling to CE's main GUI thread, and disconnected with JSON-RPC error `-32001` if the token is missing or invalid. Repeated unauthenticated or silent pre-auth disconnects trigger bounded progressive backoff (100 ms doubling up to 2,000 ms) with rate-limited warnings, and silent unauthenticated peers are disconnected within `CE_MCP_PRE_AUTH_KICK_MS` (default 2,500 ms, even if `CE_MCP_IDLE_KICK_MS = 0`). Use `CE_MCP_AUTH_TOKEN`, `--auth-token-file` (restricted to your account), or `--auth-token-stdin` with `check_pipe.py` to keep the secret out of process arguments.
- On shared hosts, also set a per-session randomized `CE_MCP_PIPE_NAME` alongside `CE_MCP_AUTH_TOKEN` (and pass the matching name via `CE_MCP_PIPE_NAME` or `--pipe`) as defense in depth against local pipe-squatting or unauthenticated connection holds.
- The Python clients open the pipe with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` to protect the client's Windows token. Before sending any request or secret, they verify that the pipe server runs under the same Windows account and matches `CE_MCP_EXPECTED_SERVER_PID` if configured. For an intentional cross-account setup, set both `CE_MCP_ALLOW_CROSS_USER_PIPE=1` and the expected Cheat Engine PID.
- **Pipe name validation**: Pipe names are strictly validated at the boundary (`[A-Za-z0-9._-]`, 1–247 chars, no `..`, slashes, or remote UNC hosts) on both Python and Lua sides.
- Set `CE_MCP_ALLOWED_FILE_ROOTS` to one or more local directories separated by `;` for `evaluate_lua_file` and `auto_assemble_file`. Both apply the directory policy to the Windows file handle before reading bytes. The policy rejects network locations, device paths, and alternate data streams. Choose directories controlled by the bridge operator.
- JSON nesting permits up to 64 levels and up to 80,000 decoded JSON nodes per request (`CE_MCP_MAX_JSON_NODES`), authenticated request frames default to 32 MB (`CE_MCP_MAX_REQUEST_BYTES`), pre-auth frames default to 64 KB (`CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES`), pointer chains and breakpoint stack capture permit up to 64 entries, and `write_string` permits up to 65,536 bytes. Breakpoint conditions and scan filter/extract lists permit up to 32 entries each. Breakpoint membership tests permit up to 256 values, and scan membership tests and vtable lists permit up to 4,096 values each.

---

## Available MCP Tools (52)

| Category | Tools |
|---|---|
| **Process & Symbols (6)** | `get_process_info`, `enum_modules`, `get_thread_list`, `get_symbol_address`, `get_address_info`, `get_rtti_classname` |
| **Memory Read (6)** | `read_memory`, `read_integer`, `read_string`, `read_pointer`, `read_pointer_chain`, `checksum_memory` |
| **Memory Write (3)** | `write_integer`, `write_memory`, `write_string` |
| **Scanning, Objects & Regions (12)** | `scan_objects`, `start_mem_scan`, `poll_mem_scan`, `cancel_mem_scan`, `scan_all`, `get_scan_results`, `next_scan`, `aob_scan`, `search_string`, `generate_signature`, `get_memory_regions`, `enum_memory_regions_full` |
| **Disassembly & Xrefs (7)** | `disassemble`, `get_instruction_info`, `find_function_boundaries`, `analyze_function`, `find_references`, `find_call_references`, `dissect_structure` |
| **Hardware Breakpoints (6)** | `set_breakpoint`, `set_data_breakpoint`, `remove_breakpoint`, `list_breakpoints`, `clear_all_breakpoints`, `get_breakpoint_hits` |
| **DBVM Hypervisor (4)** | `get_physical_address`, `start_dbvm_watch`, `poll_dbvm_watch`, `stop_dbvm_watch` |
| **Scripting & Files (4)** | `evaluate_lua`, `auto_assemble`, `evaluate_lua_file`, `auto_assemble_file` |
| **Bridge Control (4)** | `ping`, `status`, `cleanup`, `disconnect` |

See [AI_Context/MCP_Bridge_Command_Reference.md](AI_Context/MCP_Bridge_Command_Reference.md) for detailed parameter and response schemas.

---

## Operational Notes

### Multi-Million-Object & Full-Process Scanning (Anti-Freeze)
- **`start_mem_scan` / `poll_mem_scan` / `cancel_mem_scan`**: Runs Cheat Engine's native multi-threaded scanner across gigabytes of memory without blocking CE's GUI thread. If a scan matches more than `auto_init_limit` (default `500,000`) addresses, eager `FoundList.initialize()` is skipped automatically to prevent UI freezes—narrow with `next_scan` or pass `force_initialize=True`. Cancelling an in-flight scan retires the `MemScan` asynchronously on `OnScanDone` rather than blocking synchronously.
- **`scan_objects`**: High-throughput in-CE object scanner supporting 5 modes (`table`, `chunked_table` for Unreal `FUObjectArray`/`GObjects`, `foundlist` with `base_offset`, `memory` full-heap aligned scan, and `addresses`). Uses 128–256 KB bulk reads, cached `vtable -> RTTI` lookups, module-range vtable pre-filtering, throttled UI message pumping, and resumable `next_cursor` pagination under `time_budget_ms`.
- **`evaluate_lua` / `evaluate_lua_file` watchdog**: Defaults to `time_budget_ms=30000` inside an isolated Lua coroutine (`debug.sethook`), pumping CE messages every 50 ms and aborting runaway or infinite Lua loops cleanly without freezing Cheat Engine (pass `time_budget_ms=0` to disable). Blocking native CE calls (such as `sleep()`) cannot be interrupted mid-call by Lua hooks; overruns are detected and reported as `timed_out=true, native_call_overrun=true` once the native call returns.

### Multi-Window Scanning & Region Cache
- `aob_scan` (with optional `alignment=1|2|4|8|16`), `search_string`, `find_references`, and `find_call_references` scan 200,000-address windows and accept `max_windows` (up to `64`) bounded by `time_budget_ms`, returning `next_start_address` for seamless continuation (including exact resume cursors when hitting `limit`).
- `get_scan_results` supports `offset` pagination and `time_budget_ms` budgeting over large FoundLists.
- Low-entropy unbounded AOB patterns are refused unless `allow_unsafe_global=True` or bounded by `start_address` + `size`.
- Memory region enumeration is pre-split into readable/writable/executable lists and cached for 15 seconds to prevent multi-second stalls on large x64 processes. Pass `refresh=True` to `get_memory_regions`, `enum_memory_regions_full`, or `scan_objects(mode="memory")` after target allocations change.

### Safe Bounded Hardware Breakpoints
- Start the debugger directly in Cheat Engine first (e.g. `debugProcess()` in CE's Lua console) and confirm `status.debugger_started == true`. Breakpoint tools intentionally refuse installation when the debugger is not running to avoid freezing CE's main thread during native attach dialogs.
- `set_breakpoint` and `set_data_breakpoint` default to `one_shot=True` and `max_triggers=256`, and support ANDed `register` / `memory` conditions (`eq`, `ne`, `lt`, `le`, `gt`, `ge`, `in`, `mask_eq`) evaluated before register or stack capture. For repeated breakpoints, `max_hits=0` disables hit-based retirement and `max_triggers=0` disables trigger-based retirement. The buffered hit history remains capped.

```json
{
  "address": "module+0x1234",
  "id": "watch_once",
  "one_shot": true,
  "max_triggers": 256,
  "capture_stack": true,
  "conditions": [
    {"kind": "register", "register": "R8", "operator": "in", "values": [42, 123]},
    {"kind": "memory", "base_register": "RDX", "offset": 0, "size": 1, "operator": "eq", "value": 1}
  ]
}
```

### Local Script Execution
`evaluate_lua_file` and `auto_assemble_file` read local `.lua` / `.cea` files restricted to directories listed in `CE_MCP_ALLOWED_FILE_ROOTS`, with automatic encoding detection (UTF-8, UTF-16, GB18030/CP936), bounded streaming reads (`CE_MCP_MAX_LOCAL_FILE_BYTES`), and `source_file`, `source_encoding`, and `source_length` metadata.

### Cheat Engine Stability & DBVM Caution
> [!CAUTION]
> Disable **Cheat Engine → Settings → Extra → "Query memory region routines"** when working with protected processes or DBVM to avoid `CLOCK_WATCHDOG_TIMEOUT` BSODs.

Standard memory reads, scans, and hardware breakpoints do **not** require DBK or DBVM. Enable DBVM only when explicitly using `*_dbvm_watch` tools in a disposable test environment.

---

## Project Structure

```text
MCP_Server/
├── ce_mcp_bridge.lua           # Cheat Engine Lua bridge (worker thread + hot-reloadable dispatcher)
├── mcp_cheatengine.py          # FastMCP Python server (overlapped Win32 named-pipe client)
├── check_pipe.py               # Standalone pipe diagnostic CLI (pywin32 only)
├── requirements.txt            # Runtime Python dependencies
├── test_offline.py             # Offline Lua 5.3/5.4/5.5 regression suite (309 checks via lupa)
├── test_properties.py          # Deterministic property-based fuzz suite (45 properties, 5,500 cases)
├── test_server_threading.py    # Offline FastMCP threading, validation & pipe tests (38 tests)
├── test_check_pipe.py          # Offline check_pipe.py & isolated named-pipe tests (17 tests)
└── test_mcp.py                 # Live integration suite (requires CE + attached process)

AI_Context/
├── MCP_Bridge_Command_Reference.md        # Bridge command reference
├── Invariants_and_Proofs.md               # Formal invariant catalog, proofs & counterexample log
├── AI_Guide_MCP_Server_Implementation.md  # Implementation & architecture notes
└── CE_LUA_Documentation.md                # Links to official Cheat Engine Lua docs
```

---

## Testing

### Offline Suites (No Cheat Engine Required)

**Python server & `check_pipe.py` tests** (built-in `unittest`, no extra packages required):

```bash
python -m unittest discover -s MCP_Server -p "test_server_threading.py" -v
python -m unittest discover -s MCP_Server -p "test_check_pipe.py" -v
```

Or with `pytest` (`pip install pytest`):

```bash
python -m pytest MCP_Server/test_server_threading.py MCP_Server/test_check_pipe.py MCP_Server/test_properties.py -v
```

**Lua bridge offline regression suite** (embeds Lua 5.3/5.4/5.5 with stubbed CE APIs):

```bash
pip install lupa
python MCP_Server/test_offline.py
```

### Live Integration Suite (Requires Cheat Engine + Attached Process)

```bash
python MCP_Server/test_mcp.py
```

---

## License & Attribution

- Licensed under the [MIT License](LICENSE).
- Original project: [miscusi-peek/cheatengine-mcp-bridge](https://github.com/miscusi-peek/cheatengine-mcp-bridge) (`Copyright (c) 2025 miscusi-peek`).

## Disclaimer

This software is intended strictly for authorized debugging, reverse engineering, security research, and educational software analysis. Do not use it to violate Terms of Service, bypass DRM unlawfully, or cheat in online multiplayer games.
