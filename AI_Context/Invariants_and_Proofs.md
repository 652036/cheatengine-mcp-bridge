# Cheat Engine MCP Bridge — Implicit Invariants, Formal Proofs & Counterexample Log

This document enumerates and formally proves the implicit safety, correctness, liveness, and compatibility invariants across the final slimmed and optimized codebase:

- `MCP_Server/ce_mcp_bridge.lua` (**3,874 lines**, down from 8,136; **85 / 200** Lua 5.3 top-level locals)
- `MCP_Server/mcp_cheatengine.py` (**661 lines**, down from 1,647)
- `MCP_Server/check_pipe.py` (**413 lines**, down from 522; zero `mcp` import)

Every invariant includes preconditions, an inductive or case-based proof with exact line citations to the final codebase, and a record of every concrete executable counterexample discovered during the baseline, post-refactor, Round-2, Round-3, and Round-4 audits (all 30 counterexamples—L1–L10, P1–P4, N6, N7, N7b, R2-1–R2-5, R3-1–R3-2, R4-1–R4-3—have been fixed and mechanically re-verified across Lua 5.3, Lua 5.4, Lua 5.5, and Python).

---

## Summary Matrix

| Domain | Invariants | Counterexamples Found & Resolved | Final Status |
|---|---|---|---|
| 1. Wire Protocol & JSON-RPC Framing | INV-1.1 – INV-1.6 | L1, L6, P2, R2-1, R2-4, R3-1 | **All Proved** |
| 2. Scan Cursor, Pagination & Page-Boundary Safety | INV-2.1 – INV-2.6 | L3a/b/c, L4, L5, L7, N6, N7, N7b, R2-2, R2-3, R3-2 | **All Proved** |
| 3. Native Async `MemScan` & `SaveFirstScanThread` | INV-3.1 – INV-3.5 | L2a/b, L8 (`scan_all`), L9, R4-1, R4-2 | **All Proved** |
| 4. `evaluate_lua` Coroutine Watchdog & Hook Isolation | INV-4.1 – INV-4.4 | — | **All Proved** |
| 5. Hardware Breakpoints & DBVM Safety | INV-5.1 – INV-5.5 | L8 (DBVM), L10 | **All Proved** |
| 6. Win32 Overlapped Pipe Concurrency & Resource Safety | INV-6.1 – INV-6.6 | P1, P3, P4, R2-5, R4-3 | **All Proved** |
| 7. Lua 5.3 / 5.4 / 5.5 Compiler & Worker Lifecycle | INV-7.1 – INV-7.6 | L8 (`write_memory`, `findFunctionStart`) | **All Proved** |

---

## 1. Wire Protocol & JSON-RPC Framing

### INV-1.1 — 4-Byte Little-Endian Length-Prefixed Frame Bounds
**Statement.** Every request frame has a 4-byte unsigned little-endian length prefix $L$ satisfying $1 \le L < 100\,\text{MiB}$ (`104,857,600`), and every response frame has a 4-byte unsigned little-endian length prefix $R$ satisfying $1 \le R \le \text{MAX\_RESPONSE\_BYTES}$ (default $64\,\text{MiB}$, floor $1\,\text{MiB}$). Zero-length and oversized frames are rejected before body allocation.

**Proof.**
- **Client request cap (`MCP_Server/check_pipe.py:19,22-24,282-291`, `MCP_Server/mcp_cheatengine.py:147,344`)**: `PipeClient._encode_frame` encodes the request object to UTF-8, checks `len(req_json) >= max_req` (`MAX_REQUEST_BYTES = 100 * 1024 * 1024`), and prepends `_PACK_U32(len(req_json))` (`struct.Struct("<I")`). Because a serialized JSON-RPC object is at least 2 bytes (`{}`), $1 \le L < 2^{27} < 2^{32}$.
- **Server request decode & cap (`MCP_Server/ce_mcp_bridge.lua:3745-3750`)**: `PipeWorker` reads 4 bytes and computes $L = b_1 + 256 b_2 + 65536 b_3 + 16777216 b_4$ (bijective onto $[0, 2^{32}-1]$ for $b_i \in [0, 255]$). It enforces `len > 0 and len < 100 * 1024 * 1024` (identical boundary to Python) and verifies `#payload == len` before dispatching.
- **Server response encode (`MCP_Server/ce_mcp_bridge.lua:3759-3770`)**: `PipeWorker` packs `rLen = #response` via exact integer bitshifts `{ rLen & 0xFF, (rLen >> 8) & 0xFF, (rLen >> 16) & 0xFF, (rLen >> 24) & 0xFF }` and checks both `pipe.writeBytes` (`hdrWritten >= 4`) and `pipe.writeString` (`bodyWritten >= rLen`) plus `pipe.Connected`.
- **Client response cap (`MCP_Server/check_pipe.py:40,293-301`, `MCP_Server/mcp_cheatengine.py:148,348`)**: `_exchange_frame` unpacks `resp_len = _UNPACK_U32(self._read(4, deadline=deadline))[0]`, rejects `resp_len == 0` and `resp_len > max_resp`, and raises `ConnectionError` *before* allocating or calling `_read(resp_len)`. $\blacksquare$

---

### INV-1.2 — Total Response Guarantee (No Hanging Requests)
**Statement.** Every request reaching `PipeWorker` / `executeCommand` yields a syntactically valid JSON-RPC 2.0 response string; no handler exception or unserializable Lua return value (e.g. circular table from `evaluate_lua`) can leave the client waiting until timeout.

**Proof.**
1. `PipeWorker` (`MCP_Server/ce_mcp_bridge.lua:3752-3758`) executes `_G.__CE_MCP_BRIDGE_DISPATCHER` inside `pcall`, unconditionally resets `serverState.dispatchInProgress = false`, and routes errors through `encodeResponse`.
2. `dispatchRequest` (`L3708-3719`) wraps both `json.decode` (`L3709`) and `handler(params)` (`L3716`) in `pcall` and returns via `encodeResponse` on every branch.
3. `encodeResponse` (`L3702-3706`) wraps `json.encode(payload)` in `pcall`; if that throws, it wraps `json.encode(fallback)` in a second `pcall`; if that also throws, it returns the hardcoded literal `'{"jsonrpc":"2.0","error":{"code":-32603,"message":"Response serialization failed"},"id":null}'`.
By exhaustion of return paths, a valid JSON-RPC string is always produced. $\blacksquare$

---

### INV-1.3 — Strict JSON-RPC `id` Matching & Non-Null Error Detection
**Statement.** A response envelope is accepted iff: (a) it decodes to a JSON object (`dict`), (b) `has_error` is `response.get("error") is not None` (so empty error objects `{}` or `""` are still errors), and (c) either `type(resp_id) is int and resp_id == expected_id` (rejecting `bool`, `float`, `str`), or `has_error and resp_id is None`.

**Proof (`MCP_Server/check_pipe.py:306-312`, `MCP_Server/mcp_cheatengine.py:341-354`).**
- Each send attempt increments `self._next_request_id` (`check_pipe.py:316`, `mcp_cheatengine.py:341`), so retries never share an `expected_id` with an earlier attempt.
- `_exchange_frame` (`check_pipe.py:306-312`) checks `isinstance(response, dict)`, computes `has_error = response.get("error") is not None`, and enforces:
  ```python
  if not ((type(resp_id) is int and resp_id == expected_id) or (has_error and resp_id is None)):
      raise ConnectionError(...)
  ```
  Because `type(True) is bool` (not `int`), `True` is rejected even when `expected_id == 1`. Because `has_error` tests `is not None`, falsy error values (`{}`, `""`, `0`) are properly classified as errors. *(Resolves baseline counterexample **P2**.)* $\blacksquare$

---

### INV-1.4 — `scan_objects` Response Size Cap (Including Match #1)
**Statement.** For every `scan_objects` call across all 5 modes with budget $B = \text{getMaxScanResponseBytes}(\text{params}) \in [1024, 16\,\text{MiB}]$, the serialized JSON-RPC response never exceeds $B$ bytes. If match #1 alone exceeds $B - 512$, the bridge returns a bounded error (`success=false, response_size_exceeded=true`) rather than overflowing `MAX_RESPONSE_BYTES` or livelocking with `matches=[], next_cursor=cursor`.

**Proof (`MCP_Server/ce_mcp_bridge.lua:2677-2697,2824-2832`, `MCP_Server/mcp_cheatengine.py:567`).**
- `getMaxScanResponseBytes` (`L2619-2624`) clamps $B$ to $[1024, 16\,\text{MiB}]$. Python (`mcp_cheatengine.py:567`) sets `max_response_bytes = max(4096, min(MAX_RESPONSE_BYTES - 65536, 16 * 1024 * 1024))`, leaving $\ge 64\,\text{KiB}$ headroom below `MAX_RESPONSE_BYTES` (since `MAX_RESPONSE_BYTES >= 1 MiB`).
- All 5 modes share `acceptScanMatch` (`L2824-2832`) with `ms.approxBytes` initialized to `512` (strictly exceeding the empty-matches JSON-RPC envelope size of $\approx 370$ bytes).
- Before appending match $m_k$, `estimateMatchBytes(m_k)` (`L2684-2687`) measures `#json.encode(m_k) + 2` (exact JSON bytes plus `2` bytes $> 1$-byte comma separator).
- **Inductive invariant** on accepted matches $m_1, \dots, m_k$:
  $$|\text{json.encode}(\text{envelope}(m_1, \dots, m_k))| < 512 + \sum_{j=1}^k (|\text{json.encode}(m_j)| + 2) = \text{ms.approxBytes} \le B.$$
- When `ms.approxBytes + mBytes > B`:
  - **$k = 0$ (Match #1 oversized)**: returns `"oversized"` with `buildOversizedMatchError` (`L2689-2696`), whose JSON size is $< 450\,\text{bytes} < 1024 \le B$, setting `response_size_exceeded = true` and `next_cursor = curCursor`.
  - **$k \ge 1$**: returns `"capped"` without appending $m_{k+1}$ and without advancing the cursor past $m_{k+1}$, setting `truncated = true, response_size_capped = true`. Since $k \ge 1$, the cursor strictly advanced past $m_1, \dots, m_k$, guaranteeing forward progress. $\blacksquare$

---

### INV-1.5 — 64-Bit Integer & IEEE 754 Round-Trip Exactness (`json` & `toHex`)
**Statement.**
1. Every Lua 5.3+ signed 64-bit integer $n \in [-2^{63}, 2^{63}-1]$ round-trips identically through `json.encode` $\leftrightarrow$ `json.decode` (and Python `json.loads`/`dumps`).
2. Every finite IEEE 754 double round-trips without precision loss through `json.encode`; `NaN` and $\pm\infty$ encode to `"null"`.
3. `toHex(num)` formats all 64-bit integers accurately without float-division rounding, never crashes on non-integer floats/`NaN`/`±Inf`, and `read_integer` handles `float`/`double` safely.

**Proof (`MCP_Server/ce_mcp_bridge.lua:87-95,560-566,613,658,681,825-830,917-929`).**
- **JSON numbers**:
  - Integer values (`math.type(v) == "integer"`): formatted via `SMALL_INT[v]` (for $0 \le v \le 255$) or `tostring(v)` (`L613,627,658,681`), emitting exact decimal digits across $[-2^{63}, 2^{63}-1]$.
  - Float values (`encode_float`, `L560-566`): `NaN`/`±Inf` map to `"null"`; integral floats with $|v| < 2^{63}$ (max IEEE 754 double strictly below $2^{63}$ is $2^{63} - 1024$) emit exact digits via `"%.0f"`; remaining finite floats try `"%.14g"` with exact round-trip guard `tonumber(short) == val`, falling back to `"%.17g"` (17 significant decimal digits uniquely distinguish every IEEE 754 binary64 value).
  - `decode_value` (`L825-830`): passes the matched numeric lexeme to Lua `tonumber`, yielding exact 64-bit integer subtype for integer literals in $[-2^{63}, 2^{63}-1]$.
- **`toHex(num)` (`L87-95`) & `read_integer` (`L928`)**:
  - Non-numbers return `"nil"`. Non-integer floats (`math.type(num) ~= "integer"`) are rejected (`return nil`) if `NaN`, `±Inf`, fractional (`num % 1 ~= 0`), or outside $[-2^{63}, 2^{63})$; valid integral floats are converted to integer via `mfloor(num)`.
  - For integers: negative `num < -0xFFFFFFFF` (64-bit high-bit kernel addresses) formats via native integer `sformat("0x%016X", num)`; negative `num >= -0xFFFFFFFF` formats as `"-0x%X"`; positive `num > 0xFFFFFFFF` formats via native integer `sformat("0x%X", num)` (zero float division, exact for `0x00200000FFFFFFFF` and `0x7FFFFFFFFFFFFFFF`!); positive `<= 0xFFFFFFFF` formats as `"0x%08X"`.
  - `commandHandlers.read_integer` (`L928`) omits `hex` (`nil`) for `float`/`double`. *(Resolves baseline counterexample **L1**.)* $\blacksquare$

---

### INV-1.6 — UTF-8 Sanitization, `%q` Fast-Path Soundness, Re-Entrant / Metatable-Safe Encoding, Surrogate Rejection & Sparse-Table Preservation
**Statement.**
1. `sanitizeForJson(str)` accepts all and only valid RFC 3629 UTF-8 sequences and escapes control bytes (`< 0x20` except `\t/\n/\r`, `0x7F`) and invalid UTF-8 bytes as `\xNN`.
2. `encode_str(s)` emits RFC 8259–valid JSON strings for all inputs, including via its `string.format("%q", s)` fast path.
3. `json.encode(val)` is fully re-entrant and exception-safe (zero shared mutable encoding buffer or cycle-stack state across nested or throwing metamethods), encodes empty tables and dense `1..n` integer-keyed arrays as JSON arrays, safely handles any metatable (protected `__metatable = true`, custom `__pairs`, custom `__len`), encodes 0-indexed/sparse/mixed tables as JSON objects without dropping keys, and detects reference cycles.
4. `json.decode` rejects trailing garbage, trailing `\`, invalid `\u` escapes, and unpaired UTF-16 surrogates, while preserving `null`-bearing array lengths via `__json_array_len`.

**Proof (`MCP_Server/ce_mcp_bridge.lua:143-185,568-686,688-847`).**
- **`sanitizeForJson` (`L143-185`)**: Fast-returns `(str, false)` when `sfind(str, "[^\32-\126]") == nil`. Otherwise jumps directly between non-printable/non-ASCII bytes via `sfind(..., "[^\32-\126]", i)` (`L178`), validating lead/continuation bytes identically to RFC 3629 §4 Table 3-7 (`C2..DF`, `E0 A0..BF`, `ED 80..9F`, `F0 90..BF`, `F4 80..8F`, continuations `80..BF`).
- **`encode_str` `%q` fast path (`L568-572`)**:
  ```lua
  local q = lsformat("%q", s)
  if #q == #s + 2 then return q end
  return '"' .. lsgsub(s, '[%z\1-\31\\"]', ENC_ESC) .. '"'
  ```
  In Lua 5.3/5.4/5.5 (`lstrlib.c:addquoted`), `%q` wraps `s` in `"..."` (+2 bytes) and strictly expands every `"`, `\`, `\n`, and every byte satisfying `iscntrl(c)` (which includes all `0x00..0x1F` and `0x7F` in POSIX/C locales) by at least +1 byte. Therefore `#q == #s + 2` implies `s` contains *no* byte in `0x00..0x1F`, `"`, `\`, or `0x7F`, so `q == '"' .. s .. '"'` is an exact RFC 8259 JSON string. Whenever any byte expands (`#q > #s + 2`), the fallback `gsub` escapes all `[%z\1-\31\\"]` using `ENC_ESC` (`L553`). Mechanically verified across all 256 single-byte values on Lua 5.3, 5.4, and 5.5 (`0` mismatches).
- **`encode` & `encode_table` (`L574-686`)**:
  - **Re-entrancy & exception safety (`L674-679`)**: `encode(val)` allocates fresh per-call local `buf = {}` and `stack = {}` (`L677-678`) and threads them through `encode_table(val, buf, bn, stack)`. Therefore, if a table's `__pairs` metamethod re-entrantly invokes `json.encode(...)`, the inner call writes exclusively to its own `buf`/`stack` without corrupting the outer call's buffer; if any metamethod or type check throws, the abandoned `stack` becomes unreachable garbage, making false circular-reference errors on subsequent calls impossible. *(Resolves Round-2 counterexample **R2-1**.)*
  - **Metatable-safe classification & private sentinel fast paths (`L576-611`)**: Reads `local mt = lgetmetatable(val)` once (`L576`) without ever indexing the metatable return value (safe even when `__metatable = true` returns a boolean).
    - **Private `ARRAY_MT` & `RAW_MT` sentinels**: Inside the `json` closure, `ARRAY_MT = {}` and `RAW_MT = {}` are local upvalues that untrusted tables cannot forge. Internal bridge handlers tag known dense `1..n` arrays via `json.array(t)` (`ARRAY_MT`) so `encode_table` skips the redundant `lpairs(val)` pass (emitting `"[]"` when `#val == 0` and serializing `1..#val` directly otherwise, while still running the `stack[val]` cycle check first and encoding any unexpected `nil` slot as `"null"`). Pre-encoded `scan_objects` matches are tagged via `json.raw(t, encoded)` (`RAW_MT` backed by weak-keyed `RAW_JSON`) so `encode_table` emits the already-measured JSON string directly without a second serialization pass.
    - When `mt == nil`: fast-paths truly empty tables (`lnext(val) == nil` $\to$ `"[]"`) and checks `val[1] ~= nil`, `n = #val`, then iterates every key via `lpairs(val)` verifying `math.type(k) == "integer" and 1 <= k <= n` and `count == n`. By the Pigeonhole Principle (distinct integer keys in $\{1, \dots, n\}$ of cardinality $n$), `isArr == true` iff the key set is *identically* $\{1, 2, \dots, n\}$.
    - When `mt ~= nil` (any non-sentinel metatable): bypasses `lnext` and `#val` completely (so custom `__len` and custom `__pairs` proxy tables are never misclassified) and classifies solely via `lpairs(val)`, emitting `"[]"` when `count == 0`, dense array when all keys are positive integers with `maxIdx == count`, and a JSON object preserving all keys otherwise. *(Resolves **R2-4** & Round-3 counterexample **R3-1**.)*
  - Key cache (`KEY_CACHE` / `KEY_CACHE_C`, `L642-651`) is bounded to `<= 512` entries (`#ks <= 48`), preventing unbounded memory growth.
- **`unescapeJsonString` & `decode` (`L695-847`)**: Single-pass scanner prevents double-unescaping (`\\u0041`), rejects `nextEsc == len` and non-4-hex `\u`, pairs `0xD800..0xDBFF` strictly with a following `\uDC00..\uDFFF` (rejecting lone high surrogates `L709,713` and lone low surrogates `L717`), encodes valid codepoints to RFC 3629 UTF-8 via `codepointToUtf8` (`L688-693`), tracks `null`-containing array length via `__json_array_len` (`L770`), and rejects trailing non-whitespace tokens at top level (`L843`). *(Resolves baseline counterexample **L6**.)* $\blacksquare$

---

## 2. Scan Cursor, Pagination & Page-Boundary Safety

### INV-2.1 — `scan_objects` Modes `table` & `chunked_table`: Completeness, Non-Duplication, Page-Boundary Safety & Fast-Path Equivalence
**Statement.** Under strict all-or-nothing Windows `ReadProcessMemory` semantics, paginating `scanObjectsTableEngine` (`table` or `chunked_table` mode) with `cursor = next_cursor` until `done == true`:
1. Visits every index $i \in [0, \text{total\_entries})$ at most once (zero duplicates) and never skips any readable entry (including page-straddling entries).
2. Produces identical matches in its 4,096-entry blocked fast paths (64-bit single-branch NULL reject and 1-byte inline-struct pre-filter) as the slow path.
3. Always terminates without livelock.

**Proof (`MCP_Server/ce_mcp_bridge.lua:2834-3020`).**
- **Termination (lexicographic variant)**: $V = (\text{endIdx} - \text{idx},\; \mathbb{I}[\neg\text{usePageFallback}]) \in \mathbb{N} \times \{0, 1\}$. Every outer `while` iteration (`L2882-3011`) either exits (time budget, `limit`, `capped`, `oversized`, `pidChanged`), skips an invalid chunk (`idx += maxBatch >= 1`, `L2893`), processes `readableItems >= 1` entries (`idx` increases by `>= 1`), flips `usePageFallback: false -> true` (`L2991-2992`), or runs `else` (`L2993-3007`) advancing `idx` by `1` (probed) or `skipItems >= 1`. All three inner evaluation paths additionally check `timeBudgetMs` and `pumpUiNow(pid)` every 64 candidate evaluations (`L2926-2930,2950-2954,2971-2975`), keeping UI responsive even on native-heavy predicates (`readString`/`getRTTIClassName`) and cleanly updating `ms.scannedEntries`, `ms.validPointers`, and `idx` on mid-block breaks. Thus $V$ strictly decreases every iteration. Across pagination calls, `capped` only triggers when `#ms.matches >= 1` (`L2826-2827`), so `next_cursor = itemIdx > cursor`.
- **Strict 4 KB page-boundary completeness**: Entering `else` (`L2993`) implies `batchCount <= pageBoundedItems = max(1, floor(bytesToPageEnd / stride))`.
  - If `bytesToPageEnd >= stride`: all `batchCount` entries lie completely inside one 4 KB page `[pageBase, pageEnd)`. A failed `readBytes` proves that entire page is unreadable, and `skipItems <= batchCount <= floor(bytesToPageEnd / stride)` skips *only* entries wholly inside that page; any straddling entry becomes the next `sliceStartIdx`.
  - If `bytesToPageEnd < stride` (straddling entry): `batchCount = 1, skipItems = 1`, and `probeStraddlingTableEntry` (`L2834-2847`) directly probes `[sliceBase + ptrOffset, sliceBase + ptrOffset + ptrSize)` (`deref=true`) or `[sliceBase, sliceBase + min(bytesToPageEnd, stride))` (`deref=false`) before skipping.
  - In `chunked_table` mode, `maxBatch = min(chunkElements - elemInChunk, endIdx - sliceStartIdx)` (`L2892`) prevents cross-chunk reads and resets `usePageFallback = false` on chunk changes (`L2888`).
- **64-bit `deref` fast-path exact equivalence (`L2915-2941`)**: Let $\text{ptr} = \sum_{k=0}^7 b_k 2^{8k}$ with $b_k \in [0, 255]$. Then:
  $$0x10000 \le \text{ptr} \le 0x7\text{FFFFFFFFFFF} \iff (b_2 \mid b_3 \mid b_4 \mid b_5) \ne 0 \;\land\; b_6 = 0 \;\land\; b_7 = 0 \;\land\; b_5 \le 0x7\text{F}.$$
  This matches `isPlausibleUserPointer(ptr, true)` (`L2480-2482`) **identically**, and `objAddr` reconstructs all 6 nonzero bytes exactly.
- **Inline-struct 1-byte pre-filter soundness (`L2942-2963`, `L2638-2661`)**: Only active when `(blockEnd - 1) * stride + fastEndNeed <= bufLen` and `fastKind in {1, 2, 4}` (single vtable byte, multi-vtable byte bitmap, or first `eq` integer filter byte). Every byte test is a *necessary* condition for equality (for `fastKind == 4`, two's-complement bit shifts `(iv >> (k * 8)) & 0xFF` match little-endian memory bytes for both signed and unsigned integer filters), and every passing candidate undergoes full `evaluateObjectCandidate`. Hence zero false negatives and zero false positives. $\blacksquare$

---

### INV-2.2 — `scan_objects` Modes `foundlist` & `addresses`: Pagination Completeness & Monotonicity
**Statement.** `scanObjectsList` (`MCP_Server/ce_mcp_bridge.lua:3023-3078`) visits every index $i \in [0, \text{total\_entries})$ exactly once across `cursor = next_cursor` pagination with zero duplicates, zero skips, and immediate abort on PID switch.

**Proof.**
Iterates `idx` by `+1` from `cursor` to `endIdx - 1`. Time-budget break (`L3046`) and `capped` break (`L3063`) leave `idx` unincremented so `next_cursor = idx` resumes at the exact un-emitted item (`idx > cursor` when `capped`, since `#ms.matches >= 1`); `limit` increments `idx = idx + 1` after appending (`L3065`); `oversized` returns `ms.oversizedErr` (`L3063`); `pidChanged` cleans up FoundList (when `isFoundlist`) and aborts (`L3048`). Thus `[cursor_k, next_cursor_k)` partitions `[0, total_entries)` contiguously and disjointly. $\blacksquare$

---

### INV-2.3 — `scan_objects` Mode `memory`: Bounded Containment, Page-Hole Theorem, Fast-Path Equivalence & Termination
**Statement.** In `scanObjectsMemory` (`MCP_Server/ce_mcp_bridge.lua:3081-3334`):
1. Every matched address $a$ in bounded mode satisfies $\text{start\_address} \le a < \text{start\_address} + \lfloor\text{size}\rfloor$ and $a \equiv 0 \pmod{\text{alignment}}$.
2. `filterBulkSpan <= 4096` never causes false negatives across unreadable 4 KB page holes.
3. All four inner-loop fast paths (`fastKind = 1, 2, 3, 4`) and the slow path are semantically equivalent to `evaluateObjectCandidate` (including optional `include_rtti=true`, explicit `protection=""`, and negative `vtable_offset`).
4. Pagination terminates without livelock even when direct Lua calls pass `size > 16 MiB` or `cursor < start_address`, under arbitrarily slow `getMemoryProtection` live probes, or under slow `enumMemoryRegions` on unbounded scans or bounded `refresh=true` scans.

**Proof.**
- **Containment & alignment (`L3095,3178-3267`)**: `totalEnd = explicitStart + floor(explicitSize)`, `scanFrom = max(explicitStart, explicitCursor)` (when cursor given), `nextAddr = scanFrom` (`L3180`), and `boundEnd = min(totalEnd, scanFrom + 16777216)` (`L3184`). Every candidate lies in `[scanFrom, boundEnd)` and satisfies `candAddr % alignment == 0` because `alignment in {1, 2, 4, 8, 16}` divides $2^{64}$ (exact under Lua floored `%` even for signed negative 64-bit addresses). Explicit `protection=""` is preserved (`L3035`, `mcp_cheatengine.py:575`).
- **4 KB Page-Hole Theorem (`L2669,2735-2744`)**: `filterBulkSpan = filterMaxEnd - filterMinOff <= 4096`. If an unreadable 4 KB page $[P, P+4096)$ lay strictly between readable endpoints `needStart` and `needEnd`, then $\text{needStart} \le P - 1$ and $\text{needEnd} \ge P + 4097$, forcing $\text{filterBulkSpan} \ge 4098 > 4096$, contradiction. Thus `[needStart, needEnd)` touches at most two adjacent 4 KB pages, both containing required filter fields; bulk read failure implies a required field is genuinely unreadable.
- **4 KB page fallback & native-heavy responsiveness (`L3115-3128,3146-3150,3224-3230`)**: Bulk read failure with `readLen > bytesToPageEnd` sets `usePageChunk = true` without advancing `off`, retrying strictly within `[chunkAddr, pageEnd)`. `checkCand` checks `timeBudgetMs` and `pumpUiNow(pid)` every 64 evaluations (`L3117-3128`), returning exact `resume = candAddr` on timeout or aborting on PID change.
- **Fast-path equivalence (`L3165-3216`)**:
  - `fastKind == 1` (`L3165-3176`): matches exact 8 bytes of `singleVtBytes` when `vtableOffset >= 0` and `blockEnd <= bufLen - fastEndNeed`.
  - `fastKind == 3` (`L3177-3192`): active only when `needsRttiPredicate` (`rtti_contains`/`rtti_exact`) and `modCanB6` (`#list > 0` and $0 \le \text{minBase} < \text{maxEnd} \le 0x7\text{FFFFFFFFFFF}$, `L2464-2465`). Every valid module address has `b7 == 0`, `b6 == 0`, and `b5 in [minBase >> 40, (maxEnd - 1) >> 40]` by monotonicity of `>> 40`, matching `lookupRttiCached`'s module-range requirement (`L2715`).
  - `fastKind in {1, 2, 4}` (`L3193-3202`): checks the necessary rare byte (`fastByte` / `fastByteMap`), and checks `spec.vtableSet[...]` in-buffer *only* when `spec.vtableSet ~= nil and spec.vtableOffset >= 0` (`L3197`), deferring negative `vtable_offset` to `evaluateObjectCandidate`! *(Resolves post-refactor counterexample **N6**.)*
  - Slow path (`L3203-3216`): gates inline vtable rejection strictly on `(spec.vtableSet or spec.needsRttiPredicate)` (`L3206`), never dropping objects when `include_rtti=true` is optional! *(Resolves baseline counterexample **L4**.)*
- **Non-livelock across all 4 walker modes (`L3143-3144,3236-3325`)**:
  - **`size > 16 MiB` bounded pagination (`L3236-3242,3324`)**: Each bounded call scans up to `[scanFrom, min(totalEnd, scanFrom + 16 MiB))`; when `boundEnd < totalEnd`, returns `next_cursor = boundEnd`, `done = false, truncated = true`, advancing cleanly until `scanFrom >= totalEnd` (`done = true`). *(Resolves baseline counterexample **L5**.)*
  - **Slow `getMemoryProtection` live-probe (`L3249-3273,3312-3313,3143-3144`)**: Checks budget every 16 pages (`pageChecks > 0 and (pageChecks & 15) == 0`, `L3255`). If `sStart == nil`, sets `budgetHitInProbe = probeAddr` after $\ge 16$ probed pages, so `nextAddr = budgetHitInProbe > scanFrom` (`L3308`). If `sStart ~= nil`, `break`s (`L3257`) to return `[sStart, sEnd)`; both `L3312` (`not (usedLiveProbe and windowsScanned == 0)`) and `scanMemorySpan` `L3144` (`not (usedLiveProbe and off == 0 and windowsScanned == 0)`) suppress timeout abort until chunk #0 makes progress—even surviving a bulk-read failure flipping `usePageChunk = true` at `off == 0` (`L3225`) before scanning/skipping page #0 (`evals` runs $\ge 63$ candidates before `L3119`, and `capped` requires $\ge 1$ accepted match). Hence every non-error call strictly advances `next_cursor > scanFrom`. *(Resolves Round-2 counterexample **R2-2**.)*
  - **Slow `enumMemoryRegions` (`L3276-3283,3332`)**: Unbounded scans (`L3282`) and bounded `refresh == true` scans (`L3278`) reset `started = getTickCount(); lastYield = started` immediately after region enumeration so slow enumeration never starves scan window #1, while `elapsed_ms` (`L3332`) still reports true total wall-clock latency `tickDiffMs(getTickCount(), ctx.started)`. Bounded `refresh ~= true` scans populate `boundedRegionCache` (`L1074-1090`) on the first call so the resumed call (`explicitCursor ~= nil`) hits cache in $O(1)$. *(Resolves **L5** unbounded & Round-2 counterexample **R2-3**.)* $\blacksquare$

---

### INV-2.4 — `scanPagedRange` & `walkScanWindows` (`aob_scan`, `search_string`, `find_references`, `find_call_references`): Window-Boundary, Page-Seam, Short-Read & UTF-16LE Completeness
**Statement.** Across `aob_scan`, `search_string`, `find_references`, and `find_call_references`:
1. Patterns/strings/5-byte `E8` calls straddling a 200,000-byte (`MAX_SCAN_BUDGET`) window boundary within a contiguous region are found exactly once.
2. Under strict all-or-nothing RPM or short reads, readable 4 KB pages and readable page-to-page seams (even when `maxReadEnd - pageEnd < overlap`) are never skipped.
3. Unbounded multi-region scans never report `truncated = false` when `limit` is hit while matching regions follow.
4. `search_string(..., wide=true)` encodes every valid UTF-8 codepoint (BMP and supplementary) to exact UTF-16LE.

**Proof (`MCP_Server/ce_mcp_bridge.lua:1244-1564`).**
- **Cross-window lookahead (`L1298,1392,1545`)**: `chooseWindow` records `region_end = base + rSize` (`L1146`). Both `scanAobRange` (`L1298`) and `find_call_references` (`L1545`) set `maxReadEnd = min(region_end, winEnd + overlap)` when `region_end > winEnd`, while `ownedLen` covers strictly `[winStart, winEnd)` and `next_start = winEnd`. Every straddling match starting at $a \in [\text{winEnd} - \text{overlap}, \text{winEnd})$ is checked in Window $k$ (using lookahead bytes from Window $k+1$ within the same readable region) and never re-checked in Window $k+1$ (which starts at `winEnd`). *(Resolves **L3a**.)*
- **4 KB page fallback, clamped page-seam overlap & short-read safety (`scanPagedRange`, `L1244-1292`)**:
  - When a bulk read fails and `readSize > bytesToPageEnd`, `usePageFallback` flips `false -> true` without advancing `scanned` (`L1283-1284`), retrying strictly within `[chunkAddr, pageEnd)` (`L1255-1256`). *(Resolves **L3b**.)*
  - On any successful read returning `nBytes = #bytes > 0`, `readableOwned = min(ownedLen, nBytes)` (`L1260`) and `maxIdx = min(readableOwned, nBytes - patLen + 1)` (`L1261`).
  - Whenever `overlap > 0 and maxIdx < readableOwned and (usePageFallback or nBytes < readSize)` (`L1266`), the seam starting at `seamStart = chunkAddr + max(maxIdx, 0)` with `seamStarts = (chunkAddr + readableOwned) - seamStart` reads `seamNeed = min(seamStarts + overlap, maxReadEnd - seamStart)` bytes whenever `seamNeed >= patLen` (`L1269-1280`), checking `sMax = min(seamStarts, #sBytes - patLen + 1)` valid starts without crossing `maxReadEnd`! *(Resolves post-refactor **N7**.)*
  - `scanned` advances by `readableOwned` (`L1281`, never `ownedLen`), and `usePageFallback = (nBytes < readSize)` (`L1282`), preventing short-read skips! *(Resolves post-refactor **N7b**.)*
- **C-speed `string.find` AOB slice bounds, unpack cap, selectivity & in-loop deadline (`L1215-1240,1322-1351`)**: `compilePatternMatcher` constructs `runStr` *only* when `1 <= bestRunLen <= 64` AND (`runHasSelective` or `COMMON_ANCHOR_BYTES[anchorVal]`), guaranteeing: (a) `tunpack(bytes, winStart, winLast + runLen - 1)` (`L1330`) unpacks at most $2048 + 64 - 1 = 2{,}111$ bytes (well below Lua's stack/unpack limit), and (b) patterns with a common literal run plus a selective wildcarded anchor (e.g. `00 00 ... ?? DE`) leave `runStr = nil` and use the selective-anchor byte loop (`L1361-1371`). When `runStr ~= nil`, `maxIndex <= nBytes - patLen + 1` and `runOff + runLen <= patLen` ensure `winLast + runLen - 1 <= nBytes` and every remaining fixed byte offset `off in [0, patLen-1]` satisfies `1 <= r + (off - runOff) <= nBytes`. Slice-boundary (`L1326-1328`, guarded by `winStart > 1 + runOff`) and every-256-hit (`L1336-1338`, after $\ge 255$ distinct hits) `timeBudgetMs` checks stop cleanly with exact resume address `chunkAddr + (r - runOff) - 1 > chunkAddr` (zero duplicates, zero skips). *(Resolves Round-3 counterexample **R3-2**.)*
- **Region-end `limit` truncation (`walkScanWindows`, `L1403-1407`)**: When `#results >= limit` on an unbounded scan and `not truncated`, explicitly probes `regUtil.chooseWindow(nextCursor) ~= nil` and sets `truncated = true` if another matching region exists. *(Resolves **L3c**.)*
- **UTF-16LE encoding in `search_string` (`L1480-1496`)**: Iterates `utf8.codes(searchStr)` emitting `cp & 0xFF, (cp >> 8) & 0xFF` for BMP `cp <= 0xFFFF`, and standard UTF-16LE surrogate pairs `(0xD800 + ((cp-0x10000)>>10), 0xDC00 + ((cp-0x10000)&0x3FF))` for `cp > 0xFFFF` (with byte fallback only on invalid UTF-8). *(Resolves **L7**.)* $\blacksquare$

---

### INV-2.5 — `get_scan_results` Pagination Completeness, Progress & PID Isolation
**Statement.** `commandHandlers.get_scan_results` (`MCP_Server/ce_mcp_bridge.lua:1923-1962`) paginates `[0, total)` with zero duplicates, zero skips, strict forward progress (`next_offset > offset` whenever `offset < total`), and discards partial results if the attached process changes mid-read.

**Proof.**
- Verifies `scanLife.ensureProcessContext()` at entry (`L1924`).
- Returns immediately with `results = {}, next_offset = total, truncated = false` when `offset >= total` (`L1944`).
- Budget/UI-pump check (`L1950`) runs only when `i > offset and ((i - offset) & 255) == 0`, so iteration `i = offset` always executes before any budget break, guaranteeing `lastReadIdx >= offset` and `next_offset = lastReadIdx + 1 >= offset + 1 > offset`.
- On `pidChanged` from `maybePumpUi` (`L1952-1953`), calls `scanLife.cleanup()` + `invalidateScanCaches()` and returns `{success=false, process_changed=true}`. $\blacksquare$

---

### INV-2.6 — Region & Module Binary Search Exactness
**Statement.** `regUtil.findFirstIndex(regions, cursor)` (`MCP_Server/ce_mcp_bridge.lua:1114-1121`) returns the smallest $i \in [1, n]$ with $\text{Base}_i + \text{Size}_i > \text{cursor}$ (or $n+1$), and `isAddressInModuleRanges(ranges, addr)` (`L2469-2478`) returns `true` iff `addr` falls within some module interval `[base, endAddr)`.

**Proof.**
Precondition: Win32 `enumMemoryRegions` and `enumModules` produce pairwise disjoint intervals ($\text{Size}_i > 0$) sorted ascending by `BaseAddress` (`L1088,1101,2456`), so end addresses $\text{Base}_i + \text{Size}_i$ are strictly increasing.
- `regUtil.findFirstIndex` uses `(lo + hi) >> 1`, maintaining $\forall j < \text{lo},\; \text{end}_j \le \text{cursor}$ and $\forall j \ge \text{ans},\; \text{end}_j > \text{cursor}$, terminating in $\le \lfloor\log_2 n\rfloor + 1$ steps.
- `isAddressInModuleRanges` checks `[minBase, maxEnd)` then binary-searches flat parallel arrays `bases`/`ends` in $O(\log n)$. $\blacksquare$

---

## 3. Native Async `MemScan` & `SaveFirstScanThread` State Machine

### INV-3.1 — 32-Bit vs 64-Bit Exclusive `stopAddress` & High-Bit x64 Overflow Safety
**Statement.** Both `start_mem_scan` and `scan_all` pass an exclusive `stopAddress` to CE 7.5 `MemScan.firstScan` satisfying unsigned $\text{startAddr} \le_u \text{stopAddr}$ without wrapping signed 64-bit integers or overflowing 32-bit `PtrUInt`—covering both user-space ranges ($\le \text{ceStopCeiling}$) and high-bit 64-bit kernel addresses (`startAddr < 0` in Lua signed int64, clamped at `-1 = 0xFFFFFFFFFFFFFFFF`).

**Proof (`MCP_Server/ce_mcp_bridge.lua:1600-1618,1786,1833-1848`).**
- `computeCeStopCeiling(is64)` (`L1600-1606`) returns `0x7FFFFFFFFFFFFFFF` iff both `cheatEngineIs64Bit()` and `is64` are `true`, else `0xFFFFFFFF`.
- `computeSizedRange(startAddr, scanSize, ceiling, is64)` (`L1608-1618`, shared by `scan_all` `L1786` and `start_mem_scan` `L1843`):
  - **High-bit 64-bit kernel range (`is64 and ceiling > 0xFFFFFFFF and startAddr < 0`)**: computes exact non-negative signed headroom `rem = -1 - startAddr` $\in [0, 2^{63}-1]$ (`L1610`). If `scanSize > rem`, clamps to `(-1, -1)` (`0xFFFFFFFFFFFFFFFF`); otherwise `excl = startAddr + scanSize` is exact in $[-2^{63}+1, -1]$ with zero wraparound, returning `(excl - 1, excl)`.
  - **Non-negative or 32-bit range**: guards `startAddr < 0 or startAddr >= ceiling or scanSize > (ceiling - startAddr)` *before* adding (`L1615`), clamping to `(ceiling, ceiling)` (preventing `0x7FFFFFFFFFFFFFF0 + 16 -> INT64_MIN` and 32-bit `PtrUInt` overflow). *(Resolves **L2b**, **L8** `scan_all`, and Round-4 counterexample **R4-2**.)*
- In `start_mem_scan` explicit `end_address` (`L1838-1848`): for negative 64-bit `endAddr < 0`, sets `ceStopAddr = (endAddr ~= -1) and (endAddr + 1) or -1` (`L1840`); for non-negative `endAddr`, sets `(endAddr < ceStopCeiling) and (endAddr + 1) or ceStopCeiling` (`L1841`). Ordering validates `math.ult(endAddr, startAddr)` when `is64` and both are integers (`L1846`), cleanly supporting high-bit kernel ranges while rejecting reversed kernel-to-user bounds. $\blacksquare$

---

### INV-3.2 — `FastScanParameter` Hex Encoding & Mixed-Radix `between` Normalization
**Statement.**
1. `resolveMemScanAlignment` (`MCP_Server/ce_mcp_bridge.lua:1628-1639`) encodes `align in {2, 4, 8, 16}` as uppercase hex (`"2"`, `"4"`, `"8"`, `"10"`) so CE never misparses `"16"` as `0x16 = 22`.
2. `normalizeMemScanPair` (`L1641-1658`) ensures both integer bounds share a single consistent radix matching `isHex`.

**Proof.**
- `resolveMemScanAlignment`: accepts only `1, 2, 4, 8, 16` (type defaults: `qword/double -> 8`, `dword/float -> 4`, `word -> 2`, else `1`), emitting `(fsmNotAligned, "1", 1)` for `1` and `(fsmAligned, sformat("%X", align), align)` for `{2, 4, 8, 16}`.
- `normalizeMemScanPair`: for integer types (`byte/word/dword/qword`), if `explicitHex == true` strips optional `0x` from both; if `explicitHex == false` and *either* bound has a `0x` prefix, parses *both* via `parseIntegerValue` (erroring on non-integer) and converts *both* to signed decimal (if either `< 0`, `isHex = false`) or uppercase hex (`isHex = true`). $\blacksquare$

---

### INV-3.3 — `auto_init_limit` & CE 7.5 `ResultsFound = 0` Freeze Safety
**Statement.** `finalizeAsyncScanJob` (`MCP_Server/ce_mcp_bridge.lua:1705-1772`) never eagerly calls `FoundList.initialize()` on a large-range scan based on CE 7.5's post-completion `ResultsFound == 0` reset or an unconfirmed mid-scan lower bound `peak_results_found <= limit`, nor can a full 64-bit range `[0, 0x7FFFFFFFFFFFFFFF]` overflow `rangeBytes` negative.

**Proof.**
- `rangeBytes` (`L1740-1743`) defaults to `HUGE` on cross-sign spans (`end_address < 0 and start_address >= 0`, preventing signed wraparound on user-to-kernel scans), and otherwise computes IEEE 754 floating-point `(job.end_address - job.start_address + 0.0) + 1.0`. For `[0, 0x7FFFFFFFFFFFFFFF]`, this yields $+9.223372036854776 \times 10^{18} > 0$, so `maxPossibleHits = ceil(rangeBytes / align) >> 500000`. *(Resolves baseline counterexample **L2a** & Round-4 **R4-2**.)*
- `canAutoInit` (`L1744-1750`) is `true` iff:
  1. `forceInit == true`, OR
  2. `job.scan_option ~= "unknown"` AND `(observedLowerBound == nil or observedLowerBound <= limit)` AND EITHER `(confirmedFinal ~= nil and max(confirmedFinal, observedLowerBound or 0) <= limit)` (where `OnScanDone` `L1685` and `L1729` only accept post-scan `results_found > 0`) OR `(maxPossibleHits <= limit and limit > 0)`.
Thus post-completion `ResultsFound == 0` on any range with `maxPossibleHits > limit` guarantees `canAutoInit == false`. $\blacksquare$

---

### INV-3.4 — `SaveFirstScanThread` 3-State Machine, Exclusive-Lock Safety & Non-Blocking Deferred Destroy
**Statement.**
1. `scanLife.getFirstScanSaveState(job)` (`MCP_Server/ce_mcp_bridge.lua:260-317`) faithfully distinguishes `{"saved", "saving", "unknown"}`: it never fabricates `"saved"` when neither custom CE APIs nor `ScanresultFolder` + `io.open` are exposed (`"unknown"`), never blocks CE's UI thread on `SaveFirstScanThread.WaitFor`, keeps exclusively locked `.FIRST`/`.TMP` files in `"saving"` indefinitely (even when Windows `io.open(..., "rb")` fails with `EACCES`/sharing violation), and escapes permanent deadlock via `CE_MCP_SAVE_STALL_TIMEOUT_MS` (default 5000 ms) only when files are unlocked or missing (`ENOENT`) and stop growing.
2. `retireAsyncScanJob` (`L352-373`) never calls `ms.destroy()` synchronously while `not job.done` or `scanLife.isSaving(job)`, instead deferring cleanup via `pending_cancelled_scans` + `OnScanDone` + 100 ms `reap_timer` + `idleWatchdogTick` (`L3788`).
3. `start_mem_scan` (`L1805-1808`) blocks new scans while `pendingDraining > 0 or pendingTotal >= 2`.

**Proof.**
- `isLockError(errMsg, errCode)` (`L260-269`) classifies CRT/Win32 lock codes `{13, 32, 33}` (`EACCES`, `ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`) and lock/sharing/permission-denied error messages as locked; `probeFileSizeAndUnlocked(path)` (`L270-279`) returns `(nil, false, true)` on exclusive `"rb"` lock failure, `(nil, false, false)` on missing (`ENOENT`/plain `nil`), `(sz, false, true)` when `"rb"` succeeds but `"r+b"` fails, and `(sz, true, false)` only when present and unlocked.
- Exhaustive case split in `getFirstScanSaveState` (`L280-317`): terminal early exits (`L281`) $\to$ `"saved"`; custom `isSavingFirstScan`/`SavingFirstScan` (`L283-290`) $\to$ `"saved"`/`"saving"`/`"unknown"`; missing `ScanresultFolder` or `io.open` (`L291-296`) $\to$ `"unknown"`; missing both `.TMP` files *and neither locked* (`L300`) $\to$ `"saved"`; both `.FIRST` files present, unlocked, neither `.TMP` locked (`L304`), and size $\ge$ `.TMP` (for non-`unknown` scans, `L305`) $\to$ `"saved"`; else `filesLocked = addrLocked or memLocked or tmpAddrLocked or tmpMemLocked` (`L303`) resets the stall clock (`L309-310`) so exclusively locked writers never trip the 5 s stall escape (`L312-315`), while unlocked/missing aborted snapshots recover cleanly. *(Resolves Round-4 counterexample **R4-1**.)*
- Synchronous `safeDestroy(ms)` in `retireAsyncScanJob` (`L360`) executes *only* when `job.done and not scanLife.isSaving(job)`. $\blacksquare$

---

### INV-3.5 — PID-Change Invalidation & Mixed-Target Discard
**Statement.** Any target PID switch invalidates all scan/region/module/RTTI caches, retires active MemScan/FoundList handles, and aborts in-flight scan/pump operations with `process_changed = true` rather than returning stale or mixed-process data.

**Proof (`MCP_Server/ce_mcp_bridge.lua:392-400,1692-1703,1887-1888,1900-1901,1989-2006`).**
- `scanLife.ensureProcessContext()` (`L392-400`) compares `getOpenedProcessID()` against `async_scan.pid` / `scan_pid` and, on mismatch, runs `scanLife.cleanup()` + `invalidateScanCaches()`.
- `pumpUntilScanDone` (`L1692-1703`) re-invokes `scanLife.ensureProcessContext()` immediately after every `processMessages()` call (`L1697-1698`) and propagates `(false, ctxErr)` to `start_mem_scan` (`L1887-1888`), `poll_mem_scan` (`L1900-1901`), and `next_scan` (`L2004-2005`), all of which abort with `process_changed = true`. *(Resolves baseline counterexample **L9**.)*
- `get_scan_results` (`L1952-1953`) and all 5 `scan_objects` modes (`L2912,2929,2953,2974,3010,3048,3126,3160,3230,3260`) check `pidChanged` on every UI pump and abort cleanly. $\blacksquare$

---

## 4. `evaluate_lua` Coroutine Watchdog & Hook Isolation

### INV-4.1 — Main-Thread Debug Hook Isolation
**Statement.** `commandHandlers.evaluate_lua` (`MCP_Server/ce_mcp_bridge.lua:3360-3400`) never modifies, reads, or clears CE's main-thread debug hook.

**Proof.**
All `debug.sethook` calls (`L3373,3375,3376,3379`) pass explicit first argument `co = coroutine.create(fn)` (`L3369`). In Lua 5.3/5.4/5.5 (`ldblib.c:db_sethook`), providing a thread object alters only `co`'s `lua_State->hook`, leaving the caller's main thread hook intact. $\blacksquare$

---

### INV-4.2 — Escaping Arbitrary Nested `pcall` / `xpcall` Loops
**Statement.** Under the precondition that user code does not itself invoke `debug.sethook` to remove its hook or spawn unhooked coroutines, any runaway Lua loop inside `evaluate_lua` (`time_budget_ms > 0`) wrapped in `pcall`/`xpcall` of arbitrary nesting depth $d$ terminates in $O(d)$ VM instructions after deadline expiry or bridge shutdown.

**Proof (`MCP_Server/ce_mcp_bridge.lua:3369-3379`).**
1. The initial count-100,000 hook pumps `processMessages()` every 50 ms (`L3377`) and checks `serverState.shutdownRequested` (`L3375`) and `tickDiffMs(now, started) > timeBudgetMs` (`L3376`).
2. Upon trigger, it latches `aborted`/`timedOut`, installs `debug.sethook(co, abortHook, "", 1)` (count = **1** VM instruction), and throws `error(..., 0)`.
3. **By induction on dynamic `pcall` depth $d$**: at $d = 0$, the error unwinds `co` directly; at $d > 0$, the innermost `pcall` catches the error and returns to depth $d - 1$, where the very next VM instruction triggers count-1 `abortHook` and throws again at depth $d - 1$ (and for `xpcall`, firing inside the message handler raises `LUA_ERRERR` and unwinds immediately). Thus `co` unwinds to depth $0$ in $O(d)$ instructions. $\blacksquare$

---

### INV-4.3 — `coroutine.yield()` Rejection
**Statement.** User code calling `coroutine.yield(...)` never masquerades as a normal return value.

**Proof (`MCP_Server/ce_mcp_bridge.lua:3379-3395`).**
Immediately after `ok, result = coroutine.resume(co)` (`L3379`), `pcall(debug.sethook, co)` clears `co`'s hook, and `if ok and coroutine.status(co) == "suspended" then yielded = true end` (`L3380`) detects any yield (normal completion leaves status `"dead"`). `L3385` excludes `yielded` from `nativeOverrun`, and `L3395` returns `{success = false, yielded = true}`. $\blacksquare$

---

### INV-4.4 — Post-Return Native C-Call Overrun Detection
**Statement.** Blocking native C/CE calls (e.g. `sleep()`) that exceed `time_budget_ms` without executing Lua instructions are detected and reported once the native call returns.

**Proof (`MCP_Server/ce_mcp_bridge.lua:3383-3393`).**
`elapsedMs = tickDiffMs(getTickCount(), started)` (`L3383`). Whenever `timeBudgetMs > 0 and elapsedMs > timeBudgetMs and (not timedOut) and (not aborted) and (not yielded)` (`L3385`), `L3385-3393` set `timedOut = true, nativeOverrun = true` and return `{success = false, timed_out = true, native_call_overrun = true, elapsed_ms = elapsedMs, time_budget_ms = timeBudgetMs}`. $\blacksquare$

---

## 5. Hardware Breakpoints & DBVM Safety

### INV-5.1 — Debugger Preflight Never Invokes Native `debug_setBreakpoint` When Inactive
**Statement.** `installBreakpoint` (`set_breakpoint` / `set_data_breakpoint`) never modifies tracked breakpoint state, frees slots, or calls `debug_setBreakpoint` unless a process is attached and `debug_isDebugging() == true`.

**Proof (`MCP_Server/ce_mcp_bridge.lua:489-494,2280-2295,2309-2353`).**
`installBreakpoint` (`L2322`) calls `prepareBpInstall(addr, bpId)` before slot reservation or `debug_setBreakpoint`. `prepareBpInstall` validates `pid > 0` (`L2281-2282`) and calls `bpUtil.getDebuggerState()` (`L489-494`, `pcall(debug_isDebugging)` requiring boolean `true`). If `started ~= true`, it returns immediately at `L2285` before any `clearByAddress`, `clearById`, slot allocation, or `debug_setBreakpoint` call. $\blacksquare$

---

### INV-5.2 — 4-Slot Hardware Debug Register Cap & Verified Bijection
**Statement.** At most 4 active hardware breakpoints (`DR0..DR3`) are held concurrently; `serverState.hw_bp_slots` stays in bijection with `serverState.breakpoints`, and unmanaged CE breakpoints are never overwritten.

**Proof (`MCP_Server/ce_mcp_bridge.lua:431-488,2280-2355`).**
- Slot search (`L2323-2324`) strictly scans `i = 1, 4` and errors if none is free.
- `prepareBpInstall` (`L2291-2293`) refuses installation if `bpUtil.isCeInstalled(addr)` reports an unmanaged CE breakpoint.
- `verifyBpInstall` (`L2297-2307`) verifies `debug_getBreakpointList()` post-install: frees the slot if `installed == false`, or retains the slot (`state_retained = true`) if verification failed (uncertain native state).
- `bpUtil.clearById` (`L431-442`) and `bpUtil.retireById` (`L449-466`) release `hw_bp_slots[bp.slot]` *only* after `bpUtil.removeCeVerified` confirms `isCeInstalled(addr) == false`.
- `bpUtil.ensureProcessContext` (`L477-488`) clears `breakpoints`, `hw_bp_slots`, `breakpoint_hits`, `breakpoint_results`, and `aa_scripts` and increments `breakpoint_generation` on PID change. $\blacksquare$

---

### INV-5.3 — One-Shot / Hit-Cap / Trigger-Cap Auto-Retirement & Safe Continuation
**Statement.** Every bridge breakpoint defaults to `one_shot = true` (`max_hits = 1`), `max_triggers = 256`, caps buffers (`<= 500` hits/bp, `<= 100` retired records), evaluates conditions before expensive register/stack capture, and refuses to resume the target into an infinite trigger storm if auto-retirement fails.

**Proof (`MCP_Server/ce_mcp_bridge.lua:443-466,2231-2278`).**
- `buildBpOptions` (`L2231-2240`): `oneShot = params.one_shot ~= false`, forcing `max_hits = 1` when `oneShot`; clamps `max_hits in [0, 500]`, `max_triggers in [0, 1000000]`, `stack_depth in [1, 64]`.
- `runBpCallback` (`L2242-2278`): verifies `bp.address == expectedAddr and bp.generation == expectedGen` (`L2246`), evaluates `evalBpConditions` (`L2248`) *before* `buildHit` (`L2256`), wraps everything in `pcall`, sets `retireReason` on `condition_error` / `one_shot_complete` / `max_hits_reached` / `max_triggers_reached` / `callback_error`, and if `bpUtil.retireById` fails, sets `retirement_pending = true` and **returns `0` without calling `debug_continueFromBreakpoint`** (`L2271-2274`). Otherwise calls `pcall(debug_continueFromBreakpoint, co_run)` returning `1` on success or `0` on failure (`L2275-2277`).
- `bpUtil.recordHit` (`L443-448`) lazily creates missing buckets and bounds length to `MAX_BP_HITS = 500`; `bpUtil.retireById` (`L458-464`) evicts oldest retired records above `MAX_BP_RESULTS = 100`. $\blacksquare$

---

### INV-5.4 — Breakpoint Condition Validation & Data-Breakpoint Alignment
**Statement.** Data breakpoints enforce `access_type in {"r","w","rw"}`, `size in {1, 2, 4, 8}` (`8` only on 64-bit), and `addr % size == 0`; `normalizeBreakpointConditions` validates `offset`, `size`, and integer `mask_eq` operands at setup time.

**Proof (`MCP_Server/ce_mcp_bridge.lua:2155-2189,2312-2319`).**
- Data breakpoints (`L2312-2319`) reject invalid `access_type`, invalid `size`, 8-byte watch on 32-bit, and unaligned `addr % size ~= 0` (exact even for negative 64-bit kernel addresses since `size | 2^64`).
- `normalizeBreakpointConditions`: rejects invalid `raw.offset` via `parseIntegerValue` (`L2170`, never silently defaulting to `0`), validates `raw.size in {1, 2, 4, 8}` (`L2171-2172`), and for `operator == "mask_eq"` validates both `value` and `mask` with `parseIntegerValue` (`L2179-2181`), preventing float-bitop runtime crashes inside `compareBpValue` (`L2209`). *(Resolves baseline counterexample **L10**.)* $\blacksquare$

---

### INV-5.5 — DBVM Watch Guarding, Mode Validation & $O(N)$ Buffer Bound
**Statement.** `start_dbvm_watch` safely handles missing DBK/DBVM globals, rejects invalid watch modes, prevents duplicate watches per virtual address, and `poll_dbvm_watch` caps buffered logs at $\le 10,000$ entries in $O(N)$ time.

**Proof (`MCP_Server/ce_mcp_bridge.lua:3593-3687`).**
- `start_dbvm_watch` (`L3612-3639`): validates `mode in {"w", "r", "rw", "x"}` (`L3615`), checks `type(dbk_initialized) == "function" and dbk_initialized() == true` and `dbvm_initialized` inside `pcall` (`L3617-3624`), and rejects duplicate `watchKey = toHex(addr)` (`L3628`). *(Resolves baseline counterexample **L8** DBVM.)*
- `poll_dbvm_watch` (`L3641-3661`) uses `trimRing(..., 10000)` (`L3593-3596`), copying at most the newest 10,000 entries in a single $O(N)$ pass.
- `stop_dbvm_watch` (`L3663-3686`) merges `buffered_logs` with final `dbvm_watch_retrievelog`, caches `disassemble(entry.RIP)` per unique RIP, disables the watch, and clears `active_watches[watchKey]`. $\blacksquare$

---

## 6. Win32 Overlapped Named Pipe Concurrency & Resource Safety

### INV-6.1 — Single-Lock Serialization, Race-Free Idle Check & Deadlock-Free Lock Hierarchy
**Statement.** All pipe exchanges and closes on `CEBridgeClient` are strictly serialized under `self._lock`; the `_lock` / `_idle_cond` interaction is deadlock-free; and the fast-path `self._idle_deadline is not None` check is race-free.

**Proof (`MCP_Server/mcp_cheatengine.py:232-365,371-379`).**
- `threaded_tool()` (`L371-379`) runs every tool synchronously inside `anyio.to_thread.run_sync`, keeping Win32 I/O off FastMCP's async event loop.
- `send_command` (`L333`), `disconnect` (`L314`), and `_release_if_idle` (`L280`) all acquire `self._lock` before accessing `self.handle`, `self._io_event`, or `self._overlapped`.
- **DAG lock order**: `CEBridgeClient` methods hold `_lock` $\to$ acquire `_idle_cond` (`L268,274,322`). `_idle_reaper_loop` (`L253-263`) exits `with self._idle_cond:` *before* calling `_release_if_idle()`, which uses non-blocking `self._lock.acquire(blocking=False)` (`L280`). No cycle exists in the lock graph; deadlock is impossible.
- **Race-free fast path (`L267,321`)**: Only `_schedule_idle_release` (called while holding `_lock`) can transition `_idle_deadline` from `None` to non-`None`. Hence while a caller holds `_lock` in `close()` or `_schedule_idle_release()`, seeing `_idle_deadline is None` guarantees it cannot concurrently become non-`None`.
- **Strictly positive idle threshold (`L284`)**: `threshold_s = ms/1000 - min(0.01, ms/2000)` satisfies `threshold_s >= ms/2000 > 0` for *all* `CE_IDLE_DISCONNECT_MS > 0` (including `1..10 ms`). *(Resolves baseline counterexample **P4** idle reaper.)* $\blacksquare$

---

### INV-6.2 — Monotonic End-to-End Deadline Sharing & Lazy Missing-Pipe Grace
**Statement.** `CEBridgeClient.send_command` enforces a single `time.monotonic()` deadline across lock queueing, connection, write, read, and retries, while guaranteeing that transient CE pipe-recreation gaps (`ERROR_FILE_NOT_FOUND`) following an `ERROR_PIPE_BUSY` wait still receive the configured `CE_PIPE_MISSING_GRACE_MS` (capped by `connect_deadline`).

**Proof (`MCP_Server/mcp_cheatengine.py:242-246,326-364`, `MCP_Server/check_pipe.py:133-179`).**
- `deadline = time.monotonic() + budget_ms / 1000.0` (`mcp_cheatengine.py:330`) is threaded into `_acquire_lock(deadline=deadline)`, `connect(deadline=deadline)`, `_exchange_frame(..., deadline)` $\to$ `_write`/`_read`, and checked at every retry iteration (`L337`) and before write (`L345`).
- In shared `PipeClient.connect` (`check_pipe.py:144-171`): `missing_deadline` starts as `None`, resets to `None` on `ERROR_PIPE_BUSY` (`L157`), and is initialized lazily on the first `ERROR_FILE_NOT_FOUND` as `min(connect_deadline, now + grace_ms / 1000.0)` (`L167-168`). Thus an `ERROR_PIPE_BUSY` wait > 1 s never starves the subsequent 50 ms pipe-recreation gap. *(Resolves baseline counterexample **P1**.)* $\blacksquare$

---

### INV-6.3 — Non-Replay of Side-Effecting Calls on Ambiguous Write / Timeout
**Statement.** Once `send_command` starts writing a frame (`may_have_been_sent = True`), any transport/timeout error closes the pipe and **never retries** any method outside `RETRY_SAFE_METHODS` or `get_process_info(refresh_symbols=<truthy>)`.

**Proof (`MCP_Server/mcp_cheatengine.py:152-160,332,347-361`).**
- `replay_safe = method in RETRY_SAFE_METHODS and not (method == "get_process_info" and bool(request_params.get("refresh_symbols")))` (`L332`). Every mutating method (`write_*`, `set_*breakpoint`, `remove_breakpoint`, `clear_all_breakpoints`, `get_breakpoint_hits`, `*_dbvm_watch`, `evaluate_lua`, `auto_assemble`, `scan_all`, `start_mem_scan`, `next_scan`, `cancel_mem_scan`, `cleanup`) is excluded from `RETRY_SAFE_METHODS`. (`poll_mem_scan` and `get_scan_results` are idempotent because `FoundList` initialization latches `job.foundlist` / `serverState.scan_foundlist`.)
- `may_have_been_sent = True` (`L347`) precedes `_exchange_frame` (`L348`).
- On `(pywintypes.error, TimeoutError, ConnectionError)` (`L355-361`), `self.close()` runs unconditionally, and `if may_have_been_sent and not replay_safe:` raises `ConnectionError` immediately without retrying. $\blacksquare$

---

### INV-6.4 — Overlapped I/O Cancel-and-Drain Before Event/Buffer Release & `OVERLAPPED` Reuse Safety
**Statement.** On *any* timeout, wait failure, or `BaseException` (including `KeyboardInterrupt`), pending overlapped I/O is cancelled and drained via `GetOverlappedResult(handle, overlapped, True)` *before* `overlapped.hEvent` is closed or any I/O buffer (`memoryview`/`bytearray`) leaves scope; reused `OVERLAPPED` structures are discarded on every error path.

**Proof (`MCP_Server/check_pipe.py:110-131,190-278`).**
- `WriteFile`/`ReadFile` and `_wait_for_io` always execute synchronously on the same OS thread, so `CancelIo(self.handle)` targets the exact issuing thread.
- `_cancel_pending_io` (`L190-198`) executes `win32file.CancelIo(self.handle)` in `try:` and unconditionally blocks on `win32file.GetOverlappedResult(self.handle, overlapped, True)` in `finally:` (ignoring `ERROR_OPERATION_ABORTED = 995`), keeping `overlapped`, `overlapped.hEvent`, and the caller's `chunk`/`target`/`out` buffer pinned until kernel IRP completion.
- `_wait_for_io` (`L200-216`) catches `BaseException` (`L204`) around `WaitForSingleObject` and calls `_cancel_pending_io` before `_discard_io_event()` (`CloseHandle(ev)` + `self._overlapped = None`), and similarly drains before discarding on any `result != WAIT_OBJECT_0` (`L210-215`). *(Resolves baseline counterexample **P4** `BaseException`.)*
- `_io_step` (`L218-227`) catches `BaseException` and calls idempotent `_discard_io_event()`, ensuring a failed or cancelled `OVERLAPPED` is never reused; on success, manual-reset `ev` is reset via `ResetEvent(ev)` (`L117,244,265`) before each subsequent overlapped call. $\blacksquare$

---

### INV-6.5 — Constant-Time Auth Comparison, Pipe Normalization, File Size Cap & Fast Validation Equivalence
**Statement.**
1. `tokensEqual(a, b)` (`MCP_Server/ce_mcp_bridge.lua:25-30`) has no per-byte prefix timing side channel for equal-length tokens.
2. `normalize_pipe_name` (`MCP_Server/check_pipe.py:44-49`, shared by `mcp_cheatengine.py:112,137`) strips whitespace and matches `\\.\pipe\` case-insensitively.
3. `read_text_file` / `_read_text_file_robust` (`check_pipe.py:72-89`, `mcp_cheatengine.py:217-223`) enforces `MAX_LOCAL_FILE_BYTES` both via `stat()` and `f.read(limit + 1)` (immune to TOCTOU file growth).
4. `_validate_write_bytes` (`mcp_cheatengine.py:195-214`) fast path is semantically identical to per-element validation, and all integer-clamping tool wrappers reject `bool` via `_clamp_int` (`L163-168`).

**Proof.**
- `tokensEqual` (`L25-30`): checks types and `#a == #b`, then always runs `#a` XOR-OR iterations with no early exit, returning `diff == 0` ($\iff a = b$).
- `normalize_pipe_name` (`check_pipe.py:44-49`): strips `name`, falls back to stripped `CE_MCP_PIPE_NAME` or `DEFAULT_PIPE_NAME`, and checks `resolved[:9].lower() == "\\\\.\\pipe\\"`. Both `PipeClient.__init__` (`check_pipe.py:96`) and `PipeClient.connect` (`check_pipe.py:138`) normalize via `normalize_pipe_name(...)`, so `PipeClient().connect()` and short names never pass `None` or unprefixed strings to `win32file.CreateFile`. *(Resolves baseline counterexample **P3** & Round-2 counterexample **R2-5**.)*
- `read_text_file` (`check_pipe.py:76-89`): checks `S_ISREG` (when `st_mode` is `int`) and `st.st_size > limit`, reads at most `limit + 1` bytes, and re-checks `len(raw) > limit`.
- `_validate_write_bytes` (`mcp_cheatengine.py:203-208`): fast path runs iff `type(data) in (list, tuple)` and `set(map(type, data)) == {int}` (excluding `bool` and `int` subclasses, since `type(True) is bool != int`), and `bytes(data)` succeeds iff every element lies in `[0, 255]`, returning a fresh `list(data)`. Any out-of-range element falls through to the indexed error loop. All 52 tools route integer clamps through `_clamp_int` (rejecting `bool`), and `_reg_simple` checks unexpected kwargs against `param_names` (`mcp_cheatengine.py:401,431`, excluding `"return"`). *(Resolves baseline counterexample **P4** `bool` clamping.)* $\blacksquare$

---

### INV-6.6 — Windows MCP Stdio Protection & Zero-MCP Diagnostic Isolation
**Statement.**
1. On Windows, `mcp_cheatengine.py` prevents CRLF JSON-RPC framing corruption and shields `sys.stdout` during imports.
2. `check_pipe.py` imports zero symbols from `mcp` (runs with stdlib + `pywin32` alone).

**Proof.**
- `MCP_Server/mcp_cheatengine.py:4-108`: sets `O_BINARY` on real `stdin`/`stdout` fds (`L9-20`), monkey-patches both `mcp.server.stdio.stdio_server` (`L75`) and `mcp.server.fastmcp.server.stdio_server` (`L103`) with `newline="\n"`, and redirects `sys.stdout = sys.stderr` (`L78`) across all library imports before restoring `_mcp_stdout` (`L108`).
- `MCP_Server/check_pipe.py:8-15,332-348`: imports only stdlib (`argparse`, `json`, `os`, `stat`, `struct`, `sys`, `time`, `pathlib`) and `pywin32`; `print_summary` (`L332-348`) emits Bridge, Target, Capabilities, and Resources sections before calling `get_process_info`, preserving partial diagnostics on timeout/error *(resolves **R4-3**)*. $\blacksquare$

---

## 7. Lua 5.3 / 5.4 / 5.5 Compiler Constraints & Worker Lifecycle

### INV-7.1 — Lua 5.3 Top-Level Local Variable Limit (`<= 200`)
**Statement.** `MCP_Server/ce_mcp_bridge.lua` stays well below Lua 5.3's hard `MAXVARS = 200` limit on active top-level local variables.

**Verification.** Mechanically verified by compiling `ce_mcp_bridge.lua` on `lupa.lua53` and probing remaining top-level local slots:
- **Baseline**: 174 / 200 (26 free).
- **Final**: **85 / 200** (**115 free**), compiling cleanly on Lua 5.3, Lua 5.4, and Lua 5.5. $\blacksquare$

---

### INV-7.2 — Lua 5.5 Read-Only `for` Loop Control Variables
**Statement.** No numeric or generic `for` loop in `MCP_Server/ce_mcp_bridge.lua` mutates its loop control variable (compile-time error in Lua 5.5, where `for` control variables are implicitly `<const>`).

**Verification.** Mechanically verified via `lupa.lua55` `load(src)` and full execution of `test_offline.py` (**309 / 309 PASS on Lua 5.3, Lua 5.4, and Lua 5.5**). $\blacksquare$

---

### INV-7.3 — `PipeWorker` Generation Fencing, No Double-Destroy & Non-Deadlocking Hot Reload
**Statement.**
1. Re-executing `ce_mcp_bridge.lua` while a compatible worker is alive (`StartMCPBridge(false)`) hot-swaps `_G.__CE_MCP_BRIDGE_DISPATCHER` without stopping the worker.
2. Stale worker threads from previous generations cannot clobber the active generation's `workerPipe` or `workerDone`.
3. `StopMCPBridge()` refuses re-entrant calls during an active MCP dispatch (`dispatchInProgress == true`), avoids double-destroying `pipe` via `serverState.destroyedPipes`, and aborts restart if the previous worker does not confirm exit within 3 s.

**Proof (`MCP_Server/ce_mcp_bridge.lua:3727-3874`).**
- `_G.__CE_MCP_BRIDGE_DISPATCHER = executeCommand` (`L3727`) swaps on every script execution.
- `StartMCPBridge(false)` (`L3848-3855`) returns `true` immediately when `workerAlive`, never invoking `StopMCPBridge()`.
- `StartMCPBridge` increments `serverState.workerGeneration` (`L3860`) before `createThread(PipeWorker)`; every loop condition and state write in `PipeWorker` (`L3736,3738,3739,3742,3744,3753,3759,3778,3781,3783`) verifies `serverState.workerGeneration == generation`.
- `StopMCPBridge()` (`L3815`) returns `false` immediately if `serverState.dispatchInProgress == true`.
- `StopMCPBridge()` marks `serverState.destroyedPipes[pipe] = true` (`L3828,3836`) before forced `safeDestroy(pipe)`, and `PipeWorker` skips `disconnect/destroy` when marked (`L3780`).
- On 3 s timeout (`L3832-3838`), `StopMCPBridge()` returns `false`, causing `StartMCPBridge` (`L3856`) to abort rather than spawn a duplicate worker. $\blacksquare$

---

### INV-7.4 — 32-Bit `getTickCount()` Wraparound Exactness
**Statement.** `tickDiffMs(now, last)` (`MCP_Server/ce_mcp_bridge.lua:101`) computes exact elapsed milliseconds across the 49.7-day `uint32` wraparound whenever true elapsed time $\Delta \in [0, 2^{32}-1]$.

**Proof.**
For $0 \le \text{now}, \text{last} < 2^{32}$ and $\text{now} \equiv \text{last} + \Delta \pmod{2^{32}}$: if $\text{now} \ge \text{last}$ then $\text{now} - \text{last} = \Delta$; else $(2^{32} - \text{last}) + \text{now} = \Delta$. Since `0x100000000` is an exact 64-bit integer in Lua 5.3+, no rounding occurs. $\blacksquare$

---

### INV-7.5 — `captureStack` 0-Based Offset Preservation
**Statement.** `captureStack(depth)` (`MCP_Server/ce_mcp_bridge.lua:217-251`) preserves exact `[RSP + i * ptrSize]` indices at 1-based JSON array slot `i + 1` (never shifting slots across unreadable holes and never collapsing to a JSON object).

**Proof.**
Slot `i` ($0 \le i < \text{depth}$) writes `toHex(val)` to `stack[i + 1]` from bulk `readBytes` (`L222-239`) or per-slot `readQword`/`readInteger` fallback (`L240-249`); unreadable slots receive `JSON_NULL = function() end` (`L216,247`), encoded as `"null"` (`L615,629`). If no slot is readable, returns `{}` (`[]`); otherwise keys are strictly dense $\{1, \dots, \text{depth}\}$, encoding as a JSON array of exact length `depth`. $\blacksquare$

---

### INV-7.6 — `write_memory` Array Integrity, `findFunctionStart` Bounds & `auto_assemble` Retention
**Statement.**
1. `commandHandlers.write_memory` (`MCP_Server/ce_mcp_bridge.lua:1002-1018`) rejects `null`-containing or sparse JSON arrays, out-of-range bytes, and partial/failed writes.
2. `findFunctionStart` (`L2052-2075`) handles both low user-space addresses (`addr < 4096`) and high-bit signed-negative 64-bit kernel addresses without premature abort.
3. `commandHandlers.auto_assemble` (`L3521-3547`) retains `disableInfo` until `[DISABLE]` succeeds and clears stored scripts on PID change (`L484`).

**Proof.**
- `write_memory` computes `count = (mt and mt.__json_array_len) or #bytes` (`L1005`), bounds `1 <= count <= 65536`, and checks every index `1..count` for integer `0..255` (`L1007-1010`), rejecting `[144, null]` at index 2. *(Resolves baseline counterexample **L8** `write_memory`.)*
- `findFunctionStart` (`L2058,2070`) clamps `thisCount = top + 1` only when `top >= 0 and (top - thisCount + 1) < 0` and stops after `chunkStart == 0` only when `top >= 0`, allowing both low addresses (e.g. `0x100`) and negative int64 kernel addresses (`top < 0`) to scan cleanly. *(Resolves baseline counterexample **L8** `findFunctionStart`.)*
- `auto_assemble` deletes `serverState.aa_scripts[scriptId]` only after `autoAssemble` returns without crash and `dOk ~= false` (`L3529-3532`). $\blacksquare$

---

## Counterexample Remediation Log (30 / 30 Verified Fixed)

| ID | Phase | File | Minimal Repro / Root Cause | Resolution & Final Verification |
|---|---|---|---|---|
| **L1** | Baseline | `ce_mcp_bridge.lua` | `toHex(0x00200000FFFFFFFF)` returned `"0x200001FFFFFFFF"` (+4 GB float-division rounding); `read_integer(addr, "float")` on `3.14` crashed `%X` with `-32603` | Fixed (`L87-95,928`): native int64 `%X`, non-integer/NaN/Inf guard, omit `hex` on float/double. **VERIFIED PASS** |
| **L2a** | Baseline | `ce_mcp_bridge.lua` | `start_mem_scan([0, 0x7FFFFFFFFFFFFFFF])` overflowed `end - start + 1` to `-2^63`, bypassing `auto_init_limit` | Fixed (`L1740-1743`): sign-guarded float `(end - start + 0.0) + 1.0`. **VERIFIED PASS** |
| **L2b** | Baseline | `ce_mcp_bridge.lua` | `start_mem_scan(start=0x7FFFFFFFFFFFFFF0, size=16)` overflowed `start + size` to `INT64_MIN <= ceStopCeiling` | Fixed (`L1608-1618,1843`): `computeSizedRange` checks `scanSize > (ceiling - startAddr)` before adding. **VERIFIED PASS** |
| **L3a** | Baseline | `ce_mcp_bridge.lua` | `aob_scan`/`search_string`/`find_call_references` missed patterns/calls straddling the 200k `MAX_SCAN_BUDGET` window boundary | Fixed (`L1298,1545`): lookahead up to `min(region_end, winEnd + overlap)` while advancing `next_start = winEnd`. **VERIFIED PASS** |
| **L3b** | Baseline | `ce_mcp_bridge.lua` | `scanAobRange`/`find_call_references` had no 4 KB fallback under strict all-or-nothing RPM (`count=0` on readable page before unreadable page) | Fixed (`L1244-1292`): unified `scanPagedRange` with strict 4 KB page fallback. **VERIFIED PASS** |
| **L3c** | Baseline | `ce_mcp_bridge.lua` | `aob_scan(limit=1)` hitting at exact end of Region 1 while Region 2 had matches returned `truncated=false` | Fixed (`L1403-1407`): `walkScanWindows` probes `chooseWindow(nextCursor)` on unbounded limit hit. **VERIFIED PASS** |
| **L4** | Baseline | `ce_mcp_bridge.lua` | `scanObjectsMemory` dropped matching object (`+0=0, +8=42`) under optional `include_rtti=true` (`0` vs `1` in `addresses` mode) | Fixed (`L3206-3210`): inline vtable reject gated strictly on `vtableSet or needsRttiPredicate`. **VERIFIED PASS** |
| **L5** | Baseline | `ce_mcp_bridge.lua` | Direct Lua bounded `scan_objects(mode="memory", size=20MB, cursor=start+16MB)` livelocked (`done=false`, unchanged cursor); slow unbounded `enumMemoryRegions` starved window #1 | Fixed (`L3236-3242,3282,3324`): sliding `boundEnd = min(totalEnd, scanFrom + 16 MiB)` + unbounded clock reset after `getSorted`. **VERIFIED PASS** |
| **L6** | Baseline | `ce_mcp_bridge.lua` | `json.decode('"\\uD800"')` emitted invalid RFC 3629 UTF-8 (`ED A0 80`) | Fixed (`L709-717`): rejects lone high/low UTF-16 surrogates (`nil, "invalid surrogate"`). **VERIFIED PASS** |
| **L7** | Baseline | `ce_mcp_bridge.lua` | `search_string(string="é", wide=true)` searched `C3 00 A9 00` instead of UTF-16LE `E9 00` | Fixed (`L1480-1496`): `utf8.codes` -> UTF-16LE (incl. surrogate pairs). **VERIFIED PASS** |
| **L8** | Baseline | `ce_mcp_bridge.lua` | `start_dbvm_watch` crashed on nil `dbk_initialized` & defaulted invalid mode to write; `write_memory` ignored `__json_array_len`; `scan_all` used inclusive stopAddress; `findFunctionStart` aborted on low/kernel addrs | Fixed (`L1005,1786,2058,3615-3624`). **VERIFIED PASS** |
| **L9** | Baseline | `ce_mcp_bridge.lua` | `pumpUntilScanDone` did not re-check PID after `processMessages()` | Fixed (`L1697-1698,1887,1900,2004`): checks `scanLife.ensureProcessContext()` inside wait loop. **VERIFIED PASS** |
| **L10** | Baseline | `ce_mcp_bridge.lua` | `normalizeBreakpointConditions` coerced invalid `offset` to `0` and accepted float `value` for `mask_eq` (callback crash) | Fixed (`L2170,2179-2181`): strict `parseIntegerValue` validation at setup. **VERIFIED PASS** |
| **N6** | Post-refactor | `ce_mcp_bridge.lua` | `scanObjectsMemory` `fastKind=4` with `vtable_offset=-8` + `vtable_values` indexed `buf[rel - 7]` -> `nil` -> dropped valid matches at chunk start | Fixed (`L3197`): guard `spec.vtableOffset < 0` so negative vtable offsets defer to `evaluateObjectCandidate`. **VERIFIED PASS** |
| **N7** | Post-refactor | `ce_mcp_bridge.lua` | `scanPagedRange` skipped entire page seam when `maxReadEnd - pageEnd < overlap` (missed `0x11FFE..0x12001` in `[0x10000, 0x12002)`) | Fixed (`L1269-1270`): clamp `seamNeed = min(seamStarts + overlap, maxReadEnd - seamStart)`, check `seamNeed >= patLen`. **VERIFIED PASS** |
| **N7b** | Post-refactor | `ce_mcp_bridge.lua` | `scanPagedRange` advanced `scanned += ownedLen` on short `readBytes` (`#bytes < ownedLen`), skipping unread tail | Fixed (`L1260,1266,1281`): advance by `readableOwned = min(ownedLen, nBytes)` and run seam check on short reads. **VERIFIED PASS** |
| **R2-1** | Round-2 audit | `ce_mcp_bridge.lua` | Shared module-level `encBuf`/`encStack` in `json.encode` corrupted outer JSON on re-entrant `__pairs` and leaked stale entries on throws (false circular reference) | Fixed (`L674-679`): per-call local `buf = {}` and `stack = {}` inside `encode(val)`. **VERIFIED PASS** |
| **R2-2** | Round-2 audit | `ce_mcp_bridge.lua` | Slow `getMemoryProtection` live-probe timing out while accumulating `[sStart, sEnd)` stalled at `sStart` with 0 scanned entries across resumes | Fixed (`L3144,3249-3273,3312`): 16-page budget cadence, `break` to return `[sStart, sEnd)`, and first-chunk progress guarantee in `scanMemorySpan`. **VERIFIED PASS** |
| **R2-3** | Round-2 audit | `ce_mcp_bridge.lua` | Bounded `scan_objects(mode="memory", refresh=true)` with slow `enumMemoryRegions` exhausted `time_budget_ms` before scanning on every resume | Fixed (`L3278,3332`): reset scan clock after `regUtil.getBounded` when `params.refresh == true` while preserving wall-clock `elapsed_ms` from `ctx.started`. **VERIFIED PASS** |
| **R2-4** | Round-2 audit | `ce_mcp_bridge.lua` | `encode_table` `next(val) == nil` shortcut collapsed empty backing tables with custom `__pairs` metamethods into `"[]"` | Fixed (`L576-602`): bypass `next`/`#val` shortcuts whenever `getmetatable(val) ~= nil`. **VERIFIED PASS** |
| **R3-1** | Round-3 audit | `ce_mcp_bridge.lua` | `encode_table` indexing `mt.__pairs` crashed (`-32603`) on protected `__metatable = true`, and `#val` fast path misclassified tables with custom `__len` | Fixed (`L576-602`): check `lgetmetatable(val) ~= nil` without indexing it and route all metatable-bearing tables through the safe `pairs(val)` classifier. **VERIFIED PASS** |
| **R3-2** | Round-3 audit | `ce_mcp_bridge.lua` | AOB `runStr` fast path on long (`>64B`) or all-common literal runs (`00.. ?? DE`) risked Lua `table.unpack` overflow, lost selective anchors, and lacked in-loop `timeBudgetMs` checks | Fixed (`L1215-1240,1322-1351`): cap `runStr` at `<= 64B`, require a selective byte when a selective anchor exists, and add slice-boundary + every-256-hit deadline checks with exact resume cursor. **VERIFIED PASS** |
| **R4-1** | Round-4 audit | `ce_mcp_bridge.lua` | Exclusively locked `.FIRST`/`.TMP` files returning `EACCES` (`13`) or sharing violation (`32`) on `io.open(..., "rb")` left `filesLocked = false`, prematurely triggering `"saved"` on 5 s stall or missing-`.TMP` shortcut | Fixed (`L260-317`): `isLockError` + 3-value `probeFileSizeAndUnlocked` return `locked`; keeps locked `.FIRST`/`.TMP` in `"saving"` while preserving `ENOENT` stall recovery. **VERIFIED PASS** |
| **R4-2** | Round-4 audit | `ce_mcp_bridge.lua` | High-bit x64 kernel addresses (`startAddr < 0` in Lua int64) wrapped `ceiling - startAddr` in `scan_all`/`start_mem_scan` and signed-compared `endAddr < startAddr` | Fixed (`L1608-1618,1740-1743,1786,1838-1848`): shared `computeSizedRange` (`rem = -1 - startAddr`), `math.ult(endAddr, startAddr)`, and cross-sign `rangeBytes = HUGE` guard. **VERIFIED PASS** |
| **P1** | Baseline | `mcp_cheatengine.py` | `CEBridgeClient.connect` computed `missing_deadline` eagerly at `t=0`, failing immediately on a 50 ms pipe-recreate gap after >1 s `ERROR_PIPE_BUSY` | Fixed (`check_pipe.py:144,157,167-168`): lazy `missing_deadline` on `ERROR_FILE_NOT_FOUND`, reset on `ERROR_PIPE_BUSY`. **VERIFIED PASS** |
| **P2** | Baseline | `mcp_cheatengine.py`, `check_pipe.py` | `id: true` matched `request_id == 1` (`True == 1`); falsy `error: {}` / `""` bypassed error check | Fixed (`check_pipe.py:308-311`): `type(resp_id) is int` and `response.get("error") is not None`. **VERIFIED PASS** |
| **P3** | Baseline | `mcp_cheatengine.py`, `check_pipe.py` | `_normalize_pipe_name("   ")` omitted `.strip()`; uppercase `\\.\PIPE\foo` double-prefixed | Fixed (`check_pipe.py:44-49`): strips whitespace and checks `resolved[:9].lower() == "\\\\.\\pipe\\"`. **VERIFIED PASS** |
| **P4** | Baseline | `mcp_cheatengine.py`, `check_pipe.py` | `_wait_for_io` skipped cancel+drain on `BaseException`; raw `int()` accepted `bool` in tool wrappers; `_release_if_idle` threshold `<= 0` for `ms <= 10` | Fixed (`check_pipe.py:204,222`, `mcp_cheatengine.py:163-168,284,422,492`): catch `BaseException`, clamp via `_clamp_int`, strictly positive idle threshold. **VERIFIED PASS** |
| **R2-5** | Round-2 audit | `check_pipe.py` | `PipeClient().connect()` forwarded `pipe_name=None` to `win32file.CreateFile` (`TypeError`) | Fixed (`check_pipe.py:96,138`): normalize `self.pipe_name` in `__init__` and resolve `normalize_pipe_name(self.pipe_name if pipe_name is None else pipe_name)` in `connect`. **VERIFIED PASS** |
| **R4-3** | Round-4 audit | `check_pipe.py` | `print_summary` called `get_process_info` before printing Bridge/Target/Capabilities/Resources, losing partial diagnostics on timeout | Fixed (`check_pipe.py:332-348`): print Bridge/Target/Capabilities/Resources before calling `get_process_info`. **VERIFIED PASS** |
