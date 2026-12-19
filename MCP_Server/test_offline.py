#!/usr/bin/env python3
"""Offline regression tests for the Cheat Engine MCP bridge.

Unlike test_mcp.py, this needs neither Cheat Engine nor an attached process: it
loads ce_mcp_bridge.lua into a real Lua interpreter with the Cheat Engine API
stubbed out, and drives the command dispatcher against a synthetic memory map.

    pip install lupa
    python test_offline.py

Covers the defects fixed in 11.5.0 and 11.6.0:
  - JSON number precision (64-bit addresses were rounded by "%.14g")
  - \\uXXXX decoding (string.char raised for any codepoint above U+00FF)
  - the broad-pattern guard, which was defined but never called
  - multi-window scanning and the block-based prologue search
  - JSON-RPC error envelopes for malformed input
  - bounded conditional breakpoints that always continue and auto-retire
"""

import json
import os
import sys

try:
    import lupa
except ImportError:
    print("lupa is required for the offline tests: pip install lupa")
    sys.exit(0)

LUA = getattr(lupa, "lua54", None) or getattr(lupa, "lua53", None)
if LUA is None:
    print("lupa without a Lua 5.3/5.4 runtime; skipping")
    sys.exit(0)

BRIDGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ce_mcp_bridge.lua")

FAILURES = []
CHECKS = 0


def check(name, ok, detail=""):
    global CHECKS
    CHECKS += 1
    print(("  PASS " if ok else "  FAIL ") + name + ("" if ok else "  -> " + str(detail)))
    if not ok:
        FAILURES.append(name)


def section(title):
    print("\n" + title)


# ===========================================================================
# Part 1: the embedded JSON library
# ===========================================================================

def test_json():
    src = open(BRIDGE, encoding="utf-8").read()
    start = src.index("local json = {}")
    end = src.index("-- COMMAND HANDLERS - PROCESS & MODULES")
    part = src[start:end]
    part = part[: part.rindex("json.decode = decode") + len("json.decode = decode")]

    rt = LUA.LuaRuntime()
    lua_json = rt.execute(part + "\nreturn json")
    encode = lua_json["encode"]
    raw_decode = lua_json["decode"]

    def decode(text):
        result = raw_decode(text)
        return result[0] if isinstance(result, tuple) else result

    section("[json] number precision - 64-bit addresses must survive intact")
    check("x64 pointer 0x7FF6A0001000", encode(140694538166272) == "140694538166272", encode(140694538166272))
    check("x64 pointer 0x7FFFFFFEFFFF", encode(140737488289791) == "140737488289791", encode(140737488289791))
    check("max 64-bit signed int", encode(0x7FFFFFFFFFFFFFFF) == "9223372036854775807", encode(0x7FFFFFFFFFFFFFFF))
    check("small integer", encode(4096) == "4096", encode(4096))
    check("negative integer", encode(-1) == "-1", encode(-1))
    check("float round-trips", float(encode(3.14)) == 3.14, encode(3.14))
    check("0.1 round-trips", float(encode(0.1)) == 0.1, encode(0.1))

    section("[json] table encoding & strict decode validation")
    check("empty table encodes as array", encode(rt.eval("{}")) == "[]", encode(rt.eval("{}")))
    check("dense 1..n table encodes as array", encode(rt.eval("{10, 20, 30}")) == "[10,20,30]", encode(rt.eval("{10, 20, 30}")))
    mixed_decoded = json.loads(encode(rt.eval('{"a", foo = "bar"}')))
    check("mixed table preserves both array and string keys",
          mixed_decoded == {"1": "a", "foo": "bar"}, mixed_decoded)
    zero_indexed = json.loads(encode(rt.eval('{[0] = "rsp0", [1] = "rsp8"}')))
    check("0-indexed table preserves key 0", zero_indexed == {"0": "rsp0", "1": "rsp8"}, zero_indexed)
    sparse = json.loads(encode(rt.eval('{[1] = "a", [3] = "c"}')))
    check("sparse array encodes as object without dropping [3]", sparse == {"1": "a", "3": "c"}, sparse)

    res_trail = raw_decode('{"a": 1} trailing')
    check("top-level decode rejects trailing garbage",
          isinstance(res_trail, tuple) and res_trail[0] is None and res_trail[1] == "trailing data",
          res_trail)
    res_null_trail = raw_decode('null garbage')
    check("top-level decode rejects trailing garbage after null",
          isinstance(res_null_trail, tuple) and res_null_trail[0] is None and res_null_trail[1] == "trailing data",
          res_null_trail)
    check("top-level decode allows trailing whitespace",
          decode('{"a": 1}   \n\t')["a"] == 1)
    for bad_u in ('"\\u12"', '"\\u+123"', '"\\u 041"', '"\\ud83d\\u12"', '"\\ud83d\\u+123"'):
        res_u = raw_decode(bad_u)
        check("rejects malformed \\u escape " + bad_u,
              isinstance(res_u, tuple) and res_u[0] is None, res_u)
    res_lone_esc = rt.execute(part + '\nreturn {unescapeJsonString("abc\\\\")}')
    check("unescapeJsonString rejects trailing lone backslash",
          res_lone_esc[1] is None and res_lone_esc[2] == "trailing backslash",
          (res_lone_esc[1], res_lone_esc[2]))

    section("[json] \\uXXXX decoding - non-ASCII must not raise")
    check("chinese", decode('"\\u4f60\\u597d"') == "你好")
    check("ascii escape", decode('"\\u0041"') == "A")
    check("latin-1", decode('"\\u00e9"') == "é")
    check("surrogate pair", decode('"\\ud83d\\ude00"') == "\U0001f600")
    check("escaped backslash before u", decode('"\\\\u0041"') == "\\u0041")
    check("standard escapes", decode('"a\\tb\\nc\\"d"') == 'a\tb\nc"d')

    section("[json] a request exactly as the Python server sends it")
    for ensure_ascii in (True, False):
        wire = json.dumps({
            "jsonrpc": "2.0",
            "method": "write_string",
            "params": {"address": "game.exe+1000", "value": "你好世界", "wide": True},
            "id": 7,
        }, ensure_ascii=ensure_ascii)
        parsed = decode(wire)
        label = "ensure_ascii=%s" % ensure_ascii
        check(label + " method", parsed["method"] == "write_string")
        check(label + " non-ascii value", parsed["params"]["value"] == "你好世界")
        check(label + " bool", parsed["params"]["wide"] is True)
        check(label + " id", parsed["id"] == 7)

    section("[json] lua encode -> python json.loads")
    payload = rt.eval('{address = "0x7FF6A0001000", value = 140694538166272}')
    decoded = json.loads(encode(payload))
    check("address parses exactly", decoded["value"] == 140694538166272, decoded)
    check("stays an int", isinstance(decoded["value"], int), type(decoded["value"]))

    section("[json] private ARRAY_MT (json.array) and RAW_MT (json.raw) sentinels")
    rt.globals()["_test_json"] = lua_json
    check("json.array empty encodes as []",
          rt.eval('_test_json.encode(_test_json.array({}))') == "[]")
    check("json.array small encodes as array",
          rt.eval('_test_json.encode(_test_json.array({10, 20, 30}))') == "[10,20,30]")
    nested_out = json.loads(rt.eval(
        '_test_json.encode(_test_json.array({_test_json.array({1, 2}), {a = 3}, _test_json.array({})}))'
    ))
    check("json.array nested round-trips", nested_out == [[1, 2], {"a": 3}, []], nested_out)
    big_json = rt.execute("""
        local b = {}
        for i = 1, 65536 do b[i] = (i - 1) & 0xFF end
        return _test_json.encode(_test_json.array(b))
    """)
    big_decoded = json.loads(big_json)
    check("json.array 65536-byte length", len(big_decoded) == 65536, len(big_decoded))
    check("json.array 65536-byte contents",
          big_decoded[0] == 0 and big_decoded[255] == 255 and big_decoded[65535] == 255,
          (big_decoded[0], big_decoded[255], big_decoded[-1]))
    circ_ok, circ_err = rt.execute("""
        local a = _test_json.array({})
        a[1] = a
        return pcall(_test_json.encode, a)
    """)
    check("json.array circular reference raises",
          (not circ_ok) and ("circular reference" in str(circ_err)), (circ_ok, circ_err))
    raw_out, raw_addr = rt.execute("""
        local m = { address = "0x401000", index = 7 }
        local enc = _test_json.encode(m)
        _test_json.raw(m, enc)
        return _test_json.encode({ matches = _test_json.array({ m }) }), m.address
    """)
    raw_parsed = json.loads(raw_out)
    check("json.raw emits pre-encoded JSON and keeps Lua fields",
          raw_parsed == {"matches": [{"address": "0x401000", "index": 7}]} and raw_addr == "0x401000",
          (raw_parsed, raw_addr))


# ===========================================================================
# Part 2: the dispatcher, against a stubbed Cheat Engine
# ===========================================================================

REGION_A = 0x400000
REGION_B = 0x500000
REGION_SIZE = 0x40000          # larger than the 200,000-address window budget
NEEDLE = [0x48, 0x8B, 0x05, 0xDE, 0xAD, 0xBE, 0xEF]
NEEDLE_A_OFF = 0x1000
NEEDLE_B_OFF = 0x2000
PROLOGUE_OFF = 0x10000
FUNC = [0x55, 0x48, 0x89, 0xE5] + [0x90] * 8 + [0xC3]   # push rbp; mov rbp,rsp; nops; ret

STUBS = """
_G.getTickCount = function() return os.clock() * 1000 end
_G.__force_pid_failure = false
_G.getOpenedProcessID = function()
    if _G.__force_pid_failure then error("forced PID query failure") end
    return 4242
end
_G.targetIs64Bit = function() return true end
_G.processMessages = function() end
_G.print = function() end
_G.sleep = function() end
_G.createThread = function() return nil end
_G.reinitializeSymbolhandler = function() end
_G.disassemble = function() return "stub_insn" end
_G.getInstructionSize = function() return 1 end
_G.readString = function() return "" end
_G.getAddressSafe = function(v)
    if type(v) == "number" then return v end
    local hex = tostring(v):match("^0[xX](%%x+)$")
    if hex then return tonumber(hex, 16) end
    return tonumber(v)
end
_G.enumMemoryRegions = function()
    return {
        {BaseAddress = %d, RegionSize = %d, State = 0x1000, Protect = 0x20},
        {BaseAddress = %d, RegionSize = %d, State = 0x1000, Protect = 0x20},
    }
end
_G.readBytes = function(addr, size, asTable)
    if not asTable then return py_read_byte(addr) end
    local out = {}
    for i = 0, size - 1 do out[i + 1] = py_read_byte(addr + i) end
    return out
end
_G.bptExecute = 0
_G.bptWrite = 1
_G.bptAccess = 2
_G.bpmDebugRegister = 3
_G.co_run = 0
_G.RDX = 0
_G.R8 = 0
_G.RSP = 0x700000
_G.RIP = 0x401000
_G.__bp_callbacks = {}
_G.__installed_breakpoints = {}
_G.__removed_breakpoints = {}
_G.__continue_count = 0
_G.__force_install_failure = false
_G.__force_remove_failure = false
_G.__force_continue_failure = false
_G.debug_isDebugging = function() return true end
_G.debug_setBreakpoint = function(addr, size, trigger, method, callback)
    if not _G.__force_install_failure then
        _G.__bp_callbacks[addr] = callback
        _G.__installed_breakpoints[addr] = true
    end
    -- Real CE does not document a success return.
    return nil
end
_G.debug_removeBreakpoint = function(addr)
    if _G.__force_remove_failure then return false end
    _G.__bp_callbacks[addr] = nil
    _G.__installed_breakpoints[addr] = nil
    _G.__removed_breakpoints[addr] = true
    return true
end
_G.debug_getBreakpointList = function()
    local result = {}
    for addr in pairs(_G.__installed_breakpoints) do
        table.insert(result, addr)
    end
    if #result == 0 then return nil end
    return result
end
_G.debug_continueFromBreakpoint = function(mode)
    if _G.__force_continue_failure then error("forced continue failure") end
    _G.__continue_count = _G.__continue_count + 1
end
""" % (REGION_A, REGION_SIZE, REGION_B, REGION_SIZE)


def build_runtime():
    memory = {}
    for base, off in ((REGION_A, NEEDLE_A_OFF), (REGION_B, NEEDLE_B_OFF)):
        for i, b in enumerate(NEEDLE):
            memory[base + off + i] = b
    for i, b in enumerate(FUNC):
        memory[REGION_A + PROLOGUE_OFF + i] = b

    rt = LUA.LuaRuntime()
    rt.globals()["py_read_byte"] = lambda addr: memory.get(int(addr), 0)
    rt.globals()["CE_MCP_AUTH_TOKEN"] = "offline-suite-token"
    rt.execute(STUBS)

    src = open(BRIDGE, encoding="utf-8").read()
    src = src.replace("\nStartMCPBridge(false)", "\n-- autostart disabled for offline tests")
    src += "\n_G.__TEST = { executeCommand = function(request) return (executeCommand(request)) end, idleWatchdogTick = idleWatchdogTick }\n"

    loaded = rt.eval("load")(src, "bridge")
    if isinstance(loaded, tuple):
        raise SystemExit("ce_mcp_bridge.lua failed to load: %s" % (loaded[1],))
    if loaded is None:
        raise SystemExit("ce_mcp_bridge.lua failed to load")
    loaded()
    dispatch = rt.globals()["__TEST"]["executeCommand"]

    def execute(payload, authenticate=True):
        payload = payload.lstrip()
        if authenticate and payload.startswith("{"):
            suffix = payload[1:]
            comma = "" if suffix.lstrip().startswith("}") else ","
            payload = '{"auth_token":"offline-suite-token"' + comma + suffix
        return dispatch(payload)

    return execute, rt


def test_debugger_preflight():
    execute, rt = build_runtime()

    def call(method, params=None):
        return json.loads(execute(json.dumps({"jsonrpc": "2.0", "method": method,
                                             "params": params or {}, "id": 1})))["result"]

    section("[breakpoints] inactive/unknown debugger never reaches native installation")
    rt.execute('debug_setBreakpoint = function() error("must not install") end')
    for probe in ('function() return false end', 'nil',
                  'function() error("probe failed") end', 'function() return nil end'):
        rt.execute('debug_isDebugging = ' + probe)
        for method in ("set_breakpoint", "set_data_breakpoint",
                       "set_execution_breakpoint", "set_write_breakpoint"):
            r = call(method, {"address": "0x401000", "id": "guarded"})
            check(method + " refuses " + probe, r.get("success") is False and
                  "must not install" not in r.get("error", ""), r)
        r = call("status")
        check("failed preflight leaves no tracked slot", r["hw_breakpoint_slots_used"] == 0, r)
        check("status reports debugger requirement", r["breakpoint_requires_started_debugger"] is True, r)

    # Refusal must preserve an existing breakpoint when a replacement is requested.
    execute, rt = build_runtime()
    call("set_breakpoint", {"address": "0x401000", "id": "keep"})
    rt.execute('debug_isDebugging = function() return false end')
    call("set_breakpoint", {"address": "0x401000", "id": "keep"})
    check("preflight refusal preserves existing breakpoint",
          rt.globals()["__installed_breakpoints"][0x401000] is True)
    check("status reports debugger not started", call("status")["debugger_started"] is False)


def test_dispatcher():
    execute, rt = build_runtime()
    counter = [0]

    def call(method, params=None):
        counter[0] += 1
        raw = execute(json.dumps({"jsonrpc": "2.0", "method": method,
                                  "params": params or {}, "id": counter[0]}))
        envelope = json.loads(raw)
        assert envelope.get("id") == counter[0], envelope
        return envelope.get("result", envelope)

    needle = " ".join("%02X" % b for b in NEEDLE)

    section("[aob_scan] one window by default")
    r = call("aob_scan", {"pattern": needle, "protection": "+X", "limit": 10})
    check("succeeds", r.get("success") is True, r)
    check("finds the needle", r.get("count") == 1, r.get("count"))
    check("exact address", r.get("addresses", [{}])[0].get("address", "").upper().endswith("401000"),
          r.get("addresses"))
    check("region bigger than budget is truncated", r.get("truncated") is True, r)
    check("one window scanned", r.get("windows_scanned") == 1, r.get("windows_scanned"))
    check("returns a continuation cursor", isinstance(r.get("next_start_address"), str), r)

    section("[aob_scan] max_windows walks into the next region")
    r = call("aob_scan", {"pattern": needle, "protection": "+X", "limit": 10,
                          "max_windows": 8, "time_budget_ms": 10000})
    addrs = [a["address"].upper() for a in r.get("addresses", [])]
    check("finds both needles", r.get("count") == 2, addrs)
    check("reached the second region", any(a.endswith("502000") for a in addrs), addrs)
    check("used more than one window", r.get("windows_scanned", 0) > 1, r.get("windows_scanned"))

    section("[aob_scan] broad-pattern guard")
    r = call("aob_scan", {"pattern": "?? ?? ?? ??", "protection": "+X"})
    check("refuses wildcard-only unbounded scan", r.get("success") is False, r)
    check("says why", "low-entropy" in str(r.get("error", "")), r.get("error"))
    r = call("aob_scan", {"pattern": "?? ?? ?? ??", "protection": "+X", "allow_unsafe_global": True})
    check("allowed on explicit opt-in", r.get("success") is True, r)
    r = call("aob_scan", {"pattern": "?? ?? ?? ??", "start_address": hex(REGION_A), "size": 4096})
    check("allowed inside a bounded window", r.get("success") is True, r)

    section("[aob_scan] explicit start_address + size")
    r = call("aob_scan", {"pattern": needle, "start_address": hex(REGION_A), "size": 0x2000})
    check("finds needle inside the range", r.get("count") == 1, r)
    check("flagged as bounded", r.get("bounded") is True, r)
    r = call("aob_scan", {"pattern": needle, "start_address": hex(REGION_A), "size": 0x100})
    check("finds nothing outside the range", r.get("count") == 0, r)

    section("[find_function_boundaries] prologue search from mid-function")
    r = call("find_function_boundaries",
             {"address": hex(REGION_A + PROLOGUE_OFF + 6), "max_search": 4096})
    check("succeeds", r.get("success") is True, r)
    check("found a prologue", r.get("found") is True, r)
    check("correct start", r.get("function_start", "").upper().endswith("410000"),
          r.get("function_start"))
    check("x64 prologue detected", r.get("prologue_type") == "x64_standard", r.get("prologue_type"))
    check("found the ret", r.get("function_end", "").upper().endswith("41000C"),
          r.get("function_end"))

    section("[dispatcher] JSON-RPC error envelopes")
    r = call("no_such_method")
    check("unknown method -> -32601", r.get("error", {}).get("code") == -32601, r)
    check("parse error -> -32700",
          json.loads(execute("{not json"))["error"]["code"] == -32700)
    check("non-object params -> -32602",
          json.loads(execute(json.dumps({"method": "ping", "params": "nope", "id": 1})))
          ["error"]["code"] == -32602)

    section("[breakpoints] conditional one-shot capture and reliable continue")
    bp_address = REGION_A + 0x3000
    r = call("set_breakpoint", {
        "address": hex(bp_address),
        "id": "conditional_once",
        "one_shot": True,
        "max_triggers": 8,
        "capture_registers": True,
        "conditions": [
            {"kind": "register", "register": "R8", "operator": "in", "values": [42, 123]},
            {"kind": "memory", "base_register": "RDX", "offset": 0,
             "size": 1, "operator": "eq", "value": NEEDLE[0]},
        ],
    })
    check("installs bounded breakpoint", r.get("success") is True and r.get("active") is True, r)

    rt.globals()["RDX"] = REGION_A + NEEDLE_A_OFF
    rt.globals()["R8"] = 41
    rt.globals()["__bp_callbacks"][bp_address]()
    r = call("get_breakpoint_hits", {"id": "conditional_once", "clear": False})
    check("condition miss is not buffered", r.get("count") == 0, r)
    check("condition miss keeps breakpoint active", r.get("active") is True, r)
    check("condition miss still continues target", rt.globals()["__continue_count"] == 1,
          rt.globals()["__continue_count"])

    rt.globals()["R8"] = 42
    rt.globals()["__bp_callbacks"][bp_address]()
    r = call("get_breakpoint_hits", {"id": "conditional_once", "clear": False})
    check("matching hit is buffered", r.get("count") == 1, r)
    check("one-shot auto-retires", r.get("active") is False, r)
    check("retirement reason is retained", r.get("retired_reason") == "one_shot_complete", r)
    check("both debugger events continued", rt.globals()["__continue_count"] == 2,
          rt.globals()["__continue_count"])
    r = call("list_breakpoints")
    check("auto-retirement releases hardware slot", r.get("count") == 0, r)

    section("[breakpoints] trigger cap prevents endless condition misses")
    capped_address = REGION_A + 0x3100
    r = call("set_breakpoint", {
        "address": hex(capped_address),
        "id": "never_matches",
        "one_shot": True,
        "max_triggers": 2,
        "capture_registers": False,
        "conditions": [
            {"kind": "register", "register": "R8", "operator": "eq", "value": 999},
        ],
    })
    check("installs capped breakpoint", r.get("success") is True, r)
    capped_callback = rt.globals()["__bp_callbacks"][capped_address]
    capped_callback()
    capped_callback()
    r = call("get_breakpoint_hits", {"id": "never_matches", "clear": False})
    check("trigger cap auto-retires", r.get("active") is False, r)
    check("trigger cap reason retained", r.get("retired_reason") == "max_triggers_reached", r)
    check("trigger cap counted misses", r.get("trigger_count") == 2, r)
    check("invalid register rejected before install",
          call("set_breakpoint", {
              "address": hex(REGION_A + 0x3200),
              "conditions": [{"kind": "register", "register": "NOPE",
                              "operator": "eq", "value": 1}],
          }).get("success") is False)

    section("[breakpoints] data watch uses the same bounded lifecycle")
    data_address = REGION_A + NEEDLE_A_OFF
    r = call("set_data_breakpoint", {
        "address": hex(data_address),
        "id": "data_once",
        "size": 1,
        "capture_registers": False,
    })
    check("installs one-shot data breakpoint", r.get("success") is True and r.get("active") is True, r)
    rt.globals()["__bp_callbacks"][data_address]()
    r = call("get_breakpoint_hits", {"id": "data_once", "clear": False})
    check("data hit captured", r.get("count") == 1, r)
    check("data hit value matches memory", r.get("hits", [{}])[0].get("value") == "0x00000048", r)
    check("data breakpoint releases slot", r.get("active") is False, r)

    section("[breakpoints] install/remove/continue failure paths stay observable")
    failed_install_address = REGION_A + 0x3300
    rt.globals()["__force_install_failure"] = True
    r = call("set_breakpoint", {
        "address": hex(failed_install_address),
        "id": "install_fails",
    })
    check("missing CE breakpoint is rejected", r.get("success") is False, r)
    rt.globals()["__force_install_failure"] = False
    check("failed install does not consume a slot",
          call("list_breakpoints").get("count") == 0)

    remove_failure_address = REGION_A + 0x3400
    r = call("set_breakpoint", {
        "address": hex(remove_failure_address),
        "id": "remove_fails",
    })
    check("remove-failure test installs", r.get("success") is True, r)
    remove_failure_callback = rt.globals()["__bp_callbacks"][remove_failure_address]
    rt.globals()["__force_remove_failure"] = True
    continues_before_remove_failure = rt.globals()["__continue_count"]
    callback_result = remove_failure_callback()
    r = call("get_breakpoint_hits", {"id": "remove_fails", "clear": False})
    check("failed auto-remove stays tracked", r.get("active") is True, r)
    check("failed auto-remove returns control to CE", callback_result == 0, callback_result)
    check("failed auto-remove does not resume into another hit",
          rt.globals()["__continue_count"] == continues_before_remove_failure,
          rt.globals()["__continue_count"])
    check("failed auto-remove exposes error", bool(r.get("retire_error")), r)
    check("failed auto-remove marks retirement pending", r.get("retirement_pending") is True, r)
    rt.globals()["__force_remove_failure"] = False
    check("manual retry removes retained breakpoint",
          call("remove_breakpoint", {"id": "remove_fails"}).get("success") is True)

    continue_failure_address = REGION_A + 0x3500
    r = call("set_breakpoint", {
        "address": hex(continue_failure_address),
        "id": "continue_fails",
    })
    check("continue-failure test installs", r.get("success") is True, r)
    continue_failure_callback = rt.globals()["__bp_callbacks"][continue_failure_address]
    rt.globals()["__force_continue_failure"] = True
    callback_result = continue_failure_callback()
    rt.globals()["__force_continue_failure"] = False
    r = call("get_breakpoint_hits", {"id": "continue_fails", "clear": False})
    check("continue failure returns control to CE", callback_result == 0, callback_result)
    check("continue failure is reported", bool(r.get("continue_error")), r)
    check("one-shot removed before failed continue", r.get("active") is False, r)

    pid_guard_address = REGION_A + 0x3580
    r = call("set_breakpoint", {
        "address": hex(pid_guard_address),
        "id": "pid_guard",
        "capture_registers": False,
    })
    check("PID guard test installs", r.get("success") is True, r)
    rt.globals()["__force_pid_failure"] = True
    r = call("list_breakpoints")
    check("PID query failure is reported", r.get("success") is False, r)
    rt.globals()["__force_pid_failure"] = False
    r = call("list_breakpoints")
    check("PID query failure preserves active state",
          r.get("count") == 1 and r.get("breakpoints", [{}])[0].get("id") == "pid_guard", r)
    check("PID guard cleanup succeeds",
          call("remove_breakpoint", {"id": "pid_guard"}).get("success") is True)

    section("[breakpoints] repeated sampling requires explicit limits")
    repeated_address = REGION_A + 0x3600
    r = call("set_breakpoint", {
        "address": hex(repeated_address),
        "id": "bounded_repeat",
        "one_shot": False,
        "max_triggers": 3,
        "capture_registers": False,
    })
    check("one_shot false defaults to unlimited matching hits", r.get("max_hits") == 0, r)
    repeated_callback = rt.globals()["__bp_callbacks"][repeated_address]
    repeated_callback()
    repeated_callback()
    r = call("get_breakpoint_hits", {"id": "bounded_repeat", "clear": False})
    check("repeated breakpoint remains active before trigger cap", r.get("active") is True, r)
    check("repeated breakpoint retained two hits", r.get("count") == 2, r)
    repeated_callback()
    r = call("get_breakpoint_hits", {"id": "bounded_repeat", "clear": False})
    check("trigger cap retires repeated breakpoint", r.get("active") is False, r)
    check("unaligned data breakpoint rejected",
          call("set_data_breakpoint", {
              "address": hex(REGION_A + 1),
              "size": 4,
          }).get("success") is False)

    section("[lifecycle] handler reload never synchronously restarts a live worker")
    rt.execute("""
        _G.createThread = function(fn)
            return {
                Terminated = false,
                terminate = function()
                    _G.__CE_MCP_BRIDGE_STATE.workerDone = true
                end,
                destroy = function() end
            }
        end
    """)
    state = rt.globals()["__CE_MCP_BRIDGE_STATE"]
    state["workerThread"] = rt.globals()["createThread"](None)
    state["workerDone"] = False
    state["workerVersion"] = "11.6.2"
    state["workerTransportVersion"] = 2
    state["workerPipeName"] = "CE_MCP_Bridge_v99"
    state["workerHotReload"] = True
    state["workerGeneration"] = 10
    check("global dispatcher is published",
          rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"] is not None and
          state["dispatcherVersion"] == "11.7.0")
    reload_src = open(BRIDGE, encoding="utf-8").read()
    reload_chunk = rt.eval("load")(reload_src, "bridge_hot_reload")
    reload_chunk()
    check("full script hot reload preserves live worker",
          state["workerGeneration"] == 10 and
          state["dispatcherVersion"] == "11.7.0")

    state["workerPipeName"] = "CE_MCP_Bridge_other"
    incompatible_reload_chunk = rt.eval("load")(reload_src, "bridge_pipe_change")
    incompatible_reload_chunk()
    check("pipe-name change never auto-restarts worker",
          state["workerGeneration"] == 10 and state["workerDone"] is False)

    state["workerPipeName"] = "CE_MCP_Bridge_v99"
    state["workerHotReload"] = False
    legacy_reload_chunk = rt.eval("load")(reload_src, "bridge_legacy_reload")
    legacy_reload_chunk()
    check("legacy worker is not restarted from script load",
          state["workerGeneration"] == 10 and state["workerDone"] is False)

    state["dispatchInProgress"] = True
    check("stop is refused from active MCP dispatch",
          rt.globals()["StopMCPBridge"]() is False and
          state["workerGeneration"] == 10)
    state["dispatchInProgress"] = False

    state["workerThread"] = None
    state["workerDone"] = True
    check("fresh worker enables hot reload",
          rt.globals()["StartMCPBridge"](False) is True and
          state["workerGeneration"] == 11 and
          state["workerVersion"] == "11.7.0" and
          state["workerHotReload"] is True and
          state["workerPipeName"] == "CE_MCP_Bridge_v99")


def test_idle_watchdog():
    execute, rt = build_runtime()
    tick = rt.globals()["__TEST"]["idleWatchdogTick"]
    rt.execute("""
        _G.__now = 0
        _G.getTickCount = function() return _G.__now end
        _G.__kicks = 0
        _G.__make_pipe = function()
            return { disconnect = function() _G.__kicks = _G.__kicks + 1 end }
        end
    """)
    state = rt.globals()["__CE_MCP_BRIDGE_STATE"]
    g = rt.globals()

    def at(ms):
        g["__now"] = ms
        tick()

    section("[idle] watchdog drops a silent client so others can connect")
    state["workerPipe"] = g["__make_pipe"]()
    state["connected"] = True
    state["clientAuthenticated"] = True
    state["dispatchInProgress"] = False
    at(1000)
    at(1000 + 59000)
    check("idle client below limit is kept", g["__kicks"] == 0, g["__kicks"])

    g["__now"] = 30000
    execute(json.dumps({"jsonrpc": "2.0", "method": "ping", "params": {}, "id": 1}))
    at(30000 + 59000)
    check("request activity restarts the idle clock", g["__kicks"] == 0, g["__kicks"])
    at(30000 + 60000)
    check("client silent for 60s is disconnected", g["__kicks"] == 1, g["__kicks"])

    state["workerPipe"] = g["__make_pipe"]()   # worker re-listened; a new client arrived
    at(200000)
    check("new client is not kicked for the previous client's idleness", g["__kicks"] == 1, g["__kicks"])

    state["dispatchInProgress"] = True
    at(500000)
    check("never kicks while a command executes", g["__kicks"] == 1, g["__kicks"])
    state["dispatchInProgress"] = False

    status = json.loads(execute(json.dumps({"jsonrpc": "2.0", "method": "status",
                                            "params": {}, "id": 2})))["result"]
    check("status reports idle kick limit", status.get("idle_kick_ms") == 60000, status)

    state["workerWriting"] = True
    at(30000 + 120000)
    check("never kicks while worker writes response", g["__kicks"] == 1, g["__kicks"])
    state["workerWriting"] = False

    state["connected"] = False
    state["workerPipe"] = None


def test_optimizations_and_edge_fixes():
    execute, rt = build_runtime()
    counter = [0]

    def call(method, params=None):
        counter[0] += 1
        raw = execute(json.dumps({"jsonrpc": "2.0", "method": method,
                                  "params": params or {}, "id": counter[0]}))
        return json.loads(raw)

    section("[fixes] UTF-8 sanitization, malformed JSON, 64-bit hex, read_memory/string, DBVM/AA")

    # 1. Invalid UTF-8 lead bytes (0xF5..0xFF) must be escaped rather than passed through
    rt.execute('_G.readString = function() return string.char(0xFF, 0x80, 0x80, 0x41) end')
    r = call("read_string", {"address": "0x401000"})["result"]
    check("read_string escapes 0xFF lead byte", r.get("value") == "\\xFF\\x80\\x80A" and r.get("contains_escaped_bytes") is True, r)

    # 2. read_string failure returns success=False
    rt.execute('_G.readString = function() return nil end')
    r = call("read_string", {"address": "0x401000"})["result"]
    check("read_string returns success=False on nil", r.get("success") is False, r)

    # 3. Malformed nested JSON returns clean -32700 Parse error (not uncaught crash)
    for bad in ('{"jsonrpc":"2.0","method":"ping","params":[1, tru],"id":1}',
                '{"jsonrpc":"2.0","method":"ping","params":{"a": tru},"id":1}'):
        env = json.loads(execute(bad))
        check("malformed nested JSON -> -32700", env.get("error", {}).get("code") == -32700, env)

    # 4. get_process_info skips reinitializeSymbolhandler unless refresh_symbols=True
    rt.execute('_G.__reinit_calls = 0; _G.reinitializeSymbolhandler = function() _G.__reinit_calls = _G.__reinit_calls + 1 end')
    rt.execute('_G.enumModules = function() return {{Name="game.exe", Address=0x400000, Size=0x1000}} end')
    call("get_process_info")
    check("get_process_info skips symbol refresh by default", rt.globals()["__reinit_calls"] == 0)
    call("get_process_info", {"refresh_symbols": True})
    check("get_process_info refreshes symbols when requested", rt.globals()["__reinit_calls"] == 1)

    # 5. read_memory include_bytes=False omits bytes array
    r = call("read_memory", {"address": hex(REGION_A + NEEDLE_A_OFF), "size": 4, "include_bytes": False})["result"]
    check("read_memory include_bytes=False omits bytes", r.get("success") is True and "bytes" not in r and r.get("data") == "48 8B 05 DE", r)

    # 6. read_pointer_chain negative offset & high-bit 64-bit kernel pointer
    rt.execute('''
        _G.readPointer = function(addr)
            if addr == 0x401000 then return 0xFFFF800000001000 end
            return 42
        end
    ''')
    r = call("read_pointer_chain", {"base": "0x401000", "offsets": [-16]})["result"]
    check("negative offset formatted cleanly", r.get("chain", [{}])[1].get("hex_offset") == "-0x10", r)
    check("high-bit 64-bit address formatted unsigned", r.get("final_address") == "0xFFFF800000000FF0", r)

    # 7. find_call_references supports max_windows across regions
    rt.execute('''
        _G.__call_targets = {}
        local baseA = 0x400000
        local baseB = 0x500000
        local target = 0x400100
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do
                local a = addr + i
                local b = 0
                if a == baseB + 0x10 then b = 0xE8
                elseif a >= baseB + 0x11 and a <= baseB + 0x14 then
                    local rel = target - ((baseB + 0x10) + 5)
                    if rel < 0 then rel = rel + 0x100000000 end
                    local shift = (a - (baseB + 0x11)) * 8
                    b = math.floor(rel / (2 ^ shift)) % 256
                end
                out[i + 1] = b
            end
            return out
        end
    ''')
    r = call("find_call_references", {"address": "0x400100", "max_windows": 8, "time_budget_ms": 5000})["result"]
    check("find_call_references walks multiple windows", r.get("success") is True and r.get("count") == 1 and r.get("windows_scanned", 0) > 1, r)

    # 8. auto_assemble reports real disable error and clears aa_scripts on PID change
    rt.execute('_G.autoAssemble = function(script, disableInfo) if disableInfo then return false, "hook modified externally" end return true, {symbols={}, allocs={}} end')
    r = call("auto_assemble", {"script": "[ENABLE]\n[DISABLE]", "id": "aa1"})["result"]
    check("auto_assemble stores script", r.get("success") is True and r.get("disable_available") is True, r)
    r = call("auto_assemble", {"disable": True, "id": "aa1"})["result"]
    check("auto_assemble disable surfaces error detail", r.get("success") is False and "hook modified externally" in r.get("error", ""), r)

    # 9. poll_dbvm_watch honors clear=False sticky buffering
    rt.execute('''
        _G.dbk_initialized = function() return true end
        _G.dbvm_initialized = function() return true end
        _G.dbk_getPhysicalAddress = function() return 0x123000 end
        _G.dbvm_watch_writes = function() return 7 end
        _G.__dbvm_batch = 0
        _G.dbvm_watch_retrievelog = function()
            _G.__dbvm_batch = _G.__dbvm_batch + 1
            if _G.__dbvm_batch == 1 then return {{RIP = 0x401000, RAX = 1, R8 = 9}} end
            if _G.__dbvm_batch == 2 then return {{RIP = 0x401010, RAX = 2, R8 = 10}} end
            return {}
        end
        _G.dbvm_watch_disable = function() return true end
    ''')
    call("start_dbvm_watch", {"address": "0x402000", "mode": "w"})
    r1 = call("poll_dbvm_watch", {"address": "0x402000", "clear": False})["result"]
    r2 = call("poll_dbvm_watch", {"address": "0x402000", "clear": True})["result"]
    r3 = call("poll_dbvm_watch", {"address": "0x402000", "clear": True})["result"]
    check("poll_dbvm_watch clear=False keeps buffered hits", r1.get("hit_count") == 1 and r2.get("hit_count") == 2 and r3.get("hit_count") == 0, (r1, r2, r3))
    check("poll_dbvm_watch includes 64-bit registers", r2.get("hits", [{}])[0].get("R8") == "0x00000009", r2)
    call("stop_dbvm_watch", {"address": "0x402000"})

    # 10. StopMCPBridge cleans up idleTimer
    rt.execute('''
        _G.__idle_destroyed = false
        _G.__CE_MCP_BRIDGE_STATE.idleTimer = { destroy = function() _G.__idle_destroyed = true end }
    ''')
    rt.globals()["StopMCPBridge"]()
    check("StopMCPBridge destroys idleTimer", rt.globals()["__idle_destroyed"] is True)

    # 11. Slow enumMemoryRegions() must not starve scan time_budget_ms
    execute2, rt2 = build_runtime()
    rt2.execute('''
        _G.__tick = 1000
        _G.getTickCount = function() return _G.__tick end
        _G.__orig_enum = _G.enumMemoryRegions
        _G.enumMemoryRegions = function()
            _G.__tick = _G.__tick + 5000  -- simulate 5s enumMemoryRegions
            return _G.__orig_enum()
        end
    ''')
    needle = " ".join("%02X" % b for b in NEEDLE)
    r_slow_enum = json.loads(execute2(json.dumps({
        "jsonrpc": "2.0", "method": "aob_scan",
        "params": {"pattern": needle, "protection": "+X", "time_budget_ms": 1500, "max_windows": 4},
        "id": 1,
    })))["result"]
    check("slow enumMemoryRegions still scans memory instead of 0 bytes",
          r_slow_enum.get("success") is True and r_slow_enum.get("scanned_bytes", 0) > 0 and r_slow_enum.get("count", 0) >= 1,
          r_slow_enum)


def test_bridge_hardening_regressions():
    execute, rt = build_runtime()
    counter = [0]

    def call(method, params=None):
        counter[0] += 1
        raw = execute(json.dumps({"jsonrpc": "2.0", "method": method,
                                  "params": params or {}, "id": counter[0]}))
        return json.loads(raw)

    section("[hardening] captureStack bulk read, [RSP+0] preserved, 32/64-bit, fallback")
    rt.execute('''
        _G.__stack_read_calls = 0
        _G.__qword_calls = 0
        _G.__dword_calls = 0
        _G.__orig_readBytes_stack = _G.readBytes
        _G.__stack_mem = {
            [0x700000] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x01}, -- 0x0177665544332211
            [0x700008] = {0x00, 0x10, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF}, -- 0xFFFF800000001000
            [0x700010] = {0xEF, 0xBE, 0xAD, 0xDE, 0x00, 0x00, 0x00, 0x00}, -- 0xDEADBEEF
        }
        _G.readBytes = function(addr, size, asTable)
            if addr == 0x700000 then
                _G.__stack_read_calls = _G.__stack_read_calls + 1
                if _G.__force_stack_bulk_fail then return nil end
                local out = {}
                for i = 0, size - 1 do
                    local slotBase = addr + math.floor(i / 8) * 8
                    local slot = _G.__stack_mem[slotBase]
                    out[i + 1] = slot and slot[(i % 8) + 1] or 0
                end
                return out
            end
            return _G.__orig_readBytes_stack(addr, size, asTable)
        end
        _G.readQword = function(addr)
            _G.__qword_calls = _G.__qword_calls + 1
            if addr == 0x700000 then return 0x0177665544332211 end
            return 0x2222
        end
        _G.readInteger = function(addr)
            _G.__dword_calls = _G.__dword_calls + 1
            return 0xCAFEBABE
        end
    ''')
    bp_stack_1 = REGION_A + 0x3700
    call("set_breakpoint", {
        "address": hex(bp_stack_1),
        "id": "stack_d1",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 1,
    })
    rt.globals()["__bp_callbacks"][bp_stack_1]()
    r = call("get_breakpoint_hits", {"id": "stack_d1"})["result"]
    stack_1 = r.get("hits", [{}])[0].get("stack")
    check("captureStack depth=1 encodes as 1-element JSON array preserving [RSP+0]",
          isinstance(stack_1, list) and stack_1 == ["0x177665544332211"], (stack_1, r))
    check("captureStack used single bulk readBytes without readQword fallback",
          rt.globals()["__stack_read_calls"] == 1 and rt.globals()["__qword_calls"] == 0,
          (rt.globals()["__stack_read_calls"], rt.globals()["__qword_calls"]))

    bp_stack_3 = REGION_A + 0x3710
    call("set_breakpoint", {
        "address": hex(bp_stack_3),
        "id": "stack_d3",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 3,
    })
    rt.globals()["__bp_callbacks"][bp_stack_3]()
    r = call("get_breakpoint_hits", {"id": "stack_d3"})["result"]
    stack_3 = r.get("hits", [{}])[0].get("stack")
    check("captureStack depth=3 decodes all 3 slots including high-bit 64-bit",
          stack_3 == ["0x177665544332211", "0xFFFF800000001000", "0xDEADBEEF"], stack_3)

    rt.globals()["__force_stack_bulk_fail"] = True
    bp_stack_fb = REGION_A + 0x3720
    call("set_breakpoint", {
        "address": hex(bp_stack_fb),
        "id": "stack_fb",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 2,
    })
    rt.globals()["__bp_callbacks"][bp_stack_fb]()
    r = call("get_breakpoint_hits", {"id": "stack_fb"})["result"]
    stack_fb = r.get("hits", [{}])[0].get("stack")
    check("captureStack falls back to per-slot readQword on bulk readBytes failure",
          rt.globals()["__qword_calls"] == 2 and stack_fb == ["0x177665544332211", "0x00002222"],
          (rt.globals()["__qword_calls"], stack_fb))

    rt.execute('_G.targetIs64Bit = function() return false end; _G.ESP = 0x700000; _G.__force_stack_bulk_fail = false')
    bp_stack_32 = REGION_A + 0x3730
    call("set_breakpoint", {
        "address": hex(bp_stack_32),
        "id": "stack_32",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 2,
    })
    rt.globals()["__bp_callbacks"][bp_stack_32]()
    r = call("get_breakpoint_hits", {"id": "stack_32"})["result"]
    stack_32 = r.get("hits", [{}])[0].get("stack")
    check("captureStack 32-bit bulk read decodes 4-byte LE unsigned",
          stack_32 == ["0x44332211", "0x01776655"] and rt.globals()["__dword_calls"] == 0,
          (stack_32, rt.globals()["__dword_calls"]))
    rt.execute('_G.targetIs64Bit = function() return true end')

    # Offset preservation & partial bulk backfill tests
    rt.execute('''
        _G.__stack_partial_mode = false
        _G.__qword_slot_calls = {}
        _G.__force_stack_bulk_fail = true
        _G.__stack_qword_map = {
            [0x700000] = nil,
            [0x700008] = 0x2222,
            [0x700010] = 0x3333,
        }
        _G.readBytes = function(addr, size, asTable)
            if addr == 0x700000 then
                _G.__stack_read_calls = _G.__stack_read_calls + 1
                if _G.__force_stack_bulk_fail then return nil end
                if _G.__stack_partial_mode then
                    -- Return only 8 bytes (1 slot) even if depth=3
                    local slot = _G.__stack_mem[0x700000]
                    local out = {}
                    for i = 1, 8 do out[i] = slot[i] end
                    return out
                end
                local out = {}
                for i = 0, size - 1 do
                    local slotBase = addr + math.floor(i / 8) * 8
                    local slot = _G.__stack_mem[slotBase]
                    out[i + 1] = slot and slot[(i % 8) + 1] or 0
                end
                return out
            end
            return _G.__orig_readBytes_stack(addr, size, asTable)
        end
        _G.readQword = function(addr)
            _G.__qword_calls = _G.__qword_calls + 1
            table.insert(_G.__qword_slot_calls, addr)
            return _G.__stack_qword_map[addr]
        end
    ''')
    bp_stack_lead_nil = REGION_A + 0x3740
    call("set_breakpoint", {
        "address": hex(bp_stack_lead_nil),
        "id": "stack_lead_nil",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 3,
    })
    rt.globals()["__bp_callbacks"][bp_stack_lead_nil]()
    r_ln = call("get_breakpoint_hits", {"id": "stack_lead_nil"})["result"]
    stack_ln = r_ln.get("hits", [{}])[0].get("stack")
    check("captureStack preserves slot 0 as null when slot 0 read fails and slots 1..2 succeed",
          stack_ln == [None, "0x00002222", "0x00003333"], stack_ln)

    rt.execute('''
        _G.__force_stack_bulk_fail = false
        _G.__stack_partial_mode = true
        _G.__qword_slot_calls = {}
        _G.__stack_qword_map = {
            [0x700000] = 0x1111,
            [0x700008] = nil,
            [0x700010] = 0x3333,
        }
    ''')
    bp_stack_partial = REGION_A + 0x3750
    call("set_breakpoint", {
        "address": hex(bp_stack_partial),
        "id": "stack_partial",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 3,
    })
    rt.globals()["__bp_callbacks"][bp_stack_partial]()
    r_pt = call("get_breakpoint_hits", {"id": "stack_partial"})["result"]
    stack_pt = r_pt.get("hits", [{}])[0].get("stack")
    qword_slots = list(rt.globals()["__qword_slot_calls"].values())
    check("captureStack backfills uncovered slots after partial bulk read without re-reading slot 0",
          stack_pt == ["0x177665544332211", None, "0x00003333"] and qword_slots == [0x700008, 0x700010],
          (stack_pt, qword_slots))

    rt.execute('''
        _G.__stack_partial_mode = false
        _G.__force_stack_bulk_fail = true
        _G.__stack_qword_map = {}
    ''')
    bp_stack_all_nil = REGION_A + 0x3760
    call("set_breakpoint", {
        "address": hex(bp_stack_all_nil),
        "id": "stack_all_nil",
        "capture_registers": False,
        "capture_stack": True,
        "stack_depth": 3,
    })
    rt.globals()["__bp_callbacks"][bp_stack_all_nil]()
    r_an = call("get_breakpoint_hits", {"id": "stack_all_nil"})["result"]
    stack_an = r_an.get("hits", [{}])[0].get("stack")
    check("captureStack returns empty array when all slots fail",
          stack_an == [], stack_an)

    section("[hardening] HEX_BYTE output & strict RFC 3629 UTF-8 sanitization")
    rt.execute('_G.getPreviousOpcode = function(addr) return addr - 1 end')
    r_mem = call("read_memory", {"address": hex(REGION_A + NEEDLE_A_OFF), "size": 7})["result"]
    check("read_memory HEX_BYTE output", r_mem.get("data") == "48 8B 05 DE AD BE EF", r_mem)
    r_info = call("get_instruction_info", {"address": hex(REGION_A + NEEDLE_A_OFF)})["result"]
    check("get_instruction_info HEX_BYTE output", r_info.get("bytes") == "48", r_info)
    r_dis = call("disassemble", {"address": hex(REGION_A + NEEDLE_A_OFF), "count": 2})["result"]
    check("disassemble HEX_BYTE output",
          [ins.get("bytes") for ins in r_dis.get("instructions", [])] == ["48", "8B"], r_dis)

    rt.execute('''
        _G.__str_cases = {
            ascii = "Hello, World! ~123",
            tabs_ctrl = "A\\tB\\nC\\rD" .. string.char(0x00, 0x1F, 0x7F) .. "Z",
            valid_utf8 = string.char(0xE0, 0xA0, 0x80) .. string.char(0xED, 0x9F, 0xBF) ..
                         string.char(0xF0, 0x90, 0x80, 0x80) .. string.char(0xF4, 0x8F, 0xBF, 0xBF),
            overlong_3 = string.char(0xE0, 0x9F, 0xBF) .. "X",
            overlong_4 = string.char(0xF0, 0x8F, 0xBF, 0xBF) .. "X",
            surrogate = string.char(0xED, 0xA0, 0x80, 0xED, 0xBF, 0xBF),
            above_max = string.char(0xF4, 0x90, 0x80, 0x80),
        }
        _G.readString = function(addr) return _G.__str_cases[_G.__str_key] end
    ''')
    rt.globals()["__str_key"] = "ascii"
    r_ascii = call("read_string", {"address": "0x401000"})["result"]
    check("sanitizeForJson printable ASCII fast path",
          r_ascii.get("value") == "Hello, World! ~123" and r_ascii.get("contains_escaped_bytes") is False, r_ascii)
    rt.globals()["__str_key"] = "tabs_ctrl"
    r_ctrl = call("read_string", {"address": "0x401000"})["result"]
    check("sanitizeForJson clean runs + tab/nl/cr spaces + control escapes",
          r_ctrl.get("value") == "A B C D\\x00\\x1F\\x7FZ" and r_ctrl.get("contains_escaped_bytes") is True, r_ctrl)
    rt.globals()["__str_key"] = "valid_utf8"
    r_vutf = call("read_string", {"address": "0x401000"})["result"]
    check("sanitizeForJson allows valid RFC 3629 UTF-8 boundary codepoints",
          r_vutf.get("contains_escaped_bytes") is False and r_vutf.get("length") == 14, r_vutf)
    for k, expected in (
        ("overlong_3", "\\xE0\\x9F\\xBFX"),
        ("overlong_4", "\\xF0\\x8F\\xBF\\xBFX"),
        ("surrogate", "\\xED\\xA0\\x80\\xED\\xBF\\xBF"),
        ("above_max", "\\xF4\\x90\\x80\\x80"),
    ):
        rt.globals()["__str_key"] = k
        rk = call("read_string", {"address": "0x401000"})["result"]
        check("sanitizeForJson rejects " + k,
              rk.get("value") == expected and rk.get("contains_escaped_bytes") is True, rk)

    section("[hardening] JSON trailing garbage via dispatcher")
    env_trail = json.loads(execute('{"jsonrpc":"2.0","method":"ping","id":1} trailing'))
    check("dispatcher rejects JSON with trailing garbage -> -32700",
          env_trail.get("error", {}).get("code") == -32700, env_trail)

    section("[hardening] tickDiffMs wraparound across 0xFFFFFFFF -> 0")
    execute_w, rt_w = build_runtime()
    rt_w.execute('''
        _G.__ticks = {0xFFFFFF00, 0x00000100, 0x00000100}
        _G.__t_idx = 0
        _G.getTickCount = function()
            _G.__t_idx = math.min(_G.__t_idx + 1, #_G.__ticks)
            return _G.__ticks[_G.__t_idx]
        end
    ''')
    rt_w.globals()["__CE_MCP_BRIDGE_STATE"]["connected"] = True
    r_st_wrap = json.loads(execute_w(json.dumps({"jsonrpc": "2.0", "method": "status", "params": {}, "id": 1})))["result"]
    check("status tickDiffMs handles 0xFFFFFF00 -> 0x100 wraparound (512ms)",
          r_st_wrap.get("client_idle_ms") == 512, r_st_wrap.get("client_idle_ms"))

    # AOB scan across wraparound: must NOT immediately truncate when tick wraps
    execute_w2, rt_w2 = build_runtime()
    rt_w2.execute('''
        _G.__ticks = {0xFFFFFF80, 0xFFFFFF80, 0xFFFFFF90, 0x00000010, 0x00000020}
        _G.__t_idx = 0
        _G.getTickCount = function()
            _G.__t_idx = _G.__t_idx + 1
            return _G.__ticks[math.min(_G.__t_idx, #_G.__ticks)]
        end
    ''')
    needle = " ".join("%02X" % b for b in NEEDLE)
    r_wrap_scan = json.loads(execute_w2(json.dumps({
        "jsonrpc": "2.0", "method": "aob_scan",
        "params": {"pattern": needle, "protection": "+X", "time_budget_ms": 500},
        "id": 1,
    })))["result"]
    check("aob_scan completes cleanly across 32-bit tick wraparound",
          r_wrap_scan.get("success") is True and r_wrap_scan.get("count") == 1, r_wrap_scan)

    section("[hardening] scanAobRange anchor-relative offsets, search_string, processMessages pcall")
    execute_aob, rt_aob = build_runtime()
    rt_aob.execute('''
        local baseA = 0x400000
        local sample = {0x00, 0x00, 0x48, 0x8B} -- matches "00 00 48 8B" (anchor 0x48 at off 2, relOffs -2,-1,+1)
        local txt = "Hi"
        local wide_txt = {string.byte("W"), 0, string.byte("Z"), 0}
        local orig_rb = _G.readBytes
        _G.readBytes = function(addr, size, asTable)
            local out = orig_rb(addr, size, asTable)
            for i = 0, size - 1 do
                local a = addr + i
                if a >= baseA + 0x500 and a < baseA + 0x504 then
                    out[i + 1] = sample[(a - (baseA + 0x500)) + 1]
                elseif a >= baseA + 0x600 and a < baseA + 0x602 then
                    out[i + 1] = txt:byte((a - (baseA + 0x600)) + 1)
                elseif a >= baseA + 0x700 and a < baseA + 0x704 then
                    out[i + 1] = wide_txt[(a - (baseA + 0x700)) + 1]
                end
            end
            return out
        end
        _G.processMessages = function() error("ui pump warning") end
    ''')
    r_rel = json.loads(execute_aob(json.dumps({
        "jsonrpc": "2.0", "method": "aob_scan",
        "params": {"pattern": "00 00 48 8B", "start_address": "0x400400", "size": 0x200},
        "id": 1,
    })))["result"]
    check("aob_scan anchor-relative negative/positive relOffs matches & survives processMessages error",
          r_rel.get("success") is True and r_rel.get("count") == 1 and
          r_rel.get("addresses", [{}])[0].get("address", "").upper().endswith("400500"), r_rel)
    r_1b = json.loads(execute_aob(json.dumps({
        "jsonrpc": "2.0", "method": "aob_scan",
        "params": {"pattern": "?? 48 ??", "start_address": "0x4004FF", "size": 0x20},
        "id": 2,
    })))["result"]
    check("aob_scan fixedCount==0 single non-wildcard offset matches",
          r_1b.get("success") is True and r_1b.get("count") == 1 and
          r_1b.get("addresses", [{}])[0].get("address", "").upper().endswith("400501"), r_1b)
    r_2b = json.loads(execute_aob(json.dumps({
        "jsonrpc": "2.0", "method": "aob_scan",
        "params": {"pattern": "?? 00 48 8B ??", "start_address": "0x4004FF", "size": 0x20},
        "id": 3,
    })))["result"]
    check("aob_scan multi-fixed with leading wildcard matches",
          r_2b.get("success") is True and r_2b.get("count") == 1 and
          r_2b.get("addresses", [{}])[0].get("address", "").upper().endswith("400500"), r_2b)
    r_ss = json.loads(execute_aob(json.dumps({
        "jsonrpc": "2.0", "method": "search_string",
        "params": {"string": "WZ", "wide": True, "protection": "+X", "limit": 0, "time_budget_ms": 1},
        "id": 4,
    })))["result"]
    check("search_string wide HEX_BYTE + clamped limit/budget finds match",
          r_ss.get("success") is True and r_ss.get("count") == 1 and
          r_ss.get("addresses", [{}])[0].get("address", "").upper().endswith("400700"), r_ss)

    section("[hardening] invalid start_address rejected & no double lookup")
    rt.execute('''
        _G.__addr_lookups = {}
        _G.__orig_getAddressSafe = _G.getAddressSafe
        _G.getAddressSafe = function(v)
            _G.__addr_lookups[tostring(v)] = (_G.__addr_lookups[tostring(v)] or 0) + 1
            if v == "valid_sym" then return 0x400000 end
            return _G.__orig_getAddressSafe(v)
        end
    ''')
    for method, extra in (
        ("aob_scan", {"pattern": needle, "start_address": "bad_symbol"}),
        ("find_call_references", {"address": "0x400100", "start_address": "bad_symbol"}),
        ("find_references", {"address": "0x400100", "start_address": "bad_symbol"}),
        ("search_string", {"string": "test", "start_address": "bad_symbol"}),
        ("scan_all", {"value": 1, "start_address": "bad_symbol"}),
    ):
        r_bad_sa = call(method, extra)["result"]
        check(method + " rejects unresolvable start_address",
              r_bad_sa.get("success") is False and "Invalid start_address" in r_bad_sa.get("error", ""),
              r_bad_sa)

    rt.execute('_G.__addr_lookups = {}')
    r_sym = call("aob_scan", {"pattern": needle, "start_address": "valid_sym", "size": 0x2000})["result"]
    check("aob_scan resolves string start_address once (no double lookup)",
          r_sym.get("success") is True and rt.globals()["__addr_lookups"]["valid_sym"] == 1,
          (r_sym, rt.globals()["__addr_lookups"]["valid_sym"]))

    section("[hardening] find_references 64-bit high-bit, clamping & pcall(disassemble)")
    execute_ref, rt_ref = build_runtime()
    rt_ref.execute('''
        local target_bytes = {0x00, 0x10, 0x00, 0x00, 0x00, 0x80, 0xFF, 0xFF} -- 0xFFFF800000001000
        local orig_rb = _G.readBytes
        _G.readBytes = function(addr, size, asTable)
            local out = orig_rb(addr, size, asTable)
            for i = 0, size - 1 do
                local a = addr + i
                if a >= 0x401200 and a < 0x401208 then
                    out[i + 1] = target_bytes[(a - 0x401200) + 1]
                end
            end
            return out
        end
        _G.disassemble = function(addr)
            if addr == 0x401200 then error("non-code page") end
            return "nop"
        end
    ''')
    r_ref64 = json.loads(execute_ref(json.dumps({
        "jsonrpc": "2.0", "method": "find_references",
        "params": {"address": "0xFFFF800000001000", "protection": "+X", "limit": 0, "time_budget_ms": 1},
        "id": 1,
    })))["result"]
    check("find_references finds high-bit 64-bit address and wraps disassemble in pcall",
          r_ref64.get("success") is True and r_ref64.get("count") == 1 and
          r_ref64.get("references", [{}])[0].get("address", "").upper().endswith("401200") and
          r_ref64.get("references", [{}])[0].get("instruction") == "???",
          r_ref64)

    section("[hardening] find_call_references scanned_bytes on limit hit & pcall(disassemble)")
    execute_call, rt_call = build_runtime()
    rt_call.execute('''
        local baseA = 0x400000
        local target = 0x400100
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do
                local a = addr + i
                local b = 0
                if a == baseA + 0x10 or a == baseA + 0x30 then b = 0xE8
                elseif (a >= baseA + 0x11 and a <= baseA + 0x14) or (a >= baseA + 0x31 and a <= baseA + 0x34) then
                    local callSite = (a < baseA + 0x20) and (baseA + 0x10) or (baseA + 0x30)
                    local rel = target - (callSite + 5)
                    if rel < 0 then rel = rel + 0x100000000 end
                    local shift = (a - (callSite + 1)) * 8
                    b = math.floor(rel / (2 ^ shift)) % 256
                end
                out[i + 1] = b
            end
            return out
        end
        _G.disassemble = function() error("disasm failed") end
    ''')
    r_call = json.loads(execute_call(json.dumps({
        "jsonrpc": "2.0", "method": "find_call_references",
        "params": {"address": "0x400100", "limit": 1, "start_address": "0x400000", "size": 0x1000},
        "id": 1,
    })))["result"]
    check("find_call_references reports non-zero scanned_bytes on limit hit and survives disassemble error",
          r_call.get("success") is True and r_call.get("count") == 1 and
          r_call.get("scanned_bytes", 0) > 0 and r_call.get("truncated") is True and
          r_call.get("callers", [{}])[0].get("instruction") == "???",
          r_call)

    section("[hardening] analyze_function pcall(disassemble), max_search clamp & read_pointer(_chain) offsets")
    rt.execute('''
        local base = 0x420000
        local fn_bytes = {0x55, 0x48, 0x89, 0xE5, 0xFF, 0x15, 0x00, 0x00, 0x00, 0x00, 0xC3}
        local orig_rb = _G.readBytes
        _G.__max_read_size = 0
        _G.readBytes = function(addr, size, asTable)
            if size > _G.__max_read_size then _G.__max_read_size = size end
            local out = orig_rb(addr, size, asTable)
            for i = 0, size - 1 do
                local a = addr + i
                if a >= base and a < base + #fn_bytes then
                    out[i + 1] = fn_bytes[(a - base) + 1]
                end
            end
            return out
        end
        _G.getInstructionSize = function(addr)
            if addr == base then return 1 end
            if addr == base + 1 then return 3 end
            if addr == base + 4 then return 6 end
            return 1
        end
        _G.disassemble = function() error("bad insn") end
    ''')
    r_af = call("analyze_function", {"address": "0x420004"})["result"]
    check("analyze_function wraps disassemble in pcall for FF /2 indirect calls",
          r_af.get("success") is True and r_af.get("call_count") == 1 and
          r_af.get("calls", [{}])[0].get("instruction") == "???", r_af)
    rt.globals()["__max_read_size"] = 0
    r_fb_clamp = call("find_function_boundaries", {"address": "0x420004", "max_search": 999999999})["result"]
    check("find_function_boundaries clamps max_search to 1048576",
          r_fb_clamp.get("success") is True and r_fb_clamp.get("found") is True and
          rt.globals()["__max_read_size"] <= 1048576, (r_fb_clamp, rt.globals()["__max_read_size"]))

    rt.execute('''
        _G.readPointer = function(addr)
            if addr == 0x401000 then return 0x402000 end
            if addr == 0x402010 then return 0x403000 end
            return 99
        end
    ''')
    r_rp_hex = call("read_pointer", {"base": "0x401000", "offsets": ["0x10", "-0x10"]})["result"]
    check("read_pointer accepts hex string offsets",
          r_rp_hex.get("success") is True and r_rp_hex.get("final_address") == "0x00402FF0", r_rp_hex)
    r_rp_bad = call("read_pointer", {"base": "0x401000", "offsets": ["not_an_int"]})["result"]
    check("read_pointer rejects invalid offset",
          r_rp_bad.get("success") is False and "Invalid offset" in r_rp_bad.get("error", ""), r_rp_bad)
    r_rpc_hex = call("read_pointer_chain", {"base": "0x401000", "offsets": ["0x10", "-0x10"]})["result"]
    check("read_pointer_chain accepts hex string offsets",
          r_rpc_hex.get("success") is True and r_rpc_hex.get("final_address") == "0x00402FF0", r_rpc_hex)
    r_rpc_bad = call("read_pointer_chain", {"base": "0x401000", "offsets": [1.5]})["result"]
    check("read_pointer_chain rejects non-integer offset",
          r_rpc_bad.get("success") is False and "Invalid offset" in r_rpc_bad.get("error", ""), r_rpc_bad)

    section("[hardening] enum_memory_regions_full refresh, total_regions, truncated & RW+GUARD")
    execute_reg, rt_reg = build_runtime()
    rt_reg.execute('''
        _G.__enum_calls = 0
        _G.__tick_reg = 1000
        _G.getTickCount = function() return _G.__tick_reg end
        _G.enumMemoryRegions = function()
            _G.__enum_calls = _G.__enum_calls + 1
            return {
                {BaseAddress = 0x400000, AllocationBase = 0x400000, RegionSize = 0x1000, State = 0x1000, Protect = 0x104, Type = 0x20000},
                {BaseAddress = 0x500000, AllocationBase = 0x500000, RegionSize = 0x1000, State = 0x1000, Protect = 0x220, Type = 0x20000},
                {BaseAddress = 0x600000, AllocationBase = 0x600000, RegionSize = 0x1000, State = 0x2000, Protect = 0x01,  Type = 0x20000},
            }
        end
    ''')
    r_reg1 = json.loads(execute_reg(json.dumps({
        "jsonrpc": "2.0", "method": "enum_memory_regions_full", "params": {"max": 2}, "id": 1
    })))["result"]
    check("enum_memory_regions_full decodes RW+GUARD and RX+NOCACHE",
          r_reg1.get("success") is True and
          r_reg1.get("regions", [{}])[0].get("protect_string") == "RW+GUARD" and
          r_reg1.get("regions", [{}, {}])[1].get("protect_string") == "RX+NOCACHE", r_reg1)
    check("enum_memory_regions_full reports total_regions and truncated",
          r_reg1.get("count") == 2 and r_reg1.get("total_regions") == 3 and r_reg1.get("truncated") is True, r_reg1)
    json.loads(execute_reg(json.dumps({
        "jsonrpc": "2.0", "method": "enum_memory_regions_full", "params": {"max": 5}, "id": 2
    })))
    check("enum_memory_regions_full uses cache when refresh is false",
          rt_reg.globals()["__enum_calls"] == 1, rt_reg.globals()["__enum_calls"])
    r_reg_ref = json.loads(execute_reg(json.dumps({
        "jsonrpc": "2.0", "method": "enum_memory_regions_full", "params": {"max": 5, "refresh": True}, "id": 3
    })))["result"]
    check("enum_memory_regions_full honors refresh=True and decodes NOACCESS",
          rt_reg.globals()["__enum_calls"] == 2 and
          r_reg_ref.get("regions", [{}, {}, {}])[2].get("protect_string") == "NOACCESS",
          (rt_reg.globals()["__enum_calls"], r_reg_ref))

    section("[hardening] scan_all, next_scan, write_*, thread_list, dissect_structure")
    rt.execute('''
        _G.vtByte = 0; _G.vtWord = 1; _G.vtDword = 2; _G.vtQword = 3
        _G.vtSingle = 4; _G.vtDouble = 5; _G.vtString = 6
        _G.rtRounded = 0; _G.fsmNotAligned = 0
        _G.soExactValue = 0; _G.soIncreasedValue = 1; _G.soDecreasedValue = 2
        _G.soChanged = 3; _G.soUnchanged = 4; _G.soBiggerThan = 5; _G.soSmallerThan = 6
        _G.__ms_destroyed = 0
        _G.__fl_destroyed = 0
        _G.__next_scan_calls = {}
        _G.__force_fl_init_err = false
        _G.createMemScan = function()
            return {
                firstScan = function() end,
                nextScan = function(opt, rt_, val)
                    table.insert(_G.__next_scan_calls, {opt = opt, val = val})
                end,
                waitTillDone = function() end,
                destroy = function() _G.__ms_destroyed = _G.__ms_destroyed + 1 end,
            }
        end
        _G.createFoundList = function()
            return {
                initialize = function()
                    if _G.__force_fl_init_err then error("fl init failed") end
                end,
                getCount = function() return 3 end,
                destroy = function() _G.__fl_destroyed = _G.__fl_destroyed + 1 end,
            }
        end
    ''')
    check("scan_all rejects unknown type",
          call("scan_all", {"value": 100, "type": "bogus_type"})["result"].get("success") is False)
    rt.globals()["__force_fl_init_err"] = True
    r_sa_err = call("scan_all", {"value": 100, "type": "dword"})["result"]
    check("scan_all destroys ms and fl on error",
          r_sa_err.get("success") is False and
          rt.globals()["__ms_destroyed"] == 1 and rt.globals()["__fl_destroyed"] == 1,
          (r_sa_err, rt.globals()["__ms_destroyed"], rt.globals()["__fl_destroyed"]))
    rt.globals()["__force_fl_init_err"] = False
    r_sa_ok = call("scan_all", {"value": 100, "type": "dword"})["result"]
    check("scan_all succeeds cleanly", r_sa_ok.get("success") is True and r_sa_ok.get("count") == 3, r_sa_ok)

    check("next_scan rejects unknown scan_type",
          call("next_scan", {"value": 1, "scan_type": "invalid"})["result"].get("success") is False)
    for st in ("exact", "bigger", "smaller"):
        check("next_scan " + st + " rejects nil value",
              call("next_scan", {"scan_type": st})["result"].get("success") is False)
    call("next_scan", {"value": 42, "scan_type": "bigger"})
    call("next_scan", {"value": 99, "scan_type": "smaller"})
    nsc = rt.globals()["__next_scan_calls"]
    check("next_scan bigger and smaller pass tostring(value)",
          nsc[1]["opt"] == 5 and nsc[1]["val"] == "42" and nsc[2]["opt"] == 6 and nsc[2]["val"] == "99",
          (nsc[1]["opt"], nsc[1]["val"], nsc[2]["opt"], nsc[2]["val"]))

    fl_dest_before = rt.globals()["__fl_destroyed"]
    rt.globals()["__force_fl_init_err"] = True
    r_ns_err = call("next_scan", {"value": 10, "scan_type": "exact"})["result"]
    check("next_scan destroys newly created fl on error",
          r_ns_err.get("success") is False and rt.globals()["__fl_destroyed"] == fl_dest_before + 2,
          (r_ns_err, rt.globals()["__fl_destroyed"], fl_dest_before))
    rt.globals()["__force_fl_init_err"] = False

    rt.execute('''
        _G.writeInteger = function() return false end
        _G.writeBytes = function() return false end
        _G.writeString = function() return false end
    ''')
    check("write_integer returns success=False when CE write returns false",
          call("write_integer", {"address": "0x401000", "value": 5})["result"].get("success") is False)
    check("write_memory returns success=False when CE write returns false",
          call("write_memory", {"address": "0x401000", "bytes": [0x90]})["result"].get("success") is False)
    check("write_string returns success=False when CE write returns false",
          call("write_string", {"address": "0x401000", "value": "hi"})["result"].get("success") is False)
    for bad_bytes in ([], "not_a_list", [-1], [256], [1.5], ["90"], [0] * 65537):
        check("write_memory rejects invalid bytes " + repr(bad_bytes)[:24],
              call("write_memory", {"address": "0x401000", "bytes": bad_bytes})["result"].get("success") is False)

    rt.execute('''
        _G.__list_destroyed = 0
        _G.createStringlist = function()
            return { destroy = function() _G.__list_destroyed = _G.__list_destroyed + 1 end }
        end
        _G.getThreadlist = function() error("threadlist error") end
        _G.__struct_destroyed = 0
        _G.createStructure = function()
            return {
                autoGuess = function() end,
                Count = 1,
                Element = setmetatable({}, { __index = function() error("elem error") end }),
                destroy = function() _G.__struct_destroyed = _G.__struct_destroyed + 1 end,
            }
        end
    ''')
    r_tl = call("get_thread_list")["result"]
    check("get_thread_list destroys list on error",
          r_tl.get("success") is False and rt.globals()["__list_destroyed"] == 1,
          (r_tl, rt.globals()["__list_destroyed"]))
    r_ds = call("dissect_structure", {"address": "0x401000"})["result"]
    check("dissect_structure destroys struct on error",
          r_ds.get("success") is False and rt.globals()["__struct_destroyed"] == 1,
          (r_ds, rt.globals()["__struct_destroyed"]))

    section("[hardening] DBVM watch compaction, buffered merge, disasm cache, R8..R15")
    execute_db, rt_db = build_runtime()
    rt_db.execute('''
        _G.dbk_initialized = function() return true end
        _G.dbvm_initialized = function() return true end
        _G.dbk_getPhysicalAddress = function() return 0x123000 end
        _G.__start_max_entries = nil
        _G.dbvm_watch_writes = function(phys, sz, opts, maxE)
            _G.__start_max_entries = maxE
            return 9
        end
        _G.__disasm_calls = 0
        _G.disassemble = function(addr)
            _G.__disasm_calls = _G.__disasm_calls + 1
            if addr == 0x401020 then error("disasm fail") end
            return "mov [rax],edx"
        end
        _G.__dbvm_batches = {
            {{RIP = 0x401000, RAX = 1, R8 = 0x88, R15 = 0x15}},
            {{RIP = 0x401000, RAX = 2, R8 = 0x89, R15 = 0x16}, {RIP = 0x401020, RAX = 3, R9 = 0x99}},
        }
        _G.__dbvm_idx = 0
        _G.dbvm_watch_retrievelog = function()
            _G.__dbvm_idx = _G.__dbvm_idx + 1
            return _G.__dbvm_batches[_G.__dbvm_idx] or {}
        end
        _G.dbvm_watch_disable = function() return true end
    ''')
    json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "start_dbvm_watch",
        "params": {"address": "0x402000", "mode": "w", "max_entries": 9999999}, "id": 1
    })))
    check("start_dbvm_watch clamps max_entries to 100000",
          rt_db.globals()["__start_max_entries"] == 100000, rt_db.globals()["__start_max_entries"])
    json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "poll_dbvm_watch",
        "params": {"address": "0x402000", "clear": False}, "id": 2
    })))
    r_stop = json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "stop_dbvm_watch",
        "params": {"address": "0x402000"}, "id": 3
    })))["result"]
    check("stop_dbvm_watch merges buffered_logs with final drain",
          r_stop.get("success") is True and r_stop.get("hit_count") == 3, r_stop)
    check("stop_dbvm_watch caches disassemble per unique RIP (1 call per unique RIP)",
          rt_db.globals()["__disasm_calls"] == 2 and
          r_stop["hits"][0]["instruction"] == "mov [rax],edx" and
          r_stop["hits"][1]["instruction"] == "mov [rax],edx" and
          r_stop["hits"][2]["instruction"] == "???",
          (rt_db.globals()["__disasm_calls"], r_stop))
    check("stop_dbvm_watch includes R8..R15 in registers",
          r_stop["hits"][0]["registers"].get("R8") == "0x00000088" and
          r_stop["hits"][0]["registers"].get("R15") == "0x00000015" and
          r_stop["hits"][2]["registers"].get("R9") == "0x00000099", r_stop["hits"])

    # Poll compaction O(N) test (> 10,000 entries)
    rt_db.execute('''
        _G.__big_batch = {}
        for i = 1, 6000 do _G.__big_batch[i] = {RIP = 0x401000, RAX = i} end
        _G.__big_batch2 = {}
        for i = 1, 6000 do _G.__big_batch2[i] = {RIP = 0x401000, RAX = 6000 + i} end
        _G.__dbvm_batches = {_G.__big_batch, _G.__big_batch2}
        _G.__dbvm_idx = 0
    ''')
    json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "start_dbvm_watch",
        "params": {"address": "0x402100", "mode": "w"}, "id": 4
    })))
    json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "poll_dbvm_watch",
        "params": {"address": "0x402100", "clear": False, "max_results": 1}, "id": 5
    })))
    r_comp = json.loads(execute_db(json.dumps({
        "jsonrpc": "2.0", "method": "poll_dbvm_watch",
        "params": {"address": "0x402100", "clear": False, "max_results": 1}, "id": 6
    })))["result"]
    check("poll_dbvm_watch compacts buffer cleanly at 10,000 cap retaining newest entries",
          r_comp.get("buffered_total") == 10000 and r_comp.get("hits", [{}])[0].get("RAX") == "0x000007D1",
          (r_comp.get("buffered_total"), r_comp.get("hits")))

    section("[hardening] PipeWorker writeBytes/writeString verification")
    execute_pw, rt_pw = build_runtime()
    rt_pw.execute('''
        _G.__pw_logs = {}
        _G.log = nil
        local orig_print = _G.print
        _G.print = function(s) table.insert(_G.__pw_logs, tostring(s)) end
        _G.__pw_worker_fn = nil
        _G.createThread = function(fn)
            _G.__pw_worker_fn = fn
            return { Terminated = false, terminate = function() end, destroy = function() end }
        end
        _G.__pw_write_mode = "short_header"
        _G.__pw_write_string_calls = 0
        _G.__pw_disconnects = 0
        _G.createPipe = function()
            local req = '{"jsonrpc":"2.0","method":"ping","id":1,"auth_token":"offline-suite-token"}'
            local n = #req
            local sent = false
            local p
            p = {
                Connected = true,
                acceptConnection = function() end,
                readBytes = function()
                    if sent then p.Connected = false; return nil end
                    sent = true
                    return {n % 256, math.floor(n/256) % 256, math.floor(n/65536) % 256, 0}
                end,
                readString = function() return req end,
                writeBytes = function()
                    if _G.__pw_write_mode == "short_header" then return 2 end
                    if _G.__pw_write_mode == "header_nil" then return nil end
                    return 4
                end,
                writeString = function(s)
                    _G.__pw_write_string_calls = _G.__pw_write_string_calls + 1
                    if _G.__pw_write_mode == "body_false" then return false end
                    if _G.__pw_write_mode == "body_nil" then return nil end
                    if _G.__pw_write_mode == "ok" then return #s end
                    return 0
                end,
                disconnect = function() _G.__pw_disconnects = _G.__pw_disconnects + 1 end,
                destroy = function() end,
            }
            return p
        end
    ''')
    st_pw = rt_pw.globals()["__CE_MCP_BRIDGE_STATE"]
    st_pw["workerThread"] = None
    st_pw["workerDone"] = True
    rt_pw.globals()["StartMCPBridge"](True)
    fake_thread = rt_pw.eval('''(function()
        local calls = 0
        local t = {
            Terminated = false,
            synchronize = function(cb) cb() end,
        }
        return t
    end)()''')
    # Run one iteration by terminating inside sleep()
    rt_pw.execute('''
        _G.sleep = function() _G.__pw_thread_obj.Terminated = true end
        _G.__pw_thread_obj = ...
    ''', fake_thread)
    rt_pw.globals()["__pw_worker_fn"](fake_thread)
    logs_1 = list(rt_pw.globals()["__pw_logs"].values())
    check("PipeWorker detects short writeBytes header (< 4)",
          any("writeBytes failed" in s for s in logs_1) and st_pw["workerWriting"] is False, logs_1)

    rt_pw.execute('_G.__pw_logs = {}; _G.__pw_write_string_calls = 0; _G.__pw_write_mode = "header_nil"')
    fake_thread_hn = rt_pw.eval('{ Terminated = false, synchronize = function(cb) cb() end }')
    rt_pw.execute('_G.__pw_thread_obj = ...', fake_thread_hn)
    rt_pw.globals()["__pw_worker_fn"](fake_thread_hn)
    logs_hn = list(rt_pw.globals()["__pw_logs"].values())
    check("PipeWorker detects nil writeBytes header and skips writeString",
          any("writeBytes failed (nil)" in s for s in logs_hn) and
          st_pw["workerWriting"] is False and
          rt_pw.globals()["__pw_write_string_calls"] == 0,
          (logs_hn, rt_pw.globals()["__pw_write_string_calls"]))

    rt_pw.execute('_G.__pw_logs = {}; _G.__pw_write_string_calls = 0; _G.__pw_write_mode = "body_false"')
    fake_thread2 = rt_pw.eval('{ Terminated = false, synchronize = function(cb) cb() end }')
    rt_pw.execute('_G.__pw_thread_obj = ...', fake_thread2)
    rt_pw.globals()["__pw_worker_fn"](fake_thread2)
    logs_2 = list(rt_pw.globals()["__pw_logs"].values())
    check("PipeWorker detects writeString returning false",
          any("writeString failed" in s for s in logs_2) and st_pw["workerWriting"] is False, logs_2)

    rt_pw.execute('_G.__pw_logs = {}; _G.__pw_write_string_calls = 0; _G.__pw_write_mode = "body_nil"')
    fake_thread_bn = rt_pw.eval('{ Terminated = false, synchronize = function(cb) cb() end }')
    rt_pw.execute('_G.__pw_thread_obj = ...', fake_thread_bn)
    rt_pw.globals()["__pw_worker_fn"](fake_thread_bn)
    logs_bn = list(rt_pw.globals()["__pw_logs"].values())
    check("PipeWorker detects writeString returning nil",
          any("writeString failed (nil)" in s for s in logs_bn) and st_pw["workerWriting"] is False, logs_bn)

    rt_pw.execute('_G.__pw_logs = {}; _G.__pw_write_string_calls = 0; _G.__pw_write_mode = "ok"')
    fake_thread_ok = rt_pw.eval('{ Terminated = false, synchronize = function(cb) cb() end }')
    rt_pw.execute('_G.__pw_thread_obj = ...', fake_thread_ok)
    rt_pw.globals()["__pw_worker_fn"](fake_thread_ok)
    logs_ok = list(rt_pw.globals()["__pw_logs"].values())
    check("PipeWorker succeeds when writeBytes=4 and writeString=#response",
          not any("writeBytes failed" in s or "writeString failed" in s for s in logs_ok) and
          st_pw["workerWriting"] is False and
          rt_pw.globals()["__pw_write_string_calls"] == 1,
          (logs_ok, rt_pw.globals()["__pw_write_string_calls"]))

    section("[hardening] Codex review fixes: writeBytes count, auth token, call cursor, null offsets")
    execute_cx, rt_cx = build_runtime()
    cx_id = [0]

    def call_cx(method, params=None, auth_token="offline-suite-token"):
        cx_id[0] += 1
        req = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": cx_id[0]}
        if auth_token is not None:
            req["auth_token"] = auth_token
        return json.loads(execute_cx(json.dumps(req), authenticate=False))

    # 1. writeBytes native byte-count checks (0, partial, nil, false, exact)
    rt_cx.execute('_G.__wb_ret = 0; _G.writeBytes = function() return _G.__wb_ret end')
    r_wb0 = call_cx("write_memory", {"address": "0x401000", "bytes": [0x90, 0x90, 0xC3]})["result"]
    check("write_memory fails when writeBytes returns 0",
          r_wb0.get("success") is False and r_wb0.get("bytes_written") == 0 and r_wb0.get("bytes_requested") == 3, r_wb0)

    rt_cx.globals()["__wb_ret"] = 2
    r_wbp = call_cx("write_memory", {"address": "0x401000", "bytes": [0x90, 0x90, 0xC3]})["result"]
    check("write_memory fails on partial writeBytes count (2 of 3)",
          r_wbp.get("success") is False and r_wbp.get("bytes_written") == 2 and r_wbp.get("bytes_requested") == 3, r_wbp)

    rt_cx.globals()["__wb_ret"] = None
    r_wbn = call_cx("write_memory", {"address": "0x401000", "bytes": [0x90]})["result"]
    check("write_memory fails when writeBytes returns nil", r_wbn.get("success") is False, r_wbn)

    rt_cx.globals()["__wb_ret"] = 3
    r_wbok = call_cx("write_memory", {"address": "0x401000", "bytes": [0x90, 0x90, 0xC3]})["result"]
    check("write_memory succeeds when writeBytes returns exact count",
          r_wbok.get("success") is True and r_wbok.get("bytes_written") == 3, r_wbok)

    # 2. find_call_references limit cursor resumes at first unexamined byte and finds 2nd caller
    rt_cx.execute('''
        local baseA = 0x400000
        local target = 0x400100
        local call1 = baseA + 0x20
        local call2 = baseA + 0x30
        local function encodeCall(mem, callSite)
            mem[callSite] = 0xE8
            local rel = target - (callSite + 5)
            if rel < 0 then rel = rel + 0x100000000 end
            for b = 0, 3 do
                mem[callSite + 1 + b] = math.floor(rel / (2 ^ (b * 8))) % 256
            end
        end
        local mem = {}
        encodeCall(mem, call1)
        encodeCall(mem, call2)
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do out[i + 1] = mem[addr + i] or 0 end
            return out
        end
    ''')
    r_c1 = call_cx("find_call_references", {
        "address": "0x400100", "start_address": "0x400000", "size": 0x100, "limit": 1,
    })["result"]
    r_c2 = call_cx("find_call_references", {
        "address": "0x400100", "start_address": r_c1.get("next_start_address"), "size": 0x100, "limit": 1,
    })["result"]
    check("find_call_references limit=1 cursor resumes and finds second caller in same window",
          r_c1.get("count") == 1 and r_c1["callers"][0]["caller_address"] == "0x00400020" and
          r_c1.get("next_start_address") == "0x00400021" and
          r_c2.get("count") == 1 and r_c2["callers"][0]["caller_address"] == "0x00400030",
          (r_c1, r_c2))

    # 3. Pointer offset arrays with JSON null holes are rejected instead of truncated
    rt_cx.execute('_G.readPointer = function(addr) return addr + 0x100 end')
    for method in ("read_pointer", "read_pointer_chain"):
        for raw_offsets in ("[16, null, 32]", "[16, null]", "[null]"):
            payload_str = (
                '{"jsonrpc":"2.0","method":"' + method + '","params":{"base":"0x401000","address":"0x401000","offsets":'
                + raw_offsets + '},"id":99}'
            )
            res = json.loads(execute_cx(payload_str))["result"]
            check(f"{method} rejects null hole offsets {raw_offsets}",
                  res.get("success") is False and "null" in res.get("error", "").lower(), res)

    # 4. Required CE_MCP_AUTH_TOKEN authentication
    rt_cx.globals()["CE_MCP_AUTH_TOKEN"] = "s3cr3t-token"
    env_no_tok = call_cx("ping", auth_token=None)
    env_bad_tok = call_cx("ping", auth_token="wrong-token")
    env_ok_tok = call_cx("ping", auth_token="s3cr3t-token")
    env_status = call_cx("status", auth_token="s3cr3t-token")
    check("CE_MCP_AUTH_TOKEN rejects missing token with -32001",
          env_no_tok.get("error", {}).get("code") == -32001, env_no_tok)
    check("CE_MCP_AUTH_TOKEN rejects wrong token with -32001",
          env_bad_tok.get("error", {}).get("code") == -32001, env_bad_tok)
    check("CE_MCP_AUTH_TOKEN accepts matching token",
          env_ok_tok.get("result", {}).get("success") is True, env_ok_tok)
    check("status reports auth_required=True without leaking token",
          env_status.get("result", {}).get("auth_required") is True and "s3cr3t-token" not in json.dumps(env_status),
          env_status)
    rt_cx.globals()["CE_MCP_AUTH_TOKEN"] = "offline-suite-token"


def test_large_object_scan_and_async_memscan():
    section("[v11.7] scan_objects: table, chunked_table, foundlist, addresses, memory")
    execute, rt = build_runtime()
    req_id = [0]

    def call(method, params=None):
        req_id[0] += 1
        req = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": req_id[0]}
        return json.loads(execute(json.dumps(req)))["result"]

    # Build a synthetic 64-bit process memory map with:
    # - Module 0x140000000..0x140100000 containing vtables 0x140010000 (APlayer) and 0x140020000 (AEnemy)
    # - Objects at 0x20000000 + k * 0x100 with:
    #   +0x00: qword vtable
    #   +0x08: dword flags
    #   +0x0C: float hp
    #   +0x10: qword owner ptr
    #   +0x20: ASCII name string
    # - Strided pointer table at 0x30000000 (stride=24, 6 entries: obj0, nil, obj1, 0x123(bad), obj2, obj3)
    # - Inline struct table at 0x31000000 (stride=16, 4 entries: dword id, float score, qword tag)
    # - 2-level chunked_table (FUObjectArray) at 0x32000000 (chunk_elements=4, 3 chunks, chunk 1 = nil)
    # - Multi-region heap for memory mode including an object at chunk boundary 0x4001FFFC (alignment=4)
    rt.execute('''
        local mem = {}
        local function writeU32(addr, v)
            if v < 0 then v = v + 0x100000000 end
            mem[addr]     = v & 0xFF
            mem[addr + 1] = (v >> 8) & 0xFF
            mem[addr + 2] = (v >> 16) & 0xFF
            mem[addr + 3] = (v >> 24) & 0xFF
        end
        local function writeU64(addr, v)
            for i = 0, 7 do
                mem[addr + i] = (v >> (i * 8)) & 0xFF
            end
        end
        local function writeF32(addr, f)
            local s = string.pack("<f", f)
            for i = 1, 4 do mem[addr + i - 1] = s:byte(i) end
        end
        local function writeAscii(addr, s)
            for i = 1, #s do mem[addr + i - 1] = s:byte(i) end
            mem[addr + #s] = 0
        end

        local VT_PLAYER = 0x140010000
        local VT_ENEMY  = 0x140020000
        local VT_JUNK   = 0x555500000 -- outside any loaded module
        local OWNER_PTR = 0x21000000

        local objs = {
            { addr = 0x20000100, vt = VT_PLAYER, flags = 0x05, hp = 100.0, owner = OWNER_PTR, name = "HeroOne" },
            { addr = 0x20000200, vt = VT_PLAYER, flags = 0x05, hp = 0/0,   owner = OWNER_PTR, name = "NaNHero" },
            { addr = 0x20000300, vt = VT_ENEMY,  flags = 0x01, hp = 50.0,  owner = OWNER_PTR, name = "Goblin" },
            { addr = 0x20000400, vt = VT_PLAYER, flags = 0x07, hp = 85.5,  owner = OWNER_PTR, name = "HeroTwo" },
            { addr = 0x20000500, vt = VT_PLAYER, flags = 0x05, hp = 120.0, owner = OWNER_PTR, name = "HeroThree" },
        }
        for _, o in ipairs(objs) do
            writeU64(o.addr + 0x00, o.vt)
            writeU32(o.addr + 0x08, o.flags)
            writeF32(o.addr + 0x0C, o.hp)
            writeU64(o.addr + 0x10, o.owner)
            writeAscii(o.addr + 0x20, o.name)
        end

        -- Strided pointer table (stride=24, 6 slots)
        local tbl = 0x30000000
        writeU64(tbl + 0 * 24, 0x20000100)
        writeU64(tbl + 1 * 24, 0)
        writeU64(tbl + 2 * 24, 0x20000200) -- NaN hp
        writeU64(tbl + 3 * 24, 0x123)      -- implausible pointer
        writeU64(tbl + 4 * 24, 0x20000300) -- Enemy
        writeU64(tbl + 5 * 24, 0x20000400) -- HeroTwo

        -- Inline struct table (stride=16, 4 items, deref=false)
        local inl = 0x31000000
        for i = 0, 3 do
            writeU32(inl + i * 16 + 0, 100 + i)
            writeF32(inl + i * 16 + 4, 10.0 * (i + 1))
            writeU64(inl + i * 16 + 8, OWNER_PTR + i * 0x10)
        end

        -- Chunked table (FUObjectArray): chunk_elements=4, stride=24, 3 chunks (total=12)
        local chunks = 0x32000000
        local c0 = 0x32010000
        local c2 = 0x32030000
        writeU64(chunks + 0 * 8, c0)
        writeU64(chunks + 1 * 8, 0) -- NULL chunk 1
        writeU64(chunks + 2 * 8, c2)
        writeU64(c0 + 0 * 24, 0x20000100) -- idx 0
        writeU64(c0 + 2 * 24, 0x20000400) -- idx 2
        writeU64(c2 + 1 * 24, 0x20000500) -- idx 9

        -- Memory-mode heap region: 0x40000000 (size 0x28000 > 128 KB chunkSize!)
        -- Place a junk non-module vtable at 0x40000040, real player at 0x40000100,
        -- another real player right at chunk boundary 0x4001FFFC (alignment=4!),
        -- and a second region 0x41000000 with player at 0x41000080.
        writeU64(0x40000040, VT_JUNK)
        writeU32(0x40000048, 0x05)
        writeF32(0x4000004C, 99.0)

        writeU64(0x40000100, VT_PLAYER)
        writeU32(0x40000108, 0x05)
        writeF32(0x4000010C, 95.0)
        writeU64(0x40000110, OWNER_PTR)

        writeU64(0x4001FFFC, VT_PLAYER)
        writeU32(0x4001FFFC + 8, 0x05)
        writeF32(0x4001FFFC + 12, 88.0)
        writeU64(0x4001FFFC + 16, OWNER_PTR)

        writeU64(0x41000080, VT_PLAYER)
        writeU32(0x41000088, 0x05)
        writeF32(0x4100008C, 77.0)
        writeU64(0x41000090, OWNER_PTR)

        _G.__obj_read_calls = 0
        _G.__obj_rtti_calls = 0
        _G.targetIs64Bit = function() return true end
        _G.getOpenedProcessID = function() return 4242 end
        _G.enumModules = function()
            return { { Name = "game.exe", Address = 0x140000000, Size = 0x100000 } }
        end
        _G.enumMemoryRegions = function()
            return {
                { BaseAddress = 0x40000000, RegionSize = 0x28000, State = 0x1000, Protect = 0x04 },
                { BaseAddress = 0x41000000, RegionSize = 0x1000,  State = 0x1000, Protect = 0x04 },
            }
        end
        _G.readBytes = function(addr, size, asTable)
            _G.__obj_read_calls = _G.__obj_read_calls + 1
            local out = {}
            for i = 0, size - 1 do out[i + 1] = mem[addr + i] or 0 end
            return out
        end
        _G.readPointer = function(addr)
            local v = 0
            for i = 0, 7 do v = v | ((mem[addr + i] or 0) << (i * 8)) end
            return v
        end
        _G.readString = function(addr, maxLen, wide)
            local bytes = {}
            for i = 0, (maxLen or 64) - 1 do
                local b = mem[addr + i] or 0
                if b == 0 then break end
                bytes[#bytes + 1] = string.char(b)
            end
            return table.concat(bytes)
        end
        _G.getRTTIClassName = function(addr)
            _G.__obj_rtti_calls = _G.__obj_rtti_calls + 1
            local vt = _G.readPointer(addr)
            if vt == VT_PLAYER then return "APlayerCharacter" end
            if vt == VT_ENEMY then return "AEnemyPawn" end
            return nil
        end
    ''')

    # 1. Table mode (deref=True): NaN rejected, mask_eq + float between + string contains + RTTI cache + pagination
    r_t1 = call("scan_objects", {
        "mode": "table",
        "table_address": "0x30000000",
        "count": 6,
        "stride": 24,
        "rtti_contains": "player",
        "filters": [
            {"offset": 0x08, "type": "dword", "op": "mask_eq", "mask": 0x05, "value": 0x05},
            {"offset": 0x0C, "type": "float", "op": "between", "value": 50.0, "value2": 150.0},
            {"offset": 0x10, "type": "pointer", "op": "valid_ptr"},
            {"offset": 0x20, "type": "string", "op": "contains", "value": "hero"},
        ],
        "extract": [
            {"name": "hp", "offset": 0x0C, "type": "float"},
            {"name": "owner", "offset": 0x10, "type": "pointer"},
            {"name": "name", "offset": 0x20, "type": "string"},
        ],
        "limit": 1,
    })
    r_t2 = call("scan_objects", {
        "mode": "table",
        "table_address": "0x30000000",
        "count": 6,
        "stride": 24,
        "cursor": r_t1.get("next_cursor"),
        "rtti_contains": "player",
        "filters": [
            {"offset": 0x08, "type": "dword", "op": "mask_eq", "mask": 0x05, "value": 0x05},
            {"offset": 0x0C, "type": "float", "op": "between", "value": 50.0, "value2": 150.0},
        ],
        "extract": [{"name": "name", "offset": 0x20, "type": "string"}],
        "limit": 5,
    })
    check("table mode finds index 0 with extracted fields and stops at limit=1",
          r_t1.get("success") is True and r_t1.get("count") == 1 and
          r_t1["matches"][0]["index"] == 0 and r_t1["matches"][0]["rtti"] == "APlayerCharacter" and
          r_t1["matches"][0]["fields"]["name"] == "HeroOne" and
          r_t1["matches"][0]["fields"]["hp"] == 100.0 and
          r_t1.get("next_cursor") == 1 and r_t1.get("done") is False, r_t1)
    check("table mode cursor resume rejects NaN/Enemy, caches RTTI, and finds index 5",
          r_t2.get("success") is True and r_t2.get("count") == 1 and
          r_t2["matches"][0]["index"] == 5 and r_t2["matches"][0]["fields"]["name"] == "HeroTwo" and
          r_t2.get("rtti_cache_hits", 0) >= 1 and r_t2.get("done") is True, r_t2)

    # 2. Table mode (deref=False) inline struct array uses single bulk readBytes!
    rt.globals()["__obj_read_calls"] = 0
    r_inl = call("scan_objects", {
        "mode": "table",
        "table_address": "0x31000000",
        "count": 4,
        "stride": 16,
        "deref": False,
        "filters": [
            {"offset": 0, "type": "dword", "op": "ge", "value": 102},
            {"offset": 4, "type": "float", "op": "gt", "value": 25.0},
        ],
        "extract": [
            {"name": "id", "offset": 0, "type": "dword"},
            {"name": "score", "offset": 4, "type": "float"},
        ],
    })
    check("inline struct table (deref=False) matches items 2 and 3 in 1 bulk readBytes",
          r_inl.get("success") is True and r_inl.get("count") == 2 and
          [m["index"] for m in r_inl["matches"]] == [2, 3] and
          rt.globals()["__obj_read_calls"] == 1,
          (r_inl, rt.globals()["__obj_read_calls"]))

    r_bad_mask = call("scan_objects", {
        "mode": "table", "table_address": "0x31000000", "count": 1, "stride": 16, "deref": False,
        "filters": [{"offset": 4, "type": "float", "op": "mask_eq", "mask": 1, "value": 1}],
    })
    check("scan_objects rejects mask_eq on float type", r_bad_mask.get("success") is False, r_bad_mask)

    # 3. Chunked table mode (Unreal FUObjectArray / GObjects) with NULL chunk + cursor resume
    r_ch1 = call("scan_objects", {
        "mode": "chunked_table",
        "chunks_address": "0x32000000",
        "count": 12,
        "chunk_elements": 4,
        "stride": 24,
        "rtti_exact": "APlayerCharacter",
        "limit": 2,
    })
    r_ch2 = call("scan_objects", {
        "mode": "chunked_table",
        "chunks_address": "0x32000000",
        "count": 12,
        "chunk_elements": 4,
        "stride": 24,
        "cursor": r_ch1.get("next_cursor"),
        "rtti_exact": "APlayerCharacter",
        "limit": 10,
    })
    check("chunked_table returns indices [0, 2] then resumes across NULL chunk 1 to find [9]",
          r_ch1.get("success") is True and [m["index"] for m in r_ch1["matches"]] == [0, 2] and
          r_ch1.get("next_cursor") == 3 and r_ch1.get("done") is False and
          r_ch2.get("success") is True and [m["index"] for m in r_ch2["matches"]] == [9] and
          r_ch2.get("done") is True, (r_ch1, r_ch2))

    # 4. Addresses mode
    r_addr = call("scan_objects", {
        "mode": "addresses",
        "addresses": ["0x20000100", "0x20000300", "0x20000400"],
        "vtable_values": ["0x140010000"],
        "extract": [{"name": "name", "offset": 0x20, "type": "string"}],
    })
    check("addresses mode filters by vtable_values and extracts names",
          r_addr.get("success") is True and r_addr.get("count") == 2 and
          [m["fields"]["name"] for m in r_addr["matches"]] == ["HeroOne", "HeroTwo"], r_addr)

    # 5. Memory mode: rejects empty constraint, scans across 128 KB chunk boundary (0x4001FFFC!),
    #    skips non-module vtable via moduleRangesCache, and resumes via cursor across regions!
    r_mem_empty = call("scan_objects", {"mode": "memory"})
    check("memory mode rejects empty constraints", r_mem_empty.get("success") is False, r_mem_empty)

    rt.execute('''
        local st = _G.__CE_MCP_BRIDGE_STATE
        st.rtti_cache.map = {}
        st.rtti_cache.count = 0
        _G.__obj_rtti_calls = 0
    ''')
    r_m1 = call("scan_objects", {
        "mode": "memory",
        "protection": "+W",
        "alignment": 4,
        "rtti_contains": "player",
        "filters": [{"offset": 0x0C, "type": "float", "op": "between", "value": 70.0, "value2": 100.0}],
        "limit": 2,
    })
    r_m2 = call("scan_objects", {
        "mode": "memory",
        "protection": "+W",
        "alignment": 4,
        "cursor": r_m1.get("next_cursor"),
        "rtti_contains": "player",
        "filters": [{"offset": 0x0C, "type": "float", "op": "between", "value": 70.0, "value2": 100.0}],
        "limit": 10,
    })
    m1_addrs = [m["address"] for m in r_m1.get("matches", [])]
    m2_addrs = [m["address"] for m in r_m2.get("matches", [])]
    check("memory mode finds 0x40000100 and 128KB-boundary 0x4001FFFC, skips junk VT, resumes to 0x41000080",
          r_m1.get("success") is True and m1_addrs == ["0x40000100", "0x4001FFFC"] and
          r_m1.get("done") is False and r_m1.get("truncated") is True and
          r_m2.get("success") is True and m2_addrs == ["0x41000080"] and
          r_m2.get("done") is True and rt.globals()["__obj_rtti_calls"] == 1,
          (r_m1, r_m2, rt.globals()["__obj_rtti_calls"]))

    # Memory mode inline scalar fast-path (no vtable/RTTI)
    r_m_scalar = call("scan_objects", {
        "mode": "memory",
        "start_address": "0x40000000",
        "size": 0x200,
        "alignment": 4,
        "filters": [{"offset": 0x0C, "type": "float", "op": "eq", "value": 95.0}],
    })
    check("memory mode inline scalar fast-path finds exact float match",
          r_m_scalar.get("success") is True and r_m_scalar.get("count") == 1 and
          r_m_scalar["matches"][0]["address"] == "0x40000100" and r_m_scalar.get("done") is True, r_m_scalar)

    section("[v11.7] native async MemScan, auto_init_limit, foundlist filter, offset pagination")
    rt.execute('''
        _G.soExactValue = 0; _G.soValueBetween = 1; _G.soBiggerThan = 2; _G.soSmallerThan = 3
        _G.soIncreasedValue = 4; _G.soDecreasedValue = 5; _G.soChanged = 6; _G.soUnchanged = 7; _G.soUnknownValue = 8
        _G.vtByte = 0; _G.vtWord = 1; _G.vtDword = 2; _G.vtQword = 3; _G.vtSingle = 4; _G.vtDouble = 5; _G.vtString = 6; _G.vtByteArray = 7
        _G.rtRounded = 0; _G.fsmNotAligned = 0; _G.fsmAligned = 1
        _G.__ms_instances = {}
        _G.__fl_inits = 0
        _G.__fl_destroys = 0
        _G.__ms_destroys = 0
        _G.__ms_terminates = 0
        _G.__sim_results_found = 5000000
        _G.__sim_fl_addrs = { "2000010C", "2000030C", "2000040C" }
        _G.__sim_fl_vals  = { "100", "50", "85.5" }
        _G.__sim_only_result = 0x20000100
        _G.__last_next_args = nil

        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                _done = false,
                _onlyOne = false,
                setOnlyOneResult = function(s) end,
                getOnlyResult = function() return _G.__sim_only_result end,
                getProgress = function()
                    return {
                        TotalAddressesToScan = 1000000,
                        CurrentlyScanned = _G.__ms_cur or 500000,
                        ResultsFound = _G.__sim_results_found,
                    }
                end,
                firstScan = function(...) end,
                nextScan = function(...)
                    _G.__last_next_args = { ... }
                end,
                waitTillDone = function() end,
                terminateScan = function() _G.__ms_terminates = _G.__ms_terminates + 1 end,
                destroy = function() _G.__ms_destroys = _G.__ms_destroys + 1 end,
            }
            _G.__ms_instances[#_G.__ms_instances + 1] = obj
            return obj
        end

        _G.createFoundList = function(ms)
            return {
                initialize = function() _G.__fl_inits = _G.__fl_inits + 1 end,
                getCount = function() return #_G.__sim_fl_addrs end,
                getAddress = function(i) return _G.__sim_fl_addrs[i + 1] end,
                getValue = function(i) return _G.__sim_fl_vals[i + 1] end,
                destroy = function() _G.__fl_destroys = _G.__fl_destroys + 1 end,
            }
        end
    ''')

    # Async start -> returns running (wait_ms=0)
    r_start = call("start_mem_scan", {
        "value": "0x140010000", "type": "qword", "alignment": 8, "wait_ms": 0, "auto_init_limit": 500000
    })
    check("start_mem_scan returns running immediately when wait_ms=0",
          r_start.get("success") is True and r_start.get("status") == "running" and
          r_start["progress"]["percent"] == 50.0, r_start)

    # Conflict guard when already running
    r_conflict = call("start_mem_scan", {"value": "123", "type": "dword", "wait_ms": 0})
    check("start_mem_scan refuses overlapping scan without replace=true",
          r_conflict.get("success") is False and r_conflict.get("status") == "running", r_conflict)

    # Cancel while running defers destroy until OnScanDone fires!
    r_cancel = call("cancel_mem_scan")
    check("cancel_mem_scan retires in-flight MemScan safely without synchronous destroy",
          r_cancel.get("success") is True and r_cancel.get("was_running") is True and
          r_cancel.get("pending_cancelled_scans") == 1 and
          rt.globals()["__ms_terminates"] == 1 and rt.globals()["__ms_destroys"] == 0,
          (r_cancel, rt.globals()["__ms_terminates"], rt.globals()["__ms_destroys"]))

    rt.execute("_G.__ms_instances[1].OnScanDone()")
    r_idle = call("poll_mem_scan")
    check("cancelled MemScan self-destroys when OnScanDone fires",
          r_idle.get("status") == "idle" and r_idle.get("pending_cancelled_scans") == 0 and
          rt.globals()["__ms_destroys"] == 1, (r_idle, rt.globals()["__ms_destroys"]))

    # Start scan that finishes with 5,000,000 results -> auto_init_limit prevents freeze!
    r_big = call("start_mem_scan", {"value": "100", "type": "dword", "wait_ms": 0, "auto_init_limit": 500000})
    rt.execute("_G.__ms_cur = 1000000; _G.__ms_instances[#_G.__ms_instances].OnScanDone()")
    r_poll_skip = call("poll_mem_scan")
    check("poll_mem_scan skips eager FoundList.initialize() when results_found > auto_init_limit",
          r_poll_skip.get("success") is True and r_poll_skip.get("status") == "done" and
          r_poll_skip.get("foundlist_initialized") is False and
          r_poll_skip.get("results_found") == 5000000 and rt.globals()["__fl_inits"] == 0,
          (r_poll_skip, rt.globals()["__fl_inits"]))

    # Force initialize -> now FoundList exists!
    r_poll_force = call("poll_mem_scan", {"force_initialize": True})
    check("poll_mem_scan(force_initialize=True) materializes FoundList",
          r_poll_force.get("success") is True and r_poll_force.get("foundlist_initialized") is True and
          rt.globals()["__fl_inits"] == 1, r_poll_force)

    # get_scan_results offset pagination
    r_pg1 = call("get_scan_results", {"max": 2, "offset": 0})
    r_pg2 = call("get_scan_results", {"max": 2, "offset": 2})
    check("get_scan_results supports offset pagination with exact next_offset and truncated",
          r_pg1.get("returned") == 2 and r_pg1.get("next_offset") == 2 and r_pg1.get("truncated") is True and
          r_pg2.get("returned") == 1 and r_pg2.get("next_offset") == 3 and r_pg2.get("truncated") is False and
          r_pg2["results"][0]["address"] == "0x2000040C", (r_pg1, r_pg2))

    # scan_objects foundlist mode with negative base_offset=-0x0C (field hit -> object base!)
    r_fl_obj = call("scan_objects", {
        "mode": "foundlist",
        "base_offset": -0x0C,
        "vtable_values": ["0x140010000"],
        "extract": [{"name": "name", "offset": 0x20, "type": "string"}],
    })
    check("scan_objects foundlist mode applies base_offset=-0x0C and filters objects",
          r_fl_obj.get("success") is True and r_fl_obj.get("count") == 2 and
          [m["address"] for m in r_fl_obj["matches"]] == ["0x20000100", "0x20000400"] and
          [m["fields"]["name"] for m in r_fl_obj["matches"]] == ["HeroOne", "HeroTwo"], r_fl_obj)

    # next_scan on async start_mem_scan runs asynchronously without blocking in waitTillDone()
    r_nb_run = call("next_scan", {"scan_type": "between", "value": "0x10", "value2": 20, "wait_ms": 0, "auto_init_limit": 100})
    check("next_scan on async scan returns running immediately and normalizes mixed radix (0x10..20 -> '10'..'14')",
          r_nb_run.get("success") is True and r_nb_run.get("status") == "running" and
          rt.globals()["__last_next_args"][3] == "10" and rt.globals()["__last_next_args"][4] == "14" and
          rt.globals()["__last_next_args"][5] is True, (r_nb_run, dict(rt.globals()["__last_next_args"])))
    rt.execute("_G.__ms_instances[#_G.__ms_instances].OnScanDone()")
    r_nb = call("poll_mem_scan", {"auto_init_limit": 100})
    check("next_scan async poll respects auto_init_limit when results_found is huge",
          r_nb.get("success") is True and r_nb.get("status") == "done" and
          r_nb.get("foundlist_initialized") is False, r_nb)

    # only_one scan mode
    r_one = call("start_mem_scan", {"value": "100", "type": "dword", "only_one": True, "replace": True, "wait_ms": 0})
    rt.execute("_G.__ms_instances[#_G.__ms_instances].OnScanDone()")
    r_one_done = call("poll_mem_scan")
    check("only_one MemScan returns single address without FoundList",
          r_one_done.get("success") is True and r_one_done.get("only_one") is True and
          r_one_done.get("found") is True and r_one_done.get("address") == "0x20000100", r_one_done)

    # PID change invalidates stale scan context
    rt.execute("_G.getOpenedProcessID = function() return 9999 end")
    r_pid = call("poll_mem_scan")
    check("poll_mem_scan invalidates scan state when target PID changes",
          r_pid.get("success") is False and "process changed" in r_pid.get("error", "").lower(), r_pid)
    rt.execute("_G.getOpenedProcessID = function() return 4242 end")

    section("[v11.7] Codex CE 7.5 parity & edge-case regressions (15 findings)")
    # 1. CE 7.5 resets GetProgress().ResultsFound to 0 after OnScanDone -> must NOT eager-init huge scan
    #    and when force_initialize=True runs, results_found must equal authoritative count (never 0)
    rt.execute('''
        _G.__ce75_ms = nil
        _G.__ce75_fl_inits = 0
        _G.__ce75_first_args = nil
        _G.__ce75_next_args = nil
        _G.__ce75_override_mode = "missing"
        _G.__ce75_destroys = 0
        _G.__ce75_progress_found = 0
        _G.__ce75_has_terminate = false
        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                OnGuiUpdate = nil,
                getProgress = function()
                    return { TotalAddressesToScan = 1000, CurrentlyScanned = 1000, ResultsFound = _G.__ce75_progress_found }
                end,
                firstScan = function(...) _G.__ce75_first_args = { ... } end,
                nextScan = function(...) _G.__ce75_next_args = { ... } end,
                waitTillDone = function() end,
                destroy = function() _G.__ce75_destroys = _G.__ce75_destroys + 1 end,
            }
            if _G.__ce75_has_terminate then
                obj.terminateScan = function() end
            end
            if _G.__ce75_override_mode == "error" then
                obj.setSpecialScanOptionsOverride = function() error("override unsupported") end
            elseif _G.__ce75_override_mode == "ok" then
                obj.setSpecialScanOptionsOverride = function(o) _G.__ce75_override_opts = o end
            end
            _G.__ce75_ms = obj
            return obj
        end
        _G.createFoundList = function(ms)
            return {
                initialize = function() _G.__ce75_fl_inits = _G.__ce75_fl_inits + 1 end,
                getCount = function() return 3 end,
                getAddress = function(i) return string.format("%X", 0x20000100 + i * 0x10) end,
                getValue = function(i) return "100" end,
                destroy = function() end,
            }
        end
    ''')

    # CE 7.5 post-OnScanDone ResultsFound==0 on full-process range defers FoundList init
    r_z0 = call("start_mem_scan", {"value": "100", "type": "dword", "alignment": 16, "wait_ms": 0})
    rt.execute("_G.__ce75_ms.OnScanDone()")
    r_z1 = call("poll_mem_scan")
    check("CE 7.5 ResultsFound=0 after OnScanDone defers FoundList init on full-process scan",
          r_z1.get("success") is True and r_z1.get("status") == "done" and
          r_z1.get("foundlist_initialized") is False and r_z1.get("count_authoritative") is False and
          rt.globals()["__ce75_fl_inits"] == 0, (r_z1, rt.globals()["__ce75_fl_inits"]))
    check("FastScanParameter encodes alignment=16 as hex '10' (not decimal '16')",
          rt.globals()["__ce75_first_args"][10] == "10" and r_z1.get("alignment") == 16,
          (dict(rt.globals()["__ce75_first_args"]), r_z1))

    # Force init returns authoritative count == results_found (never results_found=0 with count=3)
    r_z2 = call("poll_mem_scan", {"force_initialize": True})
    check("force_initialize returns authoritative count == results_found (3, not 0)",
          r_z2.get("foundlist_initialized") is True and r_z2.get("count") == 3 and
          r_z2.get("results_found") == 3 and r_z2.get("count_authoritative") is True, r_z2)

    # OnGuiUpdate peak count > auto_init_limit preserved even after GetProgress resets to 0
    call("cancel_mem_scan")
    call("start_mem_scan", {"value": "100", "type": "dword", "wait_ms": 0, "auto_init_limit": 500000})
    rt.execute("_G.__ce75_ms.OnGuiUpdate(_G.__ce75_ms, 1000, 500, 2500000); _G.__ce75_progress_found = 0; _G.__ce75_ms.OnScanDone()")
    r_peak = call("poll_mem_scan")
    check("OnGuiUpdate peak_results_found survives CE 7.5 post-scan reset to 0",
          r_peak.get("foundlist_initialized") is False and r_peak.get("results_found") == 2500000, r_peak)

    # Mid-scan OnGuiUpdate <= auto_init_limit (20% progress) is ONLY a lower bound -> must still defer on CE 7.5!
    call("cancel_mem_scan")
    rt.globals()["__ce75_fl_inits"] = 0
    call("start_mem_scan", {"value": "100", "type": "dword", "wait_ms": 0, "auto_init_limit": 500000})
    rt.execute("_G.__ce75_ms.OnGuiUpdate(_G.__ce75_ms, 1000, 200, 120000); _G.__ce75_progress_found = 0; _G.__ce75_ms.OnScanDone()")
    r_mid = call("poll_mem_scan")
    check("mid-scan OnGuiUpdate <= auto_init_limit (20% done) does NOT trigger eager FoundList init on CE 7.5",
          r_mid.get("foundlist_initialized") is False and r_mid.get("observed_min_results") == 120000 and
          r_mid.get("count_authoritative") is False and rt.globals()["__ce75_fl_inits"] == 0,
          (r_mid, rt.globals()["__ce75_fl_inits"]))

    # Reject mem_private/mem_image/mem_mapped when setSpecialScanOptionsOverride is absent or errors
    call("cancel_mem_scan")
    rt.globals()["__ce75_destroys"] = 0
    r_ov_miss = call("start_mem_scan", {"value": "100", "mem_private": True, "wait_ms": 0})
    rt.globals()["__ce75_override_mode"] = "error"
    r_ov_err = call("start_mem_scan", {"value": "100", "mem_mapped": False, "wait_ms": 0})
    rt.globals()["__ce75_override_mode"] = "missing"
    check("start_mem_scan rejects mem_private/mem_mapped when override API missing or errors",
          r_ov_miss.get("success") is False and r_ov_err.get("success") is False and
          rt.globals()["__ce75_destroys"] == 2, (r_ov_miss, r_ov_err, rt.globals()["__ce75_destroys"]))

    # Deferred scan release without terminateScan reports draining=True and blocks overlapping scan
    call("start_mem_scan", {"value": "100", "type": "dword", "wait_ms": 0})
    r_rep_block = call("start_mem_scan", {"value": "200", "type": "dword", "replace": True, "wait_ms": 0})
    r_c_drain = call("cancel_mem_scan")
    r_block_drain = call("start_mem_scan", {"value": "200", "type": "dword", "wait_ms": 0})
    check("CE 7.5 without terminateScan reports draining=True and prevents overlapping full scans",
          r_rep_block.get("success") is False and
          r_c_drain.get("released") is True and r_c_drain.get("cancelled") is False and
          r_c_drain.get("draining") is True and r_c_drain.get("native_terminated") is False and
          r_block_drain.get("success") is False and r_block_drain.get("draining") is True,
          (r_rep_block, r_c_drain, r_block_drain))
    rt.execute("_G.__ce75_ms.OnScanDone()")

    # 32-bit pointer alias resolves to vtDword + alignment=4 (explicit qword stays vtQword + 8)
    rt.execute("_G.targetIs64Bit = function() return false end")
    call("start_mem_scan", {"value": "0x1000", "type": "pointer", "wait_ms": 0})
    ptr32_args = dict(rt.globals()["__ce75_first_args"])
    rt.execute("_G.__ce75_ms.OnScanDone()")
    call("start_mem_scan", {"value": "0x1000", "type": "qword", "wait_ms": 0})
    qword32_args = dict(rt.globals()["__ce75_first_args"])
    rt.execute("_G.__ce75_ms.OnScanDone(); _G.targetIs64Bit = function() return true end")
    check("type='pointer' uses vtDword+align 4 on x86 while explicit qword stays vtQword+align 8",
          ptr32_args[2] == rt.globals()["vtDword"] and ptr32_args[10] == "4" and
          qword32_args[2] == rt.globals()["vtQword"] and qword32_args[10] == "8",
          (ptr32_args, qword32_args))

    # Between mixed radix normalization in start_mem_scan (0x10..20 -> '10'..'14', isHex=True)
    call("start_mem_scan", {"scan_option": "between", "value": "0x10", "value2": 20, "type": "dword", "wait_ms": 0})
    btw_args = dict(rt.globals()["__ce75_first_args"])
    rt.execute("_G.__ce75_ms.OnScanDone()")
    check("start_mem_scan between normalizes mixed-radix bounds 0x10..20 to '10'..'14' with isHex=true",
          btw_args[4] == "10" and btw_args[5] == "14" and btw_args[11] is True, btw_args)

    # Preserve isUnicode and caseSensitive during next_scan refinement
    call("start_mem_scan", {"value": "Hero", "type": "wstring", "case_sensitive": True, "wait_ms": 0})
    rt.execute("_G.__ce75_ms.OnScanDone()")
    call("next_scan", {"value": "Hero2", "scan_type": "exact", "wait_ms": 0})
    next_str_args = dict(rt.globals()["__ce75_next_args"])
    rt.execute("_G.__ce75_ms.OnScanDone()")
    check("next_scan preserves isUnicode=true and caseSensitive=true from start_mem_scan",
          next_str_args[7] is True and next_str_args[8] is True, next_str_args)
    call("cancel_mem_scan")

    # RTTI at non-zero vtable_offset + CE 7.5 enumModules without Size (uses getModuleSize)
    rt.execute('''
        local vt2 = 0x140030000
        local secObj = 0x22000100
        local rmem = {}
        local function w64(a, v) for i=0,7 do rmem[a+i] = (v >> (i*8)) & 0xFF end end
        w64(secObj + 0x00, 0x140010000) -- primary vtable at +0x00
        w64(secObj + 0x10, vt2)         -- secondary vtable at +0x10
        w64(0x22000200 + 0x10, 0x555500000) -- non-module junk vtable at +0x10
        _G.__rtti_seen_addrs = {}
        _G.enumModules = function()
            -- CE 7.5 omits Size from enumModules entries!
            return { { Name = "game.exe", Address = 0x140000000 } }
        end
        _G.getModuleSize = function(name)
            if name == "game.exe" then return 0x100000 end
            return 0
        end
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do out[i + 1] = rmem[addr + i] or 0 end
            return out
        end
        _G.getRTTIClassName = function(addr)
            _G.__rtti_seen_addrs[#_G.__rtti_seen_addrs + 1] = addr
            if addr == secObj + 0x10 then return "ISecondaryInterface" end
            return "PrimaryWrong"
        end
    ''')
    call("cleanup")
    r_voff = call("scan_objects", {
        "mode": "addresses",
        "addresses": ["0x22000100", "0x22000200"],
        "vtable_offset": 0x10,
        "include_rtti": True,
        "refresh_modules": True,
    })
    seen_rtti = list(rt.globals()["__rtti_seen_addrs"].values())
    check("scan_objects resolves RTTI at objAddr+vtable_offset and uses getModuleSize when enumModules omits Size",
          r_voff.get("success") is True and r_voff["matches"][0]["rtti"] == "ISecondaryInterface" and
          seen_rtti == [0x22000110], (r_voff, seen_rtti))

    # Bounded memory scan: start_address+size+cursor stays inside bounds, max_entries enforced,
    # AND 4 KB page-gap fallback recovers readable objects after an unreadable page!
    rt.execute('''
        local pmem = {}
        local function w64(a, v) for i=0,7 do pmem[a+i] = (v >> (i*8)) & 0xFF end end
        local function w32(a, v) for i=0,3 do pmem[a+i] = (v >> (i*8)) & 0xFF end end
        -- Bounded scan test: two objects inside [0x60000000, 0x60000200) and one OUTSIDE at 0x60000240
        w64(0x60000040, 0x140010000); w32(0x60000048, 777)
        w64(0x60000100, 0x140010000); w32(0x60000108, 777)
        w64(0x60000240, 0x140010000); w32(0x60000248, 777)

        -- Page-gap test across 3 pages [0x61000000..0x61003000): page 1 (0x61001000..0x61001FFF) is UNREADABLE!
        -- Put valid entries on page 0 and page 2 (for both table mode and memory mode)
        w64(0x61000000, 0x140010000); w32(0x61000008, 888)
        w64(0x61002000, 0x140010000); w32(0x61002008, 888)

        _G.enumMemoryRegions = function()
            return {
                { BaseAddress = 0x60000000, RegionSize = 0x1000, State = 0x1000, Protect = 0x04 },
                { BaseAddress = 0x61000000, RegionSize = 0x3000, State = 0x1000, Protect = 0x04 },
            }
        end
        _G.readBytes = function(addr, size, asTable)
            local badStart, badEnd = 0x61001000, 0x61002000
            if addr >= badStart and addr < badEnd then return nil end
            local reqEnd = addr + size
            if addr < badStart and reqEnd > badStart then
                -- Simulate partial read stopping at unreadable page boundary
                size = badStart - addr
            end
            local out = {}
            for i = 0, size - 1 do out[i + 1] = pmem[addr + i] or 0 end
            return out
        end
    ''')
    r_b1 = call("scan_objects", {
        "mode": "memory", "start_address": "0x60000000", "size": 0x200, "alignment": 8,
        "vtable_values": ["0x140010000"], "limit": 1, "refresh": True,
    })
    r_b2 = call("scan_objects", {
        "mode": "memory", "start_address": "0x60000000", "size": 0x200, "alignment": 8,
        "cursor": r_b1.get("next_cursor"), "vtable_values": ["0x140010000"], "limit": 5,
    })
    check("bounded memory scan with start_address+size+cursor resumes cleanly without repeating or escaping bounds",
          [m["address"] for m in r_b1["matches"]] == ["0x60000040"] and
          [m["address"] for m in r_b2["matches"]] == ["0x60000100"] and r_b2.get("done") is True,
          (r_b1, r_b2))

    r_me = call("scan_objects", {
        "mode": "memory", "start_address": "0x60000000", "size": 0x200, "alignment": 8,
        "filters": [{"offset": 8, "type": "dword", "op": "eq", "value": 999999}],
        "max_entries": 1,
    })
    check("memory mode enforces max_entries=1 and returns next aligned cursor",
          r_me.get("scanned_entries") == 1 and r_me.get("next_cursor") == "0x60000008" and
          r_me.get("done") is False and r_me.get("truncated") is True, r_me)

    r_gap_tbl = call("scan_objects", {
        "mode": "table", "table_address": "0x61000000", "count": 768, "stride": 16, "deref": False,
        "filters": [{"offset": 8, "type": "dword", "op": "eq", "value": 888}],
    })
    r_gap_mem = call("scan_objects", {
        "mode": "memory", "start_address": "0x61000000", "size": 0x3000, "alignment": 8,
        "vtable_values": ["0x140010000"],
        "filters": [{"offset": 8, "type": "dword", "op": "eq", "value": 888}],
    })
    check("table and memory modes recover readable entries after an unreadable 4 KB page gap",
          [m["address"] for m in r_gap_tbl["matches"]] == ["0x61000000", "0x61002000"] and
          r_gap_tbl.get("unreadable_entries") == 256 and
          [m["address"] for m in r_gap_mem["matches"]] == ["0x61000000", "0x61002000"] and
          r_gap_mem.get("unreadable_bytes") == 4096,
          (r_gap_tbl, r_gap_mem))

    # Strict all-or-nothing ReadProcessMemory (returns nil whenever ANY byte enters bad page)
    # with non-page-aligned start 0x61000F00!
    rt.execute('''
        local amem2 = {}
        local function w64(a, v) for i=0,7 do amem2[a+i] = (v >> (i*8)) & 0xFF end end
        local function w32(a, v) for i=0,3 do amem2[a+i] = (v >> (i*8)) & 0xFF end end
        w64(0x61000F00, 0x140010000); w32(0x61000F08, 999)
        w64(0x61002000, 0x140010000); w32(0x61002008, 999)
        _G.readBytes = function(addr, size, asTable)
            local badStart, badEnd = 0x61001000, 0x61002000
            if addr < badEnd and (addr + size) > badStart then
                return nil -- strict all-or-nothing RPM failure!
            end
            local out = {}
            for i = 0, size - 1 do out[i + 1] = amem2[addr + i] or 0 end
            return out
        end
    ''')
    r_strict_tbl = call("scan_objects", {
        "mode": "table", "table_address": "0x61000F00", "count": 288, "stride": 16, "deref": False,
        "filters": [{"offset": 8, "type": "dword", "op": "eq", "value": 999}],
    })
    r_strict_mem = call("scan_objects", {
        "mode": "memory", "start_address": "0x61000F00", "size": 0x1200, "alignment": 8,
        "vtable_values": ["0x140010000"],
        "filters": [{"offset": 8, "type": "dword", "op": "eq", "value": 999}],
    })
    check("strict all-or-nothing ReadProcessMemory + non-page-aligned start recovers pages before and after gap",
          [m["address"] for m in r_strict_tbl["matches"]] == ["0x61000F00", "0x61002000"] and
          r_strict_tbl.get("unreadable_entries") == 256 and
          [m["address"] for m in r_strict_mem["matches"]] == ["0x61000F00", "0x61002000"] and
          r_strict_mem.get("unreadable_bytes") == 4096,
          (r_strict_tbl, r_strict_mem))

    section("[v11.7] Codex 2nd-pass regressions (SaveFirstScanThread, stopAddress, PID abort, bounds/RTTI/cap)")
    # 1. SaveFirstScanThread deferral on cancel_mem_scan and next_scan (never block UI in WaitFor)
    rt.execute('''
        _G.__sfs_saving = true
        _G.__sfs_destroys = 0
        _G.__sfs_next_calls = 0
        _G.__sfs_first_args = nil
        _G.__sfs_ms = nil
        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                OnGuiUpdate = nil,
                isSavingFirstScan = function() return _G.__sfs_saving end,
                getProgress = function() return { TotalAddressesToScan = 100, CurrentlyScanned = 100, ResultsFound = 0 } end,
                firstScan = function(...) _G.__sfs_first_args = { ... } end,
                nextScan = function(...) _G.__sfs_next_calls = _G.__sfs_next_calls + 1 end,
                waitTillDone = function() end,
                destroy = function() _G.__sfs_destroys = _G.__sfs_destroys + 1 end,
            }
            _G.__sfs_ms = obj
            return obj
        end
    ''')
    # 2. Exclusive stopAddress passed to CE firstScan while API response keeps inclusive end_address
    r_ex1 = call("start_mem_scan", {"value": "42", "type": "byte", "start_address": "0x1000", "size": 1, "wait_ms": 0})
    first_ex1 = dict(rt.globals()["__sfs_first_args"])
    rt.execute("_G.__sfs_ms.OnScanDone()")
    r_next_save = call("next_scan", {"value": "43", "scan_type": "exact", "wait_ms": 0})
    r_can_save = call("cancel_mem_scan")
    check("start_mem_scan passes exclusive stopAddress (0x1001 for 1-byte scan at 0x1000)",
          first_ex1[6] == 0x1000 and first_ex1[7] == 0x1001, first_ex1)
    check("SaveFirstScanThread active defers both next_scan and ms.destroy off UI thread",
          r_next_save.get("status") == "saving_first_scan" and r_next_save.get("saving_first_scan") is True and
          rt.globals()["__sfs_next_calls"] == 0 and
          r_can_save.get("draining") is True and rt.globals()["__sfs_destroys"] == 0,
          (r_next_save, r_can_save, rt.globals()["__sfs_next_calls"], rt.globals()["__sfs_destroys"]))
    rt.execute("_G.__sfs_saving = false")
    r_drained = call("poll_mem_scan")
    check("deferred SaveFirstScanThread handle destroys cleanly once saving completes",
          r_drained.get("status") == "idle" and r_drained.get("pending_cancelled_scans") == 0 and
          rt.globals()["__sfs_destroys"] == 1, (r_drained, rt.globals()["__sfs_destroys"]))

    # 3. Bounded memory scan honors protection filter (+W skips read-only Protect=2, +R matches it)
    # 4. Optional include_rtti=True does NOT drop explicit vtable_values outside enumerated modules
    rt.execute('''
        local roBuf = { 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 } -- 0x30000
        _G.enumMemoryRegions = function()
            return { { BaseAddress = 0x20000, RegionSize = 0x1000, State = 0x1000, Protect = 0x02 } }
        end
        _G.enumModules = function()
            return { { Name = "dummy.exe", Address = 0x100000, Size = 0x1000 } }
        end
        _G.getRTTIClassName = function() return nil end
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 1, size do out[i] = roBuf[addr - 0x20000 + i] or 0 end
            return out
        end
    ''')
    r_ro_w = call("scan_objects", {
        "mode": "memory", "start_address": "0x20000", "size": 8, "protection": "+W",
        "vtable_values": ["0x30000"], "refresh": True,
    })
    r_ro_r = call("scan_objects", {
        "mode": "memory", "start_address": "0x20000", "size": 8, "protection": "+R",
        "vtable_values": ["0x30000"], "include_rtti": True,
    })
    check("bounded memory scan honors protection (+W skips RO page, +R matches) and optional include_rtti preserves non-module vtable match",
          r_ro_w.get("count") == 0 and r_ro_w.get("done") is True and
          r_ro_r.get("count") == 1 and r_ro_r["matches"][0]["vtable"] == "0x00030000",
          (r_ro_w, r_ro_r))

    # 5. Transient RTTI lookup failure does NOT poison cache for remaining objects of same vtable
    rt.execute('''
        _G.enumModules = function()
            return { { Name = "fixture.exe", Address = 0x30000, Size = 0x1000 } }
        end
        _G.readBytes = function(addr, size, asTable)
            return { 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 }
        end
        _G.getRTTIClassName = function(addr)
            if addr == 0x20008 then return "KnownClass" end
            return nil
        end
    ''')
    r_rtti_retry = call("scan_objects", {
        "mode": "addresses", "addresses": ["0x20000", "0x20008"],
        "rtti_exact": "KnownClass", "refresh_modules": True,
    })
    check("transient single RTTI failure retries on next instance instead of poisoning vtable cache",
          r_rtti_retry.get("count") == 1 and r_rtti_retry["matches"][0]["address"] == "0x00020008", r_rtti_retry)

    # 6. Strided table entry straddling an unreadable page still reads pointer slot / readable fields
    rt.execute('''
        local tmem = {}
        -- Page 0x20000 readable, 0x21000 unreadable: inline entry at 0x20FFC (stride 8), byte 15 at offset 3 (0x20FFF)
        tmem[0x20FFF] = 15
        -- Page 0x30000 readable, 0x31000 unreadable: deref pointer entry at 0x30FF8 (stride 24), pointer 0x220000 at +0
        local ptrVal = 0x220000
        for i = 0, 7 do tmem[0x30FF8 + i] = (ptrVal >> (i * 8)) & 0xFF end
        tmem[0x220000] = 77
        _G.readBytes = function(addr, size, asTable)
            if addr < 0x22000 and (addr + size) > 0x21000 then return nil end
            if addr < 0x32000 and (addr + size) > 0x31000 then return nil end
            local out = {}
            for i = 0, size - 1 do out[i + 1] = tmem[addr + i] or 0 end
            return out
        end
    ''')
    r_strad_inl = call("scan_objects", {
        "mode": "table", "table_address": "0x20FFC", "count": 1, "stride": 8, "deref": False,
        "filters": [{"offset": 3, "type": "byte", "value": 15}],
    })
    r_strad_ptr = call("scan_objects", {
        "mode": "table", "table_address": "0x30FF8", "count": 1, "stride": 24, "deref": True,
        "filters": [{"offset": 0, "type": "byte", "value": 77}],
    })
    check("strided table recovers both inline and pointer entries when only trailing stride crosses bad page",
          r_strad_inl.get("count") == 1 and r_strad_ptr.get("count") == 1 and
          r_strad_ptr["matches"][0]["address"] == "0x00220000", (r_strad_inl, r_strad_ptr))

    # 7. PID switch during UI message pump aborts in-flight scan instead of mixing two targets
    rt.execute('''
        local curPid = 4242
        local fakeTick = 0
        _G.getOpenedProcessID = function() return curPid end
        _G.getTickCount = function() fakeTick = fakeTick + 30; return fakeTick end
        _G.processMessages = function() curPid = 9999 end
        _G.readBytes = function(addr, size, asTable) return { curPid & 0xFF } end
    ''')
    r_pid_mix = call("scan_objects", {
        "mode": "addresses",
        "addresses": [hex(0x20000 + i) for i in range(135)],
        "extract": [{"name": "p", "offset": 0, "type": "byte"}],
        "limit": 200,
    })
    rt.execute("_G.getOpenedProcessID = function() return 4242 end; _G.processMessages = function() end")
    check("scan_objects aborts and discards page when target PID changes during processMessages()",
          r_pid_mix.get("success") is False and r_pid_mix.get("process_changed") is True, r_pid_mix)

    # 8. Response serialized size cap stops before frame limit and returns exact cursor for unincluded match
    rt.execute('''
        _G.CE_MCP_MAX_SCAN_RESPONSE_BYTES = 1024
        _G.getTickCount = function() return 0 end
        _G.readString = function() return string.rep("A", 300) end
        _G.readBytes = function(addr, size, asTable) return { 1, 0, 0, 0 } end
    ''')
    r_cap1 = call("scan_objects", {
        "mode": "addresses",
        "addresses": ["0x20000", "0x20100", "0x20200"],
        "extract": [{"name": "big", "offset": 0, "type": "string", "max_length": 400}],
        "limit": 10,
    })
    r_cap2 = call("scan_objects", {
        "mode": "addresses",
        "addresses": ["0x20000", "0x20100", "0x20200"],
        "cursor": r_cap1.get("next_cursor"),
        "extract": [{"name": "big", "offset": 0, "type": "string", "max_length": 400}],
        "limit": 10,
    })
    rt.globals()["CE_MCP_MAX_SCAN_RESPONSE_BYTES"] = None
    check("scan_objects caps response byte size and resumes from exact first unincluded match",
          r_cap1.get("success") is True and r_cap1.get("count") == 1 and
          r_cap1.get("response_size_capped") is True and r_cap1.get("next_cursor") == 1 and
          r_cap2.get("count") == 1 and r_cap2["matches"][0]["index"] == 1,
          (r_cap1, r_cap2))

    # 9. evaluate_lua reports budget overrun after a blocking native CE call returns
    rt.execute('''
        local nt = 0
        _G.getTickCount = function() return nt end
        _G.sleep = function(ms) nt = nt + ms end
    ''')
    r_nat_over = call("evaluate_lua", {"code": "sleep(200); return 1", "time_budget_ms": 100})
    check("evaluate_lua reports timed_out + native_call_overrun when blocking native call exceeds budget",
          r_nat_over.get("success") is False and r_nat_over.get("timed_out") is True and
          r_nat_over.get("native_call_overrun") is True and r_nat_over.get("elapsed_ms") == 200, r_nat_over)

    section("[v11.7] Codex 3rd-pass regressions (save-stall recovery, 32-bit ceiling, shared wait, exact JSON cap)")
    # 1. Failed .FIRST snapshot save recovers after CE_MCP_SAVE_STALL_TIMEOUT_MS instead of wedging forever
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, "ADDRESSES.TMP"), "wb") as f:
            f.write(b"12345678")
        with open(os.path.join(tmpdir, "MEMORY.TMP"), "wb") as f:
            f.write(b"12345678")
        rt.globals()["__tmp_scan_dir"] = tmpdir
        rt.execute('''
            _G.__stall_tick = 1000
            _G.__stall_destroys = 0
            _G.__stall_ms = nil
            _G.CE_MCP_SAVE_STALL_TIMEOUT_MS = 500
            _G.getTickCount = function() return _G.__stall_tick end
            _G.createMemScan = function()
                local obj = {
                    ScanresultFolder = _G.__tmp_scan_dir,
                    OnScanDone = nil,
                    OnGuiUpdate = nil,
                    getProgress = function() return { TotalAddressesToScan = 100, CurrentlyScanned = 100, ResultsFound = 0 } end,
                    firstScan = function(...) end,
                    nextScan = function(...) end,
                    waitTillDone = function() end,
                    destroy = function() _G.__stall_destroys = _G.__stall_destroys + 1 end,
                }
                _G.__stall_ms = obj
                return obj
            end
        ''')
        call("start_mem_scan", {"value": "1", "type": "dword", "wait_ms": 0})
        rt.execute("_G.__stall_ms.OnScanDone()")
        r_st_can = call("cancel_mem_scan")
        rt.execute("_G.__stall_tick = 1600")
        r_st_poll = call("poll_mem_scan")
        r_st_new = call("start_mem_scan", {"value": "2", "type": "dword", "wait_ms": 0})
        rt.execute("_G.__stall_ms.OnScanDone(); _G.__stall_tick = 2200")
        call("cancel_mem_scan")
        rt.globals()["CE_MCP_SAVE_STALL_TIMEOUT_MS"] = None
        check("failed .FIRST save recovers after stall timeout so cancel and next start_mem_scan are not wedged",
              r_st_can.get("draining") is True and r_st_poll.get("pending_cancelled_scans") == 0 and
              rt.globals()["__stall_destroys"] >= 1 and r_st_new.get("success") is True,
              (r_st_can, r_st_poll, r_st_new, rt.globals()["__stall_destroys"]))

    # 2. 32-bit CE default full-range scan caps stopAddress at 0xFFFFFFFF (never wraps to 0x100000000 -> 0)
    rt.execute('''
        _G.__ce32_first_args = nil
        _G.targetIs64Bit = function() return false end
        _G.cheatEngineIs64Bit = function() return false end
        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                getProgress = function() return { TotalAddressesToScan = 10, CurrentlyScanned = 10, ResultsFound = 0 } end,
                firstScan = function(...) _G.__ce32_first_args = { ... } end,
                waitTillDone = function() end,
                destroy = function() end,
            }
            _G.__ce32_ms = obj
            return obj
        end
    ''')
    call("start_mem_scan", {"value": "10", "type": "dword", "wait_ms": 0})
    ce32_args = dict(rt.globals()["__ce32_first_args"])
    rt.execute("_G.__ce32_ms.OnScanDone(); _G.targetIs64Bit = function() return true end; _G.cheatEngineIs64Bit = function() return true end")
    call("cancel_mem_scan")
    check("32-bit CE full-range scan passes 0xFFFFFFFF (never overflows to 0x100000000)",
          ce32_args[7] == 0xFFFFFFFF, ce32_args)

    # 3. Deferred next_scan preserves initialized FoundList, rechecks PID after pumping, and shares one wait_ms budget
    rt.execute('''
        _G.__p3_saving = true
        _G.__p3_fl_destroyed = 0
        _G.__p3_next_calls = 0
        _G.__p3_tick = 0
        _G.__p3_pid = 4242
        _G.__p3_switch_pid = false
        _G.getTickCount = function() return _G.__p3_tick end
        _G.getOpenedProcessID = function() return _G.__p3_pid end
        _G.processMessages = function()
            if _G.__p3_switch_pid then _G.__p3_pid = 7777 end
        end
        _G.sleep = function(ms)
            _G.__p3_tick = _G.__p3_tick + ms
            if _G.__p3_save_done_at and _G.__p3_tick >= _G.__p3_save_done_at then
                _G.__p3_saving = false
            end
        end
        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                isSavingFirstScan = function() return _G.__p3_saving end,
                getProgress = function() return { TotalAddressesToScan = 10, CurrentlyScanned = 10, ResultsFound = 0 } end,
                firstScan = function(...) end,
                nextScan = function(...) _G.__p3_next_calls = _G.__p3_next_calls + 1 end,
                waitTillDone = function() end,
                destroy = function() end,
            }
            _G.__p3_ms = obj
            return obj
        end
        _G.createFoundList = function(ms)
            return {
                initialize = function() end,
                getCount = function() return 5 end,
                getAddress = function(i) return "20000" end,
                getValue = function(i) return "1" end,
                destroy = function() _G.__p3_fl_destroyed = _G.__p3_fl_destroyed + 1 end,
            }
        end
    ''')
    call("start_mem_scan", {"value": "1", "type": "dword", "wait_ms": 0})
    rt.execute("_G.__p3_ms.OnScanDone()")
    call("poll_mem_scan", {"force_initialize": True})
    r_def_next = call("next_scan", {"value": "2", "scan_type": "exact", "wait_ms": 0})
    r_after_def = call("poll_mem_scan")
    check("deferred next_scan preserves initialized FoundList for subsequent poll_mem_scan",
          r_def_next.get("status") == "saving_first_scan" and rt.globals()["__p3_fl_destroyed"] == 0 and
          r_after_def.get("foundlist_initialized") is True and r_after_def.get("count") == 5,
          (r_def_next, r_after_def, rt.globals()["__p3_fl_destroyed"]))

    # Shared wait_ms budget: save finishes at 850ms with wait_ms=900 -> total elapsed <= 920ms (not 1750ms!)
    rt.execute("_G.__p3_tick = 0; _G.__p3_save_done_at = 850; _G.__p3_saving = true")
    r_shared_wait = call("next_scan", {"value": "2", "scan_type": "exact", "wait_ms": 900})
    check("next_scan shares one wait_ms budget across save wait and refinement wait",
          r_shared_wait.get("status") == "running" and rt.globals()["__p3_tick"] <= 920,
          (r_shared_wait, rt.globals()["__p3_tick"]))
    rt.execute("_G.__p3_ms.OnScanDone()")
    call("cancel_mem_scan")

    # PID switch during save wait aborts next_scan cleanly without calling ms.nextScan
    rt.execute("_G.__p3_tick = 0; _G.__p3_save_done_at = nil; _G.__p3_saving = true; _G.__p3_pid = 4242; _G.__p3_next_calls = 0")
    call("start_mem_scan", {"value": "1", "type": "dword", "wait_ms": 0})
    rt.execute("_G.__p3_ms.OnScanDone(); _G.__p3_switch_pid = true")
    r_pid_save = call("next_scan", {"value": "2", "scan_type": "exact", "wait_ms": 50})
    rt.execute("_G.__p3_switch_pid = false; _G.__p3_pid = 4242; _G.__p3_saving = false; _G.processMessages = function() end")
    call("cancel_mem_scan")
    check("next_scan rechecks target PID after save-wait processMessages() and refuses ms.nextScan",
          r_pid_save.get("success") is False and r_pid_save.get("process_changed") is True and
          rt.globals()["__p3_next_calls"] == 0, (r_pid_save, rt.globals()["__p3_next_calls"]))

    # 4. Exact JSON serialized byte measurement accounts for params.max_response_bytes & 6x escaped control chars
    rt.execute('''
        _G.getTickCount = function() return 0 end
        _G.readBytes = function(addr, size, asTable) return { 1, 0, 0, 0 } end
    ''')
    ctrl_key = "\x01" * 100  # 100 raw bytes -> 600 bytes as \u0001 in JSON!
    r_esc_cap = call("scan_objects", {
        "mode": "addresses",
        "addresses": ["0x20000", "0x20100", "0x20200"],
        "extract": [{"name": ctrl_key, "offset": 0, "type": "dword"}],
        "max_response_bytes": 1200,
        "limit": 10,
    })
    check("scan_objects honors params.max_response_bytes and exact JSON-escaped match size",
          r_esc_cap.get("success") is True and r_esc_cap.get("count") == 1 and
          r_esc_cap.get("response_size_capped") is True and r_esc_cap.get("next_cursor") == 1, r_esc_cap)

    section("[v11.7] Codex 4th-pass regressions (save-state unknown/RTTI, bounded live scan, first-match byte cap)")
    # 1. MemScan without ScanresultFolder/isSavingFirstScan reports saving_first_scan_state='unknown' (never false saved);
    #    getProperty(ms, 'ScanresultFolder') fallback works on CE 7.5 published RTTI; only_one reports 'saved'.
    rt.execute('''
        _G.__p4_ms = nil
        _G.getProperty = nil
        _G.createMemScan = function()
            local obj = {
                OnScanDone = nil,
                OnGuiUpdate = nil,
                getProgress = function() return { TotalAddressesToScan = 10, CurrentlyScanned = 10, ResultsFound = 0 } end,
                firstScan = function(...) end,
                nextScan = function(...) end,
                waitTillDone = function() end,
                getOnlyResult = function() return 0x20000 end,
                destroy = function() end,
            }
            _G.__p4_ms = obj
            return obj
        end
    ''')
    call("start_mem_scan", {"value": "1", "type": "dword", "wait_ms": 0})
    rt.execute("_G.__p4_ms.OnScanDone()")
    r_unk_save = call("poll_mem_scan")
    call("cancel_mem_scan")
    call("start_mem_scan", {"value": "1", "type": "dword", "only_one": True, "wait_ms": 0})
    rt.execute("_G.__p4_ms.OnScanDone()")
    r_only1_save = call("poll_mem_scan")
    call("cancel_mem_scan")
    check("MemScan without save metadata reports saving_first_scan_state='unknown' (and only_one reports 'saved')",
          r_unk_save.get("saving_first_scan_state") == "unknown" and
          r_unk_save.get("saving_first_scan") is None and
          bool(r_unk_save.get("save_state_note")) and
          r_only1_save.get("saving_first_scan_state") == "saved" and
          r_only1_save.get("saving_first_scan") is False,
          (r_unk_save, r_only1_save))

    with tempfile.TemporaryDirectory() as tmpdir_rtti:
        with open(os.path.join(tmpdir_rtti, "ADDRESSES.TMP"), "wb") as f:
            f.write(b"1234")
        with open(os.path.join(tmpdir_rtti, "MEMORY.TMP"), "wb") as f:
            f.write(b"1234")
        rt.globals()["__p4_rtti_dir"] = tmpdir_rtti
        rt.execute('''
            _G.getProperty = function(obj, name)
                if name == "ScanresultFolder" then return _G.__p4_rtti_dir end
                return nil
            end
        ''')
        call("start_mem_scan", {"value": "1", "type": "dword", "wait_ms": 0})
        rt.execute("_G.__p4_ms.OnScanDone()")
        r_rtti_saving = call("poll_mem_scan")
        with open(os.path.join(tmpdir_rtti, "ADDRESSES.FIRST"), "wb") as f:
            f.write(b"1234")
        with open(os.path.join(tmpdir_rtti, "MEMORY.FIRST"), "wb") as f:
            f.write(b"1234")
        r_rtti_saved = call("poll_mem_scan")
        call("cancel_mem_scan")
        rt.execute("_G.getProperty = nil")
        check("getProperty(ms, 'ScanresultFolder') fallback detects active save then completion",
              r_rtti_saving.get("saving_first_scan") is True and
              r_rtti_saving.get("saving_first_scan_state") == "saving" and
              r_rtti_saved.get("saving_first_scan") is False and
              r_rtti_saved.get("saving_first_scan_state") == "saved",
              (r_rtti_saving, r_rtti_saved))

    # 2. Bounded memory scan without explicit protection skips enumMemoryRegions completely
    #    (never stalls on slow full-process enumeration and sees newly allocated pages immediately)
    rt.execute('''
        _G.__p4_tick = 1000
        _G.__p4_enum_calls = 0
        _G.__p4_last_max_addr = nil
        _G.__p4_regions = {
            { BaseAddress = 0x20000, RegionSize = 0x1000, State = 0x1000, Protect = 0x04 },
        }
        _G.getTickCount = function() return _G.__p4_tick end
        _G.enumMemoryRegions = function(maxAddr)
            _G.__p4_enum_calls = _G.__p4_enum_calls + 1
            _G.__p4_last_max_addr = maxAddr
            _G.__p4_tick = _G.__p4_tick + 250
            return _G.__p4_regions
        end
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do
                local a = addr + i
                local b = 0
                if a >= 0x90000 and a < 0x90008 then
                    b = ({ 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 })[a - 0x90000 + 1]
                elseif a >= 0x91000 and a < 0x91008 then
                    b = ({ 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 })[a - 0x91000 + 1]
                end
                out[i + 1] = b
            end
            return out
        end
    ''')
    # Populate the 15s process-wide regionCache first with an unbounded scan (missing 0x90000)
    call("scan_objects", {"mode": "memory", "vtable_values": ["0x30000"], "refresh": True})
    rt.execute("_G.__p4_enum_calls = 0")
    # Now target allocates new writable 0x90000 + read-only 0x91000 inside the 15s TTL window!
    rt.execute('''
        _G.__p4_regions = {
            { BaseAddress = 0x20000, RegionSize = 0x1000, State = 0x1000, Protect = 0x04 },
            { BaseAddress = 0x90000, RegionSize = 0x1000, State = 0x1000, Protect = 0x04 },
            { BaseAddress = 0x91000, RegionSize = 0x1000, State = 0x1000, Protect = 0x02 },
        }
    ''')
    r_bnd_direct = call("scan_objects", {
        "mode": "memory", "start_address": "0x90000", "size": 0x1000,
        "vtable_values": ["0x30000"], "time_budget_ms": 100,
    })
    check("bounded memory scan without explicit protection skips enumMemoryRegions and finds newly allocated page",
          r_bnd_direct.get("success") is True and r_bnd_direct.get("count") == 1 and
          r_bnd_direct["matches"][0]["address"] == "0x00090000" and
          r_bnd_direct.get("elapsed_ms") == 0 and rt.globals()["__p4_enum_calls"] == 0,
          (r_bnd_direct, rt.globals()["__p4_enum_calls"]))

    # 3. Bounded memory scan WITH explicit protection='+W':
    #    - Never uses stale 15s process cache; passes maxAddress=boundEnd to enumMemoryRegions
    #    - Honestly accounts for slow enumMemoryRegions in elapsed_ms (truncated when > time_budget_ms)
    #    - Continuation cursor reuses bounded snapshot cleanly without livelocking and skips RO 0x91000
    r_bnd_w1 = call("scan_objects", {
        "mode": "memory", "start_address": "0x90000", "size": 0x2000, "protection": "+W",
        "vtable_values": ["0x30000"], "time_budget_ms": 100,
    })
    enum_after_1 = rt.globals()["__p4_enum_calls"]
    max_addr_1 = rt.globals()["__p4_last_max_addr"]
    r_bnd_w2 = call("scan_objects", {
        "mode": "memory", "start_address": "0x90000", "size": 0x2000, "protection": "+W",
        "cursor": r_bnd_w1.get("next_cursor"),
        "vtable_values": ["0x30000"], "time_budget_ms": 100,
    })
    enum_after_2 = rt.globals()["__p4_enum_calls"]
    check("bounded memory scan with explicit +W refreshes live regions up to boundEnd, reports honest elapsed_ms, and resumes without livelock",
          r_bnd_w1.get("truncated") is True and r_bnd_w1.get("elapsed_ms", 0) >= 250 and
          max_addr_1 == 0x92000 and enum_after_1 == 1 and enum_after_2 == 1 and
          r_bnd_w2.get("done") is True and r_bnd_w2.get("count") == 1 and
          r_bnd_w2["matches"][0]["address"] == "0x00090000",
          (r_bnd_w1, r_bnd_w2, max_addr_1, enum_after_1, enum_after_2))

    # 3b. Bounded memory scan with optional getMemoryProtection fast path never calls enumMemoryRegions
    rt.execute('''
        _G.__p4_enum_calls = 0
        _G.getMemoryProtection = function(addr)
            if addr == 0x90000 then return { r = true, w = true, x = false } end
            if addr == 0x91000 then return { r = true, w = false, x = false } end
            return nil
        end
    ''')
    r_bnd_prot = call("scan_objects", {
        "mode": "memory", "start_address": "0x90000", "size": 0x2000, "protection": "+W",
        "vtable_values": ["0x30000"],
    })
    rt.execute("_G.getMemoryProtection = nil")
    check("bounded memory scan uses live getMemoryProtection when available with zero enumMemoryRegions calls",
          r_bnd_prot.get("done") is True and r_bnd_prot.get("count") == 1 and
          r_bnd_prot["matches"][0]["address"] == "0x00090000" and rt.globals()["__p4_enum_calls"] == 0,
          (r_bnd_prot, rt.globals()["__p4_enum_calls"]))

    # 4. Oversized FIRST match exceeding max_response_bytes fails cleanly instead of emitting oversized frame
    rt.execute('''
        _G.getTickCount = function() return 0 end
        _G.readString = function() return string.rep("Z", 1500) end
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 1, size do
                local off = (addr + i - 1) % 8
                out[i] = ({ 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 })[off + 1]
            end
            return out
        end
    ''')
    r_big_addr = call("scan_objects", {
        "mode": "addresses", "addresses": ["0x20000"],
        "extract": [{"name": "huge", "offset": 0, "type": "string", "max_length": 2000}],
        "max_response_bytes": 1200,
    })
    r_big_tbl = call("scan_objects", {
        "mode": "table", "table_address": "0x20000", "count": 1, "stride": 8, "deref": False,
        "extract": [{"name": "huge", "offset": 0, "type": "string", "max_length": 2000}],
        "max_response_bytes": 1200,
    })
    r_big_mem = call("scan_objects", {
        "mode": "memory", "start_address": "0x20000", "size": 8,
        "vtable_values": ["0x30000"],
        "extract": [{"name": "huge", "offset": 0, "type": "string", "max_length": 2000}],
        "max_response_bytes": 1200,
    })
    check("first match exceeding max_response_bytes returns explicit response_size_exceeded error across modes",
          all(
              r.get("success") is False and r.get("response_size_exceeded") is True and
              r.get("max_response_bytes") == 1200 and (r.get("match_bytes") or 0) > 1200
              for r in (r_big_addr, r_big_tbl, r_big_mem)
          ) and r_big_addr.get("next_cursor") == 0 and r_big_tbl.get("next_cursor") == 0 and
          r_big_mem.get("next_cursor") == "0x00020000",
          (r_big_addr, r_big_tbl, r_big_mem))

    section("[v11.7] evaluate_lua watchdog, yield guard, aob_scan alignment, cleanup & status")
    # Real wall-clock tick counter for watchdog test
    rt.execute("_G.getTickCount = function() return math.floor(os.clock() * 1000) end")
    r_loop = call("evaluate_lua", {"code": "while true do end", "time_budget_ms": 40})
    check("evaluate_lua aborts infinite loop cleanly under time_budget_ms",
          r_loop.get("success") is False and r_loop.get("timed_out") is True, r_loop)

    r_pcall_loop = call("evaluate_lua", {"code": "while true do pcall(function() local x = 1 + 1 end) end", "time_budget_ms": 40})
    check("evaluate_lua aborts infinite pcall loop cleanly via count-1 re-arm",
          r_pcall_loop.get("success") is False and r_pcall_loop.get("timed_out") is True, r_pcall_loop)

    r_yield = call("evaluate_lua", {"code": "coroutine.yield(123); return 456", "time_budget_ms": 1000})
    check("evaluate_lua rejects coroutine.yield() instead of reporting partial completion",
          r_yield.get("success") is False and r_yield.get("yielded") is True, r_yield)

    r_ok_lua = call("evaluate_lua", {"code": "return 6 * 7", "serialize_result": True, "time_budget_ms": 1000})
    check("evaluate_lua restores hook and runs normally after timeout",
          r_ok_lua.get("success") is True and r_ok_lua.get("result") == 42 and
          r_ok_lua.get("elapsed_ms") is not None, r_ok_lua)

    r_no_hook = call("evaluate_lua", {"code": "return 'ok'", "time_budget_ms": 0})
    check("evaluate_lua time_budget_ms=0 disables watchdog cleanly",
          r_no_hook.get("success") is True and r_no_hook.get("result") == "ok", r_no_hook)

    # aob_scan alignment + exact limit=1 resume
    rt.execute('''
        local amem = {}
        local pat = { 0xDE, 0xAD, 0xBE, 0xEF }
        for i = 1, 4 do
            amem[0x500004 + i - 1] = pat[i] -- unaligned for 8
            amem[0x500010 + i - 1] = pat[i] -- aligned to 8 (#1)
            amem[0x500020 + i - 1] = pat[i] -- aligned to 8 (#2)
        end
        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do out[i + 1] = amem[addr + i] or 0 end
            return out
        end
    ''')
    r_a1 = call("aob_scan", {
        "pattern": "DE AD BE EF", "start_address": "0x500000", "size": 0x100, "alignment": 8, "limit": 1
    })
    r_a2 = call("aob_scan", {
        "pattern": "DE AD BE EF", "start_address": r_a1.get("next_start_address"), "size": 0x100, "alignment": 8, "limit": 5
    })
    check("aob_scan alignment=8 skips 0x500004 and limit=1 resumes to find 0x500020",
          r_a1.get("count") == 1 and r_a1["addresses"][0]["address"] == "0x00500010" and
          r_a2.get("count") == 1 and r_a2["addresses"][0]["address"] == "0x00500020", (r_a1, r_a2))

    # cleanup invalidates scan caches cleanly (scope check!) and status reports rtti_cache_entries
    rt.execute('''
        local st = _G.__CE_MCP_BRIDGE_STATE
        st.rtti_cache.pid = 4242
        st.rtti_cache.map[0x140010000] = "APlayerCharacter"
        st.rtti_cache.count = 1
    ''')
    r_st1 = call("status")
    r_cln = call("cleanup")
    r_st2 = call("status")
    check("cleanup clears rtti_cache and runs without scope error",
          r_cln.get("success") is True and
          r_st1.get("rtti_cache_entries", 0) == 1 and
          r_st2.get("rtti_cache_entries") == 0, (r_st1, r_cln, r_st2))


def test_transport_and_payload_caps():
    section("8. Transport, generate_signature, read_memory, and Lua payload caps")
    execute, rt = build_runtime()
    rt.execute("""
        local tick = 1000
        _G.__cap_tick = function() return tick end
        _G.__cap_set_tick = function(v) tick = v end
        _G.getTickCount = function() return tick end
        _G.getOpenedProcessID = function() return 4242 end
        _G.targetIs64Bit = function() return true end
        _G.processMessages = function() tick = tick + 1 end

        -- Fake memory for read_memory & generate_signature
        local mem = {}
        local base = 0x140001000
        -- Unique instruction sequence at base (16 bytes)
        local sigBytes = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xF9, 0x33, 0xDB, 0xC3 }
        for i = 1, #sigBytes do
            mem[base + i - 1] = sigBytes[i]
        end
        -- Duplicate first 5 bytes at base + 0x100 so 5-byte prefix is NOT unique, forcing extension
        for i = 1, 5 do
            mem[base + 0x100 + i - 1] = sigBytes[i]
        end
        mem[base + 0x105] = 0x90

        _G.readBytes = function(addr, size, asTable)
            local out = {}
            for i = 0, size - 1 do
                out[i + 1] = mem[addr + i] or 0xCC
            end
            return out
        end
        _G.getInstructionSize = function(addr)
            if addr == base then return 5 end
            if addr == base + 5 then return 1 end
            if addr == base + 6 then return 4 end
            return 1
        end
        _G.disassemble = function(addr)
            if addr == base then return "140001000 - 48 89 5C 24 08 - mov [rsp+08],rbx" end
            if addr == base + 5 then return "140001005 - 57 - push rdi" end
            if addr == base + 6 then return "140001006 - 48 83 EC 20 - sub rsp,20" end
            return string.format("%X - 90 - nop", addr)
        end
        _G.enumModules = function()
            local mods = {}
            for i = 1, 10 do
                mods[i] = { Name = string.format("mod_%02d.dll", i), Address = 0x140000000 + (i - 1) * 0x100000, Is64Bit = true, PathToFile = "" }
            end
            return mods
        end
        _G.getModuleSize = function(name) return 0x10000 end
        _G.enumMemoryRegions = function()
            return {
                { BaseAddress = base, RegionSize = 0x1000, Protect = 0x20, State = 0x1000 }
            }
        end
        _G.__native_sig_calls = 0
        _G.getUniqueAOB = function(addr)
            _G.__native_sig_calls = _G.__native_sig_calls + 1
            return "48 89 5C 24 08 57", 0
        end
        _G.getThreadlist = function(sl)
            for i = 1, 8 do
                sl[i - 1] = string.format("%X", 0x100 + i)
                sl.Count = i
            end
        end
        _G.createStringlist = function()
            return { Count = 0, destroy = function() end }
        end
        _G.createStructure = function(name)
            local elems = {}
            for i = 0, 11 do
                elems[i] = {
                    Offset = i * 4,
                    Name = "field_" .. (i + 1),
                    Vartype = 2,
                    Bytesize = 4,
                    getValue = function(addr) return i end,
                }
            end
            return {
                Count = 12,
                Element = elems,
                autoGuess = function(addr, off, sz) end,
                destroy = function() end,
            }
        end
        _G.dbvm_watch_retrievelog = function(wid)
            local out = {}
            for i = 1, 10 do
                out[i] = { RIP = 0x140001000 + i, RAX = i, hitcount = i }
            end
            return out
        end
        _G.dbvm_watch_disable = function(wid) return true end
    """)

    req_id = [0]
    def call(method, params=None):
        req_id[0] += 1
        resp = execute(json.dumps({"jsonrpc": "2.0", "id": req_id[0], "method": method, "params": params or {}}))
        return json.loads(resp)["result"]

    # 1. read_memory omits `bytes` by default and includes it when include_bytes=true
    r_rm_def = call("read_memory", {"address": "0x140001000", "size": 5})
    check("read_memory omits bytes array by default",
          r_rm_def.get("success") is True and "bytes" not in r_rm_def and r_rm_def.get("data") == "48 89 5C 24 08",
          r_rm_def)
    r_rm_inc = call("read_memory", {"address": "0x140001000", "size": 5, "include_bytes": True})
    check("read_memory includes bytes array when include_bytes=true",
          r_rm_inc.get("success") is True and r_rm_inc.get("bytes") == [0x48, 0x89, 0x5C, 0x24, 0x08],
          r_rm_inc)

    # 2. generate_signature default budgeted path (does NOT call native getUniqueAOB)
    r_sig = call("generate_signature", {"address": "0x140001000", "min_bytes": 5, "max_bytes": 16, "time_budget_ms": 2000})
    check("generate_signature finds unique signature without calling native getUniqueAOB",
          r_sig.get("success") is True and r_sig.get("method") == "budgeted" and
          6 <= r_sig.get("byte_count", 0) <= 16 and rt.globals()["__native_sig_calls"] == 0,
          (r_sig, rt.globals()["__native_sig_calls"]))

    # Explicit use_native=true calls getUniqueAOB
    r_sig_nat = call("generate_signature", {"address": "0x140001000", "use_native": True})
    check("generate_signature with use_native=true invokes native getUniqueAOB",
          r_sig_nat.get("success") is True and r_sig_nat.get("method") == "native" and rt.globals()["__native_sig_calls"] == 1,
          (r_sig_nat, rt.globals()["__native_sig_calls"]))

    # Time budget exhaustion stops cleanly (simulate tick jump during readBytes)
    rt.execute("""
        local orig_rb = _G.readBytes
        _G.__orig_rb_sig = orig_rb
        _G.readBytes = function(addr, size, asTable)
            _G.__cap_set_tick(_G.__cap_tick() + 200)
            return orig_rb(addr, size, asTable)
        end
    """)
    r_sig_to = call("generate_signature", {"address": "0x140001000", "min_bytes": 5, "max_bytes": 16, "time_budget_ms": 100})
    rt.execute("_G.readBytes = _G.__orig_rb_sig")
    check("generate_signature reports timed_out when time budget expires",
          r_sig_to.get("success") is False and r_sig_to.get("timed_out") is True, r_sig_to)

    # Shutdown flag cancels generate_signature
    rt.execute("_G.__CE_MCP_BRIDGE_STATE.shutdownRequested = true")
    r_sig_ab = call("generate_signature", {"address": "0x140001000"})
    rt.execute("_G.__CE_MCP_BRIDGE_STATE.shutdownRequested = false")
    check("generate_signature aborts when shutdownRequested is set",
          r_sig_ab.get("success") is False and "shutdown" in r_sig_ab.get("error", "").lower(), r_sig_ab)

    # Single-pass LCP regression tests: shared-prefix, non-unique, region-end truncation, partial-page seam, and readBytes count
    rt.execute("""
        _G.__lcp_orig_rb = _G.readBytes
        _G.__lcp_orig_emr = _G.enumMemoryRegions
        _G.__lcp_orig_em = _G.enumModules
        local lcpBase = 0x150000000
        local lcpSize = 0x50000 -- 320 KiB -> 3 x 128 KiB chunks
        local lcpMem = {}
        -- 64-byte unique target at lcpBase + 0x100
        local pat = {}
        for i = 1, 64 do pat[i] = ((i * 37) + 11) & 0xFF end
        for i = 1, 64 do lcpMem[lcpBase + 0x100 + i - 1] = pat[i] end
        -- Duplicate first 20 bytes at lcpBase + 0x21000 (chunk 2) so 8, 12, 16 are NOT unique -> must select 24
        for i = 1, 20 do lcpMem[lcpBase + 0x21000 + i - 1] = pat[i] end
        lcpMem[lcpBase + 0x21000 + 20] = (pat[21] ~ 0xFF)
        -- Duplicate near region end (only 12 bytes remain before region_end) -> must NOT block 24
        local nearEnd = lcpBase + lcpSize - 12
        for i = 1, 12 do lcpMem[nearEnd + i - 1] = pat[i] end
        -- Duplicate at partial-page seam (chunk 3 start - 4) with 28 matching bytes when enabled
        _G.__lcp_mem = lcpMem
        _G.__lcp_base = lcpBase
        _G.__lcp_size = lcpSize
        _G.__lcp_pat = pat
        _G.__lcp_reads = 0
        _G.__lcp_short_page_at = nil
        _G.enumModules = function()
            return { { Name = "lcp_mod.dll", Address = lcpBase, Size = lcpSize, Is64Bit = true, PathToFile = "" } }
        end
        _G.enumMemoryRegions = function()
            return { { BaseAddress = lcpBase, RegionSize = lcpSize, Protect = 0x20, State = 0x1000 } }
        end
        _G.readBytes = function(addr, size, asTable)
            _G.__lcp_reads = _G.__lcp_reads + 1
            local n = size
            if _G.__lcp_short_page_at and addr <= _G.__lcp_short_page_at and (addr + size) > _G.__lcp_short_page_at then
                n = _G.__lcp_short_page_at - addr
                if n <= 0 then n = size end
            end
            local out = {}
            for i = 0, n - 1 do
                out[i + 1] = lcpMem[addr + i] or 0xAA
            end
            return out
        end
    """)
    rt.execute("_G.__lcp_reads = 0")
    r_lcp = call("generate_signature", {"address": "0x150000100", "min_bytes": 8, "max_bytes": 64, "time_budget_ms": 3000})
    lcp_reads = rt.globals()["__lcp_reads"]
    # 1 initial targetBytes read + 3 chunks (320 KiB / 128 KiB) = 4 reads total (multi-pass would do 1 + 4*3 = 13+ reads)
    check("generate_signature single-pass LCP selects exact shortest unique length (24) in 1 pass",
          r_lcp.get("success") is True and r_lcp.get("byte_count") == 24 and lcp_reads <= 5,
          (r_lcp, lcp_reads))

    # Partial-page seam hit: place 28-byte duplicate across a forced short-read boundary -> must select 32
    rt.execute("""
        local lcpBase, lcpMem, pat = _G.__lcp_base, _G.__lcp_mem, _G.__lcp_pat
        local seamDup = lcpBase + 0x10000 - 10
        for i = 1, 28 do lcpMem[seamDup + i - 1] = pat[i] end
        lcpMem[seamDup + 28] = (pat[29] ~ 0xFF)
        _G.__lcp_short_page_at = lcpBase + 0x10000
        _G.__lcp_reads = 0
    """)
    r_seam = call("generate_signature", {"address": "0x150000100", "min_bytes": 8, "max_bytes": 64, "time_budget_ms": 3000})
    check("generate_signature single-pass LCP resolves partial-page seam duplicate to 32 bytes",
          r_seam.get("success") is True and r_seam.get("byte_count") == 32, r_seam)

    # Non-unique full 64-byte duplicate stops early and reports matches_found=2
    rt.execute("""
        local lcpBase, lcpMem, pat = _G.__lcp_base, _G.__lcp_mem, _G.__lcp_pat
        _G.__lcp_short_page_at = nil
        for i = 1, 64 do lcpMem[lcpBase + 0x500 + i - 1] = pat[i] end
        _G.__lcp_reads = 0
    """)
    r_nonuniq = call("generate_signature", {"address": "0x150000100", "min_bytes": 8, "max_bytes": 64, "time_budget_ms": 3000})
    nonuniq_reads = rt.globals()["__lcp_reads"]
    check("generate_signature single-pass LCP stops early on full duplicate and reports non-unique",
          r_nonuniq.get("success") is False and r_nonuniq.get("matches_found") == 2 and nonuniq_reads <= 3,
          (r_nonuniq, nonuniq_reads))

    # Restore original mocks for remaining section 8 tests
    rt.execute("""
        _G.readBytes = _G.__lcp_orig_rb
        _G.enumMemoryRegions = _G.__lcp_orig_emr
        _G.enumModules = _G.__lcp_orig_em
    """)

    # 3. enum_modules pagination & truncation
    r_mods = call("enum_modules", {"max": 3, "offset": 2})
    check("enum_modules paginates with max/offset and reports total_modules & truncated",
          r_mods.get("success") is True and r_mods.get("count") == 3 and
          r_mods.get("total_modules") == 10 and r_mods.get("truncated") is True and
          r_mods["modules"][0]["name"] == "mod_03.dll", r_mods)

    # 4. get_thread_list pagination & truncation
    r_thr = call("get_thread_list", {"max": 3, "offset": 4})
    check("get_thread_list paginates with max/offset and reports total_threads & truncated",
          r_thr.get("success") is True and r_thr.get("count") == 3 and
          r_thr.get("total_threads") == 8 and r_thr.get("truncated") is True and
          r_thr["threads"][0]["id_hex"] == "105", r_thr)

    # 5. dissect_structure pagination & truncation
    r_st = call("dissect_structure", {"address": "0x140001000", "size": 64, "max_elements": 4, "offset": 3})
    check("dissect_structure paginates with max_elements/offset and reports total_elements & truncated",
          r_st.get("success") is True and r_st.get("element_count") == 4 and
          r_st.get("total_elements") == 12 and r_st.get("truncated") is True and
          r_st["elements"][0]["name"] == "field_4", r_st)

    # 6. get_breakpoint_hits pagination & truncation
    call("list_breakpoints")  # initialize bp process context
    rt.execute('''
        local hits = {}
        for i = 1, 7 do hits[i] = { index = i, address = "0x140001000" } end
        _G.__CE_MCP_BRIDGE_STATE.breakpoints["bp_cap"] = {
            id = "bp_cap", address = 0x140001000, active = true, process_id = 4242, generation = 1
        }
        _G.__CE_MCP_BRIDGE_STATE.breakpoint_hits["bp_cap"] = hits
    ''')
    r_bph = call("get_breakpoint_hits", {"id": "bp_cap", "max_hits": 2, "offset": 3})
    check("get_breakpoint_hits paginates with max_hits/offset and reports total_hits & truncated",
          r_bph.get("success") is True and r_bph.get("count") == 2 and
          r_bph.get("total_hits") == 7 and r_bph.get("truncated") is True and
          r_bph["hits"][0]["index"] == 4, r_bph)

    # 7. stop_dbvm_watch max_results cap, immediate disable, json.array, and total_hits
    rt.execute('''
        _G.__dbvm_disable_order = {}
        local orig_disable = _G.dbvm_watch_disable
        local orig_disasm = _G.disassemble
        _G.dbvm_watch_disable = function(id)
            _G.__dbvm_disable_order[#_G.__dbvm_disable_order + 1] = "disable"
            if orig_disable then return orig_disable(id) end
        end
        _G.disassemble = function(addr)
            _G.__dbvm_disable_order[#_G.__dbvm_disable_order + 1] = "disasm"
            if _G.__CE_MCP_BRIDGE_STATE.active_watches["0x140001000"] ~= nil then
                _G.__dbvm_disable_order[#_G.__dbvm_disable_order + 1] = "watch_still_active"
            end
            return orig_disasm(addr)
        end
        _G.__CE_MCP_BRIDGE_STATE.active_watches["0x140001000"] = {
            id = 1, virtual = 0x140001000, physical = 0x20001000, mode = "w", max_entries = 100, start_time = os.time()
        }
    ''')
    r_dbvm = call("stop_dbvm_watch", {"address": "0x140001000", "max_results": 3})
    disable_order = list(rt.eval("_G.__dbvm_disable_order").values())
    check("stop_dbvm_watch caps results with max_results and reports total_hits & truncated",
          r_dbvm.get("success") is True and r_dbvm.get("hit_count") == 3 and
          r_dbvm.get("total_hits") == 10 and r_dbvm.get("truncated") is True and
          isinstance(r_dbvm.get("hits"), list) and len(r_dbvm["hits"]) == 3, r_dbvm)
    check("stop_dbvm_watch disables watch and clears active_watches before disassembling hits",
          len(disable_order) >= 2 and disable_order[0] == "disable" and "watch_still_active" not in disable_order,
          disable_order)

    # 8. Canonical JSON-RPC 2.0 response envelope
    raw_ping = execute(json.dumps({"jsonrpc": "2.0", "id": 77, "method": "ping", "params": {}}))
    check("dispatchRequest emits canonical JSON-RPC 2.0 envelope prefix",
          isinstance(raw_ping, str) and raw_ping.startswith('{"jsonrpc":"2.0","id":77,"result":') and raw_ping.endswith("}"),
          raw_ping[:120])

    # 9. Escaped JSON string decoding equivalence (single-pass prefix scan)
    long_prefix = "A" * 4096
    raw_esc_req = (
        '{"jsonrpc":"2.0","id":79,"method":"evaluate_lua","params":{"code":"return [==['
        + long_prefix
        + '\\n\\t\\"ok\\"\\u0041\\uD83D\\uDE00]==]"}}'
    )
    r_esc = json.loads(execute(raw_esc_req))["result"]
    check("json.decode preserves escaped string decoding with long prefix & surrogate pairs",
          r_esc.get("success") is True and r_esc.get("result") == (long_prefix + '\n\t"ok"A\U0001F600'),
          r_esc)
    raw_bad_str = execute('{"jsonrpc":"2.0","id":78,"method":"ping","params":{"k":"unterminated}}')
    parsed_bad = json.loads(raw_bad_str)
    check("json.decode still rejects unterminated escaped/plain strings with -32700",
          parsed_bad.get("error", {}).get("code") == -32700, parsed_bad)

    # 10. evaluate_lua max_result_bytes truncation (string & table)
    r_ev_str = call("evaluate_lua", {"code": "return string.rep('A', 2000)", "max_result_bytes": 1024})
    check("evaluate_lua truncates oversized string result at max_result_bytes",
          r_ev_str.get("success") is True and r_ev_str.get("truncated") is True and
          r_ev_str.get("max_result_bytes") == 1024 and len(r_ev_str.get("result", "")) <= 1024, r_ev_str)

    r_ev_tbl = call("evaluate_lua", {"code": "local t = {}; for i=1,200 do t[i] = string.rep('B', 20) end; return t", "serialize_result": True, "max_result_bytes": 1024})
    check("evaluate_lua truncates oversized serialized table at max_result_bytes",
          r_ev_tbl.get("success") is True and r_ev_tbl.get("truncated") is True and
          r_ev_tbl.get("max_result_bytes") == 1024 and isinstance(r_ev_tbl.get("result"), list) and
          len(json.dumps(r_ev_tbl["result"])) <= 1100, r_ev_tbl)

    # 9. PipeWorker post-disconnect sleep is 10ms (not 50ms)
    src = open(BRIDGE, encoding="utf-8").read()
    check("PipeWorker post-disconnect sleep reduced to 10ms",
          "if not thread.Terminated and serverState.workerGeneration == generation then sleep(10) end" in src
          and "if not thread.Terminated and serverState.workerGeneration == generation then sleep(50) end" not in src,
          "checked PipeWorker post-disconnect sleep")


def main():
    print("=" * 70)
    print("CE MCP Bridge - offline regression tests (no Cheat Engine required)")
    print("=" * 70)

    test_json()
    test_debugger_preflight()
    test_dispatcher()
    test_idle_watchdog()
    test_optimizations_and_edge_fixes()
    test_bridge_hardening_regressions()
    test_large_object_scan_and_async_memscan()
    test_transport_and_payload_caps()

    print("\n" + "=" * 70)
    print("%d checks, %d failed" % (CHECKS, len(FAILURES)))
    for name in FAILURES:
        print("  FAILED: " + name)
    print("=" * 70)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
