#!/usr/bin/env python3
"""Deterministic property-based regression suite for Cheat Engine MCP Bridge.

Turns every bug class fixed across git history, offline regression suites, and
formal invariant counterexamples (L1-L8, P1-P4) into randomized invariant tests
with automatic shrinking and reproducible seeds.

Run with any of:
    python -m pytest MCP_Server/test_properties.py -v
    python -m unittest discover -s MCP_Server -p "test_properties.py" -v
    python MCP_Server/test_properties.py

Environment knobs:
    CE_MCP_PROP_SEED   Base integer seed (default: 20261206)
    CE_MCP_PROP_CASES  Randomized cases per property (default: 120)
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

MCP_SERVER_DIR = Path(__file__).resolve().parent
if str(MCP_SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_SERVER_DIR))

BRIDGE_PATH = MCP_SERVER_DIR / "ce_mcp_bridge.lua"

import check_pipe
import mcp_cheatengine as server

try:
    import lupa
except ImportError:  # pragma: no cover
    lupa = None


# ============================================================================
# Deterministic Seeded Property Runner + Shrinker (zero extra dependencies)
# ============================================================================

BASE_SEED = int((os.getenv("CE_MCP_PROP_SEED") or "").strip() or "20261206")
DEFAULT_CASES = max(1, int((os.getenv("CE_MCP_PROP_CASES") or "").strip() or "100"))

PROP_STATS: dict[str, int] = {}

_NO_SHRINK_DICT_KEYS = frozenset({
    "kind", "sub", "mode", "filter_op", "enc", "vtype", "save_mode",
    "probe", "scan_option", "seed", "idx", "method", "id_mode", "prot_str",
    "bulk_mode", "bad_kind", "fmt1", "fmt2",
})


def _derive_seed(base_seed: int, name: str) -> int:
    digest = hashlib.sha256(f"{base_seed}:{name}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "little")


def _shrink_candidates(value):
    """Yield progressively smaller candidates for common Python data types."""
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, int):
        if value == 0:
            return
        yield 0
        if value < 0:
            yield -value
        step = value
        while abs(step) > 1:
            step = int(step / 2)
            yield step
        yield value - (1 if value > 0 else -1)
        return
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value) or value == 0.0:
            return
        yield 0.0
        if value < 0:
            yield -value
        trunc = float(int(value))
        if trunc != value:
            yield trunc
        return
    if isinstance(value, (str, bytes)):
        n = len(value)
        if n == 0:
            return
        yield value[:0]
        if n > 1:
            yield value[: n // 2]
            yield value[n // 2 :]
        if n <= 32:
            for i in range(n):
                yield value[:i] + value[i + 1 :]
        return
    if isinstance(value, list):
        n = len(value)
        if n == 0:
            return
        yield []
        if n > 1:
            yield value[: n // 2]
            yield value[n // 2 :]
        if n <= 24:
            for i in range(n):
                yield value[:i] + value[i + 1 :]
        for i in range(min(n, 16)):
            for shrunk_el in _shrink_candidates(value[i]):
                cand = list(value)
                cand[i] = shrunk_el
                yield cand
        return
    if isinstance(value, tuple):
        for cand in _shrink_candidates(list(value)):
            yield tuple(cand)
        return
    if isinstance(value, dict):
        # Preserve dict keys and schema discriminators while shrinking payload values.
        for k, v in value.items():
            if k in _NO_SHRINK_DICT_KEYS:
                continue
            for shrunk_v in _shrink_candidates(v):
                cand = dict(value)
                cand[k] = shrunk_v
                yield cand


def _shrink_failure(check_fn, failing_case, max_steps: int = 48):
    """Greedily shrink a failing case while preserving AssertionError failure."""
    current = failing_case
    steps = 0
    while steps < max_steps:
        improved = False
        for cand in _shrink_candidates(current):
            try:
                check_fn(cand)
            except AssertionError:
                current = cand
                steps += 1
                improved = True
                break
            except Exception:
                # Ignore precondition-violating shrink candidates.
                continue
        if not improved:
            break
    return current, steps


def run_property(
    name: str,
    generate_fn,
    check_fn,
    *,
    cases: int | None = None,
    seed: int | None = None,
    shrink: bool = True,
) -> int:
    """Execute `cases` deterministic randomized trials with automatic shrinking."""
    total = DEFAULT_CASES if cases is None else cases
    base = BASE_SEED if seed is None else seed
    rng = random.Random(_derive_seed(base, name))

    for idx in range(total):
        case = generate_fn(rng, idx)
        try:
            check_fn(case)
        except AssertionError as exc:
            minimal = case
            shrink_steps = 0
            if shrink:
                minimal, shrink_steps = _shrink_failure(check_fn, case)
            orig_repr = repr(case)
            min_repr = repr(minimal)
            if len(orig_repr) > 400:
                orig_repr = orig_repr[:400] + "..."
            if len(min_repr) > 400:
                min_repr = min_repr[:400] + "..."
            raise AssertionError(
                f"Property '{name}' failed (CE_MCP_PROP_SEED={base}, case={idx}/{total}, "
                f"shrunk_steps={shrink_steps}): {exc}\n"
                f"  minimal_case = {min_repr}\n"
                f"  original_case = {orig_repr}"
            ) from exc

    PROP_STATS[name] = PROP_STATS.get(name, 0) + total
    return total


# ============================================================================
# Reference Oracles (Pure Python)
# ============================================================================

def oracle_sanitize_for_json(raw: bytes) -> tuple[str, bool]:
    """Strict RFC 3629 UTF-8 + control-byte JSON sanitization oracle."""
    out: list[str] = []
    escaped = False
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if 32 <= b <= 126:
            out.append(chr(b))
            i += 1
        elif b in (9, 10, 13):
            out.append(" ")
            i += 1
        elif b < 32 or b == 127:
            out.append(f"\\x{b:02X}")
            escaped = True
            i += 1
        else:
            seq_len = 0
            if 0xF0 <= b <= 0xF4:
                seq_len = 4
            elif 0xE0 <= b <= 0xEF:
                seq_len = 3
            elif 0xC2 <= b <= 0xDF:
                seq_len = 2

            valid = False
            if seq_len > 0 and i + seq_len <= n:
                c1 = raw[i + 1]
                if 0x80 <= c1 <= 0xBF:
                    valid = True
                    if b == 0xE0 and c1 < 0xA0:
                        valid = False
                    elif b == 0xED and c1 > 0x9F:
                        valid = False
                    elif b == 0xF0 and c1 < 0x90:
                        valid = False
                    elif b == 0xF4 and c1 > 0x8F:
                        valid = False
                    if valid:
                        for j in range(2, seq_len):
                            cb = raw[i + j]
                            if not (0x80 <= cb <= 0xBF):
                                valid = False
                                break
            if valid:
                out.append(raw[i : i + seq_len].decode("utf-8"))
                i += seq_len
            else:
                out.append(f"\\x{b:02X}")
                escaped = True
                i += 1
    return "".join(out), escaped


def _is_plausible_user_ptr(ptr: int | None, is64: bool) -> bool:
    if ptr is None:
        return False
    if is64:
        return 0x10000 <= ptr <= 0x7FFFFFFFFFFF
    return 0x10000 <= ptr <= 0xFFFF0000


def _scalar_size(ftype: str, is64: bool) -> int:
    return {
        "byte": 1,
        "int8": 1,
        "word": 2,
        "int16": 2,
        "dword": 4,
        "int32": 4,
        "float": 4,
        "qword": 8,
        "int64": 8,
        "double": 8,
        "pointer": 8 if is64 else 4,
    }[ftype]


class SyntheticMemory:
    """Strict all-or-nothing 4 KB page-faulting memory model for oracles."""

    def __init__(self, bad_pages: set[int] | None = None, is64: bool = True):
        self.mem: dict[int, int] = {}
        self.bad_pages: set[int] = set(bad_pages or ())
        self.is64 = is64
        self.ptr_size = 8 if is64 else 4

    def write_bytes(self, addr: int, data: bytes | bytearray | list[int]):
        for i, b in enumerate(data):
            self.mem[addr + i] = b & 0xFF

    def write_u32(self, addr: int, val: int):
        self.write_bytes(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def write_i32(self, addr: int, val: int):
        self.write_bytes(addr, struct.pack("<i", val))

    def write_u64(self, addr: int, val: int):
        self.write_bytes(addr, struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF))

    def write_ptr(self, addr: int, val: int):
        if self.is64:
            self.write_u64(addr, val)
        else:
            self.write_u32(addr, val)

    def write_f32(self, addr: int, val: float):
        self.write_bytes(addr, struct.pack("<f", val))

    def write_f64(self, addr: int, val: float):
        self.write_bytes(addr, struct.pack("<d", val))

    def write_cstr(self, addr: int, text: str):
        self.write_bytes(addr, text.encode("utf-8") + b"\x00")

    def is_readable_span(self, addr: int, size: int) -> bool:
        if size <= 0:
            return True
        first_page = addr - (addr % 4096)
        last_page = (addr + size - 1) - ((addr + size - 1) % 4096)
        p = first_page
        while p <= last_page:
            if p in self.bad_pages:
                return False
            p += 4096
        return True

    def read_bytes(self, addr: int, size: int) -> bytes | None:
        if not self.is_readable_span(addr, size):
            return None
        return bytes(self.mem.get(addr + i, 0) for i in range(size))

    def read_scalar(self, addr: int, ftype: str):
        sz = _scalar_size(ftype, self.is64)
        raw = self.read_bytes(addr, sz)
        if raw is None:
            return None
        if ftype == "byte":
            return raw[0]
        if ftype == "int8":
            return struct.unpack("<b", raw)[0]
        if ftype == "word":
            return struct.unpack("<H", raw)[0]
        if ftype == "int16":
            return struct.unpack("<h", raw)[0]
        if ftype == "dword":
            return struct.unpack("<I", raw)[0]
        if ftype == "int32":
            return struct.unpack("<i", raw)[0]
        if ftype in ("qword", "int64"):
            return struct.unpack("<q", raw)[0]
        if ftype == "pointer":
            return struct.unpack("<q" if self.is64 else "<I", raw)[0]
        if ftype == "float":
            return struct.unpack("<f", raw)[0]
        if ftype == "double":
            return struct.unpack("<d", raw)[0]
        raise ValueError(ftype)

    def read_cstr(self, addr: int, max_len: int = 64) -> str | None:
        if not self.is_readable_span(addr, 1):
            return None
        buf = bytearray()
        for i in range(max_len):
            a = addr + i
            if (a - (a % 4096)) in self.bad_pages:
                break
            b = self.mem.get(a, 0)
            if b == 0:
                break
            buf.append(b)
        return buf.decode("utf-8", errors="replace")


def _compare_scalar_oracle(actual, f: dict, is64: bool) -> bool:
    if actual is None:
        return False
    if isinstance(actual, float) and math.isnan(actual):
        return False
    op = f["op"]
    if op == "eq":
        return actual == f["value"]
    if op == "ne":
        return actual != f["value"]
    if op == "lt":
        return actual < f["value"]
    if op == "le":
        return actual <= f["value"]
    if op == "gt":
        return actual > f["value"]
    if op == "ge":
        return actual >= f["value"]
    if op == "between":
        return f["value"] <= actual <= f["value2"]
    if op == "in":
        return actual in f["values"]
    if op == "mask_eq":
        return (int(actual) & int(f["mask"])) == (int(f["value"]) & int(f["mask"]))
    if op == "valid_ptr":
        return _is_plausible_user_ptr(actual, is64)
    raise ValueError(op)


def oracle_eval_object(
    mem: SyntheticMemory,
    obj_addr: int,
    *,
    vtable_offset: int = 0,
    vtable_values: set[int] | None = None,
    rtti_exact: str | None = None,
    rtti_contains: str | None = None,
    include_rtti: bool = False,
    rtti_map: dict[int, str] | None = None,
    module_ranges: list[tuple[int, int]] | None = None,
    filters: list[dict] | None = None,
) -> bool:
    """Brute-force candidate predicate oracle matching CE MCP bridge spec."""
    filters = filters or []
    needs_rtti = bool(rtti_exact or rtti_contains)
    needs_vt = (vtable_values is not None) or needs_rtti or include_rtti

    min_off = None
    max_end = None
    if needs_vt:
        min_off = vtable_offset
        max_end = vtable_offset + mem.ptr_size
    for f in filters:
        if f["type"] in ("string", "wstring"):
            continue
        sz = _scalar_size(f["type"], mem.is64)
        off = f["offset"]
        min_off = off if min_off is None else min(min_off, off)
        max_end = off + sz if max_end is None else max(max_end, off + sz)

    if min_off is not None and (max_end - min_off) <= 4096:
        if not mem.is_readable_span(obj_addr + min_off, max_end - min_off):
            return False

    vt_addr = None
    if needs_vt:
        vt_addr = mem.read_scalar(obj_addr + vtable_offset, "pointer")
        if vt_addr is None:
            return False
        if vtable_values is not None and vt_addr not in vtable_values:
            return False

    for f in filters:
        if f["type"] in ("string", "wstring"):
            continue
        actual = mem.read_scalar(obj_addr + f["offset"], f["type"])
        if not _compare_scalar_oracle(actual, f, mem.is64):
            return False

    if needs_rtti:
        in_mod = True
        if module_ranges:
            in_mod = any(b <= vt_addr < e for b, e in module_ranges)
        rtti = (rtti_map or {}).get(vt_addr) if in_mod else None
        if rtti_exact and rtti != rtti_exact:
            return False
        if rtti_contains:
            if not rtti or rtti_contains.lower() not in rtti.lower():
                return False

    for f in filters:
        if f["type"] not in ("string", "wstring"):
            continue
        raw = mem.read_cstr(obj_addr + f["offset"], f.get("max_length", 64))
        if raw is None:
            return False
        cmp_s = raw if f.get("case_sensitive") else raw.lower()
        target = f["value"] if f.get("case_sensitive") else f["value"].lower()
        op = f["op"]
        if op == "eq" and cmp_s != target:
            return False
        if op == "ne" and cmp_s == target:
            return False
        if op == "contains" and target not in cmp_s:
            return False
        if op == "prefix" and not cmp_s.startswith(target):
            return False

    return True


def oracle_aob_scan(
    mem: SyntheticMemory,
    regions: list[tuple[int, int]],
    pattern_tokens: list[int | None],
    alignment: int,
) -> list[int]:
    """Simple brute-force AOB scanner across sorted (base, size) regions honoring bad_pages."""
    pat_len = len(pattern_tokens)
    found: list[int] = []
    for base, size in regions:
        end = base + size
        first = base + ((alignment - (base % alignment)) % alignment)
        for addr in range(first, end - pat_len + 1, alignment):
            if not mem.is_readable_span(addr, pat_len):
                continue
            ok = True
            for off, tok in enumerate(pattern_tokens):
                if tok is None:
                    continue
                if mem.mem.get(addr + off, 0) != tok:
                    ok = False
                    break
            if ok:
                found.append(addr)
    return found


def oracle_bp_condition(actual: int, cond: dict) -> bool:
    op = cond["operator"]
    if op == "eq":
        return actual == cond["value"]
    if op == "ne":
        return actual != cond["value"]
    if op == "lt":
        return actual < cond["value"]
    if op == "le":
        return actual <= cond["value"]
    if op == "gt":
        return actual > cond["value"]
    if op == "ge":
        return actual >= cond["value"]
    if op == "in":
        return actual in cond["values"]
    if op == "mask_eq":
        return (actual & cond["mask"]) == (cond["value"] & cond["mask"])
    raise ValueError(op)


def _region_matches_prot(protect: int, prot_str: str) -> bool:
    base_readable = bool(protect & (0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80)) and not (
        protect & (0x01 | 0x100)
    )
    has_w = bool(protect & (0x04 | 0x08 | 0x40 | 0x80))
    has_x = bool(protect & (0x10 | 0x20 | 0x40 | 0x80))
    if "+R" in prot_str and not base_readable:
        return False
    if "+W" in prot_str and not has_w:
        return False
    if "+X" in prot_str and not has_x:
        return False
    if "-W" in prot_str and has_w:
        return False
    if "-X" in prot_str and has_x:
        return False
    return True


# ============================================================================
# Fast Lua Bridge Harness (supports Lua 5.4 and Lua 5.3)
# ============================================================================

LUA_HARNESS_STUBS = r"""
_G.__PMEM = {}
_G.__PBAD = {}
_G.__PTICK = 1000
_G.__PPID = 4242
_G.__PIS64 = true
_G.__PCE64 = true
_G.__PMODULES = {}
_G.__PREGIONS = {}
_G.__PRTTI_MAP = {}
_G.__PRTTI_FN = nil
_G.__PSTR_OVERRIDE = nil
_G.__PPROCMESSAGES = nil
_G.__PSLEEP = nil

_G.__pmem_reset = function()
    _G.__PMEM = {}
    _G.__PBAD = {}
    _G.__PSTR_OVERRIDE = nil
    _G.__PRTTI_FN = nil
    _G.__PPROCMESSAGES = nil
    _G.__PSLEEP = nil
end

_G.__pmem_set_bad_page = function(pageBase)
    _G.__PBAD[pageBase] = true
end

_G.__pmem_write_str = function(addr, raw)
    for i = 1, #raw do
        _G.__PMEM[addr + i - 1] = raw:byte(i)
    end
end

local function __span_ok(addr, size)
    if size <= 0 then return true end
    local firstPage = addr - (addr % 4096)
    local lastAddr = addr + size - 1
    local lastPage = lastAddr - (lastAddr % 4096)
    local bad = _G.__PBAD
    for p = firstPage, lastPage, 4096 do
        if bad[p] then return false end
    end
    return true
end

_G.__install_default_stubs = function()
    _G.getTickCount = function() return _G.__PTICK end
    _G.getOpenedProcessID = function() return _G.__PPID end
    _G.targetIs64Bit = function() return _G.__PIS64 end
    _G.cheatEngineIs64Bit = function() return _G.__PCE64 end
    _G.processMessages = function()
        if _G.__PPROCMESSAGES then _G.__PPROCMESSAGES() end
    end
    _G.print = function() end
    _G.sleep = function(ms)
        if _G.__PSLEEP then _G.__PSLEEP(ms) end
    end
    _G.createThread = function() return nil end
    _G.reinitializeSymbolhandler = function() end
    _G.disassemble = function() return "nop" end
    _G.getInstructionSize = function() return 1 end
    _G.enumModules = function() return _G.__PMODULES end
    _G.enumMemoryRegions = function() return _G.__PREGIONS end
    _G.getMemoryProtection = nil
    _G.getProperty = nil
    _G.dbk_initialized = nil
    _G.dbvm_initialized = nil
    _G.dbk_getPhysicalAddress = nil
    _G.dbvm_watch_writes = nil
    _G.dbvm_watch_reads = nil
    _G.dbvm_watch_executes = nil
    _G.dbvm_watch_disable = nil
    _G.dbvm_watch_retrievelog = nil
    _G.getAddressSafe = function(v)
        if type(v) == "number" then return v end
        local hex = tostring(v):match("^0[xX](%x+)$")
        if hex then return tonumber(hex, 16) end
        return tonumber(v)
    end
    _G.readBytes = function(addr, size, asTable)
        if size <= 0 then return asTable and {} or nil end
        if not __span_ok(addr, size) then return nil end
        local mem = _G.__PMEM
        if not asTable then return mem[addr] or 0 end
        local out = {}
        for i = 0, size - 1 do
            out[i + 1] = mem[addr + i] or 0
        end
        return out
    end
    _G.readPointer = function(addr)
        local sz = _G.__PIS64 and 8 or 4
        if not __span_ok(addr, sz) then return nil end
        local mem = _G.__PMEM
        if sz == 8 then
            local v = 0
            for i = 0, 7 do
                v = v | ((mem[addr + i] or 0) << (i * 8))
            end
            return v
        end
        return (mem[addr] or 0)
            + (mem[addr + 1] or 0) * 0x100
            + (mem[addr + 2] or 0) * 0x10000
            + (mem[addr + 3] or 0) * 0x1000000
    end
    _G.readQword = function(addr)
        if not __span_ok(addr, 8) then return nil end
        local mem = _G.__PMEM
        local v = 0
        for i = 0, 7 do v = v | ((mem[addr + i] or 0) << (i * 8)) end
        return v
    end
    _G.readInteger = function(addr)
        if not __span_ok(addr, 4) then return nil end
        local mem = _G.__PMEM
        return (mem[addr] or 0)
            + (mem[addr + 1] or 0) * 0x100
            + (mem[addr + 2] or 0) * 0x10000
            + (mem[addr + 3] or 0) * 0x1000000
    end
    _G.readSmallInteger = function(addr)
        if not __span_ok(addr, 2) then return nil end
        local mem = _G.__PMEM
        return (mem[addr] or 0) + (mem[addr + 1] or 0) * 0x100
    end
    _G.readFloat = function(addr)
        if not __span_ok(addr, 4) then return nil end
        local mem = _G.__PMEM
        return string.unpack("<f", string.char(
            mem[addr] or 0, mem[addr + 1] or 0, mem[addr + 2] or 0, mem[addr + 3] or 0
        ))
    end
    _G.readDouble = function(addr)
        if not __span_ok(addr, 8) then return nil end
        local mem = _G.__PMEM
        return string.unpack("<d", string.char(
            mem[addr] or 0, mem[addr + 1] or 0, mem[addr + 2] or 0, mem[addr + 3] or 0,
            mem[addr + 4] or 0, mem[addr + 5] or 0, mem[addr + 6] or 0, mem[addr + 7] or 0
        ))
    end
    _G.readString = function(addr, maxLen, wide)
        if _G.__PSTR_OVERRIDE ~= nil then
            if type(_G.__PSTR_OVERRIDE) == "function" then
                return _G.__PSTR_OVERRIDE(addr, maxLen, wide)
            end
            return _G.__PSTR_OVERRIDE
        end
        if not __span_ok(addr, 1) then return nil end
        local mem = _G.__PMEM
        local bad = _G.__PBAD
        local chars = {}
        local limit = maxLen or 64
        for i = 0, limit - 1 do
            local a = addr + i
            if bad[a - (a % 4096)] then break end
            local b = mem[a] or 0
            if b == 0 then break end
            chars[#chars + 1] = string.char(b)
        end
        return table.concat(chars)
    end
    _G.getRTTIClassName = function(addr)
        if _G.__PRTTI_FN then return _G.__PRTTI_FN(addr) end
        local vt = _G.readPointer(addr)
        if vt == nil then return nil end
        return _G.__PRTTI_MAP[vt]
    end
    _G.debug_isDebugging = function() return true end
    _G.debug_setBreakpoint = function(addr, size, trigger, method, callback)
        _G.__bp_install_calls = _G.__bp_install_calls + 1
        _G.__bp_callbacks[addr] = callback
        _G.__installed_breakpoints[addr] = true
        return nil
    end
    _G.debug_removeBreakpoint = function(addr)
        _G.__bp_callbacks[addr] = nil
        _G.__installed_breakpoints[addr] = nil
        return true
    end
    _G.debug_getBreakpointList = function()
        local result = {}
        for addr in pairs(_G.__installed_breakpoints) do result[#result + 1] = addr end
        if #result == 0 then return nil end
        return result
    end
    _G.debug_continueFromBreakpoint = function(mode)
        _G.__continue_count = _G.__continue_count + 1
    end
end

_G.bptExecute = 0
_G.bptWrite = 1
_G.bptAccess = 2
_G.bpmDebugRegister = 3
_G.co_run = 0
_G.RAX = 0; _G.RBX = 0; _G.RCX = 0; _G.RDX = 0
_G.RSI = 0; _G.RDI = 0; _G.RBP = 0; _G.RSP = 0x700000; _G.RIP = 0x401000
_G.R8 = 0; _G.R9 = 0; _G.R10 = 0; _G.R11 = 0
_G.R12 = 0; _G.R13 = 0; _G.R14 = 0; _G.R15 = 0
_G.EAX = 0; _G.EBX = 0; _G.ECX = 0; _G.EDX = 0; _G.ESP = 0x700000; _G.EIP = 0x401000
_G.__bp_callbacks = {}
_G.__installed_breakpoints = {}
_G.__continue_count = 0
_G.__bp_install_calls = 0

_G.soExactValue = 0; _G.soValueBetween = 1; _G.soBiggerThan = 2; _G.soSmallerThan = 3
_G.soIncreasedValue = 4; _G.soDecreasedValue = 5; _G.soChanged = 6; _G.soUnchanged = 7; _G.soUnknownValue = 8
_G.vtByte = 0; _G.vtWord = 1; _G.vtDword = 2; _G.vtQword = 3
_G.vtSingle = 4; _G.vtDouble = 5; _G.vtString = 6; _G.vtByteArray = 7
_G.rtRounded = 0; _G.fsmNotAligned = 0; _G.fsmAligned = 1

_G.__install_default_stubs()
"""


class BridgeEnv:
    """Reusable sandboxed Lua runtime loaded with ce_mcp_bridge.lua."""

    def __init__(self, lua_mod, label: str):
        self.label = label
        self.rt = lua_mod.LuaRuntime()
        self.rt.globals()["CE_MCP_AUTH_TOKEN"] = "property-suite-token"
        self.rt.execute(LUA_HARNESS_STUBS)

        src = BRIDGE_PATH.read_text(encoding="utf-8")
        idx = src.rindex("json.decode = decode") + len("json.decode = decode")
        src = src[:idx] + "\n_G.__PROP_JSON = json" + src[idx:]
        src = src.replace("\nStartMCPBridge(false)", "\n-- autostart disabled for property tests")
        src += "\n_G.__PROP_TEST = { executeCommand = function(request) return (executeCommand(request)) end, idleWatchdogTick = idleWatchdogTick }\n"

        loader = self.rt.eval("load")
        chunk = loader(src, f"bridge_{label}")
        if isinstance(chunk, tuple):
            raise RuntimeError(f"Failed to compile ce_mcp_bridge.lua on {label}: {chunk[1]}")
        chunk()

        self.execute = self.rt.globals()["__PROP_TEST"]["executeCommand"]
        self.idle_tick = self.rt.globals()["__PROP_TEST"]["idleWatchdogTick"]
        self.lua_json = self.rt.globals()["__PROP_JSON"]
        self._req_id = 0

    def call_raw(self, method: str, params: dict | None = None, auth_token: str | None = "property-suite-token") -> str:
        self._req_id += 1
        req: dict = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params or {},
            "id": self._req_id,
        }
        if auth_token is not None:
            req["auth_token"] = auth_token
        return self.execute(json.dumps(req, separators=(",", ":")))

    def call_env(self, method: str, params: dict | None = None, auth_token: str | None = "property-suite-token") -> dict:
        return json.loads(self.call_raw(method, params, auth_token=auth_token))

    def call(self, method: str, params: dict | None = None) -> dict:
        env = self.call_env(method, params)
        assert "result" in env, f"Unexpected JSON-RPC error envelope: {env}"
        return env["result"]

    def reset_state(self):
        g = self.rt.globals()
        g["CE_MCP_AUTH_TOKEN"] = "property-suite-token"
        g["CE_MCP_MAX_SCAN_RESPONSE_BYTES"] = None
        g["CE_MCP_SAVE_STALL_TIMEOUT_MS"] = None
        g["__PTICK"] = 1000
        g["__PPID"] = 4242
        g["__PIS64"] = True
        g["__PCE64"] = True
        g["__pmem_reset"]()
        self.rt.execute("""
            _G.__install_default_stubs()
            _G.__PMODULES = {}
            _G.__PREGIONS = {}
            _G.__PRTTI_MAP = {}
            _G.__bp_callbacks = {}
            _G.__installed_breakpoints = {}
            _G.__continue_count = 0
            _G.__bp_install_calls = 0
            _G.__CE_MCP_BRIDGE_STATE.pending_cancelled_scans = {}
            _G.__CE_MCP_BRIDGE_STATE.async_scan = nil
            _G.__CE_MCP_BRIDGE_STATE.scan_memscan = nil
            _G.__CE_MCP_BRIDGE_STATE.scan_foundlist = nil
            _G.__CE_MCP_BRIDGE_STATE.shutdownRequested = false
        """)
        self.call("cleanup")

    def load_memory(
        self,
        mem: SyntheticMemory,
        *,
        modules: list[tuple[str, int, int]] | None = None,
        regions: list[tuple[int, int, int]] | None = None,
        rtti_map: dict[int, str] | None = None,
    ):
        g = self.rt.globals()
        g["__pmem_reset"]()
        g["__PIS64"] = mem.is64
        for p in mem.bad_pages:
            g["__pmem_set_bad_page"](p)

        if mem.mem:
            addrs = sorted(mem.mem.keys())
            start = addrs[0]
            buf = bytearray([mem.mem[start]])
            prev = start
            for a in addrs[1:]:
                if a == prev + 1:
                    buf.append(mem.mem[a])
                else:
                    g["__pmem_write_str"](start, bytes(buf))
                    start = a
                    buf = bytearray([mem.mem[a]])
                prev = a
            g["__pmem_write_str"](start, bytes(buf))

        if modules is not None:
            mod_entries = ", ".join(
                f'{{ Name = "{name}", Address = {base}, Size = {size} }}'
                for name, base, size in modules
            )
            self.rt.execute(f"_G.__PMODULES = {{ {mod_entries} }}")

        if regions is not None:
            reg_entries = ", ".join(
                f"{{ BaseAddress = {base}, RegionSize = {size}, State = 0x1000, Protect = {prot} }}"
                for base, size, prot in regions
            )
            self.rt.execute(f"_G.__PREGIONS = {{ {reg_entries} }}")

        if rtti_map is not None:
            rtti_entries = ", ".join(f"[{vt}] = {json.dumps(cls)}" for vt, cls in rtti_map.items())
            self.rt.execute(f"_G.__PRTTI_MAP = {{ {rtti_entries} }}")


# ============================================================================
# Shared Lua Property Suite Mixin (instantiated for BOTH Lua 5.4 and Lua 5.3)
# ============================================================================

class LuaBridgePropertyMixin:
    """Randomized property tests executed against a live Lua runtime via lupa."""

    env: BridgeEnv
    lua_label: str

    def setUp(self):
        self.env.reset_state()

    def _pname(self, base: str) -> str:
        return f"{self.lua_label}.{base}"

    # ------------------------------------------------------------------
    # 1. JSON 64-bit integers & IEEE-754 floats exact round-trip
    # ------------------------------------------------------------------
    def test_prop_json_64bit_numbers_roundtrip(self):
        encode = self.env.lua_json["encode"]
        raw_decode = self.env.lua_json["decode"]

        def decode_val(text: str):
            res = raw_decode(text)
            return res[0] if isinstance(res, tuple) else res

        def gen(rng: random.Random, idx: int):
            kind = idx % 5
            if kind == 0:
                choices = [
                    0, 1, -1, 4096, 0x7FF6A0001000, 0x7FFFFFFEFFFF,
                    (1 << 53) - 1, (1 << 53), (1 << 53) + 1,
                    (1 << 63) - 1, -(1 << 63), -(1 << 63) + 1,
                    rng.randint(0x10000, 0x7FFFFFFFFFFF),
                    rng.randint(-(1 << 63), (1 << 63) - 1),
                ]
                return {"kind": "int", "val": rng.choice(choices)}
            if kind == 1:
                return {"kind": "int", "val": rng.randint(-(1 << 63), (1 << 63) - 1)}
            if kind == 2:
                return {"kind": "int", "val": rng.randint(-1000000, 1000000)}
            if kind == 3:
                exp = rng.randint(-20, 20)
                mant = rng.uniform(-10.0, 10.0)
                return {"kind": "float", "val": mant * (2.0 ** exp)}
            return {"kind": "special", "val": rng.choice(["nan", "inf", "-inf"])}

        def check(case):
            if case["kind"] == "int":
                v = case["val"]
                enc = encode(v)
                parsed_py = json.loads(enc)
                assert isinstance(parsed_py, int), f"Not int: {enc} -> {parsed_py!r}"
                assert parsed_py == v, f"Py mismatch: {v} != {parsed_py} (encoded={enc!r})"
                dec_lua = decode_val(enc)
                assert dec_lua == v, f"Lua decode mismatch: {v} != {dec_lua} (encoded={enc!r})"
            elif case["kind"] == "float":
                v = case["val"]
                enc = encode(v)
                parsed_py = json.loads(enc)
                assert float(parsed_py) == v, f"Float round-trip mismatch: {v!r} -> {enc!r} -> {parsed_py!r}"
                dec_lua = decode_val(enc)
                assert float(dec_lua) == v, f"Lua float decode mismatch: {v!r} -> {dec_lua!r}"
            else:
                expr = {"nan": "0/0", "inf": "1/0", "-inf": "-1/0"}[case["val"]]
                enc = encode(self.env.rt.eval(expr))
                assert enc == "null", f"Non-finite {case['val']} encoded as {enc!r}"

        run_property(self._pname("json_64bit_numbers"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 2. JSON Unicode, surrogates (incl. L6 lone surrogates), control chars & malformed rejection
    # ------------------------------------------------------------------
    def test_prop_json_unicode_escapes_and_rejection(self):
        encode = self.env.lua_json["encode"]
        raw_decode = self.env.lua_json["decode"]

        def gen(rng: random.Random, idx: int):
            mode = idx % 4
            if mode == 0:
                length = rng.randint(0, 32)
                chars = []
                for _ in range(length):
                    bucket = rng.randint(0, 5)
                    if bucket == 0:
                        chars.append(chr(rng.randint(0, 0x1F)))
                    elif bucket == 1:
                        chars.append(rng.choice(['"', "\\", "/", "\b", "\f", "\n", "\r", "\t", "u", "0"]))
                    elif bucket == 2:
                        chars.append(chr(rng.randint(0x20, 0x7E)))
                    elif bucket == 3:
                        chars.append(chr(rng.randint(0x80, 0x7FF)))
                    elif bucket == 4:
                        cp = rng.choice([rng.randint(0x800, 0xD7FF), rng.randint(0xE000, 0xFFFF)])
                        chars.append(chr(cp))
                    else:
                        chars.append(chr(rng.randint(0x10000, 0x10FFFF)))
                return {"mode": "valid_str", "s": "".join(chars), "ensure_ascii": bool(rng.randint(0, 1))}
            if mode == 1:
                bad_u_templates = [
                    lambda: '"\\u' + "".join(rng.choices("0123456789abcdef", k=rng.randint(0, 3))) + '"',
                    lambda: '"\\u' + rng.choice(["+", "-", " ", "g", "Z", "x"]) + '123"',
                    lambda: '"\\ud83d\\u' + rng.choice(["12", "+123", " 000", "zzzz", ""]) + '"',
                    lambda: '"' + "a" * rng.randint(0, 6) + '\\"',
                    lambda: '"abc\\',
                ]
                return {"mode": "malformed", "raw": rng.choice(bad_u_templates)()}
            if mode == 2:
                # L6: Lone high surrogate, lone low surrogate, or high surrogate + non-low \uXXXX
                hi = rng.randint(0xD800, 0xDBFF)
                lo = rng.randint(0xDC00, 0xDFFF)
                lone_kind = rng.choice([
                    f'"\\u{hi:04x}"',
                    f'"\\u{lo:04x}"',
                    f'"\\u{hi:04x}X"',
                    f'"\\u{hi:04x}\\u0041"',
                    f'"\\u{lo:04x}\\u{hi:04x}"',
                ])
                return {"mode": "lone_surrogate", "raw": lone_kind}
            valid_prefix = rng.choice(['{"a":1}', '[1,2]', 'null', 'true', 'false', '42', '"hi"'])
            garbage = rng.choice(["trailing", "123", "{}", "[]", "x", ","])
            if rng.randint(0, 1):
                return {"mode": "malformed", "raw": valid_prefix + " " + garbage}
            nested_bad = rng.choice([
                '{"a": tru}', '[1, fals]', '{"a": nul}', '[1, 2,]',
                '{"a": 1,}', '{1: 2}', '{"a" 1}',
            ])
            return {"mode": "malformed", "raw": nested_bad}

        def check(case):
            if case["mode"] == "valid_str":
                s = case["s"]
                wire = json.dumps(s, ensure_ascii=case["ensure_ascii"])
                res = raw_decode(wire)
                decoded = res[0] if isinstance(res, tuple) else res
                assert decoded == s, f"Decode mismatch for wire={wire!r}: got {decoded!r}, want {s!r}"
                re_encoded = encode(s)
                assert json.loads(re_encoded) == s, f"Encode round-trip mismatch: {re_encoded!r}"
            else:
                # Check inside Lua so invalid UTF-8 bytes from lone surrogates don't crash lupa UTF-8 decode.
                g = self.env.rt.globals()
                g["__dec_input"] = case["raw"]
                ok_nil, err_msg = self.env.rt.execute("""
                    local v, e = _G.__PROP_JSON.decode(_G.__dec_input)
                    return (v == nil and type(e) == "string"), tostring(e)
                """)
                assert ok_nil is True, (
                    f"{case['mode']} JSON was not rejected cleanly: {case['raw']!r} (err={err_msg!r})"
                )

        run_property(self._pname("json_unicode_and_rejection"), gen, check, cases=max(DEFAULT_CASES, 160))

    # ------------------------------------------------------------------
    # 3. Sparse / 0-indexed / mixed / dense Lua table encoding & __pairs safety (R2-1, R2-4)
    # ------------------------------------------------------------------
    def test_prop_json_table_encoding(self):
        encode = self.env.lua_json["encode"]
        eval_lua = self.env.rt.eval

        def gen(rng: random.Random, idx: int):
            kind = idx % 7
            if kind == 0:
                return {"kind": "empty", "items": []}
            if kind == 1:
                n = rng.randint(1, 20)
                return {"kind": "dense", "items": [rng.randint(-1000, 1000) for _ in range(n)]}
            if kind == 2:
                n = rng.randint(1, 12)
                return {"kind": "zero_indexed", "items": {i: f"v{i}" for i in range(0, n)}}
            if kind == 3:
                keys = sorted(rng.sample(range(1, 30), k=rng.randint(2, 8)))
                if keys == list(range(1, len(keys) + 1)):
                    keys[-1] += rng.randint(1, 5)
                return {"kind": "sparse", "items": {k: rng.randint(0, 999) for k in keys}}
            if kind == 4:
                n_int = rng.randint(1, 6)
                n_str = rng.randint(1, 5)
                d: dict = {i: rng.randint(0, 100) for i in range(1, n_int + 1)}
                for j in range(n_str):
                    d[f"k{j}"] = f"s{rng.randint(0, 99)}"
                return {"kind": "mixed", "items": d}
            if kind == 5:
                # R2-1 & R2-4: empty-backing __pairs proxy table, re-entrant encode, and throw recovery
                n_k = rng.randint(1, 5)
                return {
                    "kind": "proxy_pairs",
                    "items": {f"p{j}": rng.randint(-500, 500) for j in range(n_k)},
                    "inner_val": rng.randint(1, 9999),
                }
            # Tagged dense array (json.array) + protected __metatable = true table
            n = rng.randint(0, 24)
            return {
                "kind": "tagged_array_and_protected_mt",
                "items": [rng.randint(0, 255) for _ in range(n)],
                "k": f"k{rng.randint(0, 99)}",
                "v": rng.randint(-500, 500),
            }

        def check(case):
            kind = case["kind"]
            if kind == "empty":
                assert encode(eval_lua("{}")) == "[]"
            elif kind == "dense":
                expr = "{" + ",".join(str(x) for x in case["items"]) + "}"
                out = json.loads(encode(eval_lua(expr)))
                assert isinstance(out, list) and out == case["items"], (out, case["items"])
            elif kind == "tagged_array_and_protected_mt":
                expr = "{" + ",".join(str(x) for x in case["items"]) + "}"
                out_arr, out_prot = self.env.rt.execute(f"""
                    local J = _G.__PROP_JSON
                    local arr = J.array({expr})
                    local prot = setmetatable({{ [{json.dumps(case['k'])}] = {int(case['v'])} }}, {{ __metatable = true }})
                    return J.encode(arr), J.encode(prot)
                """)
                parsed_arr = json.loads(out_arr)
                assert isinstance(parsed_arr, list) and parsed_arr == case["items"], (parsed_arr, case["items"])
                parsed_prot = json.loads(out_prot)
                assert parsed_prot == {case["k"]: case["v"]}, (parsed_prot, case)
            elif kind == "proxy_pairs":
                if not case["items"]:
                    raise ValueError("precondition")
                pairs_lua = ", ".join(
                    f"[{json.dumps(k)}]={json.dumps(v)}" for k, v in case["items"].items()
                )
                inner_v = int(case["inner_val"])
                out_proxy, out_reent, ok_throw, out_recover = self.env.rt.execute(f"""
                    local J = _G.__PROP_JSON
                    local backing = {{ {pairs_lua} }}
                    -- R2-4: empty raw table with __pairs must NOT shortcut to "[]"
                    local proxy = setmetatable({{}}, {{
                        __pairs = function() return next, backing, nil end
                    }})
                    local sProxy = J.encode(proxy)

                    -- R2-1a: re-entrant J.encode inside __pairs must NOT corrupt outer output
                    local reent = setmetatable({{}}, {{
                        __pairs = function()
                            local _ = J.encode({{ inner = {inner_v}, arr = {{1, 2, 3}} }})
                            return next, backing, nil
                        end
                    }})
                    local sReent = J.encode(reent)

                    -- R2-1b: throwing __pairs must NOT leave stale stack/buf state on retry
                    local shouldThrow = true
                    local flaky = setmetatable({{}}, {{
                        __pairs = function()
                            if shouldThrow then error("boom_pairs") end
                            return next, backing, nil
                        end
                    }})
                    local ok1 = pcall(J.encode, flaky)
                    shouldThrow = false
                    local sRecover = J.encode(flaky)
                    return sProxy, sReent, ok1, sRecover
                """)
                assert ok_throw is False, "Expected throwing __pairs to fail"
                for label, raw_json in (("proxy", out_proxy), ("reentrant", out_reent), ("recover", out_recover)):
                    parsed = json.loads(raw_json)
                    assert isinstance(parsed, dict) and parsed == case["items"], (
                        f"R2-1/R2-4 {label} encode mismatch: raw={raw_json!r}, got={parsed!r}, want={case['items']!r}"
                    )
            else:
                parts = []
                expected = {}
                for k, v in case["items"].items():
                    key_lua = f"[{k}]" if isinstance(k, int) else f'[{json.dumps(k)}]'
                    val_lua = json.dumps(v)
                    parts.append(f"{key_lua}={val_lua}")
                    expected[str(k)] = v
                expr = "{" + ",".join(parts) + "}"
                out = json.loads(encode(eval_lua(expr)))
                assert isinstance(out, dict), f"Expected JSON object for {kind}, got {type(out).__name__}: {out!r}"
                assert out == expected, f"Dropped/corrupted keys in {kind}: got {out!r}, want {expected!r}"

        run_property(self._pname("json_table_encoding"), gen, check)

    # ------------------------------------------------------------------
    # 4. Strict RFC 3629 UTF-8 sanitizeForJson via read_string
    # ------------------------------------------------------------------
    def test_prop_utf8_sanitize_for_json(self):
        tokens = [
            b"A", b"z", b" ", b"~", b"\\", b'"',
            b"\t", b"\n", b"\r", b"\x00", b"\x01", b"\x1F", b"\x7F",
            "\u0080".encode("utf-8"), "\u07FF".encode("utf-8"),
            "\u0800".encode("utf-8"), "\uD7FF".encode("utf-8"),
            "\uE000".encode("utf-8"), "\uFFFF".encode("utf-8"),
            "\U00010000".encode("utf-8"), "\U0010FFFF".encode("utf-8"),
            "你好".encode("utf-8"), "🚀".encode("utf-8"),
            b"\x80", b"\xBF", b"\xC0\xAF", b"\xC1\xBF",
            b"\xE0\x80\x80", b"\xE0\x9F\xBF",
            b"\xED\xA0\x80", b"\xED\xBF\xBF",
            b"\xF0\x80\x80\x80", b"\xF0\x8F\xBF\xBF",
            b"\xF4\x90\x80\x80", b"\xF5\x80\x80\x80", b"\xFF",
            b"\xC2", b"\xE2\x82", b"\xF0\x9F\x98",
        ]

        def gen(rng: random.Random, idx: int):
            if idx % 6 == 0:
                return bytes(rng.randint(32, 126) for _ in range(rng.randint(0, 40)))
            return b"".join(rng.choices(tokens, k=rng.randint(1, 16)))

        def check(raw: bytes):
            self.env.rt.globals()["__PSTR_OVERRIDE"] = raw
            res = self.env.call("read_string", {"address": "0x401000"})
            assert res.get("success") is True, res
            exp_str, exp_esc = oracle_sanitize_for_json(raw)
            assert res["value"] == exp_str, f"raw={raw!r}: got {res['value']!r}, want {exp_str!r}"
            assert res["contains_escaped_bytes"] is exp_esc, (
                f"raw={raw!r}: escaped={res['contains_escaped_bytes']} want {exp_esc}"
            )
            for ch in res["value"]:
                assert ord(ch) >= 32 and ord(ch) != 127, f"Unescaped control char {ord(ch):#x}"

        run_property(self._pname("utf8_sanitize_for_json"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 5. L1: 64-bit toHex exactness & read_integer float/double/NaN/Inf safety
    # ------------------------------------------------------------------
    def test_prop_tohex_64bit_and_read_integer_floats(self):
        def gen(rng: random.Random, idx: int):
            kind = idx % 3
            if kind == 0:
                # Arbitrary 64-bit integers including float-rounding danger zones (L1!)
                val = rng.choice([
                    0, 1, 0xFFFFFFFF, 0x100000000,
                    0x00200000FFFFFFFF, 0x00200000FFFFFFFE,
                    0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFE,
                    0x8000000000000000, 0xFFFF800000001000, 0xFFFFFFFFFFFFFFFF,
                    rng.getrandbits(64),
                ])
                return {"kind": "qword", "val": val}
            if kind == 1:
                v = rng.choice([0.0, -0.0, 3.14, -123.456, 1e-20, 1e20, float("nan"), float("inf"), float("-inf")])
                return {"kind": "float", "val": v}
            v = rng.choice([0.0, 3.141592653589793, -1e100, float("nan"), float("inf"), float("-inf")])
            return {"kind": "double", "val": v}

        def check(case):
            mem = SyntheticMemory(is64=True)
            addr = 0x500000
            if case["kind"] == "qword":
                u64 = case["val"] & 0xFFFFFFFFFFFFFFFF
                mem.write_u64(addr, u64)
                self.env.load_memory(mem)
                res = self.env.call("read_integer", {"address": hex(addr), "type": "qword"})
                assert res.get("success") is True, res
                got_hex = int(res["hex"], 16)
                if u64 <= 0xFFFFFFFF00000000:
                    assert got_hex == u64, f"L1 toHex corruption for {u64:#018x}: got {res['hex']!r} ({got_hex:#018x})"
                else:
                    # Signed negative small-magnitude ints [-0xFFFFFFFF..-1] format as "-0x..." for offset parity.
                    assert (got_hex & 0xFFFFFFFFFFFFFFFF) == u64, (
                        f"L1 toHex bit mismatch for {u64:#018x}: got {res['hex']!r}"
                    )
            elif case["kind"] == "float":
                mem.write_f32(addr, case["val"])
                self.env.load_memory(mem)
                env = self.env.call_env("read_integer", {"address": hex(addr), "type": "float"})
                assert "result" in env and env["result"].get("success") is True, (
                    f"read_integer(float={case['val']!r}) crashed/failed: {env}"
                )
            else:
                mem.write_f64(addr, case["val"])
                self.env.load_memory(mem)
                env = self.env.call_env("read_integer", {"address": hex(addr), "type": "double"})
                assert "result" in env and env["result"].get("success") is True, (
                    f"read_integer(double={case['val']!r}) crashed/failed: {env}"
                )

        run_property(self._pname("tohex_64bit_and_read_integer_floats"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 6. scan_objects: table mode (deref=True/False) vs brute-force oracle
    # ------------------------------------------------------------------
    def test_prop_scan_objects_table_vs_oracle(self):
        VT_A = 0x140010000
        VT_B = 0x140020000
        OBJ_BASE = 0x20000000
        TBL_PAGE0 = 0x30000000

        def gen(rng: random.Random, idx: int):
            deref = bool(rng.randint(0, 1))
            is64 = (idx % 4 != 0)  # test BOTH 64-bit and 32-bit targets!
            ptr_sz = 8 if is64 else 4
            num_pages = rng.randint(2, 4)
            bad_page_indices = sorted(p for p in range(num_pages) if rng.random() < 0.35)
            if not bad_page_indices and idx % 2 == 0:
                bad_page_indices = [rng.randint(0, num_pages - 1)]

            start_off = rng.choice([0, 4, 8, 16, 0xFF0, 0xFF4, 0xFF8, 0xFFC, rng.randint(0, 4095)])
            stride = rng.choice([ptr_sz, 12, 16, 20, 24, 32, 48]) if deref else rng.choice([16, 20, 24, 32])
            ptr_offset = rng.randint(0, stride - ptr_sz) if deref else 0
            max_span = num_pages * 4096 - start_off
            count = max(1, min(rng.randint(4, 220), max_span // stride))
            limit = rng.randint(1, 9)
            max_entries = rng.randint(1, max(2, count // 2 + 10))
            filter_op = rng.choice(["eq", "ne", "gt", "le", "between", "mask_eq", "in"])
            return {
                "deref": deref,
                "is64": is64,
                "num_pages": num_pages,
                "bad_pages": bad_page_indices,
                "start_off": start_off,
                "stride": stride,
                "ptr_offset": ptr_offset,
                "count": count,
                "limit": limit,
                "max_entries": max_entries,
                "filter_op": filter_op,
                "seed": rng.randint(1, 10**9),
            }

        def check(case):
            is64 = case["is64"]
            ptr_sz = 8 if is64 else 4
            vt_a = VT_A if is64 else 0x10010000
            vt_b = VT_B if is64 else 0x10020000
            if (
                case["num_pages"] < 1
                or case["count"] < 1
                or case["stride"] < (ptr_sz if case["deref"] else 16)
                or case["limit"] < 1
                or case["max_entries"] < 1
                or case["start_off"] < 0
                or case["ptr_offset"] < 0
                or (case["deref"] and case["ptr_offset"] + ptr_sz > case["stride"])
            ):
                raise ValueError("precondition")

            sub_rng = random.Random(case["seed"])
            bad_pages = {TBL_PAGE0 + p * 4096 for p in case["bad_pages"] if 0 <= p < case["num_pages"]}
            mem = SyntheticMemory(bad_pages=bad_pages, is64=is64)
            table_addr = TBL_PAGE0 + case["start_off"]
            deref = case["deref"]
            stride = case["stride"]
            ptr_offset = case["ptr_offset"]
            count = case["count"]

            if deref:
                for i in range(count):
                    slot_addr = table_addr + i * stride + ptr_offset
                    roll = sub_rng.random()
                    if roll < 0.15:
                        mem.write_ptr(slot_addr, 0)
                    elif roll < 0.25:
                        mem.write_ptr(slot_addr, 0x123)
                    else:
                        obj_addr = OBJ_BASE + i * 0x40
                        mem.write_ptr(slot_addr, obj_addr)
                        vt = vt_a if sub_rng.random() < 0.6 else vt_b
                        mem.write_ptr(obj_addr + 0, vt)
                        mem.write_u32(obj_addr + 8, sub_rng.choice([0, 1, 5, 7, 15, 42]))
                        hp = float("nan") if sub_rng.random() < 0.2 else sub_rng.choice([10.0, 50.0, 100.0, 200.0])
                        mem.write_f32(obj_addr + 12, hp)
            else:
                for i in range(count):
                    entry_addr = table_addr + i * stride
                    mem.write_u32(entry_addr + 0, sub_rng.choice([0, 1, 5, 7, 15, 42]))
                    hp = float("nan") if sub_rng.random() < 0.2 else sub_rng.choice([10.0, 50.0, 100.0, 200.0])
                    mem.write_f32(entry_addr + 4, hp)

            op = case["filter_op"]
            if deref:
                f_spec = {"offset": 8, "type": "dword", "op": op}
                hp_filter = {"offset": 12, "type": "float", "op": "ne", "value": 999.0}
            else:
                f_spec = {"offset": 0, "type": "dword", "op": op}
                hp_filter = {"offset": 4, "type": "float", "op": "ne", "value": 999.0}

            if op in ("eq", "ne", "gt", "le"):
                f_spec["value"] = 7
            elif op == "between":
                f_spec["value"] = 5
                f_spec["value2"] = 15
            elif op == "mask_eq":
                f_spec["mask"] = 0x05
                f_spec["value"] = 0x05
            elif op == "in":
                f_spec["values"] = [5, 42]

            filters = [f_spec, hp_filter]
            vtable_values = [hex(vt_a)] if deref else None
            vt_set = {vt_a} if deref else None

            mod_base = 0x140000000 if is64 else 0x10000000
            self.env.load_memory(mem, modules=[("game.exe", mod_base, 0x100000)])

            expected: list[tuple[int, int]] = []
            for i in range(count):
                entry_addr = table_addr + i * stride
                if deref:
                    obj_addr = mem.read_scalar(entry_addr + ptr_offset, "pointer")
                    if not _is_plausible_user_ptr(obj_addr, is64):
                        continue
                else:
                    if not mem.is_readable_span(entry_addr, 1):
                        continue
                    obj_addr = entry_addr
                if oracle_eval_object(mem, obj_addr, vtable_values=vt_set, filters=filters):
                    expected.append((i, obj_addr))

            actual: list[tuple[int, int]] = []
            cursor = 0
            for _ in range(count + 20):
                params = {
                    "mode": "table",
                    "table_address": hex(table_addr),
                    "count": count,
                    "stride": stride,
                    "pointer_offset": ptr_offset,
                    "deref": deref,
                    "cursor": cursor,
                    "filters": filters,
                    "limit": case["limit"],
                    "max_entries": case["max_entries"],
                }
                if vtable_values is not None:
                    params["vtable_values"] = vtable_values
                res = self.env.call("scan_objects", params)
                assert res.get("success") is True, res
                for m in res["matches"]:
                    actual.append((m["index"], int(m["address"], 16)))
                nxt = res["next_cursor"]
                if res["done"]:
                    assert nxt >= count, f"done=True but next_cursor={nxt} < count={count}"
                    break
                assert nxt > cursor, f"Cursor did not advance (livelock): {cursor} -> {nxt}"
                cursor = nxt
            else:
                raise AssertionError("table scan pagination failed to terminate")

            indices = [idx for idx, _ in actual]
            assert indices == sorted(set(indices)), f"Duplicate/unsorted indices: {indices}"
            assert actual == expected, f"Oracle mismatch:\n  actual={actual[:10]}\n  expect={expected[:10]}"

        run_property(self._pname("scan_objects_table"), gen, check)

    # ------------------------------------------------------------------
    # 7. scan_objects: chunked_table (FUObjectArray) vs brute-force oracle
    # ------------------------------------------------------------------
    def test_prop_scan_objects_chunked_table_vs_oracle(self):
        VT_A = 0x140010000
        CHUNKS_DIR = 0x32000000
        CHUNK_SPACE = 0x33000000
        OBJ_BASE = 0x22000000

        def gen(rng: random.Random, idx: int):
            num_chunks = rng.randint(2, 5)
            chunk_elements = rng.choice([3, 4, 7, 16, 40, 128])
            count = rng.randint(chunk_elements + 1, num_chunks * chunk_elements)
            deref = bool(rng.randint(0, 1))
            stride = rng.choice([16, 24, 32])
            ptr_offset = rng.choice([0, 8]) if (deref and stride >= 16) else 0
            null_chunks = [c for c in range(num_chunks) if rng.random() < 0.3]
            bad_chunk_pages = [
                (c, p) for c in range(num_chunks) for p in range(2) if rng.random() < 0.25
            ]
            return {
                "num_chunks": num_chunks,
                "chunk_elements": chunk_elements,
                "count": count,
                "deref": deref,
                "stride": stride,
                "ptr_offset": ptr_offset,
                "null_chunks": null_chunks,
                "bad_chunk_pages": bad_chunk_pages,
                "chunk_off": rng.choice([0, 0xFF0, 0xFF8]),
                "limit": rng.randint(1, 8),
                "max_entries": rng.randint(1, max(3, count // 2 + 4)),
                "seed": rng.randint(1, 10**9),
            }

        def check(case):
            if (
                case["num_chunks"] < 1
                or case["chunk_elements"] < 1
                or case["count"] < 1
                or case["count"] > case["num_chunks"] * case["chunk_elements"]
                or case["stride"] < (8 if case["deref"] else 16)
                or case["limit"] < 1
                or case["max_entries"] < 1
                or case["ptr_offset"] < 0
                or (case["deref"] and case["ptr_offset"] + 8 > case["stride"])
            ):
                raise ValueError("precondition")

            sub_rng = random.Random(case["seed"])
            bad_pages: set[int] = set()
            chunk_bases: dict[int, int | None] = {}
            for c in range(case["num_chunks"]):
                if c in case["null_chunks"]:
                    chunk_bases[c] = None
                else:
                    chunk_bases[c] = CHUNK_SPACE + c * 0x10000 + case["chunk_off"]
            for c, p in case["bad_chunk_pages"]:
                if chunk_bases.get(c) is not None and p >= 0:
                    bad_pages.add((CHUNK_SPACE + c * 0x10000) + p * 4096)

            mem = SyntheticMemory(bad_pages=bad_pages, is64=True)
            for c, base in chunk_bases.items():
                mem.write_u64(CHUNKS_DIR + c * 8, base or 0)

            stride = case["stride"]
            ptr_offset = case["ptr_offset"]
            deref = case["deref"]
            ce = case["chunk_elements"]
            count = case["count"]

            for i in range(count):
                c = i // ce
                e = i % ce
                cbase = chunk_bases[c]
                if cbase is None:
                    continue
                entry_addr = cbase + e * stride
                if deref:
                    if sub_rng.random() < 0.25:
                        mem.write_u64(entry_addr + ptr_offset, 0)
                    else:
                        obj_addr = OBJ_BASE + i * 0x40
                        mem.write_u64(entry_addr + ptr_offset, obj_addr)
                        mem.write_u64(obj_addr, VT_A if sub_rng.random() < 0.5 else 0x140020000)
                        mem.write_u32(obj_addr + 8, sub_rng.choice([10, 20, 30]))
                else:
                    mem.write_u32(entry_addr, sub_rng.choice([10, 20, 30]))

            filters = [{"offset": 8 if deref else 0, "type": "dword", "op": "ge", "value": 20}]
            vt_vals = [hex(VT_A)] if deref else None
            vt_set = {VT_A} if deref else None
            self.env.load_memory(mem, modules=[("game.exe", 0x140000000, 0x100000)])

            expected: list[tuple[int, int]] = []
            for i in range(count):
                cbase = chunk_bases[i // ce]
                if cbase is None:
                    continue
                entry_addr = cbase + (i % ce) * stride
                if deref:
                    obj_addr = mem.read_scalar(entry_addr + ptr_offset, "pointer")
                    if not _is_plausible_user_ptr(obj_addr, True):
                        continue
                else:
                    if not mem.is_readable_span(entry_addr, 1):
                        continue
                    obj_addr = entry_addr
                if oracle_eval_object(mem, obj_addr, vtable_values=vt_set, filters=filters):
                    expected.append((i, obj_addr))

            actual: list[tuple[int, int]] = []
            cursor = 0
            for _ in range(count + 20):
                params = {
                    "mode": "chunked_table",
                    "chunks_address": hex(CHUNKS_DIR),
                    "count": count,
                    "chunk_elements": ce,
                    "stride": stride,
                    "pointer_offset": ptr_offset,
                    "deref": deref,
                    "cursor": cursor,
                    "filters": filters,
                    "limit": case["limit"],
                    "max_entries": case["max_entries"],
                }
                if vt_vals is not None:
                    params["vtable_values"] = vt_vals
                res = self.env.call("scan_objects", params)
                assert res.get("success") is True, res
                for m in res["matches"]:
                    actual.append((m["index"], int(m["address"], 16)))
                nxt = res["next_cursor"]
                if res["done"]:
                    assert nxt >= count
                    break
                assert nxt > cursor, f"Livelock: {cursor} -> {nxt}"
                cursor = nxt
            else:
                raise AssertionError("chunked_table pagination did not terminate")

            assert actual == expected, f"chunked_table mismatch: got {actual[:10]}, want {expected[:10]}"

        run_property(self._pname("scan_objects_chunked_table"), gen, check)

    # ------------------------------------------------------------------
    # 8. scan_objects: foundlist + addresses modes vs brute-force oracle
    # ------------------------------------------------------------------
    def test_prop_scan_objects_foundlist_and_addresses_vs_oracle(self):
        VT_MOD = 0x140010000
        VT_NONMOD = 0x555500000
        OBJ_BASE = 0x24000000

        def gen(rng: random.Random, idx: int):
            mode = "foundlist" if (idx % 2 == 0) else "addresses"
            n = rng.randint(1, 45)
            base_offset = rng.choice([-0x10, -0x0C, -0x08, 0, 0x08, 0x10]) if mode == "foundlist" else 0
            deref = bool(rng.randint(0, 1)) if mode == "foundlist" else False
            vtable_offset = rng.choice([0, 8, 16])
            use_rtti = bool(rng.randint(0, 1))
            include_rtti_opt = bool(rng.randint(0, 1)) and not use_rtti
            return {
                "mode": mode,
                "n": n,
                "base_offset": base_offset,
                "deref": deref,
                "vtable_offset": vtable_offset,
                "use_rtti": use_rtti,
                "include_rtti_opt": include_rtti_opt,
                "limit": rng.randint(1, 7),
                "max_entries": rng.randint(1, max(2, n // 2 + 2)),
                "seed": rng.randint(1, 10**9),
            }

        def check(case):
            if case["n"] < 1 or case["limit"] < 1 or case["max_entries"] < 1:
                raise ValueError("precondition")

            sub_rng = random.Random(case["seed"])
            mem = SyntheticMemory(is64=True)
            voff = case["vtable_offset"]
            rtti_map = {VT_MOD: "HeroActor"}
            entries: list[int] = []
            for i in range(case["n"]):
                obj_addr = OBJ_BASE + i * 0x80
                vt = sub_rng.choice([VT_MOD, VT_NONMOD, 0x140020000])
                mem.write_u64(obj_addr + voff, vt)
                mem.write_u32(obj_addr + 0x20, sub_rng.choice([1, 2, 3, 4]))
                if case["mode"] == "foundlist":
                    if case["deref"]:
                        holder = 0x25000000 + i * 0x20
                        mem.write_u64(holder, obj_addr if sub_rng.random() > 0.2 else 0)
                        entries.append(holder - case["base_offset"])
                    else:
                        entries.append(0x200 if sub_rng.random() < 0.15 else obj_addr - case["base_offset"])
                else:
                    entries.append(0x100 if sub_rng.random() < 0.15 else obj_addr)

            self.env.load_memory(
                mem,
                modules=[("game.exe", 0x140000000, 0x100000)],
                rtti_map=rtti_map,
            )

            filters = [{"offset": 0x20, "type": "dword", "op": "ge", "value": 2}]
            if case["use_rtti"]:
                vt_vals_param = None
                vt_set = None
                rtti_exact = "HeroActor"
            else:
                vt_vals_param = [hex(VT_NONMOD), hex(VT_MOD)]
                vt_set = {VT_NONMOD, VT_MOD}
                rtti_exact = None

            if case["mode"] == "foundlist":
                addr_lua = ", ".join(f'"{a:X}"' for a in entries)
                self.env.rt.execute(f"""
                    local addrs = {{ {addr_lua} }}
                    _G.__CE_MCP_BRIDGE_STATE.scan_pid = _G.__PPID
                    _G.__CE_MCP_BRIDGE_STATE.async_scan = nil
                    _G.__CE_MCP_BRIDGE_STATE.scan_foundlist = {{
                        getCount = function() return #addrs end,
                        getAddress = function(i) return addrs[i + 1] end,
                        getValue = function() return "0" end,
                        destroy = function() end,
                    }}
                """)

            expected: list[tuple[int, int]] = []
            for idx_i, raw_a in enumerate(entries):
                if case["mode"] == "foundlist":
                    cand = raw_a + case["base_offset"]
                    obj_addr = mem.read_scalar(cand, "pointer") if case["deref"] else cand
                else:
                    obj_addr = raw_a
                if not _is_plausible_user_ptr(obj_addr, True):
                    continue
                if oracle_eval_object(
                    mem,
                    obj_addr,
                    vtable_offset=voff,
                    vtable_values=vt_set,
                    rtti_exact=rtti_exact,
                    include_rtti=case["include_rtti_opt"],
                    rtti_map=rtti_map,
                    module_ranges=[(0x140000000, 0x140100000)],
                    filters=filters,
                ):
                    expected.append((idx_i, obj_addr))

            actual: list[tuple[int, int]] = []
            cursor = 0
            for _ in range(case["n"] + 15):
                params: dict = {
                    "mode": case["mode"],
                    "cursor": cursor,
                    "vtable_offset": voff,
                    "filters": filters,
                    "limit": case["limit"],
                    "max_entries": case["max_entries"],
                    "include_rtti": case["include_rtti_opt"],
                    "refresh_modules": cursor == 0,
                }
                if case["mode"] == "foundlist":
                    params["base_offset"] = case["base_offset"]
                    params["deref"] = case["deref"]
                else:
                    params["addresses"] = [hex(a) for a in entries]
                if vt_vals_param is not None:
                    params["vtable_values"] = vt_vals_param
                if rtti_exact is not None:
                    params["rtti_exact"] = rtti_exact
                res = self.env.call("scan_objects", params)
                assert res.get("success") is True, res
                idx_key = "foundlist_index" if case["mode"] == "foundlist" else "index"
                for m in res["matches"]:
                    actual.append((m[idx_key], int(m["address"], 16)))
                nxt = res["next_cursor"]
                if res["done"]:
                    assert nxt >= case["n"]
                    break
                assert nxt > cursor, f"Livelock in {case['mode']}: {cursor} -> {nxt}"
                cursor = nxt
            else:
                raise AssertionError(f"{case['mode']} pagination did not terminate")

            assert actual == expected, f"{case['mode']} oracle mismatch: got {actual}, want {expected}"

        run_property(self._pname("scan_objects_foundlist_and_addresses"), gen, check)

    # ------------------------------------------------------------------
    # 9. scan_objects: memory mode (bounded/unbounded, page gaps, L4 include_rtti, L5 >16MB cap)
    # ------------------------------------------------------------------
    def test_prop_scan_objects_memory_vs_oracle(self):
        VT_A = 0x140010000
        VT_B = 0x555500000
        HEAP_BASE = 0x60000000

        def gen(rng: random.Random, idx: int):
            if idx % 15 == 0:
                # L5: bounded size > 16MB with cursor already at start+16MB must NOT livelock
                return {
                    "kind": "l5_over16m",
                    "extra": rng.randint(1, 4000000),
                    "align": rng.choice([4, 8, 16]),
                }
            if idx % 15 == 7:
                # N6: negative vtable_offset in mode="memory" with vtable_values must match oracle
                return {
                    "kind": "n6_neg_vtoff",
                    "voff": rng.choice([-8, -16]),
                    "align": rng.choice([4, 8]),
                    "start_rel": rng.choice([0, 8, 16, 0x20]),
                    "seed": rng.randint(1, 10**9),
                }
            if idx % 15 == 10:
                # R2-2: slow getMemoryProtection live-probe timeout must strictly advance cursor without livelock
                return {
                    "kind": "r2_live_probe_timeout",
                    "num_pages": rng.randint(20, 36),
                    "tick_step": rng.randint(8, 20),
                    "budget": rng.randint(100, 150),
                    "seed": rng.randint(1, 10**9),
                }
            if idx % 15 == 11:
                # R2-3: bounded refresh=true with slow enumMemoryRegions must reset scan budget clock
                return {
                    "kind": "r2_bounded_refresh_slow_enum",
                    "slow_ms": rng.randint(200, 600),
                    "budget": rng.randint(100, 150),
                    "seed": rng.randint(1, 10**9),
                }
            bounded = bool(rng.randint(0, 1))
            alignment = rng.choice([4, 8, 16])
            num_pages = rng.randint(2, 4)
            bad_pages = sorted(p for p in range(num_pages) if rng.random() < 0.35)
            if not bad_pages and idx % 2 == 0:
                bad_pages = [rng.randint(0, num_pages - 1)]
            start_off = rng.choice([0, 4, 8, 0xF00, 0xFF0, 0xFF8, rng.randint(0, 2048)])
            size = rng.randint(64, max(64, num_pages * 4096 - start_off))
            use_prot = bool(rng.randint(0, 1)) if bounded else True
            prot_str = rng.choice(["+W", "+R", "+X"]) if use_prot else None
            use_vtable = bool(rng.randint(0, 1))
            # L4: include_rtti=True EVEN WHEN use_vtable=False (so +0 may be 0!)
            include_rtti = bool(rng.randint(0, 1))
            return {
                "kind": "oracle",
                "bounded": bounded,
                "alignment": alignment,
                "num_pages": num_pages,
                "bad_pages": bad_pages,
                "start_off": start_off,
                "size": size,
                "prot_str": prot_str,
                "use_vtable": use_vtable,
                "include_rtti": include_rtti,
                "limit": rng.randint(1, 6),
                "max_entries": rng.randint(80, 600),
                "window_size": rng.choice([4096, 8192, 16384]),
                "seed": rng.randint(1, 10**9),
            }

        def check(case):
            if case["kind"] == "l5_over16m":
                if case["extra"] < 1:
                    raise ValueError("precondition")
                mem = SyntheticMemory(is64=True)
                self.env.load_memory(mem, regions=[(HEAP_BASE, 0x2000, 0x04)])
                cap_end = HEAP_BASE + 16777216
                res = self.env.call("scan_objects", {
                    "mode": "memory",
                    "start_address": hex(HEAP_BASE),
                    "size": 16777216 + case["extra"],
                    "cursor": hex(cap_end),
                    "alignment": case["align"],
                    "filters": [{"offset": 0, "type": "dword", "op": "eq", "value": 999}],
                })
                assert res.get("success") is True, res
                # Must terminate cleanly (done=True) or strictly advance cursor; never livelock!
                assert res.get("done") is True or int(res["next_cursor"], 16) > cap_end, (
                    f"L5 livelock on size>16MB at cap boundary: {res}"
                )
                return

            if case["kind"] == "n6_neg_vtoff":
                voff = case["voff"]
                align = case["align"]
                if voff >= 0 or align not in (1, 2, 4, 8, 16):
                    raise ValueError("precondition")
                sub_rng = random.Random(case["seed"])
                mem = SyntheticMemory(is64=True)
                # Ensure memory before start_address is readable so negative vtable_offset works
                base = HEAP_BASE
                start_a = base + 0x40 + case["start_rel"]
                span = 0x400
                planted = []
                for _ in range(sub_rng.randint(2, 6)):
                    rel = sub_rng.randint(0, span - 16)
                    cand = start_a + rel - ((start_a + rel) % align)
                    if cand < start_a or cand >= start_a + span:
                        continue
                    mem.write_u64(cand + voff, VT_A)
                    mem.write_u32(cand, 42)
                    planted.append(cand)
                self.env.load_memory(mem, modules=[("game.exe", 0x140000000, 0x100000)], regions=[(base, 0x2000, 0x04)])
                filters = [{"offset": 0, "type": "dword", "op": "eq", "value": 42}]
                expected = []
                first = start_a + ((align - (start_a % align)) % align)
                for cand in range(first, start_a + span, align):
                    if oracle_eval_object(mem, cand, vtable_offset=voff, vtable_values={VT_A}, filters=filters):
                        expected.append(cand)
                res = self.env.call("scan_objects", {
                    "mode": "memory",
                    "start_address": hex(start_a),
                    "size": span,
                    "alignment": align,
                    "vtable_offset": voff,
                    "vtable_values": [hex(VT_A)],
                    "filters": filters,
                    "limit": 50,
                })
                assert res.get("success") is True, res
                actual = [int(m["address"], 16) for m in res["matches"]]
                assert actual == expected, (
                    f"N6 negative vtable_offset={voff} mismatch: got {[hex(a) for a in actual]}, want {[hex(a) for a in expected]}"
                )
                return

            if case["kind"] == "r2_live_probe_timeout":
                num_pages = case["num_pages"]
                tick_step = case["tick_step"]
                budget = case["budget"]
                if num_pages < 18 or tick_step < 1 or budget < 100:
                    raise ValueError("precondition")
                sub_rng = random.Random(case["seed"])
                mem = SyntheticMemory(is64=True)
                writable_pages = set()
                for p in range(num_pages):
                    if sub_rng.random() < 0.75:
                        writable_pages.add(HEAP_BASE + p * 4096)
                if not writable_pages:
                    writable_pages.add(HEAP_BASE)
                for p_addr in sorted(writable_pages):
                    if sub_rng.random() < 0.5:
                        cand = p_addr + sub_rng.choice([0, 0x40, 0x200, 0x800])
                        mem.write_u64(cand, VT_A)
                        mem.write_u32(cand + 8, 888)
                self.env.load_memory(mem, modules=[("game.exe", 0x140000000, 0x100000)])
                filters = [{"offset": 8, "type": "dword", "op": "eq", "value": 888}]
                expected = []
                for p_addr in sorted(writable_pages):
                    for cand in range(p_addr, p_addr + 4096, 8):
                        if oracle_eval_object(mem, cand, vtable_values={VT_A}, filters=filters):
                            expected.append(cand)

                w_lua = ", ".join(f"[{p}]=true" for p in sorted(writable_pages))
                try:
                    self.env.rt.globals()["__PTICK"] = 1000
                    self.env.rt.execute(f"""
                        local wset = {{ {w_lua} }}
                        _G.getMemoryProtection = function(addr)
                            _G.__PTICK = _G.__PTICK + {tick_step}
                            if wset[addr] then return {{ r = true, w = true, x = false }} end
                            return {{ r = true, w = false, x = false }}
                        end
                    """)
                    actual: list[int] = []
                    cursor = None
                    for _ in range(120):
                        params = {
                            "mode": "memory",
                            "start_address": hex(HEAP_BASE),
                            "size": num_pages * 4096,
                            "protection": "+W",
                            "alignment": 8,
                            "vtable_values": [hex(VT_A)],
                            "filters": filters,
                            "window_size": 131072,
                            "time_budget_ms": budget,
                            "limit": 100,
                        }
                        if cursor is not None:
                            params["cursor"] = cursor
                        res = self.env.call("scan_objects", params)
                        assert res.get("success") is True, res
                        for m in res["matches"]:
                            actual.append(int(m["address"], 16))
                        if res["done"]:
                            break
                        nxt = res.get("next_cursor")
                        assert nxt is not None, res
                        if cursor is not None:
                            assert int(nxt, 16) > int(cursor, 16), (
                                f"R2-2 live-probe cursor livelock: {cursor} -> {nxt} (res={res})"
                            )
                        cursor = nxt
                    else:
                        raise AssertionError("R2-2 live-probe scan failed to terminate (livelock)")
                    assert actual == expected, (
                        f"R2-2 live-probe mismatch: actual={[hex(a) for a in actual]} vs expect={[hex(a) for a in expected]}"
                    )
                finally:
                    self.env.rt.execute("_G.getMemoryProtection = nil")
                    self.env.reset_state()
                return

            if case["kind"] == "r2_bounded_refresh_slow_enum":
                slow_ms = case["slow_ms"]
                budget = case["budget"]
                if slow_ms <= budget or budget < 100:
                    raise ValueError("precondition")
                sub_rng = random.Random(case["seed"])
                mem = SyntheticMemory(is64=True)
                planted = sorted({HEAP_BASE + sub_rng.randint(0, 0x1F0) * 16 for _ in range(sub_rng.randint(2, 5))})
                for cand in planted:
                    mem.write_u64(cand, VT_A)
                    mem.write_u32(cand + 8, 888)
                self.env.load_memory(
                    mem,
                    modules=[("game.exe", 0x140000000, 0x100000)],
                    regions=[(HEAP_BASE, 0x2000, 0x04)],
                )
                filters = [{"offset": 8, "type": "dword", "op": "eq", "value": 888}]
                expected = [
                    cand for cand in range(HEAP_BASE, HEAP_BASE + 0x2000, 8)
                    if oracle_eval_object(mem, cand, vtable_values={VT_A}, filters=filters)
                ]
                try:
                    self.env.rt.globals()["__PTICK"] = 1000
                    self.env.rt.execute(f"""
                        _G.getMemoryProtection = nil
                        local origEnum = _G.enumMemoryRegions
                        _G.enumMemoryRegions = function()
                            _G.__PTICK = _G.__PTICK + {slow_ms}
                            return origEnum()
                        end
                    """)
                    res = self.env.call("scan_objects", {
                        "mode": "memory",
                        "start_address": hex(HEAP_BASE),
                        "size": 0x2000,
                        "protection": "+W",
                        "refresh": True,
                        "alignment": 8,
                        "vtable_values": [hex(VT_A)],
                        "filters": filters,
                        "time_budget_ms": budget,
                        "limit": 50,
                    })
                    assert res.get("success") is True, res
                    actual = [int(m["address"], 16) for m in res["matches"]]
                    assert res.get("done") is True and actual == expected, (
                        f"R2-3 bounded refresh=true starved after slow enum: actual={actual}, want={expected}, res={res}"
                    )
                    assert res.get("elapsed_ms", 0) >= slow_ms, (
                        f"R2-3 elapsed_ms should include slow enum ({slow_ms}ms): {res}"
                    )
                finally:
                    self.env.reset_state()
                return

            if (
                case["alignment"] not in (1, 2, 4, 8, 16)
                or case["num_pages"] < 1
                or case["size"] < 16
                or case["start_off"] < 0
                or case["limit"] < 1
                or case["max_entries"] < 1
                or case["window_size"] < 4096
            ):
                raise ValueError("precondition")

            sub_rng = random.Random(case["seed"])
            num_pages = case["num_pages"]
            align = case["alignment"]
            bad_page_set = {HEAP_BASE + p * 4096 for p in case["bad_pages"] if 0 <= p < num_pages}
            mem = SyntheticMemory(bad_pages=bad_page_set, is64=True)

            regions = []
            for p in range(num_pages):
                p_prot = sub_rng.choice([0x02, 0x04, 0x20, 0x40])
                regions.append((HEAP_BASE + p * 4096, 4096, p_prot))

            # Plant objects: include some with +0 == 0 (null vtable) to verify L4!
            for _ in range(sub_rng.randint(5, 20)):
                rel = sub_rng.randint(0, max(0, num_pages * 4096 - 24))
                rel -= rel % align
                addr = HEAP_BASE + rel
                vt = sub_rng.choice([VT_A, VT_B, 0])
                mem.write_u64(addr, vt)
                mem.write_u32(addr + 8, sub_rng.choice([777, 888, 999]))
                mem.write_f32(addr + 12, float("nan") if sub_rng.random() < 0.2 else 42.5)

            self.env.load_memory(
                mem,
                modules=[("game.exe", 0x140000000, 0x100000)],
                regions=regions,
                rtti_map={VT_A: "APlayer"},
            )

            filters = [
                {"offset": 8, "type": "dword", "op": "eq", "value": 888},
                {"offset": 12, "type": "float", "op": "ne", "value": 0.0},
            ]
            vt_vals = [hex(VT_A), hex(VT_B)] if case["use_vtable"] else None
            vt_set = {VT_A, VT_B} if case["use_vtable"] else None

            if case["bounded"]:
                b_start = HEAP_BASE + case["start_off"]
                b_end = b_start + case["size"]
                if case["prot_str"] and any(t in case["prot_str"] for t in ("+W", "-W", "+X", "-X")):
                    active_spans = []
                    for rb, rs, rp in regions:
                        if not _region_matches_prot(rp, case["prot_str"]):
                            continue
                        s0 = max(rb, b_start)
                        s1 = min(rb + rs, b_end)
                        if s0 < s1:
                            active_spans.append((s0, s1))
                else:
                    active_spans = [(b_start, b_end)]
            else:
                prot_eff = case["prot_str"] or "+W"
                active_spans = [
                    (rb, rb + rs) for rb, rs, rp in regions if _region_matches_prot(rp, prot_eff)
                ]

            expected: list[int] = []
            for s0, s1 in active_spans:
                first = s0 + ((align - (s0 % align)) % align)
                for cand in range(first, s1, align):
                    if not mem.is_readable_span(cand, 1):
                        continue
                    if oracle_eval_object(
                        mem,
                        cand,
                        vtable_values=vt_set,
                        include_rtti=case["include_rtti"],
                        filters=filters,
                    ):
                        expected.append(cand)

            actual: list[int] = []
            cursor = None
            for step in range(400):
                params: dict = {
                    "mode": "memory",
                    "alignment": align,
                    "filters": filters,
                    "limit": case["limit"],
                    "max_entries": case["max_entries"],
                    "window_size": case["window_size"],
                    "max_windows": 4,
                    "include_rtti": case["include_rtti"],
                    "refresh": step == 0,
                }
                if vt_vals is not None:
                    params["vtable_values"] = vt_vals
                if case["prot_str"] is not None:
                    params["protection"] = case["prot_str"]
                if case["bounded"]:
                    params["start_address"] = hex(HEAP_BASE + case["start_off"])
                    params["size"] = case["size"]
                if cursor is not None:
                    params["cursor"] = cursor

                res = self.env.call("scan_objects", params)
                assert res.get("success") is True, res
                for m in res["matches"]:
                    addr = int(m["address"], 16)
                    assert addr % align == 0, f"Unaligned match {addr:#x} for alignment={align}"
                    if case["bounded"]:
                        assert b_start <= addr < b_end, (
                            f"Bounded match escaped [{b_start:#x}, {b_end:#x}): {addr:#x}"
                        )
                    actual.append(addr)
                if res["done"]:
                    break
                nxt = res.get("next_cursor")
                assert nxt is not None, f"done=False without next_cursor: {res}"
                if cursor is not None:
                    assert int(nxt, 16) > int(cursor, 16), f"Memory scan cursor stalled: {cursor} -> {nxt}"
                cursor = nxt
            else:
                raise AssertionError("memory scan failed to terminate (livelock)")

            assert actual == sorted(set(actual)), f"Duplicate/unsorted memory matches: {actual}"
            assert actual == expected, (
                f"Memory oracle mismatch (L4/bounds/gaps):\n"
                f"  actual={[hex(a) for a in actual]}\n  expect={[hex(a) for a in expected]}"
            )

        run_property(self._pname("scan_objects_memory"), gen, check)

    # ------------------------------------------------------------------
    # 10. scan_objects: strict max_response_bytes cap across ALL 5 modes
    # ------------------------------------------------------------------
    def test_prop_scan_objects_response_byte_cap_all_modes(self):
        VT_A = 0x140010000
        MODS = [("game.exe", 0x140000000, 0x100000)]

        def gen(rng: random.Random, idx: int):
            mode = ("table", "chunked_table", "foundlist", "addresses", "memory")[idx % 5]
            oversized_first = (idx % 10) >= 7
            cap = rng.randint(1024, 2400)
            use_ctrl = bool(rng.randint(0, 1))
            if oversized_first:
                str_len = cap // (5 if use_ctrl else 1) + rng.randint(80, 300)
            else:
                str_len = rng.randint(25, 55) if use_ctrl else rng.randint(140, 320)
            return {
                "mode": mode,
                "oversized_first": oversized_first,
                "cap": cap,
                "use_ctrl": use_ctrl,
                "str_len": str_len,
                "num_objs": rng.randint(3, 6),
            }

        def check(case):
            if case["cap"] < 1024 or case["num_objs"] < 1 or case["str_len"] < 1:
                raise ValueError("precondition")

            mode = case["mode"]
            n = case["num_objs"]
            mem = SyntheticMemory(is64=True)
            obj_addrs = [0x26000000 + i * 0x40 for i in range(n)]
            for a in obj_addrs:
                mem.write_u64(a, VT_A)
                mem.write_u32(a + 8, 555)

            tbl_addr = 0x35000000
            chunks_dir = 0x36000000
            chunk0 = 0x36010000
            mem.write_u64(chunks_dir, chunk0)
            for i, a in enumerate(obj_addrs):
                mem.write_u64(tbl_addr + i * 8, a)
                mem.write_u64(chunk0 + i * 8, a)

            self.env.load_memory(mem, modules=MODS, regions=[(0x26000000, 0x1000, 0x04)])
            if mode == "foundlist":
                addr_lua = ", ".join(f'"{a:X}"' for a in obj_addrs)
                self.env.rt.execute(f"""
                    local addrs = {{ {addr_lua} }}
                    _G.__CE_MCP_BRIDGE_STATE.scan_pid = _G.__PPID
                    _G.__CE_MCP_BRIDGE_STATE.async_scan = nil
                    _G.__CE_MCP_BRIDGE_STATE.scan_foundlist = {{
                        getCount = function() return #addrs end,
                        getAddress = function(i) return addrs[i + 1] end,
                        getValue = function() return "0" end,
                        destroy = function() end,
                    }}
                """)

            if case["use_ctrl"]:
                key_name = "\x01" * case["str_len"]
                extract = [{"name": key_name, "offset": 8, "type": "dword"}]
            else:
                self.env.rt.globals()["__PSTR_OVERRIDE"] = "A" * case["str_len"]
                extract = [{"name": "blob", "offset": 0, "type": "string", "max_length": case["str_len"] + 16}]

            def make_params(cursor):
                p: dict = {
                    "mode": mode,
                    "vtable_values": [hex(VT_A)],
                    "extract": extract,
                    "max_response_bytes": case["cap"],
                    "limit": 50,
                }
                if cursor is not None:
                    p["cursor"] = cursor
                if mode == "table":
                    p.update({"table_address": hex(tbl_addr), "count": n, "stride": 8})
                elif mode == "chunked_table":
                    p.update({"chunks_address": hex(chunks_dir), "count": n, "chunk_elements": n, "stride": 8})
                elif mode == "addresses":
                    p["addresses"] = [hex(a) for a in obj_addrs]
                elif mode == "memory":
                    p.update({"start_address": "0x26000000", "size": n * 0x40, "alignment": 8})
                return p

            if case["oversized_first"]:
                res = self.env.call("scan_objects", make_params(None))
                assert res.get("success") is False, f"Oversized match #1 succeeded on {mode}: {res}"
                assert res.get("response_size_exceeded") is True, res
                assert res.get("max_response_bytes") == case["cap"], res
                got_cur = res.get("next_cursor")
                if mode == "memory":
                    assert int(got_cur, 16) == obj_addrs[0], (got_cur, hex(obj_addrs[0]))
                else:
                    assert got_cur == 0, got_cur
                return

            collected = []
            cursor = None
            for _ in range(n + 5):
                raw_json = self.env.call_raw("scan_objects", make_params(cursor))
                res = json.loads(raw_json)["result"]
                if res.get("response_size_exceeded"):
                    assert res.get("success") is False
                    return
                assert res.get("success") is True, res
                raw_len = len(raw_json.encode("utf-8"))
                assert raw_len <= case["cap"], (
                    f"{mode} serialized response ({raw_len} bytes) exceeded max_response_bytes ({case['cap']})"
                )
                for m in res["matches"]:
                    collected.append(int(m["address"], 16))
                if res["done"]:
                    break
                nxt = res["next_cursor"]
                if cursor is not None:
                    assert nxt != cursor, f"{mode} cursor stalled at {cursor}"
                cursor = nxt
            else:
                raise AssertionError(f"{mode} byte-cap pagination failed to terminate")

            assert collected == obj_addrs, f"{mode} byte-cap pagination lost/dup items: {collected} != {obj_addrs}"

        run_property(self._pname("scan_objects_response_byte_cap"), gen, check)

    # ------------------------------------------------------------------
    # 11. aob_scan: alignment + wildcards + limit cursor + L3 window boundary / page gap / truncated
    # ------------------------------------------------------------------
    def test_prop_aob_scan_vs_oracle(self):
        BASE_A = 0x400000
        BASE_B = 0x480000

        def gen(rng: random.Random, idx: int):
            alignment = rng.choice([1, 2, 4, 8, 16])
            pat_len = rng.randint(2, 10)
            tokens: list[int | None] = []
            for _ in range(pat_len):
                r = rng.random()
                if r < 0.28:
                    tokens.append(None)
                elif r < 0.52:
                    tokens.append(rng.choice([0x00, 0x90, 0xCC, 0xFF]))
                else:
                    tokens.append(rng.randint(1, 254))
            # Ensure at least one fixed byte for multi-window tests
            if all(t is None for t in tokens):
                tokens[0] = rng.randint(1, 254)

            if idx % 10 == 0:
                kind = "multi_window_boundary"  # L3a: straddles 200,000 window boundary!
            elif idx % 10 == 5:
                kind = "cross_chunk_128k"       # straddles 128 KB chunk boundary!
            elif idx % 10 == 2:
                kind = "n7_page_seam_tail"      # N7: match straddles page seam with maxReadEnd - pageEnd < patLen - 1
            elif idx % 10 == 7:
                kind = "n7b_short_read"         # N7b: partial/short readBytes must resume from readableOwned
            elif idx % 4 == 0:
                kind = "bounded_page_gap"       # L3b: strict all-or-nothing 4 KB page gaps
            elif idx % 4 == 1:
                kind = "region_end_limit"       # L3c: limit=1 at end of Region 1 while Region 2 exists
            elif idx % 4 == 2:
                kind = "bounded_plain"
            else:
                kind = "multi_region"
            return {
                "kind": kind,
                "alignment": alignment,
                "tokens": tokens,
                "limit": rng.randint(1, 5),
                "start_off": rng.choice([0, 1, 3, 4, 7, 8, 15]),
                "seed": rng.randint(1, 10**9),
            }

        def check(case):
            tokens = case["tokens"]
            if not tokens or case["alignment"] not in (1, 2, 4, 8, 16) or case["limit"] < 1:
                raise ValueError("precondition")

            sub_rng = random.Random(case["seed"])
            pat_len = len(tokens)
            align = case["alignment"]
            pat_str = " ".join("??" if t is None else f"{t:02X}" for t in tokens)
            kind = case["kind"]

            def _ensure_nonzero_fixed(tok_list):
                out = list(tok_list)
                if not any(t not in (None, 0) for t in out):
                    fixed_idx = next((i for i, t in enumerate(out) if t is not None), 0)
                    out[fixed_idx] = sub_rng.randint(1, 254)
                return out

            if kind in (
                "region_end_limit",
                "multi_window_boundary",
                "n7_page_seam_tail",
                "n7b_short_read",
                "bounded_page_gap",
                "cross_chunk_128k",
            ):
                tokens = _ensure_nonzero_fixed(tokens)
                pat_str = " ".join("??" if t is None else f"{t:02X}" for t in tokens)

            if kind == "region_end_limit":
                # L3c: match right at end of Region 1, plus another match in Region 2
                mem = SyntheticMemory(is64=True)
                reg1_sz = 0x400
                reg2_sz = 0x400
                # Put hit at last aligned slot of Region 1
                last_slot = reg1_sz - pat_len
                last_slot -= (BASE_A + last_slot) % align
                for j, tok in enumerate(tokens):
                    val = sub_rng.randint(0, 255) if tok is None else tok
                    mem.mem[BASE_A + last_slot + j] = val
                    mem.mem[BASE_B + align + j] = val
                self.env.load_memory(mem, regions=[(BASE_A, reg1_sz, 0x20), (BASE_B, reg2_sz, 0x20)])
                r1 = self.env.call("aob_scan", {
                    "pattern": pat_str, "protection": "+X", "alignment": align,
                    "limit": 1, "max_windows": 4, "allow_unsafe_global": True, "refresh": True,
                })
                assert r1.get("success") is True and r1.get("count") == 1, r1
                assert r1.get("truncated") is True, (
                    f"L3c: limit=1 at end of Region 1 while Region 2 has matches returned truncated=False: {r1}"
                )
                return

            if kind == "multi_window_boundary":
                # L3a: single contiguous region > 200,000 bytes with pattern straddling 200,000 boundary!
                mem = SyntheticMemory(is64=True)
                reg_sz = 200000 + 0x1000
                # Choose an aligned offset that straddles 200,000 (start < 200000 < start + pat_len)
                straddle = 200000 - 1
                while (BASE_A + straddle) % align != 0 and straddle > 200000 - pat_len:
                    straddle -= 1
                if straddle <= 200000 - pat_len or (BASE_A + straddle) % align != 0:
                    # Alignment > pat_len cannot straddle 200000 unless 200000%align != 0; use align=1 here
                    align = 1
                    straddle = 200000 - max(1, pat_len // 2)
                for j, tok in enumerate(tokens):
                    mem.mem[BASE_A + straddle + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, reg_sz, 0x20)])
                r = self.env.call("aob_scan", {
                    "pattern": pat_str, "protection": "+X", "alignment": align,
                    "limit": 10, "max_windows": 4, "allow_unsafe_global": True, "refresh": True,
                })
                assert r.get("success") is True, r
                found_addrs = {int(x["address"], 16) for x in r["addresses"]}
                assert (BASE_A + straddle) in found_addrs, (
                    f"L3a: pattern straddling 200k window boundary at {BASE_A + straddle:#x} missed! found={found_addrs}"
                )
                return

            if kind == "n7_page_seam_tail":
                # N7: page 0 unreadable, pages 1..2 readable, match straddles page1/page2 seam
                # AND scan range ends < overlap bytes past page2 start!
                toks = _ensure_nonzero_fixed(tokens if len(tokens) >= 3 else (tokens + [0xAB] * (3 - len(tokens))))
                p_str = " ".join("??" if t is None else f"{t:02X}" for t in toks)
                bad_pages = {BASE_A}
                mem = SyntheticMemory(bad_pages=bad_pages, is64=True)
                tail_bytes = sub_rng.randint(1, len(toks) - 1)  # strictly < overlap (patLen - 1) when len>=3
                seam_match_addr = (BASE_A + 0x2000) - (len(toks) - tail_bytes)
                span_size = 0x2000 + tail_bytes
                for j, tok in enumerate(toks):
                    mem.mem[seam_match_addr + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, 0x3000, 0x20)])
                r = self.env.call("aob_scan", {
                    "pattern": p_str, "start_address": hex(BASE_A), "size": span_size,
                    "alignment": 1, "limit": 10, "allow_unsafe_global": True,
                })
                assert r.get("success") is True, r
                found_addrs = {int(x["address"], 16) for x in r["addresses"]}
                assert seam_match_addr in found_addrs, (
                    f"N7: page-seam match at {seam_match_addr:#x} (tail={tail_bytes}, len={len(toks)}) missed! found={found_addrs}"
                )
                return

            if kind == "n7b_short_read":
                # N7b: readBytes returns a short read (< readSize) while remaining tail still holds a match!
                mem = SyntheticMemory(is64=True)
                span_size = 0x4000
                short_cap = sub_rng.choice([0x400, 0x1000, 0x1800])
                hit_off = sub_rng.randint(short_cap + 0x10, span_size - pat_len - 16)
                hit_off -= (BASE_A + hit_off) % align
                for j, tok in enumerate(tokens):
                    mem.mem[BASE_A + hit_off + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, span_size, 0x20)])
                self.env.rt.execute(f"""
                    local origRB = _G.readBytes
                    local cap = {short_cap}
                    _G.readBytes = function(addr, size, asTable)
                        return origRB(addr, math.min(size, cap), asTable)
                    end
                """)
                r = self.env.call("aob_scan", {
                    "pattern": pat_str, "start_address": hex(BASE_A), "size": span_size,
                    "alignment": align, "limit": 50, "allow_unsafe_global": True,
                })
                self.env.reset_state()
                assert r.get("success") is True, r
                found_addrs = {int(x["address"], 16) for x in r["addresses"]}
                assert (BASE_A + hit_off) in found_addrs, (
                    f"N7b: match at {BASE_A + hit_off:#x} missed after short read (cap={short_cap:#x})! found={found_addrs}"
                )
                return

            if kind == "bounded_page_gap":
                # L3b: 3 pages [0, 1, 2] where page 1 is unreadable under strict RPM
                bad_pages = {BASE_A + 4096}
                mem = SyntheticMemory(bad_pages=bad_pages, is64=True)
                span_size = 3 * 4096
                for po in (0x10, 0x200, 0x2010, 0x2100):
                    po_al = po - ((BASE_A + po) % align)
                    if po_al >= 0 and po_al + pat_len <= span_size:
                        for j, tok in enumerate(tokens):
                            mem.mem[BASE_A + po_al + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, span_size, 0x20)])
                scan_start = BASE_A + case["start_off"]
                scan_size = span_size - case["start_off"]
                expected = oracle_aob_scan(mem, [(scan_start, scan_size)], tokens, align)
                bounded = True
            elif kind == "cross_chunk_128k":
                mem = SyntheticMemory(is64=True)
                span_size = 0x20400
                for po in (0x10, 0x1FFF0, 0x1FFF8, 0x1FFFC, 0x1FFFE, 0x20000, 0x20010):
                    if po + pat_len <= span_size:
                        for j, tok in enumerate(tokens):
                            mem.mem[BASE_A + po + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, span_size, 0x20)])
                scan_start = BASE_A + case["start_off"]
                scan_size = span_size - case["start_off"]
                expected = oracle_aob_scan(mem, [(scan_start, scan_size)], tokens, align)
                bounded = True
            elif kind == "bounded_plain":
                mem = SyntheticMemory(is64=True)
                span_size = 0x600
                for o in range(span_size):
                    mem.mem[BASE_A + o] = sub_rng.choice([0x00, 0x90, 0xCC, 0xFF, 0x48, 0x8B])
                for _ in range(sub_rng.randint(2, 8)):
                    po = sub_rng.randint(0, span_size - pat_len)
                    for j, tok in enumerate(tokens):
                        mem.mem[BASE_A + po + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, span_size, 0x20)])
                scan_start = BASE_A + case["start_off"]
                scan_size = span_size - case["start_off"]
                expected = oracle_aob_scan(mem, [(scan_start, scan_size)], tokens, align)
                bounded = True
            else:
                mem = SyntheticMemory(is64=True)
                sz_a, sz_b = 0x400, 0x400
                for base, sz in ((BASE_A, sz_a), (BASE_B, sz_b)):
                    for o in range(sz):
                        mem.mem[base + o] = sub_rng.choice([0x00, 0x90, 0x48, 0x8B])
                    for _ in range(sub_rng.randint(1, 5)):
                        po = sub_rng.randint(0, sz - pat_len)
                        for j, tok in enumerate(tokens):
                            mem.mem[base + po + j] = sub_rng.randint(0, 255) if tok is None else tok
                self.env.load_memory(mem, regions=[(BASE_A, sz_a, 0x20), (BASE_B, sz_b, 0x20)])
                expected = oracle_aob_scan(mem, [(BASE_A, sz_a), (BASE_B, sz_b)], tokens, align)
                bounded = False

            actual: list[int] = []
            if bounded:
                cur = scan_start
                end_bound = scan_start + scan_size
                for _ in range(max(len(expected) + 10, 40)):
                    rem = end_bound - cur
                    if rem < pat_len:
                        break
                    res = self.env.call("aob_scan", {
                        "pattern": pat_str,
                        "start_address": hex(cur),
                        "size": rem,
                        "alignment": align,
                        "limit": case["limit"],
                        "allow_unsafe_global": True,
                    })
                    assert res.get("success") is True, res
                    for item in res["addresses"]:
                        a = int(item["address"], 16)
                        assert a % align == 0 and cur <= a < end_bound, (a, align, cur, end_bound)
                        actual.append(a)
                    if not res["truncated"]:
                        break
                    nxt = int(res["next_start_address"], 16)
                    assert nxt > cur, f"aob_scan cursor stalled: {cur:#x} -> {nxt:#x}"
                    cur = nxt
                else:
                    raise AssertionError("Bounded aob_scan pagination did not terminate")
            else:
                cur_str = ""
                for step in range(max(len(expected) + 15, 40)):
                    params = {
                        "pattern": pat_str,
                        "protection": "+X",
                        "alignment": align,
                        "limit": case["limit"],
                        "max_windows": 4,
                        "allow_unsafe_global": True,
                        "refresh": step == 0,
                    }
                    if cur_str:
                        params["start_address"] = cur_str
                    res = self.env.call("aob_scan", params)
                    if res.get("success") is False and "No readable committed memory region" in res.get("error", ""):
                        break
                    assert res.get("success") is True, res
                    for item in res["addresses"]:
                        a = int(item["address"], 16)
                        assert a % align == 0
                        actual.append(a)
                    if not res["truncated"]:
                        break
                    nxt = res.get("next_start_address")
                    if not nxt:
                        break
                    if cur_str:
                        assert int(nxt, 16) > int(cur_str, 16), f"Unbounded aob_scan cursor stalled: {cur_str} -> {nxt}"
                    cur_str = nxt
                else:
                    raise AssertionError("Unbounded aob_scan pagination did not terminate")

            assert actual == sorted(set(actual)), f"Duplicate/unsorted AOB matches: {actual}"
            assert actual == expected, (
                f"AOB oracle mismatch ({kind}, pattern={pat_str!r}, align={align}):\n"
                f"  actual={[hex(a) for a in actual[:12]]}\n  expect={[hex(a) for a in expected[:12]]}"
            )

        run_property(self._pname("aob_scan_vs_oracle"), gen, check)

    # ------------------------------------------------------------------
    # 12. L7: search_string UTF-16LE wide non-ASCII + ASCII vs oracle
    # ------------------------------------------------------------------
    def test_prop_search_string_wide_utf16le_vs_oracle(self):
        BASE = 0x450000
        samples = ["Hello", "café", "naïve", "你好", "游戏数据", "HP_最大", "A🚀B", "Test123"]

        def gen(rng: random.Random, idx: int):
            text = rng.choice(samples)
            wide = bool(rng.randint(0, 1)) if idx % 3 != 0 else True
            off = rng.randint(0, 0x300)
            return {"text": text, "wide": wide, "off": off}

        def check(case):
            if not case["text"]:
                raise ValueError("precondition")
            mem = SyntheticMemory(is64=True)
            enc = case["text"].encode("utf-16-le" if case["wide"] else "utf-8")
            mem.write_bytes(BASE + case["off"], enc)
            self.env.load_memory(mem, regions=[(BASE, 0x1000, 0x20)])
            res = self.env.call("search_string", {
                "string": case["text"],
                "wide": case["wide"],
                "start_address": hex(BASE),
                "size": 0x1000,
                "limit": 10,
            })
            assert res.get("success") is True, res
            addrs = [int(a["address"], 16) for a in res["addresses"]]
            assert (BASE + case["off"]) in addrs, (
                f"L7 search_string(text={case['text']!r}, wide={case['wide']}) missed {BASE + case['off']:#x}: {addrs}"
            )

        run_property(self._pname("search_string_wide_utf16le"), gen, check)

    # ------------------------------------------------------------------
    # 12b. L3a: find_call_references E8 rel32 across multi-window 200k boundary & limit pagination
    # ------------------------------------------------------------------
    def test_prop_find_call_references_vs_oracle(self):
        BASE = 0x400000
        TARGET = 0x400100

        def encode_e8(mem: SyntheticMemory, call_site: int, target: int):
            rel = (target - (call_site + 5)) & 0xFFFFFFFF
            mem.write_bytes(call_site, bytes([0xE8]) + struct.pack("<I", rel))

        def gen(rng: random.Random, idx: int):
            if idx % 8 == 0:
                # L3a: E8 call straddling the 200,000-byte window boundary inside one region!
                straddle_off = rng.choice([199996, 199997, 199998, 199999])
                return {"kind": "window_straddle", "sites": [0x50, straddle_off, 200040], "limit": rng.randint(1, 4)}
            # Bounded randomized E8 calls + non-overlapping false-positive E8 decoys with wrong rel32
            slots = sorted(rng.sample(range(0x20, 0x3D0, 8), k=rng.randint(2, 10)))
            rng.shuffle(slots)
            split = rng.randint(1, len(slots) - 1)
            sites = sorted(slots[:split])
            decoys = sorted(slots[split:])
            return {"kind": "bounded", "sites": sites, "decoys": decoys, "limit": rng.randint(1, 3)}

        def check(case):
            if not case["sites"]:
                raise ValueError("precondition")
            # Ensure no decoy overlaps a 5-byte site after shrinking
            for d in case.get("decoys", ()):
                for s in case["sites"]:
                    if abs(d - s) < 5:
                        raise ValueError("precondition")
            mem = SyntheticMemory(is64=True)
            expected = []
            for off in case["sites"]:
                site = BASE + off
                encode_e8(mem, site, TARGET)
                expected.append(site)
            for off in case.get("decoys", ()):
                encode_e8(mem, BASE + off, TARGET + 0x1234)

            if case["kind"] == "window_straddle":
                reg_sz = 200000 + 0x1000
                self.env.load_memory(mem, regions=[(BASE, reg_sz, 0x20)])
                actual = []
                cur = ""
                for step in range(len(expected) + 8):
                    p = {
                        "address": hex(TARGET),
                        "protection": "+X",
                        "limit": case["limit"],
                        "max_windows": 4,
                        "refresh": step == 0,
                    }
                    if cur:
                        p["start_address"] = cur
                    res = self.env.call("find_call_references", p)
                    if res.get("success") is False and "No readable committed memory region" in res.get("error", ""):
                        break
                    assert res.get("success") is True, res
                    for c in res["callers"]:
                        actual.append(int(c["caller_address"], 16))
                    if not res["truncated"]:
                        break
                    nxt = res.get("next_start_address")
                    if not nxt:
                        break
                    if cur:
                        assert int(nxt, 16) > int(cur, 16), f"call ref cursor stalled: {cur} -> {nxt}"
                    cur = nxt
                assert actual == expected, f"L3a find_call_references missed straddling E8: got {[hex(x) for x in actual]}, want {[hex(x) for x in expected]}"
            else:
                self.env.load_memory(mem, regions=[(BASE, 0x400, 0x20)])
                actual = []
                cur = BASE
                end_b = BASE + 0x400
                for _ in range(len(expected) + 10):
                    rem = end_b - cur
                    if rem < 5:
                        break
                    res = self.env.call("find_call_references", {
                        "address": hex(TARGET),
                        "start_address": hex(cur),
                        "size": rem,
                        "limit": case["limit"],
                    })
                    assert res.get("success") is True, res
                    for c in res["callers"]:
                        actual.append(int(c["caller_address"], 16))
                    if not res["truncated"]:
                        break
                    nxt = int(res["next_start_address"], 16)
                    assert nxt > cur, f"Bounded call ref cursor stalled: {cur:#x} -> {nxt:#x}"
                    cur = nxt
                assert actual == expected, f"find_call_references mismatch: got {[hex(x) for x in actual]}, want {[hex(x) for x in expected]}"

        run_property(self._pname("find_call_references_vs_oracle"), gen, check)

    # ------------------------------------------------------------------
    # 13. tickDiffMs 32-bit GetTickCount wraparound
    # ------------------------------------------------------------------
    def test_prop_tick_diff_ms_32bit_wraparound(self):
        def gen(rng: random.Random, idx: int):
            if idx % 2 == 0:
                t0 = rng.randint(0xFFFF0000, 0xFFFFFFFF)
                dt = rng.randint(0, 120000)
            else:
                t0 = rng.randint(0, 0xFFFFFFFF)
                dt = rng.randint(0, 0x7FFFFFFF)
            return {"t0": t0, "dt": dt}

        def check(case):
            t0, dt = case["t0"], case["dt"]
            t1 = (t0 + dt) & 0xFFFFFFFF
            self.env.rt.execute(f"""
                _G.__wrap_seq = {{ {t0}, {t1}, {t1} }}
                _G.__wrap_i = 0
                _G.getTickCount = function()
                    _G.__wrap_i = math.min(_G.__wrap_i + 1, #_G.__wrap_seq)
                    return _G.__wrap_seq[_G.__wrap_i]
                end
                _G.__CE_MCP_BRIDGE_STATE.connected = true
            """)
            st = self.env.call("status")
            assert st["client_idle_ms"] == dt, f"t0={t0:#x} t1={t1:#x} dt={dt} -> got {st['client_idle_ms']}"

        run_property(self._pname("tick_diff_ms_wraparound"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 14. MemScan address ranges & 32/64-bit ceilings + L2a/L2b overflow safety
    # ------------------------------------------------------------------
    def test_prop_memscan_address_ranges_and_ceilings(self):
        def install_ms():
            self.env.rt.execute("""
                _G.__ms_cap_args = nil
                _G.__ms_cap_obj = nil
                _G.__ms_fl_inits = 0
                _G.createMemScan = function()
                    local obj = {
                        OnScanDone = nil, OnGuiUpdate = nil,
                        getProgress = function() return { TotalAddressesToScan = 100, CurrentlyScanned = 100, ResultsFound = 0 } end,
                        firstScan = function(...) _G.__ms_cap_args = { ... } end,
                        waitTillDone = function() end,
                        terminateScan = function() end,
                        destroy = function() end,
                    }
                    _G.__ms_cap_obj = obj
                    return obj
                end
                _G.createFoundList = function()
                    return {
                        initialize = function() _G.__ms_fl_inits = _G.__ms_fl_inits + 1 end,
                        getCount = function() return 0 end,
                        destroy = function() end,
                    }
                end
            """)

        install_ms()

        def gen(rng: random.Random, idx: int):
            is64 = bool(rng.randint(0, 1))
            ce64 = bool(rng.randint(0, 1))
            mode = idx % 5
            if mode == 0:
                return {"is64": is64, "ce64": ce64, "kind": "default"}
            if mode == 1:
                # L2a: Explicit huge ranges including [0, 0x7FFFFFFFFFFFFFFF]!
                ceiling = 0x7FFFFFFFFFFFFFFF if (is64 and ce64) else 0xFFFFFFFF
                start = rng.choice([0, 0x1000, rng.randint(0, min(ceiling, 0x100000000))])
                end = rng.choice([
                    start,
                    min(ceiling, start + rng.randint(0, 0x10000)),
                    0xFFFFFFFF,
                    0x7FFFFFFFFFFF if is64 else 0xFFFFFFFF,
                    ceiling,
                    max(0, start - 1),
                ])
                return {"is64": is64, "ce64": ce64, "kind": "explicit_end", "start": start, "end": end}
            if mode == 2:
                # L2b: start near ceiling + size that would wrap signed 64-bit / 32-bit!
                ceiling = 0x7FFFFFFFFFFFFFFF if (is64 and ce64) else 0xFFFFFFFF
                start = rng.choice([
                    0, 0x1000, 0xFFFFF000,
                    ceiling - rng.randint(0, 64),
                ])
                size = rng.choice([1, 4, 16, 64, 4096, 0x10000])
                return {"is64": is64, "ce64": ce64, "kind": "size", "start": start, "size": size}
            if mode == 3:
                return {"is64": is64, "ce64": ce64, "kind": "pointer_alias", "vtype": rng.choice(["pointer", "qword"])}
            # Direct L2a exact worst-case: [0, 0x7FFFFFFFFFFFFFFF] on x64
            return {"is64": True, "ce64": True, "kind": "explicit_end", "start": 0, "end": 0x7FFFFFFFFFFFFFFF}

        def check(case):
            g = self.env.rt.globals()
            g["__PIS64"] = case["is64"]
            g["__PCE64"] = case["ce64"]
            g["__ms_cap_args"] = None
            g["__ms_fl_inits"] = 0

            ce_ceil = 0x7FFFFFFFFFFFFFFF if (case["is64"] and case["ce64"]) else 0xFFFFFFFF
            params: dict = {"value": "42", "type": "dword", "wait_ms": 0}
            if case["kind"] == "explicit_end":
                if case["start"] < 0 or case["end"] < 0:
                    raise ValueError("precondition")
                params["start_address"] = hex(case["start"])
                params["end_address"] = hex(case["end"])
            elif case["kind"] == "size":
                if case["start"] < 0 or case["size"] < 1:
                    raise ValueError("precondition")
                params["start_address"] = hex(case["start"])
                params["size"] = case["size"]
            elif case["kind"] == "pointer_alias":
                params["type"] = case["vtype"]

            res = self.env.call("start_mem_scan", params)
            if case["kind"] == "explicit_end" and case["end"] < case["start"]:
                assert res.get("success") is False, f"Inverted range accepted: {case} -> {res}"
                return

            assert res.get("success") is True, (case, res)
            args = dict(g["__ms_cap_args"])
            start_arg, stop_arg = args[6], args[7]

            assert 0 <= stop_arg <= ce_ceil, f"L2b stopAddress {stop_arg:#x} outside [0, {ce_ceil:#x}] ({case})"
            assert stop_arg >= start_arg, f"L2b stopAddress {stop_arg:#x} < startAddress {start_arg:#x} ({case})"

            if case["kind"] == "explicit_end":
                exp_stop = case["end"] + 1 if case["end"] < ce_ceil else ce_ceil
                assert start_arg == case["start"] and stop_arg == exp_stop, (args, exp_stop, case)
            elif case["kind"] == "size":
                exp_stop = min(case["start"] + case["size"], ce_ceil)
                assert start_arg == case["start"] and stop_arg == exp_stop, (args, exp_stop, case)
            elif case["kind"] == "pointer_alias":
                if case["vtype"] == "pointer" and not case["is64"]:
                    assert args[2] == g["vtDword"] and args[10] == "4", args
                else:
                    assert args[2] == g["vtQword"] and args[10] == "8", args

            # L2a: huge ranges must NEVER overflow rangeBytes into false eager FoundList.initialize()!
            self.env.rt.execute("_G.__ms_cap_obj.OnScanDone()")
            polled = self.env.call("poll_mem_scan", {"auto_init_limit": 500000})
            if case["kind"] == "explicit_end" and (case["end"] - case["start"] + 1) > 4 * 500000:
                assert polled.get("foundlist_initialized") is False and g["__ms_fl_inits"] == 0, (
                    f"L2a: Huge scan range [{case['start']:#x}, {case['end']:#x}] falsely auto-initialized FoundList! "
                    f"polled={polled}"
                )
            self.env.call("cancel_mem_scan")

        run_property(self._pname("memscan_address_ranges"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 15. MemScan between mixed-radix normalization & FastScanParameter hex
    # ------------------------------------------------------------------
    def test_prop_memscan_between_radix_and_alignment_hex(self):
        self.env.rt.execute("""
            _G.__rx_args = nil
            _G.__rx_obj = nil
            _G.createMemScan = function()
                local obj = {
                    OnScanDone = nil,
                    getProgress = function() return { TotalAddressesToScan = 10, CurrentlyScanned = 10, ResultsFound = 0 } end,
                    firstScan = function(...) _G.__rx_args = { ... } end,
                    waitTillDone = function() end,
                    terminateScan = function() end,
                    destroy = function() end,
                }
                _G.__rx_obj = obj
                return obj
            end
        """)

        def gen(rng: random.Random, idx: int):
            if idx % 3 == 0:
                align = rng.choice([1, 2, 4, 8, 16, 0, -4, 3, 5, 7, 12, 32, 64])
                return {"kind": "align", "align": align}
            vtype = rng.choice(["byte", "word", "dword", "qword"])
            max_v = {"byte": 255, "word": 65535, "dword": 0x7FFFFFFF, "qword": 0x7FFFFFFFFFFF}[vtype]
            lo = rng.choice([0, 1, 16, 20, -100, rng.randint(-500, max_v)])
            hi = rng.choice([0, 16, 20, 255, rng.randint(-500, max_v)])
            return {
                "kind": "between",
                "vtype": vtype,
                "a": lo,
                "b": hi,
                "fmt1": rng.choice(["int", "dec_str", "hex_lo", "hex_hi"]),
                "fmt2": rng.choice(["int", "dec_str", "hex_lo", "hex_hi"]),
            }

        def fmt_val(n: int, mode: str):
            if mode == "int":
                return n
            if mode == "dec_str":
                return str(n)
            prefix = "0x" if mode == "hex_lo" else "0X"
            return f"-{prefix}{(-n):x}" if n < 0 else f"{prefix}{n:x}"

        def check(case):
            g = self.env.rt.globals()
            g["__rx_args"] = None
            if case["kind"] == "align":
                al = case["align"]
                res = self.env.call("start_mem_scan", {"value": "1", "type": "dword", "alignment": al, "wait_ms": 0})
                if al in (1, 2, 4, 8, 16):
                    assert res.get("success") is True, (al, res)
                    args = dict(g["__rx_args"])
                    exp_type = g["fsmNotAligned"] if al == 1 else g["fsmAligned"]
                    assert args[9] == exp_type and args[10] == f"{al:X}", (al, args[9], args[10])
                    self.env.rt.execute("_G.__rx_obj.OnScanDone()")
                    self.env.call("cancel_mem_scan")
                else:
                    assert res.get("success") is False, f"Invalid alignment {al} accepted: {res}"
            else:
                v1 = fmt_val(case["a"], case["fmt1"])
                v2 = fmt_val(case["b"], case["fmt2"])
                res = self.env.call("start_mem_scan", {
                    "scan_option": "between",
                    "type": case["vtype"],
                    "value": v1,
                    "value2": v2,
                    "wait_ms": 0,
                })
                assert res.get("success") is True, (case, res)
                args = dict(g["__rx_args"])
                in1, in2, is_hex = args[4], args[5], args[11]
                base = 16 if is_hex else 10
                assert int(in1, base) == case["a"] and int(in2, base) == case["b"], (
                    f"Radix corruption: ({v1!r},{v2!r}) -> ({in1!r},{in2!r}, isHex={is_hex})"
                )
                self.env.rt.execute("_G.__rx_obj.OnScanDone()")
                self.env.call("cancel_mem_scan")

        run_property(self._pname("memscan_between_and_alignment"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 16. MemScan CE 7.5 lower-bound safety, SaveFirstScanThread, & PID switch
    # ------------------------------------------------------------------
    def test_prop_memscan_ce75_save_state_and_pid(self):
        with tempfile.TemporaryDirectory() as tmp_root:
            def gen(rng: random.Random, idx: int):
                return {
                    "idx": idx,
                    "scan_option": rng.choice(["exact", "exact", "unknown"]),
                    "auto_init_limit": rng.choice([0, 100, 10000, 500000]),
                    "small_range": bool(rng.randint(0, 1)),
                    "mid_progress_pct": rng.choice([0, 20, 50, 99, 100]),
                    "mid_found": rng.choice([0, 50, 5000, 600000]),
                    "ce75_zero_post": bool(rng.randint(0, 1)),
                    "save_mode": rng.choice(["api_saving", "api_saved", "folder_saving", "folder_saved", "unknown"]),
                    "stall_exceeded": bool(rng.randint(0, 1)),
                    "switch_pid": (idx % 5 == 0),
                }

            def check(case):
                scan_dir = Path(tmp_root) / f"s_{case['idx']}"
                scan_dir.mkdir(exist_ok=True)
                for fn in ("ADDRESSES.TMP", "MEMORY.TMP", "ADDRESSES.FIRST", "MEMORY.FIRST"):
                    p = scan_dir / fn
                    if p.exists():
                        p.unlink()
                if case["save_mode"] in ("folder_saving", "folder_saved"):
                    (scan_dir / "ADDRESSES.TMP").write_bytes(b"1234")
                    (scan_dir / "MEMORY.TMP").write_bytes(b"1234")
                if case["save_mode"] == "folder_saved":
                    (scan_dir / "ADDRESSES.FIRST").write_bytes(b"1234")
                    (scan_dir / "MEMORY.FIRST").write_bytes(b"1234")

                g = self.env.rt.globals()
                g["__PPID"] = 4242
                g["__PTICK"] = 1000
                g["CE_MCP_SAVE_STALL_TIMEOUT_MS"] = 500
                self.env.rt.execute("""
                    _G.__CE_MCP_BRIDGE_STATE.pending_cancelled_scans = {}
                    _G.__CE_MCP_BRIDGE_STATE.async_scan = nil
                    _G.__CE_MCP_BRIDGE_STATE.scan_memscan = nil
                    _G.__CE_MCP_BRIDGE_STATE.scan_foundlist = nil
                """)
                g["__s_dir"] = str(scan_dir)
                g["__s_mode"] = case["save_mode"]
                g["__s_post_found"] = 0 if case["ce75_zero_post"] else case["mid_found"]
                self.env.rt.execute("""
                    _G.__s_fl_inits = 0
                    _G.__s_destroys = 0
                    _G.__s_next_calls = 0
                    _G.__s_ms = nil
                    _G.getProperty = nil
                    _G.createMemScan = function()
                        local obj = {
                            OnScanDone = nil, OnGuiUpdate = nil,
                            getProgress = function()
                                return { TotalAddressesToScan = 1000, CurrentlyScanned = 1000, ResultsFound = _G.__s_post_found }
                            end,
                            firstScan = function() end,
                            nextScan = function() _G.__s_next_calls = _G.__s_next_calls + 1 end,
                            waitTillDone = function() end,
                            terminateScan = function() end,
                            destroy = function() _G.__s_destroys = _G.__s_destroys + 1 end,
                        }
                        if _G.__s_mode == "api_saving" then
                            obj.isSavingFirstScan = function() return true end
                        elseif _G.__s_mode == "api_saved" then
                            obj.isSavingFirstScan = function() return false end
                        elseif _G.__s_mode == "folder_saving" or _G.__s_mode == "folder_saved" then
                            obj.ScanresultFolder = _G.__s_dir
                        end
                        _G.__s_ms = obj
                        return obj
                    end
                    _G.createFoundList = function()
                        return {
                            initialize = function() _G.__s_fl_inits = _G.__s_fl_inits + 1 end,
                            getCount = function() return 7 end,
                            destroy = function() end,
                        }
                    end
                """)

                start_params: dict = {
                    "scan_option": case["scan_option"],
                    "type": "dword",
                    "alignment": 4,
                    "wait_ms": 0,
                    "auto_init_limit": case["auto_init_limit"],
                }
                if case["scan_option"] != "unknown":
                    start_params["value"] = "100"
                if case["small_range"]:
                    start_params["start_address"] = "0x10000"
                    start_params["size"] = 200  # maxPossibleHits = 50

                res_start = self.env.call("start_mem_scan", start_params)
                assert res_start.get("success") is True, res_start

                cur = case["mid_progress_pct"] * 10
                self.env.rt.execute(
                    f"_G.__s_ms.OnGuiUpdate(_G.__s_ms, 1000, {cur}, {case['mid_found']}); _G.__s_ms.OnScanDone()"
                )

                if case["switch_pid"]:
                    # L8: test both post-done PID switch AND mid-pump processMessages() PID switch!
                    if case["idx"] % 2 == 0:
                        g["__PPID"] = 9999
                        r_pid = self.env.call("poll_mem_scan")
                        assert r_pid.get("success") is False and "process changed" in r_pid.get("error", "").lower(), r_pid
                    else:
                        self.env.call("cancel_mem_scan")
                        self.env.rt.execute("""
                            _G.__CE_MCP_BRIDGE_STATE.pending_cancelled_scans = {}
                            _G.__PTICK = 1000
                            _G.__PSLEEP = function(ms) _G.__PTICK = _G.__PTICK + ms end
                            _G.__PPROCMESSAGES = function() _G.__PPID = 9999 end
                        """)
                        r_mid_pid = self.env.call("start_mem_scan", {"value": "100", "type": "dword", "wait_ms": 50})
                        self.env.rt.execute("_G.__PPROCMESSAGES = nil; _G.__PSLEEP = nil")
                        # Either start_mem_scan detects PID change during pump or next poll rejects it cleanly
                        if r_mid_pid.get("success") is True:
                            r_p2 = self.env.call("poll_mem_scan")
                            assert r_p2.get("success") is False and "process changed" in r_p2.get("error", "").lower(), r_p2
                        else:
                            assert "process changed" in r_mid_pid.get("error", "").lower(), r_mid_pid
                    g["__PPID"] = 4242
                    self.env.call("cancel_mem_scan")
                    return

                r_poll = self.env.call("poll_mem_scan", {"auto_init_limit": case["auto_init_limit"]})
                assert r_poll.get("success") is True and r_poll.get("status") == "done", r_poll

                lim = case["auto_init_limit"]
                post_found = 0 if case["ce75_zero_post"] else case["mid_found"]
                mid_confirmed = case["mid_found"] if case["mid_progress_pct"] >= 100 else None
                post_confirmed = post_found if post_found > 0 else None
                confirmed_final = mid_confirmed if mid_confirmed is not None else post_confirmed
                obs_lb = max(case["mid_found"], post_found) if (case["mid_found"] > 0 or post_found > 0) else None
                max_hits = 50 if case["small_range"] else (1 << 45)

                if case["scan_option"] == "unknown":
                    exp_init = False
                elif obs_lb is not None and obs_lb > lim:
                    exp_init = False
                elif confirmed_final is not None and max(confirmed_final, obs_lb or 0) <= lim:
                    exp_init = True
                elif max_hits <= lim and lim > 0:
                    exp_init = True
                else:
                    exp_init = False

                assert r_poll["foundlist_initialized"] is exp_init, (case, r_poll, exp_init)
                assert r_poll["count_authoritative"] is exp_init, r_poll
                if exp_init:
                    assert r_poll["results_found"] == r_poll["count"] == 7, r_poll
                else:
                    assert g["__s_fl_inits"] == 0, (case, r_poll)

                exp_save_state = {
                    "api_saving": "saving",
                    "api_saved": "saved",
                    "folder_saving": "saving",
                    "folder_saved": "saved",
                    "unknown": "unknown",
                }[case["save_mode"]]
                assert r_poll.get("saving_first_scan_state") == exp_save_state, (case, r_poll)
                if exp_save_state == "saving":
                    assert r_poll["saving_first_scan"] is True
                    r_nxt = self.env.call("next_scan", {"value": "101", "scan_type": "exact", "wait_ms": 0})
                    assert r_nxt.get("status") == "saving_first_scan" and g["__s_next_calls"] == 0, r_nxt
                    r_can = self.env.call("cancel_mem_scan")
                    assert r_can.get("draining") is True and g["__s_destroys"] == 0, r_can
                    if case["stall_exceeded"]:
                        if case["save_mode"] == "folder_saving":
                            g["__PTICK"] = 1700
                            r_after = self.env.call("poll_mem_scan")
                            assert r_after.get("pending_cancelled_scans") == 0 and g["__s_destroys"] >= 1, r_after
                        else:
                            # Authoritative isSavingFirstScan()=true keeps draining until it reports false!
                            self.env.rt.execute("_G.__s_ms.isSavingFirstScan = function() return false end")
                            r_after = self.env.call("poll_mem_scan")
                            assert r_after.get("pending_cancelled_scans") == 0 and g["__s_destroys"] >= 1, r_after
                else:
                    if exp_save_state == "saved":
                        assert r_poll.get("saving_first_scan") is False
                    else:
                        assert r_poll.get("saving_first_scan") is None
                    self.env.call("cancel_mem_scan")

                self.env.rt.execute("_G.__CE_MCP_BRIDGE_STATE.pending_cancelled_scans = {}")

            run_property(self._pname("memscan_ce75_save_and_pid"), gen, check)

    # ------------------------------------------------------------------
    # 17. evaluate_lua watchdog: nested pcall/xpcall loops, yield, native overrun
    # ------------------------------------------------------------------
    def test_prop_evaluate_lua_watchdog(self):
        def gen(rng: random.Random, idx: int):
            kind = idx % 4
            if kind == 0:
                return {
                    "kind": "pcall_loop",
                    "depth": rng.randint(0, 5),
                    "xpcall": bool(rng.randint(0, 1)),
                    "budget": rng.randint(10, 80),
                }
            if kind == 1:
                return {"kind": "yield", "payload": rng.choice(["1", "'abc'", "nil", "1, 2, 3"])}
            if kind == 2:
                budget = rng.randint(20, 200)
                sleep_ms = rng.choice([0, budget - 5, budget, budget + 1, budget + 100])
                return {"kind": "native_sleep", "budget": budget, "sleep_ms": max(0, sleep_ms)}
            return {"kind": "normal", "a": rng.randint(-1000, 1000), "b": rng.randint(-1000, 1000)}

        def check(case):
            if case["kind"] == "pcall_loop":
                if case["budget"] <= 0 or case["depth"] < 0:
                    raise ValueError("precondition")
                self.env.rt.execute("""
                    _G.__wd_tick = 0
                    _G.getTickCount = function()
                        _G.__wd_tick = _G.__wd_tick + 30
                        return _G.__wd_tick
                    end
                """)
                body = "while true do local x = 1 + 1 end"
                for _ in range(case["depth"]):
                    if case["xpcall"]:
                        body = f"while true do xpcall(function() {body} end, function(e) return e end) end"
                    else:
                        body = f"while true do pcall(function() {body} end) end"
                res = self.env.call("evaluate_lua", {"code": body, "time_budget_ms": case["budget"]})
                assert res.get("success") is False and res.get("timed_out") is True, (case, res)
                # (debug.gethook()) must be nil on the main thread (never corrupted!).
                hook_nil = self.env.rt.eval("(debug.gethook()) == nil")
                assert hook_nil is True, "Dangling main-thread debug hook after timeout"
            elif case["kind"] == "yield":
                self.env.rt.execute("_G.getTickCount = function() return 1000 end")
                code = f"coroutine.yield({case['payload']}); return 42"
                res = self.env.call("evaluate_lua", {"code": code, "time_budget_ms": 1000})
                assert res.get("success") is False and res.get("yielded") is True, (case, res)
            elif case["kind"] == "native_sleep":
                if case["budget"] <= 0 or case["sleep_ms"] < 0:
                    raise ValueError("precondition")
                self.env.rt.execute("""
                    _G.__nt_tick = 1000
                    _G.getTickCount = function() return _G.__nt_tick end
                    _G.sleep = function(ms) _G.__nt_tick = _G.__nt_tick + ms end
                """)
                res = self.env.call("evaluate_lua", {
                    "code": f"sleep({case['sleep_ms']}); return 'done'",
                    "time_budget_ms": case["budget"],
                })
                if case["sleep_ms"] > case["budget"]:
                    assert (
                        res.get("success") is False
                        and res.get("timed_out") is True
                        and res.get("native_call_overrun") is True
                    ), (case, res)
                else:
                    assert res.get("success") is True and res.get("result") == "done", (case, res)
            else:
                self.env.rt.execute("_G.getTickCount = function() return 1000 end")
                a, b = case["a"], case["b"]
                res = self.env.call("evaluate_lua", {
                    "code": f"return ({a}) + ({b})",
                    "serialize_result": True,
                    "time_budget_ms": 1000,
                })
                assert res.get("success") is True and res.get("result") == a + b, (case, res)

        run_property(self._pname("evaluate_lua_watchdog"), gen, check)

    # ------------------------------------------------------------------
    # 18. Breakpoint preflight, 4-slot cap, conditions, trigger/hit caps, captureStack
    # ------------------------------------------------------------------
    def test_prop_breakpoints_conditions_caps_and_stack(self):
        OPS = ("eq", "ne", "lt", "le", "gt", "ge", "in", "mask_eq")
        REGS = ("RAX", "RBX", "RCX", "RDX", "R8", "R9")

        def gen(rng: random.Random, idx: int):
            sub = idx % 4
            if sub == 0:
                n_conds = rng.randint(1, 3)
                conds = []
                for _ in range(n_conds):
                    op = rng.choice(OPS)
                    kind = rng.choice(["register", "memory"])
                    c: dict = {"kind": kind, "operator": op}
                    if kind == "register":
                        c["register"] = rng.choice(REGS)
                    else:
                        c["base_register"] = "RDX"
                        c["offset"] = rng.choice([0, 4, 8])
                        c["size"] = rng.choice([1, 2, 4])
                    if op == "in":
                        c["values"] = sorted(set(rng.randint(0, 60) for _ in range(rng.randint(1, 4))))
                    elif op == "mask_eq":
                        c["mask"] = rng.choice([0x01, 0x0F, 0x33, 0xFF])
                        c["value"] = rng.randint(0, 60)
                    else:
                        c["value"] = rng.randint(0, 60)
                    conds.append(c)
                one_shot = bool(rng.randint(0, 1))
                max_hits = 1 if one_shot else rng.randint(1, 5)
                max_triggers = rng.randint(1, 8)
                events = [
                    ({r: rng.randint(0, 60) for r in REGS}, [rng.randint(0, 255) for _ in range(16)])
                    for _ in range(rng.randint(1, 10))
                ]
                return {
                    "sub": "cond_caps",
                    "conds": conds,
                    "one_shot": one_shot,
                    "max_hits": max_hits,
                    "max_triggers": max_triggers,
                    "events": events,
                }
            if sub == 1:
                return {
                    "sub": "preflight",
                    "probe": rng.choice(["false", "nil", "error"]),
                    "method": rng.choice(["set_breakpoint", "set_data_breakpoint"]),
                    "addr": 0x401000 + rng.randint(0, 0x1000) * 8,
                }
            if sub == 2:
                return {
                    "sub": "slots_and_align",
                    "count": rng.randint(5, 7),
                    "data_size": rng.choice([2, 4, 8]),
                    "misalign": rng.randint(1, 7),
                }
            is64 = bool(rng.randint(0, 1))
            depth = rng.randint(1, 10)
            bulk_mode = rng.choice(["full", "partial", "fail"])
            slots = [
                None if rng.random() < 0.25 else rng.randint(0, (1 << (63 if is64 else 32)) - 1)
                for _ in range(depth)
            ]
            return {"sub": "stack", "is64": is64, "depth": depth, "bulk_mode": bulk_mode, "slots": slots}

        def check(case):
            g = self.env.rt.globals()
            sub = case["sub"]
            if sub == "preflight":
                probe_code = {
                    "false": "function() return false end",
                    "nil": "nil",
                    "error": 'function() error("probe err") end',
                }[case["probe"]]
                self.env.rt.execute(f"_G.debug_isDebugging = {probe_code}; _G.__bp_install_calls = 0")
                r = self.env.call(case["method"], {"address": hex(case["addr"]), "id": "pf"})
                assert r.get("success") is False, r
                assert g["__bp_install_calls"] == 0, "Native debug_setBreakpoint called when debugger inactive!"
                self.env.rt.execute("_G.debug_isDebugging = function() return true end")
                return

            if sub == "slots_and_align":
                if case["count"] < 5 or case["data_size"] not in (2, 4, 8):
                    raise ValueError("precondition")
                self.env.call("clear_all_breakpoints")
                installed = 0
                for i in range(case["count"]):
                    r = self.env.call("set_breakpoint", {
                        "address": hex(0x401000 + i * 0x10),
                        "id": f"s{i}",
                        "capture_registers": False,
                    })
                    if i < 4:
                        assert r.get("success") is True, (i, r)
                        installed += 1
                    else:
                        assert r.get("success") is False, f"Slot #{i+1} exceeded 4 HW BP limit: {r}"
                assert installed == 4
                self.env.call("clear_all_breakpoints")
                dsz = case["data_size"]
                mis = case["misalign"] % dsz
                if mis == 0:
                    mis = 1
                r_un = self.env.call("set_data_breakpoint", {"address": hex(0x402000 + mis), "size": dsz})
                assert r_un.get("success") is False, f"Unaligned data bp accepted: size={dsz}, off={mis}"
                return

            if sub == "stack":
                if case["depth"] < 1 or len(case["slots"]) != case["depth"]:
                    raise ValueError("precondition")
                self.env.call("clear_all_breakpoints")
                is64 = case["is64"]
                ptr_sz = 8 if is64 else 4
                depth = case["depth"]
                slots = list(case["slots"])
                rsp = 0x700000
                g["__PIS64"] = is64
                g["RSP"] = rsp
                g["ESP"] = rsp

                partial_slots = depth // 2 if case["bulk_mode"] == "partial" else (depth if case["bulk_mode"] == "full" else 0)
                if case["bulk_mode"] == "full":
                    slots = [0 if s is None else s for s in slots]

                slot_entries = [
                    f"[{rsp + idx_s * ptr_sz}] = {val}"
                    for idx_s, val in enumerate(slots)
                    if val is not None
                ]
                self.env.rt.execute(f"""
                    local smap = {{ {", ".join(slot_entries)} }}
                    local ptrSz = {ptr_sz}
                    local pSlots = {partial_slots}
                    local origRB = _G.readBytes
                    _G.readBytes = function(addr, size, asTable)
                        if addr == {rsp} then
                            if pSlots == 0 then return nil end
                            local out = {{}}
                            for s = 0, pSlots - 1 do
                                local v = smap[addr + s * ptrSz]
                                if v == nil then break end
                                for b = 0, ptrSz - 1 do
                                    out[#out + 1] = (v >> (b * 8)) & 0xFF
                                end
                            end
                            if #out == 0 then return nil end
                            return out
                        end
                        return origRB(addr, size, asTable)
                    end
                    _G.readQword = function(addr) return smap[addr] end
                    _G.readInteger = function(addr) return smap[addr] end
                """)
                bp_addr = 0x405000
                r = self.env.call("set_breakpoint", {
                    "address": hex(bp_addr),
                    "id": "stk",
                    "capture_registers": False,
                    "capture_stack": True,
                    "stack_depth": depth,
                })
                assert r.get("success") is True, r
                g["__bp_callbacks"][bp_addr]()
                hits = self.env.call("get_breakpoint_hits", {"id": "stk", "clear": True})
                got_stack = hits["hits"][0]["stack"]
                assert isinstance(got_stack, list), f"captureStack did not encode as JSON array: {got_stack!r}"
                if all(s is None for s in slots):
                    assert got_stack == [], (got_stack, slots)
                else:
                    for i, s in enumerate(slots):
                        if s is not None:
                            assert i < len(got_stack) and got_stack[i] is not None, (i, got_stack, slots)
                            assert int(got_stack[i], 16) == s, (i, got_stack[i], hex(s))
                        elif i < len(got_stack):
                            assert got_stack[i] is None, (i, got_stack[i], slots)
                self.env.reset_state()
                return

            if case["max_triggers"] < 1 or case["max_hits"] < 1 or not case["conds"]:
                raise ValueError("precondition")
            self.env.call("clear_all_breakpoints")
            bp_addr = 0x403000
            r = self.env.call("set_breakpoint", {
                "address": hex(bp_addr),
                "id": "cond_bp",
                "one_shot": case["one_shot"],
                "max_hits": case["max_hits"],
                "max_triggers": case["max_triggers"],
                "capture_registers": False,
                "conditions": case["conds"],
            })
            assert r.get("success") is True, r
            cb = g["__bp_callbacks"][bp_addr]

            exp_hits = 0
            exp_triggers = 0
            active = True
            mem_base = 0x650000
            for reg_vals, mem_bytes in case["events"]:
                if not active:
                    break
                for rk, rv in reg_vals.items():
                    g[rk] = rv
                g["RDX"] = mem_base
                g["__pmem_write_str"](mem_base, bytes(mem_bytes))

                matched = True
                for c in case["conds"]:
                    if c["kind"] == "register":
                        actual = reg_vals[c["register"]] if c["register"] != "RDX" else mem_base
                    else:
                        off = c["offset"]
                        sz = c["size"]
                        actual = int.from_bytes(bytes(mem_bytes[off : off + sz]), "little")
                    if not oracle_bp_condition(actual, c):
                        matched = False
                        break

                cb()
                exp_triggers += 1
                if matched:
                    exp_hits += 1
                if (
                    (case["one_shot"] and exp_hits >= 1)
                    or (case["max_hits"] > 0 and exp_hits >= case["max_hits"])
                    or (exp_triggers >= case["max_triggers"])
                ):
                    active = False

            info = self.env.call("get_breakpoint_hits", {"id": "cond_bp", "clear": True})
            assert info["count"] == exp_hits, (info, exp_hits, case)
            assert info["trigger_count"] == exp_triggers, (info, exp_triggers, case)
            assert info["active"] is active, (info, active, case)
            if not active:
                assert self.env.call("list_breakpoints")["count"] == 0

        run_property(self._pname("breakpoints_conditions_and_stack"), gen, check)

    # ------------------------------------------------------------------
    # 19. Lua auth token, write_memory (incl. L8 null holes), pointer offsets,
    #     L8 DBVM nil guard / invalid mode, L8 bp bad offset / float mask_eq, L8 scan_all stopAddr
    # ------------------------------------------------------------------
    def test_prop_lua_auth_write_pointers_and_hardening(self):
        def gen(rng: random.Random, idx: int):
            kind = idx % 6
            if kind == 0:
                secret = "".join(rng.choices("abcdefgh0123456789-_!@#", k=rng.randint(1, 24)))
                variant = rng.choice(["exact", "flip_bit", "prefix", "suffix", "empty", "missing"])
                if variant == "exact":
                    cand = secret
                elif variant == "flip_bit":
                    pos = rng.randint(0, len(secret) - 1)
                    ch = "Z" if secret[pos] != "Z" else "A"
                    cand = secret[:pos] + ch + secret[pos + 1 :]
                elif variant == "prefix":
                    cand = secret[:-1]
                elif variant == "suffix":
                    cand = secret + "x"
                elif variant == "empty":
                    cand = ""
                else:
                    cand = None
                return {"kind": "auth", "secret": secret, "cand": cand, "expect_ok": variant == "exact"}
            if kind == 1:
                sub_kind = rng.choice(["valid", "bad_item", "null_hole"])
                if sub_kind == "valid":
                    bs = [rng.randint(0, 255) for _ in range(rng.randint(1, 32))]
                    wb_ret = rng.choice([0, len(bs) - 1, len(bs), False, None])
                    return {"kind": "write_mem", "sub": "valid", "bytes": bs, "wb_ret": wb_ret}
                if sub_kind == "null_hole":
                    # L8: JSON array with trailing/interior null hole must be rejected!
                    raw_arr = rng.choice(["[144, null]", "[null, 144]", "[144, null, 195]", "[null]"])
                    return {"kind": "write_mem", "sub": "null_hole", "raw_arr": raw_arr}
                bad = rng.choice([[], [-1], [256], [1.5], ["90"], [0, 1, 300], "90"])
                return {"kind": "write_mem", "sub": "bad_item", "bytes": bad}
            if kind == 2:
                inject_bad = bool(rng.randint(0, 1))
                n = rng.randint(1, 6)
                offs = [rng.randint(-0x200, 0x200) for _ in range(n)]
                if inject_bad:
                    return {
                        "kind": "ptr_offsets",
                        "offs": offs,
                        "bad_pos": rng.randint(0, n - 1),
                        "bad_kind": rng.choice(["null", "float", "garbage"]),
                    }
                return {"kind": "ptr_offsets", "offs": offs, "bad_pos": None, "as_hex": bool(rng.randint(0, 1))}
            if kind == 3:
                # L8: start_dbvm_watch nil dbk_initialized & invalid mode
                return {
                    "kind": "dbvm_guard",
                    "mode": rng.choice(["w", "r", "rw", "x", "invalid", "wx", ""]),
                    "dbk_present": bool(rng.randint(0, 1)),
                }
            if kind == 4:
                # L8: breakpoint invalid memory offset & float mask_eq rejected
                return {
                    "kind": "bp_cond_hardening",
                    "case_type": rng.choice(["bad_offset", "float_mask_val", "float_mask"]),
                }
            # L8: find_function_boundaries near low address (chunkStart < 0 guard) & scan_all exclusive stopAddr
            return {
                "kind": "low_addr_and_scan_all",
                "low_addr": rng.randint(0, 64),
                "scan_start": rng.choice([0x1000, 0x20000]),
                "scan_size": rng.choice([1, 4, 64, 4096]),
            }

        def check(case):
            g = self.env.rt.globals()
            k = case["kind"]
            if k == "auth":
                if not case["secret"]:
                    raise ValueError("precondition")
                g["CE_MCP_AUTH_TOKEN"] = case["secret"]
                env = self.env.call_env("ping", auth_token=case["cand"])
                if case["expect_ok"]:
                    assert env.get("result", {}).get("success") is True, env
                    st = self.env.call_raw("status", auth_token=case["secret"])
                    st_res = json.loads(st).get("result", {})
                    assert all(v != case["secret"] for v in st_res.values()), (
                        f"Auth token value leaked in status response: {st_res!r}"
                    )
                    if len(case["secret"]) >= 8:
                        assert case["secret"] not in st, "Auth token leaked in status response!"
                else:
                    assert env.get("error", {}).get("code") == -32001, env
                g["CE_MCP_AUTH_TOKEN"] = "property-suite-token"
            elif k == "write_mem":
                if case["sub"] == "null_hole":
                    self.env.rt.execute("_G.__wb_called = 0; _G.writeBytes = function() _G.__wb_called = _G.__wb_called + 1; return 99 end")
                    raw = (
                        '{"jsonrpc":"2.0","method":"write_memory",'
                        '"params":{"address":"0x401000","bytes":' + case["raw_arr"] + '},"id":88,"auth_token":"property-suite-token"}'
                    )
                    res = json.loads(self.env.execute(raw))["result"]
                    assert res.get("success") is False and g["__wb_called"] == 0, (
                        f"L8: write_memory accepted null-hole array {case['raw_arr']}: {res}"
                    )
                elif case["sub"] == "bad_item":
                    self.env.rt.execute("_G.writeBytes = function() return 1 end")
                    res = self.env.call("write_memory", {"address": "0x401000", "bytes": case["bytes"]})
                    assert res.get("success") is False, (case, res)
                else:
                    g["__wb_ret_p"] = case["wb_ret"]
                    self.env.rt.execute("_G.writeBytes = function() return _G.__wb_ret_p end")
                    res = self.env.call("write_memory", {"address": "0x401000", "bytes": case["bytes"]})
                    exp_ok = case["wb_ret"] == len(case["bytes"])
                    assert res.get("success") is exp_ok, (case, res)
            elif k == "ptr_offsets":
                if not case["offs"]:
                    raise ValueError("precondition")
                base_ptr = 0xFFFF800000100000
                self.env.rt.execute(f"""
                    _G.readPointer = function(addr)
                        if addr == 0x401000 then return {base_ptr - (1 << 64)} end
                        return addr + 0x1000
                    end
                """)
                if case["bad_pos"] is not None:
                    items = []
                    for i, o in enumerate(case["offs"]):
                        if i == case["bad_pos"]:
                            items.append({"null": "null", "float": "1.5", "garbage": '"bad_off"'}[case["bad_kind"]])
                        else:
                            items.append(str(o))
                    raw = (
                        '{"jsonrpc":"2.0","method":"read_pointer_chain",'
                        '"params":{"base":"0x401000","offsets":[' + ",".join(items) + ']},"id":77,"auth_token":"property-suite-token"}'
                    )
                    res = json.loads(self.env.execute(raw))["result"]
                    assert res.get("success") is False, (case, res)
                else:
                    formatted = [
                        (f"-0x{(-o):x}" if o < 0 else f"0x{o:x}") if case["as_hex"] else o
                        for o in case["offs"]
                    ]
                    res = self.env.call("read_pointer_chain", {"base": "0x401000", "offsets": formatted})
                    assert res.get("success") is True, (case, res)
                    cur = base_ptr
                    for i, o in enumerate(case["offs"]):
                        cur = (cur + o) & 0xFFFFFFFFFFFFFFFF
                        if i < len(case["offs"]) - 1:
                            cur = (cur + 0x1000) & 0xFFFFFFFFFFFFFFFF
                    assert int(res["final_address"], 16) == cur, (res["final_address"], hex(cur))
                self.env.reset_state()
            elif k == "dbvm_guard":
                if case["dbk_present"]:
                    self.env.rt.execute("""
                        _G.dbk_initialized = function() return true end
                        _G.dbvm_initialized = function() return true end
                        _G.dbk_getPhysicalAddress = function() return 0x123000 end
                        _G.dbvm_watch_writes = function() return 1 end
                        _G.dbvm_watch_reads = function() return 2 end
                        _G.dbvm_watch_executes = function() return 3 end
                        _G.dbvm_watch_disable = function() return true end
                        _G.dbvm_watch_retrievelog = function() return {} end
                    """)
                else:
                    self.env.rt.execute("_G.dbk_initialized = nil; _G.dbvm_initialized = nil")
                env = self.env.call_env("start_dbvm_watch", {"address": "0x402000", "mode": case["mode"]})
                # Must NEVER crash with -32603 when dbk_initialized is nil!
                assert "result" in env, f"L8: start_dbvm_watch crashed with RPC error: {env}"
                res = env["result"]
                if not case["dbk_present"]:
                    assert res.get("success") is False, res
                elif case["mode"] not in ("w", "r", "rw", "x"):
                    assert res.get("success") is False, f"L8: start_dbvm_watch accepted invalid mode {case['mode']!r}: {res}"
                else:
                    assert res.get("success") is True, res
                    self.env.call("stop_dbvm_watch", {"address": "0x402000"})
                self.env.reset_state()
            elif k == "bp_cond_hardening":
                if case["case_type"] == "bad_offset":
                    cond = {"kind": "memory", "base_register": "RDX", "offset": "not_a_number", "size": 4, "operator": "eq", "value": 1}
                elif case["case_type"] == "float_mask_val":
                    cond = {"kind": "register", "register": "RAX", "operator": "mask_eq", "mask": 0xFF, "value": 1.5}
                else:
                    cond = {"kind": "register", "register": "RAX", "operator": "mask_eq", "mask": 1.5, "value": 1}
                r = self.env.call("set_breakpoint", {"address": "0x401000", "id": "h8", "conditions": [cond]})
                assert r.get("success") is False, f"L8: invalid bp condition accepted ({case['case_type']}): {r}"
            else:
                # L8: find_function_boundaries near address 0 must not pass negative addr to readBytes
                self.env.rt.execute("""
                    _G.__neg_read_seen = false
                    local origRB = _G.readBytes
                    _G.readBytes = function(addr, size, asTable)
                        if addr < 0 then _G.__neg_read_seen = true end
                        return origRB(addr, size, asTable)
                    end
                """)
                r_fb = self.env.call("find_function_boundaries", {"address": hex(case["low_addr"]), "max_search": 4096})
                assert r_fb.get("success") is True and g["__neg_read_seen"] is False, (case, r_fb, g["__neg_read_seen"])

                # L8: scan_all passes exclusive stopAddress (start + size) matching start_mem_scan
                self.env.rt.execute("""
                    _G.__sa_args = nil
                    _G.createMemScan = function()
                        return {
                            firstScan = function(...) _G.__sa_args = { ... } end,
                            waitTillDone = function() end,
                            destroy = function() end,
                        }
                    end
                    _G.createFoundList = function()
                        return { initialize = function() end, getCount = function() return 0 end, destroy = function() end }
                    end
                """)
                r_sa = self.env.call("scan_all", {
                    "value": 1, "type": "byte",
                    "start_address": hex(case["scan_start"]),
                    "size": case["scan_size"],
                })
                assert r_sa.get("success") is True, r_sa
                sa_args = dict(g["__sa_args"])
                assert sa_args[6] == case["scan_start"] and sa_args[7] == case["scan_start"] + case["scan_size"], (
                    f"L8: scan_all passed inclusive stopAddress {sa_args[7]:#x} instead of exclusive {case['scan_start'] + case['scan_size']:#x}"
                )
                self.env.reset_state()

        run_property(self._pname("lua_auth_write_pointers_hardening"), gen, check, cases=max(DEFAULT_CASES, 150))

    # ------------------------------------------------------------------
    # 19b. Bounded stop_dbvm_watch pagination & deterministic encodeResponse framing
    # ------------------------------------------------------------------
    def test_prop_bounded_dbvm_stop_and_canonical_framing(self):
        def gen(rng: random.Random, idx: int):
            buf_n = rng.choice([0, 1, 5, 50]) if idx % 3 == 0 else rng.randint(0, 60)
            final_n = rng.choice([0, 1, 10, 120]) if idx % 4 == 0 else rng.randint(0, 120)
            max_results = rng.choice([-5, 0, 1, 10, 50, 200, 99999])
            offset = rng.choice([-3, 0, 1, 15, 80, 300])
            req_id = rng.randint(1, 100000)
            return {
                "buf_n": buf_n, "final_n": final_n,
                "max_results": max_results, "offset": offset, "req_id": req_id,
            }

        def check(case):
            self.env.reset_state()
            buf_n, final_n = case["buf_n"], case["final_n"]
            self.env.rt.execute(f"""
                _G.dbk_initialized = function() return true end
                _G.dbvm_initialized = function() return true end
                _G.dbk_getPhysicalAddress = function() return 0x123000 end
                _G.dbvm_watch_writes = function() return 55 end
                _G.dbvm_watch_disable = function() _G.__prop_dbvm_disabled = true; return true end
                _G.disassemble = function() return "nop" end
                _G.__prop_dbvm_disabled = false
                local buf, fin = {{}}, {{}}
                for i = 1, {buf_n} do buf[i] = {{ RIP = 0x401000, RAX = i }} end
                for i = 1, {final_n} do fin[i] = {{ RIP = 0x401004, RAX = {buf_n} + i }} end
                local n = 0
                _G.dbvm_watch_retrievelog = function()
                    n = n + 1
                    if n == 1 then return buf end
                    return fin
                end
            """)
            self.env.call("start_dbvm_watch", {"address": "0x402000", "mode": "w"})
            self.env.call("poll_dbvm_watch", {"address": "0x402000", "clear": False, "max_results": 1})
            raw_ret = self.env.rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"](json.dumps({
                "jsonrpc": "2.0", "id": case["req_id"], "auth_token": self.env.rt.globals()["CE_MCP_AUTH_TOKEN"],
                "method": "stop_dbvm_watch",
                "params": {"address": "0x402000", "max_results": case["max_results"], "offset": case["offset"]},
            }))
            raw_str = raw_ret[0] if isinstance(raw_ret, tuple) else raw_ret
            expected_prefix = f'{{"jsonrpc":"2.0","id":{case["req_id"]},"result":'
            assert raw_str.startswith(expected_prefix) and raw_str.endswith("}"), raw_str[:80]
            res = json.loads(raw_str)["result"]
            total = buf_n + final_n
            clamped_max = max(1, min(10000, case["max_results"]))
            clamped_off = max(0, case["offset"])
            exp_count = max(0, min(total, clamped_off + clamped_max) - clamped_off)
            exp_trunc = (clamped_off + clamped_max) < total
            assert res["success"] is True, res
            assert res["total_hits"] == total, (res, total)
            assert res["offset"] == clamped_off, (res, clamped_off)
            assert res["max_results"] == clamped_max, (res, clamped_max)
            assert res["hit_count"] == exp_count == len(res["hits"]), (res, exp_count)
            assert res["truncated"] is exp_trunc, (res, exp_trunc)
            if exp_count > 0:
                assert res["hits"][0]["hit_number"] == clamped_off + 1, res["hits"][0]
                assert int(res["hits"][0]["registers"]["RAX"], 16) == clamped_off + 1, res["hits"][0]
                assert res["hits"][-1]["hit_number"] == clamped_off + exp_count, res["hits"][-1]
            assert self.env.rt.globals()["__prop_dbvm_disabled"] is True
            assert self.env.rt.eval("next(_G.__CE_MCP_BRIDGE_STATE.active_watches) == nil") is True

        run_property(self._pname("bounded_dbvm_stop_and_canonical_framing"), gen, check, cases=DEFAULT_CASES)


# Instantiate Lua bridge property suite for BOTH Lua 5.4 and Lua 5.3!
def _make_lua_testcase(lua_attr: str, class_name: str):
    lua_mod = getattr(lupa, lua_attr, None) if lupa is not None else None

    @unittest.skipIf(lua_mod is None, f"lupa.{lua_attr} runtime not installed")
    class _LuaProps(LuaBridgePropertyMixin, unittest.TestCase):
        lua_label = lua_attr

        @classmethod
        def setUpClass(cls):
            cls.env = BridgeEnv(lua_mod, lua_attr)

    _LuaProps.__name__ = class_name
    _LuaProps.__qualname__ = class_name
    return _LuaProps


TestLua54Properties = _make_lua_testcase("lua54", "TestLua54Properties")
TestLua53Properties = _make_lua_testcase("lua53", "TestLua53Properties")


# ============================================================================
# Python Client, Framing, Deadlines, Clamping & File Decoding Property Tests
# ============================================================================

class TestPythonClientProperties(unittest.TestCase):
    # ------------------------------------------------------------------
    # 20. write_memory byte sequences, alignment validation, tool clamping & P4 bool guards
    # ------------------------------------------------------------------
    def test_prop_py_write_memory_alignment_and_clamping(self):
        def gen(rng: random.Random, idx: int):
            kind = idx % 3
            if kind == 0:
                valid = bool(rng.randint(0, 1))
                if valid:
                    n = rng.choice([1, 2, 16, 256, 65536]) if idx % 12 == 0 else rng.randint(1, 128)
                    seq = [rng.randint(0, 255) for _ in range(n)]
                    if rng.randint(0, 1):
                        seq = tuple(seq)
                    return {"kind": "write_bytes", "data": seq, "valid": True}
                bad_choice = rng.choice([
                    [], (), None, 0, 42, True, False, "90", b"\x90", bytearray(b"\x90"),
                    {1, 2}, {"a": 1},
                    [rng.randint(-1000, -1)],
                    [rng.randint(256, 10000)],
                    [True], [False],
                    [rng.uniform(0.1, 254.9)],
                    ["90"], [None],
                    [rng.randint(0, 255), True],
                    [0] * 65537,
                ])
                return {"kind": "write_bytes", "data": bad_choice, "valid": False}
            if kind == 1:
                cand = rng.choice([1, 2, 4, 8, 16, None, True, False, 0, -1, 3, 5, 6, 7, 12, 32, 64, 1.0, "4"])
                allow_none = bool(rng.randint(0, 1))
                return {"kind": "align", "val": cand, "allow_none": allow_none}
            return {
                "kind": "clamps",
                "x": rng.choice([-999999999, -10, -1, 0, 1, 50, 5000, 999999999]),
                "bool_reject": rng.choice([True, False]),
            }

        def check(case):
            if case["kind"] == "write_bytes":
                if case["valid"]:
                    out = server._validate_write_bytes(case["data"])
                    assert out == list(case["data"]) and all(type(b) is int and 0 <= b <= 255 for b in out)
                else:
                    with self.assertRaises(ValueError):
                        server._validate_write_bytes(case["data"])
            elif case["kind"] == "align":
                v = case["val"]
                allow_none = case["allow_none"]
                is_valid = (v is None and allow_none) or (type(v) is int and v in (1, 2, 4, 8, 16))
                if is_valid:
                    assert server._validate_alignment(v, allow_none=allow_none) == v
                else:
                    with self.assertRaises(ValueError):
                        server._validate_alignment(v, allow_none=allow_none)
            else:
                x = case["x"]
                b = case["bool_reject"]
                with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
                    server.get_scan_results(max=x, offset=x, auto_init_limit=x, time_budget_ms=x)
                    gp = send.call_args.args[1]
                    assert 1 <= gp["max"] <= 10000
                    assert gp["offset"] >= 0
                    assert 0 <= gp["auto_init_limit"] <= 5000000
                    assert 100 <= gp["time_budget_ms"] <= 10000

                    server.read_memory("0x401000", size=x)
                    assert 1 <= send.call_args.args[1]["size"] <= 65536

                    server.find_function_boundaries("0x401000", max_search=x)
                    assert 0 <= send.call_args.args[1]["max_search"] <= 1048576

                    server.start_dbvm_watch("0x401000", max_entries=x)
                    assert 1 <= send.call_args.args[1]["max_entries"] <= 100000

                    server.poll_dbvm_watch("0x401000", max_results=x)
                    assert 1 <= send.call_args.args[1]["max_results"] <= 10000

                    server.scan_objects(
                        mode="table", table_address="0x10000",
                        limit=x, max_entries=x, time_budget_ms=x,
                        max_windows=x, window_size=x,
                    )
                    sp = send.call_args.args[1]
                    assert 1 <= sp["limit"] <= 2000
                    assert 1 <= sp["max_entries"] <= 5000000
                    assert 100 <= sp["time_budget_ms"] <= 10000
                    assert 1 <= sp["max_windows"] <= 256
                    assert 4096 <= sp["window_size"] <= 4194304

                    server.evaluate_lua("return 1", time_budget_ms=x)
                    assert 0 <= send.call_args.args[1]["time_budget_ms"] <= 300000

                    # P4: bool must be rejected across integer-clamped wrappers!
                    for bad_call in (
                        lambda: server.get_scan_results(offset=b),
                        lambda: server.scan_objects(mode="table", pointer_offset=b),
                        lambda: server.read_memory("0x401000", size=b),
                        lambda: server.disassemble("0x401000", count=b),
                        lambda: server.search_string("hi", limit=b),
                    ):
                        with self.assertRaises(ValueError):
                            bad_call()

        run_property("py.write_memory_alignment_and_clamping", gen, check, cases=max(DEFAULT_CASES, 200))

    # ------------------------------------------------------------------
    # 21. Python pipe framing, id/length/oversize, P2 bool id & falsy error,
    #     P3 pipe normalization, P4 BaseException cancel, & replay safety
    # ------------------------------------------------------------------
    def test_prop_py_pipe_framing_id_oversize_and_replay_safety(self):
        side_effect_methods = (
            "write_memory", "write_integer", "write_string", "set_breakpoint",
            "set_data_breakpoint", "start_mem_scan", "cancel_mem_scan",
            "auto_assemble", "evaluate_lua",
        )
        safe_methods = tuple(sorted(server.RETRY_SAFE_METHODS))

        def _patch_cp_io(client, *, write_kw=None, read_kw=None):
            w_name = "_write" if hasattr(client, "_write") else "_write_exact"
            r_name = "_read" if hasattr(client, "_read") else "_read_exact"
            return (
                patch.object(client, w_name, **(write_kw or {})),
                patch.object(client, r_name, **(read_kw or {})),
            )

        def gen(rng: random.Random, idx: int):
            sub = idx % 7
            if sub == 0:
                return {
                    "sub": "bad_len",
                    "resp_len": 0 if rng.randint(0, 1) else rng.randint(1024 * 1024 + 1, 1024 * 1024 + 50000),
                    "use_check_pipe": bool(rng.randint(0, 1)),
                }
            if sub == 1:
                raw = rng.choice([b"[]", b"[1,2]", b'"hello"', b"123", b"null", b"true", b"{not_json"])
                return {"sub": "bad_json", "payload": raw, "use_check_pipe": bool(rng.randint(0, 1))}
            if sub == 2:
                # Includes P2: bool id (True == 1!) and falsy error ({}, "", 0, False)!
                is_error = bool(rng.randint(0, 1))
                id_mode = rng.choice(["match", "null", "wrong", "bool_true", "bool_false"])
                err_val = rng.choice([{"code": -32600, "message": "bad"}, {}, "", 0, False])
                return {
                    "sub": "id_check",
                    "is_error": is_error,
                    "id_mode": id_mode,
                    "err_val": err_val,
                    "use_check_pipe": bool(rng.randint(0, 1)),
                }
            if sub == 3:
                cap = rng.randint(64, 256)
                pad = rng.randint(cap, cap + 200)
                return {"sub": "oversized_req", "cap": cap, "pad": pad, "use_check_pipe": bool(rng.randint(0, 1))}
            if sub == 4:
                # P3: pipe name normalization (whitespace-only & case-insensitive \\.\PIPE\)
                raw_name = rng.choice([
                    "", "   ", "\t\n ", None, "my_pipe", "  my_pipe  ",
                    r"\\.\pipe\direct", r"\\.\PIPE\UPPER", r"\\.\PiPe\Mixed",
                ])
                return {"sub": "pipe_name", "raw_name": raw_name}
            if sub == 5:
                # P4: KeyboardInterrupt during WaitForSingleObject cancels & drains pending I/O
                return {"sub": "cancel_base_exc", "use_check_pipe": bool(rng.randint(0, 1))}
            is_safe = bool(rng.randint(0, 1))
            if is_safe and rng.randint(0, 4) == 0:
                return {"sub": "replay", "method": "get_process_info", "params": {"refresh_symbols": True}, "replayable": False}
            if is_safe:
                return {"sub": "replay", "method": rng.choice(safe_methods), "params": {}, "replayable": True}
            return {"sub": "replay", "method": rng.choice(side_effect_methods), "params": {}, "replayable": False}

        def check(case):
            sub = case["sub"]
            if sub == "bad_len":
                hdr = struct.pack("<I", case["resp_len"])
                if case["use_check_pipe"]:
                    c = check_pipe.PipeClient(r"\\.\pipe\CE_PROP")
                    c.handle = object()
                    pw, pr = _patch_cp_io(c, read_kw={"return_value": hdr})
                    with patch.object(check_pipe, "MAX_RESPONSE_BYTES", 1024 * 1024), pw, pr, \
                         patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        with self.assertRaises(ConnectionError):
                            c.call("ping")
                    assert c.handle is None
                else:
                    c = server.CEBridgeClient()
                    c.handle = object()
                    with patch.object(server, "MAX_RESPONSE_BYTES", 1024 * 1024), \
                         patch.object(c, "_write"), \
                         patch.object(c, "_read", return_value=hdr), \
                         patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        with self.assertRaises(ConnectionError):
                            c.send_command("ping", max_retries=1)
                    assert c.handle is None
                return

            if sub == "bad_json":
                body = case["payload"]
                hdr = struct.pack("<I", len(body))
                if case["use_check_pipe"]:
                    c = check_pipe.PipeClient(r"\\.\pipe\CE_PROP")
                    c.handle = object()
                    pw, pr = _patch_cp_io(c, read_kw={"side_effect": [hdr, body]})
                    with pw, pr, patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        with self.assertRaises(ConnectionError):
                            c.call("ping")
                    assert c.handle is None
                else:
                    c = server.CEBridgeClient()
                    c.handle = object()
                    with patch.object(c, "_write"), \
                         patch.object(c, "_read", side_effect=[hdr, body]), \
                         patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        with self.assertRaises(ConnectionError):
                            c.send_command("ping", max_retries=1)
                    assert c.handle is None
                return

            if sub == "id_check":
                rid = {"match": 1, "null": None, "wrong": 999, "bool_true": True, "bool_false": False}[case["id_mode"]]
                obj: dict = {"jsonrpc": "2.0", "id": rid}
                if case["is_error"]:
                    obj["error"] = case["err_val"]
                else:
                    obj["result"] = {"success": True}
                body = json.dumps(obj).encode("utf-8")
                hdr = struct.pack("<I", len(body))
                should_reject = (
                    case["id_mode"] in ("wrong", "bool_true", "bool_false")
                    or (case["id_mode"] == "null" and not case["is_error"])
                )

                if case["use_check_pipe"]:
                    c = check_pipe.PipeClient(r"\\.\pipe\CE_PROP")
                    c.handle = object()
                    pw, pr = _patch_cp_io(c, read_kw={"side_effect": [hdr, body]})
                    with pw, pr, patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        if should_reject:
                            with self.assertRaises(ConnectionError):
                                c.call("ping")
                        elif case["is_error"]:
                            with self.assertRaises(RuntimeError):
                                c.call("ping")
                        else:
                            assert c.call("ping") == {"success": True}
                else:
                    c = server.CEBridgeClient()
                    c.handle = object()
                    with patch.object(c, "_write"), \
                         patch.object(c, "_read", side_effect=[hdr, body]), \
                         patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                        if should_reject:
                            with self.assertRaises(ConnectionError):
                                c.send_command("ping", max_retries=1)
                        elif case["is_error"]:
                            res = c.send_command("ping", max_retries=1)
                            assert res["success"] is False, (case, res)
                        else:
                            assert c.send_command("ping", max_retries=1) == {"success": True}
                return

            if sub == "oversized_req":
                if case["cap"] < 16 or case["pad"] < case["cap"]:
                    raise ValueError("precondition")
                if case["use_check_pipe"]:
                    c = check_pipe.PipeClient(r"\\.\pipe\CE_PROP")
                    c.handle = object()
                    pw, _ = _patch_cp_io(c)
                    with patch.object(check_pipe, "MAX_REQUEST_BYTES", case["cap"]), pw as wr:
                        with self.assertRaises(ValueError):
                            c.call("evaluate_lua", {"code": "x" * case["pad"]})
                    wr.assert_not_called()
                else:
                    c = server.CEBridgeClient()
                    c.handle = object()
                    with patch.object(server, "MAX_REQUEST_BYTES", case["cap"]), patch.object(c, "_write") as wr:
                        with self.assertRaises(ValueError):
                            c.send_command("evaluate_lua", {"code": "x" * case["pad"]})
                    wr.assert_not_called()
                return

            if sub == "pipe_name":
                raw = case["raw_name"]
                with patch.dict(os.environ, {}, clear=True):
                    n1 = server._normalize_pipe_name(raw)
                    n2 = check_pipe.normalize_pipe_name(raw)
                    # Also verify PipeClient(raw).connect() and PipeClient().connect(raw) never
                    # pass None or an unnormalized short name to CreateFile (regression for #28 P3).
                    seen_targets: list[str] = []

                    def fake_create_file(target, *_args):
                        seen_targets.append(target)
                        return "FAKE_HANDLE"

                    with patch.object(check_pipe.win32file, "CreateFile", side_effect=fake_create_file), \
                         patch.object(check_pipe.PipeClient, "_verify_pipe_server_identity", return_value=True):
                        c1 = check_pipe.PipeClient(raw)
                        assert c1.pipe_name == n2, (raw, c1.pipe_name, n2)
                        assert c1.connect(connect_wait_ms=100) is True
                        c1.handle = None

                        c2 = check_pipe.PipeClient()
                        assert c2.connect(pipe_name=raw, connect_wait_ms=100) is True
                        c2.handle = None

                assert seen_targets == [n2, n2], f"PipeClient.connect target mismatch: {seen_targets!r} vs {n2!r}"
                assert n1 == n2, f"P3 pipe name mismatch: mcp={n1!r} vs check_pipe={n2!r}"
                assert not n1.lower().startswith("\\\\.\\pipe\\\\\\.\\pipe\\"), f"P3 double prefix: {n1!r}"
                stripped = raw.strip() if isinstance(raw, str) else ""
                if not stripped:
                    assert n1 == r"\\.\pipe\CE_MCP_Bridge_v99", n1
                elif stripped.lower().startswith("\\\\.\\pipe\\"):
                    assert n1 == stripped, (raw, n1)
                else:
                    assert n1 == rf"\\.\pipe\{stripped}", (raw, n1)
                return

            if sub == "cancel_base_exc":
                mod = check_pipe if case["use_check_pipe"] else server
                c = check_pipe.PipeClient(r"\\.\pipe\CE_PROP") if case["use_check_pipe"] else server.CEBridgeClient()
                c.handle = object()
                events: list[str] = []

                def aborted(*args):
                    events.append("drain")
                    raise mod.pywintypes.error(995, "GetOverlappedResult", "aborted")

                with patch.object(mod.win32file, "ReadFile"), \
                     patch.object(mod.win32event, "WaitForSingleObject", side_effect=KeyboardInterrupt("ctrl-c")), \
                     patch.object(mod.win32file, "CancelIo", side_effect=lambda *_: events.append("cancel")), \
                     patch.object(mod.win32file, "GetOverlappedResult", side_effect=aborted), \
                     patch.object(mod.win32api, "CloseHandle", side_effect=lambda h: (events.append("close"), h.Close())):
                    with self.assertRaises(KeyboardInterrupt):
                        (c._read if hasattr(c, "_read") else c._read_exact)(4, timeout_ms=1000)
                assert events == ["cancel", "drain", "close"], f"P4 cancel order broken: {events}"
                return

            # sub == "replay"
            c = server.CEBridgeClient()
            c.handle = object()
            with patch.object(c, "connect", side_effect=lambda **_: (setattr(c, "handle", object()) or True)), \
                 patch.object(c, "_write") as wr, \
                 patch.object(c, "_read", side_effect=TimeoutError("lost reply")), \
                 patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                with self.assertRaises(ConnectionError):
                    c.send_command(case["method"], case["params"], max_retries=3)
            if case["replayable"]:
                assert wr.call_count == 3, f"Safe method {case['method']} was not retried: {wr.call_count}"
            else:
                assert wr.call_count == 1, f"Side-effecting method {case['method']} replayed ({wr.call_count} writes)!"

        run_property("py.pipe_framing_id_and_replay_safety", gen, check, cases=max(DEFAULT_CASES, 180))

    # ------------------------------------------------------------------
    # 22. Monotonic deadline budget sharing + P1 lazy missing_deadline + P4 idle threshold
    # ------------------------------------------------------------------
    def test_prop_py_monotonic_deadline_and_connect_grace(self):
        def gen(rng: random.Random, idx: int):
            kind = idx % 3
            if kind == 0:
                budget_ms = rng.randint(50, 2000)
                max_retries = rng.choice([-2, 0, 1, 2, 3, 4])
                stages = [rng.randint(0, budget_ms // 2 + 20) for _ in range(10)]
                fail_count = rng.randint(0, max(1, max_retries))
                return {
                    "kind": "deadline",
                    "budget_ms": budget_ms,
                    "max_retries": max_retries,
                    "stages": stages,
                    "fail_count": fail_count,
                }
            if kind == 1:
                # P1: ERROR_PIPE_BUSY exceeds grace window (>1s), THEN transient ERROR_FILE_NOT_FOUND
                return {
                    "kind": "p1_busy_then_missing",
                    "busy_ms": rng.randint(1100, 3000),
                    "missing_gaps": rng.randint(1, 3),
                }
            # P4: small positive CE_IDLE_DISCONNECT_MS (1..10ms) must not close immediately at idle_s=0
            return {
                "kind": "p4_idle_threshold",
                "idle_ms": rng.randint(1, 20),
            }

        def check(case):
            if case["kind"] == "p1_busy_then_missing":
                if case["missing_gaps"] < 1 or case["busy_ms"] < 100:
                    raise ValueError("precondition")
                c = server.CEBridgeClient()
                now = 50.0
                fake_handle = object()
                busy = server.pywintypes.error(server.ERROR_PIPE_BUSY, "CreateFile", "busy")
                missing = server.pywintypes.error(server.ERROR_FILE_NOT_FOUND, "CreateFile", "recreating")
                seq = [busy] + [missing] * case["missing_gaps"] + [fake_handle]
                idx_s = [0]

                def cf(*_a):
                    item = seq[idx_s[0]]
                    idx_s[0] += 1
                    if isinstance(item, Exception):
                        raise item
                    return item

                def wnp(_name, dur_ms):
                    nonlocal now
                    now += case["busy_ms"] / 1000.0

                def slp(sec):
                    nonlocal now
                    now += sec

                with patch.object(server.time, "monotonic", side_effect=lambda: now), \
                     patch.object(server.time, "sleep", side_effect=slp), \
                     patch.object(server, "CE_CONNECT_WAIT_MS", 3000), \
                     patch.object(server, "CE_CONNECT_RETRIES", 3), \
                     patch.object(server, "CE_PIPE_MISSING_GRACE_MS", 500), \
                     patch.object(server.win32file, "CreateFile", side_effect=cf), \
                     patch.object(server.win32pipe, "WaitNamedPipe", side_effect=wnp), \
                     patch.object(c, "_verify_pipe_server_identity", return_value=True):
                    ok = c.connect()
                assert ok is True and c.handle is fake_handle, (
                    f"P1: connect() failed on recreate gap after busy wait: {c.last_connect_error}"
                )
                return

            if case["kind"] == "p4_idle_threshold":
                if case["idle_ms"] < 1:
                    raise ValueError("precondition")
                c = server.CEBridgeClient()
                c.handle = object()
                now = 100.0
                c._last_used = now  # 0.0s idle!
                with patch.object(server.time, "monotonic", return_value=now), \
                     patch.object(server, "CE_IDLE_DISCONNECT_MS", case["idle_ms"]), \
                     patch.object(c, "close") as close:
                    c._release_if_idle()
                assert close.call_count == 0, f"P4: closed active handle at idle_s=0 with idle_ms={case['idle_ms']}"
                return

            if case["budget_ms"] < 1 or not case["stages"]:
                raise ValueError("precondition")
            c = server.CEBridgeClient()
            t0 = 100.0
            now = t0
            exp_deadline = t0 + case["budget_ms"] / 1000.0
            stage_i = 0
            attempts_started = 0
            seen_deadlines: list[float] = []
            c._lock = Mock()

            def advance():
                nonlocal now, stage_i
                d = case["stages"][stage_i % len(case["stages"])]
                stage_i += 1
                now += d / 1000.0

            def acquire(*, timeout):
                assert timeout <= case["budget_ms"] / 1000.0 + 1e-9
                advance()
                return True

            def connect(*, deadline):
                seen_deadlines.append(deadline)
                assert now < deadline, f"connect started past deadline: now={now} >= {deadline}"
                advance()
                c.handle = object()
                return True

            def write(_data, *, deadline):
                nonlocal attempts_started
                seen_deadlines.append(deadline)
                assert now < deadline, f"write started past deadline: now={now} >= {deadline}"
                attempts_started += 1
                advance()

            def read(size, *, deadline):
                seen_deadlines.append(deadline)
                if now >= deadline:
                    raise TimeoutError("deadline spent")
                advance()
                if attempts_started <= case["fail_count"]:
                    raise ConnectionError("transient disconnect")
                body = json.dumps({"jsonrpc": "2.0", "id": attempts_started, "result": {"ok": True}}).encode()
                return struct.pack("<I", len(body)) if size == 4 else body

            c._lock.acquire.side_effect = acquire
            with patch.object(server.time, "monotonic", side_effect=lambda: now), \
                 patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
                 patch.object(c, "connect", side_effect=connect), \
                 patch.object(c, "_write", side_effect=write), \
                 patch.object(c, "_read", side_effect=read), \
                 patch.object(c, "close", side_effect=lambda: setattr(c, "handle", None)):
                try:
                    res = c.send_command("status", timeout_ms=case["budget_ms"], max_retries=case["max_retries"])
                    assert res == {"ok": True}
                except ConnectionError:
                    pass

            for d in seen_deadlines:
                assert abs(d - exp_deadline) < 1e-9, f"Deadline drifted: {d} != {exp_deadline}"
            assert attempts_started <= max(1, case["max_retries"]), (attempts_started, case["max_retries"])

        run_property("py.monotonic_deadline_and_connect_grace", gen, check)

    # ------------------------------------------------------------------
    # 23. read_text_file_robust & check_pipe.read_text_file across encodings & size caps
    # ------------------------------------------------------------------
    def test_prop_py_read_text_file_encodings_and_cap(self):
        alphabet = list("abcdefXYZ0123456789 _-+=(){}[]\n你好世界中文测试代码内存扫描")
        encodings = ("utf-8", "utf-8-sig", "utf-16", "gb18030")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)

            def gen(rng: random.Random, idx: int):
                enc = rng.choice(encodings)
                text = "".join(rng.choices(alphabet, k=rng.randint(1, 60)))
                if enc == "gb18030" and all(ord(ch) < 128 for ch in text):
                    text = "中文" + text
                raw = text.encode(enc)
                cap_mode = idx % 4
                if cap_mode == 0:
                    cap = max(1, len(raw) - rng.randint(1, max(1, len(raw) // 2)))
                elif cap_mode == 1:
                    cap = len(raw)
                elif cap_mode == 2:
                    cap = len(raw) + rng.randint(1, 100)
                else:
                    cap = max(1, len(raw) - 1)
                return {
                    "idx": idx,
                    "enc": enc,
                    "text": text,
                    "cap": cap,
                    "lag_stat": cap_mode == 3 and len(raw) > 1,
                }

            def check(case):
                if case["cap"] < 1 or not case["text"]:
                    raise ValueError("precondition")
                fpath = tmp_path / f"f_{case['idx']}.lua"
                raw = case["text"].encode(case["enc"])
                fpath.write_bytes(raw)
                over_cap = len(raw) > case["cap"]

                with patch.object(server, "MAX_LOCAL_FILE_BYTES", case["cap"]):
                    if case["lag_stat"]:
                        fake_stat = Mock(st_size=max(0, case["cap"] - 1))
                        with patch.object(Path, "stat", return_value=fake_stat):
                            with self.assertRaises(ValueError):
                                server._read_text_file_robust(str(fpath))
                    elif over_cap:
                        with self.assertRaises(ValueError):
                            server._read_text_file_robust(str(fpath))
                    else:
                        decoded, used_enc, resolved = server._read_text_file_robust(str(fpath))
                        assert decoded == case["text"], (case["enc"], used_enc, decoded, case["text"])
                        assert resolved == str(fpath.resolve())

                if case["lag_stat"]:
                    with patch.object(check_pipe.os.path, "getsize", return_value=max(0, case["cap"] - 1)), \
                         patch.object(Path, "stat", return_value=Mock(st_size=max(0, case["cap"] - 1))):
                        with self.assertRaises(ValueError):
                            check_pipe.read_text_file(str(fpath), max_bytes=case["cap"])
                elif over_cap:
                    with self.assertRaises(ValueError):
                        check_pipe.read_text_file(str(fpath), max_bytes=case["cap"])
                else:
                    decoded2, _ = check_pipe.read_text_file(str(fpath), max_bytes=case["cap"])
                    assert decoded2 == case["text"], (case["enc"], decoded2, case["text"])

            run_property("py.read_text_file_encodings_and_cap", gen, check)

    # ------------------------------------------------------------------
    # 24. Real isolated Windows Named Pipe multi-chunk overlapped _write/_read
    # ------------------------------------------------------------------
    def test_prop_py_real_pipe_multichunk_roundtrip(self):
        import threading

        name = rf"\\.\pipe\CE_MCP_prop_mc_{os.getpid()}_{time.monotonic_ns()}"
        pipe = check_pipe.win32pipe.CreateNamedPipe(
            name,
            check_pipe.win32pipe.PIPE_ACCESS_DUPLEX,
            check_pipe.win32pipe.PIPE_TYPE_BYTE | check_pipe.win32pipe.PIPE_WAIT,
            1, 4096, 4096, 0, None,
        )
        client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=5000)
        try:
            assert client.connect(), client.last_connect_error
            try:
                check_pipe.win32pipe.ConnectNamedPipe(pipe, None)
            except check_pipe.pywintypes.error as exc:
                if exc.winerror != 535:
                    raise

            def gen(rng: random.Random, idx: int):
                # Mix tiny payloads, multi-chunk payloads, and >64 KB payloads
                if idx % 10 == 0:
                    size = rng.randint(65537, 90000)
                elif idx % 3 == 0:
                    size = rng.randint(4097, 20000)
                else:
                    size = rng.randint(1, 2048)
                chunk_split = rng.choice([7, 64, 512, 4096, 16384])
                return {"size": size, "chunk_split": chunk_split, "byte_seed": rng.randint(0, 255)}

            def check(case):
                sz = case["size"]
                if sz < 1 or case["chunk_split"] < 1:
                    raise ValueError("precondition")
                b0 = case["byte_seed"]
                payload = bytes((b0 + i) & 0xFF for i in range(sz))
                errs: list[Exception] = []

                def server_echo():
                    try:
                        # Read exact payload from client, then echo back in random chunks
                        recvd = bytearray()
                        while len(recvd) < sz:
                            _, chunk = check_pipe.win32file.ReadFile(pipe, min(4096, sz - len(recvd)))
                            recvd.extend(chunk)
                        assert bytes(recvd) == payload
                        step = case["chunk_split"]
                        for off in range(0, sz, step):
                            check_pipe.win32file.WriteFile(pipe, payload[off : off + step])
                    except Exception as exc:
                        errs.append(exc)

                t = threading.Thread(target=server_echo)
                t.start()
                try:
                    w_fn = client._write if hasattr(client, "_write") else client._write_exact
                    r_fn = client._read if hasattr(client, "_read") else client._read_exact
                    w_fn(payload, timeout_ms=5000)
                    got = r_fn(sz, timeout_ms=5000)
                finally:
                    t.join(timeout=5)
                assert not errs, f"Server pipe thread failed: {errs}"
                assert got == payload, f"Pipe round-trip corruption for size={sz}, split={case['chunk_split']}"

            run_property("py.real_pipe_multichunk_roundtrip", gen, check, cases=max(DEFAULT_CASES, 100))
        finally:
            client.close()
            check_pipe.win32file.CloseHandle(pipe)


# ============================================================================
# Standalone Entry Point
# ============================================================================

def main() -> int:
    started = time.perf_counter()
    print("=" * 72)
    print(f"CE MCP Bridge - Property-Based Test Suite (seed={BASE_SEED}, cases/prop={DEFAULT_CASES})")
    print("=" * 72)
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    elapsed = time.perf_counter() - started
    total_cases = sum(PROP_STATS.values())
    print("=" * 72)
    print(
        f"Summary: {len(PROP_STATS)} properties, {total_cases} randomized cases executed "
        f"in {elapsed:.2f}s (failures={len(result.failures)}, errors={len(result.errors)})"
    )
    print("=" * 72)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
