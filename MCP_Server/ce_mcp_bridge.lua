-- ============================================================================
-- CHEATENGINE MCP BRIDGE v11.7.0 - FORTIFIED & OPTIMIZED EDITION
-- ============================================================================
-- Threaded Pipe I/O + Main-Thread Synchronized Dispatch + Anti-Freeze Scanners

local type, pairs, ipairs, next, pcall, error, rawget = type, pairs, ipairs, next, pcall, error, rawget
local tonumber, tostring, getmetatable = tonumber, tostring, getmetatable
local mfloor, mceil, mmin, mmax, mabs, mtype, HUGE = math.floor, math.ceil, math.min, math.max, math.abs, math.type, math.huge
local sbyte, schar, sfind, sformat, sgsub, smatch, ssub, sunpack = string.byte, string.char, string.find, string.format, string.gsub, string.match, string.sub, string.unpack
local tconcat, tunpack, tsort, tremove = table.concat, table.unpack, table.sort, table.remove

local function validatePipeName(raw)
    if type(raw) ~= "string" then error("Invalid CE_MCP_PIPE_NAME: expected string") end
    local trimmed = smatch(raw, "^%s*(.-)%s*$")
    if trimmed == "" or #trimmed > 247 or trimmed == "." or trimmed == ".." or sfind(trimmed, "..", 1, true) or not smatch(trimmed, "^[A-Za-z0-9._-]+$") then
        error("Invalid CE_MCP_PIPE_NAME: must match [A-Za-z0-9._-] (1..247 chars, no path traversal or slashes)")
    end
    return trimmed
end

local PIPE_NAME = validatePipeName((_G.CE_MCP_PIPE_NAME ~= nil) and _G.CE_MCP_PIPE_NAME or "CE_MCP_Bridge_v99")
local VERSION = "11.7.0"
local TRANSPORT_VERSION = 2
local MAX_SCAN_BUDGET = 200000
local MAX_BP_HITS = 500
local MAX_BP_RESULTS = 100
local MAX_BP_STACK_DEPTH = 64
local MAX_POINTER_CHAIN_DEPTH = 64
local MAX_WRITE_STRING_BYTES = 65536
local MAX_CONSECUTIVE_BAD_REQUESTS = 5
local MAX_REQUEST_BYTES = mmin(100 * 1024 * 1024, mmax(65536, mfloor(tonumber(_G.CE_MCP_MAX_REQUEST_BYTES) or (32 * 1024 * 1024))))
local PRE_AUTH_MAX_REQUEST_BYTES = mmin(MAX_REQUEST_BYTES, mmax(4096, mfloor(tonumber(_G.CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES) or 65536)))
local IDLE_KICK_MS = tonumber(_G.CE_MCP_IDLE_KICK_MS) or 60000
local PRE_AUTH_KICK_MS = mmin((IDLE_KICK_MS > 0) and IDLE_KICK_MS or 10000, mmax(500, mfloor(tonumber(_G.CE_MCP_PRE_AUTH_KICK_MS) or 2500)))

local function getAuthToken()
    local tok = rawget(_G, "CE_MCP_AUTH_TOKEN")
    if tok == nil then tok = os.getenv("CE_MCP_AUTH_TOKEN") end
    if type(tok) ~= "string" or #tok > 4096 or not smatch(tok, "%S") or sfind(tok, "[%z\r\n]") then return nil end
    return tok
end

local function tokensEqual(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then return false end
    local la, lb = #a, #b
    local diff = la ~ lb
    for i = 1, lb do
        local ba = (i <= la) and sbyte(a, i) or 0
        diff = diff | (ba ~ sbyte(b, i))
    end
    return diff == 0
end

-- Persist server state across CE "Execute Script" reloads so live pipe workers are never orphaned.
_G.__CE_MCP_BRIDGE_STATE = _G.__CE_MCP_BRIDGE_STATE or {
    running = false, timer = nil, pipe = nil, connected = false,
    scan_memscan = nil, scan_foundlist = nil,
    breakpoints = {}, breakpoint_hits = {}, breakpoint_results = {},
    breakpoint_generation = 0, breakpoint_process_id = 0,
    hw_bp_slots = {}, active_watches = {},
    workerThread = nil, workerPipe = nil, workerDone = true,
    workerGeneration = 0, workerVersion = nil, workerTransportVersion = nil,
    workerPipeName = nil, workerHotReload = false,
    dispatcherVersion = nil, dispatchInProgress = false, shutdownRequested = false,
}
local serverState = _G.__CE_MCP_BRIDGE_STATE
local previousDispatcherVersion = serverState.dispatcherVersion

-- Backfill fields when hot-reloading onto an older live CE state table.
serverState.breakpoints = serverState.breakpoints or {}
serverState.breakpoint_hits = serverState.breakpoint_hits or {}
serverState.breakpoint_results = serverState.breakpoint_results or {}
serverState.breakpoint_generation = serverState.breakpoint_generation or 0
serverState.dispatchInProgress = serverState.dispatchInProgress == true
if serverState.breakpoint_process_id == nil then
    local ok, pid = pcall(getOpenedProcessID)
    serverState.breakpoint_process_id = ok and (pid or 0) or -1
end
serverState.hw_bp_slots = serverState.hw_bp_slots or {}
serverState.active_watches = serverState.active_watches or {}
serverState.aa_scripts = serverState.aa_scripts or {}
serverState.async_scan_generation = serverState.async_scan_generation or 0
serverState.pending_cancelled_scans = serverState.pending_cancelled_scans or {}
serverState.rtti_cache = serverState.rtti_cache or { pid = nil, map = {}, count = 0 }
serverState.scan_unicode = serverState.scan_unicode or false
serverState.scan_case_sensitive = serverState.scan_case_sensitive or false
if serverState.clientAuthenticated == nil then
    serverState.clientAuthenticated = (serverState.connected == true)
end

-- ============================================================================
-- CORE UTILITIES
-- ============================================================================
local HEX_BYTE, HEX_BYTE_SP = {}, {}
for i = 0, 255 do local h = sformat("%02X", i); HEX_BYTE[i] = h; HEX_BYTE_SP[i] = h .. " " end

local function formatBytesHex(bytes, startIdx, count)
    if count <= 0 then return "" end
    if count == 1 then local b = bytes[startIdx]; return HEX_BYTE[b] or sformat("%02X", b) end
    local hex = {}
    if startIdx == 1 then
        for i = 1, count - 1 do local b = bytes[i]; hex[i] = HEX_BYTE_SP[b] or (sformat("%02X", b) .. " ") end
        local bl = bytes[count]; hex[count] = HEX_BYTE[bl] or sformat("%02X", bl)
    else
        local last, k = startIdx + count - 1, 0
        for i = startIdx, last - 1 do k = k + 1; local b = bytes[i]; hex[k] = HEX_BYTE_SP[b] or (sformat("%02X", b) .. " ") end
        local bl = bytes[last]; hex[k + 1] = HEX_BYTE[bl] or sformat("%02X", bl)
    end
    return tconcat(hex)
end

local function toHex(num)
    if type(num) ~= "number" then return "nil" end
    if mtype and mtype(num) ~= "integer" then
        if num ~= num or num == HUGE or num == -HUGE or num % 1 ~= 0 or num < -9223372036854775808.0 or num >= 9223372036854775808.0 then return nil end
        num = mfloor(num)
    end
    if num < 0 then return (num < -0xFFFFFFFF) and sformat("0x%016X", num) or sformat("-0x%X", -num) end
    return (num > 0xFFFFFFFF) and sformat("0x%X", num) or sformat("0x%08X", num)
end

local function log(msg) print("[MCP v" .. VERSION .. "] " .. msg) end
local function errResp(msg) return { success = false, error = msg } end
local function resolveAddr(addr) if type(addr) == "string" then return getAddressSafe(addr) end; return addr end
local function safeDestroy(obj) if obj then pcall(function() obj.destroy() end) end end
local function tickDiffMs(now, last) return (now >= last) and (now - last) or ((0x100000000 - last) + now) end
local function clampInt(v, def, lo, hi)
    local n = mfloor(tonumber(v) or def)
    if lo and n < lo then n = lo end
    if hi and n > hi then n = hi end
    return n
end

local function boundedArrayLength(values, name, limit)
    if type(values) ~= "table" then return nil, name .. " must be an array" end
    local mt = getmetatable(values)
    local count = (mt and mt.__json_array_len) or #values
    if count > limit then return nil, name .. " exceeds maximum of " .. limit end
    if mt and mt.__json_array_len then return nil, name .. " must not contain null entries" end
    if count == 0 and next(values) ~= nil then return nil, name .. " must be an array" end
    return count
end

local function pumpUiNow(expectedPid)
    if processMessages then pcall(processMessages) end
    if expectedPid ~= nil then
        local ok, p = pcall(getOpenedProcessID)
        if (ok and (p or 0) or expectedPid) ~= expectedPid then return getTickCount(), true end
    end
    return getTickCount(), false
end
local function maybePumpUi(lastYieldTick, intervalMs, expectedPid)
    if tickDiffMs(getTickCount(), lastYieldTick) >= (intervalMs or 25) then return pumpUiNow(expectedPid) end
    return lastYieldTick, false
end

local function parseIntegerValue(value)
    local tv = type(value)
    if tv == "number" then return (value == value and value ~= HUGE and value ~= -HUGE and value % 1 == 0) and mfloor(value) or nil end
    if tv ~= "string" then return nil end
    local text = smatch(value, "^%s*(.-)%s*$")
    if text == "" then return nil end
    local sign, hex = smatch(text, "^([+-]?)0[xX](%x+)$")
    if hex then local n = tonumber(hex, 16); return n and ((sign == "-") and -n or n) or nil end
    local n = tonumber(text)
    return (n and n == n and n ~= HUGE and n ~= -HUGE and n % 1 == 0) and mfloor(n) or nil
end

local function parseAddressValue(value)
    if type(value) == "number" then return value end
    if type(value) ~= "string" or value == "" then return nil end
    local ok, addr = pcall(getAddressSafe, value)
    if ok and addr then return addr end
    local hex = smatch(value, "^0[xX](%x+)$")
    return hex and tonumber(hex, 16) or tonumber(value)
end

local function sanitizeForJson(str)
    if not str or str == "" then return "", false end
    local nb = sfind(str, "[^\32-\126]")
    if not nb then return str, false end
    local out, nOut, i, len, spanStart, escaped = {}, 0, nb, #str, 1, false
    while i <= len do
        local b = sbyte(str, i)
        if b == 9 or b == 10 or b == 13 then
            if spanStart < i then nOut = nOut + 1; out[nOut] = ssub(str, spanStart, i - 1) end
            nOut = nOut + 1; out[nOut] = " "; i = i + 1; spanStart = i
        elseif b < 32 or b == 127 then
            if spanStart < i then nOut = nOut + 1; out[nOut] = ssub(str, spanStart, i - 1) end
            nOut = nOut + 1; out[nOut] = "\\x" .. (HEX_BYTE[b] or sformat("%02X", b))
            escaped, i = true, i + 1; spanStart = i
        else
            local seqLen = (b >= 0xF0 and b <= 0xF4 and 4) or (b >= 0xE0 and b <= 0xEF and 3) or (b >= 0xC2 and b <= 0xDF and 2) or 0
            local valid = false
            if seqLen > 0 and (i + seqLen - 1) <= len then
                local c1 = sbyte(str, i + 1)
                if c1 >= 0x80 and c1 <= 0xBF and not (b == 0xE0 and c1 < 0xA0) and not (b == 0xED and c1 > 0x9F)
                   and not (b == 0xF0 and c1 < 0x90) and not (b == 0xF4 and c1 > 0x8F) then
                    valid = true
                    for j = 2, seqLen - 1 do
                        local cb = sbyte(str, i + j)
                        if cb < 0x80 or cb > 0xBF then valid = false; break end
                    end
                end
            end
            if valid then i = i + seqLen
            else
                if spanStart < i then nOut = nOut + 1; out[nOut] = ssub(str, spanStart, i - 1) end
                nOut = nOut + 1; out[nOut] = "\\x" .. (HEX_BYTE[b] or sformat("%02X", b))
                escaped, i = true, i + 1; spanStart = i
            end
        end
        if i <= len then nb = sfind(str, "[^\32-\126]", i); if not nb then break end; i = nb end
    end
    if spanStart <= len then
        if nOut == 0 then return str, escaped end
        out[nOut + 1] = ssub(str, spanStart, len)
    end
    return tconcat(out), escaped
end

local VARTYPE_NAMES = nil
local function vartypeName(v)
    if type(v) ~= "number" then return nil end
    if not VARTYPE_NAMES then
        VARTYPE_NAMES = {}
        for _, name in ipairs({ "vtByte","vtWord","vtDword","vtQword","vtSingle","vtDouble","vtString","vtUnicodeString","vtByteArray","vtBinary","vtAutoAssembler","vtPointer","vtCustom","vtGrouped","vtAll" }) do
            local val = rawget(_G, name)
            if type(val) == "number" and VARTYPE_NAMES[val] == nil then VARTYPE_NAMES[val] = name end
        end
    end
    return VARTYPE_NAMES[v]
end

local REGS_64 = { "RAX","RBX","RCX","RDX","RSI","RDI","RBP","RSP","RIP","R8","R9","R10","R11","R12","R13","R14","R15" }
local REGS_32 = { "EAX","EBX","ECX","EDX","ESI","EDI","EBP","ESP","EIP" }

local function getArchInfo()
    local is64 = targetIs64Bit()
    return { is64bit = is64, ptrSize = is64 and 8 or 4, stackPtr = is64 and (RSP or ESP) or ESP, instPtr = is64 and (RIP or EIP) or EIP }
end

local function captureRegisters()
    local is64 = targetIs64Bit()
    local list, out = is64 and REGS_64 or REGS_32, { EFLAGS = EFLAGS and toHex(EFLAGS) or nil, arch = is64 and "x64" or "x86" }
    for i = 1, #list do local r = list[i]; local v = _G[r]; if v then out[r] = toHex(v) end end
    return out
end

-- Sentinel serialized as JSON null so unreadable stack slots preserve [RSP + i*ptrSize] indices.
local JSON_NULL = function() end
local function captureStack(depth)
    local arch = getArchInfo()
    local stack, stackPtr, ptrSize = {}, arch.stackPtr, arch.ptrSize
    depth = clampInt(depth, 0, 0, MAX_BP_STACK_DEPTH)
    if not stackPtr or depth <= 0 then return stack end
    local anyReadable, ok, bytes = false, pcall(readBytes, stackPtr, depth * ptrSize, true)
    if ok and type(bytes) == "table" and #bytes >= ptrSize then
        local filled = mmin(depth, mfloor(#bytes / ptrSize))
        local allPresent = (filled == depth)
        for i = 0, filled - 1 do
            local off = i * ptrSize
            local b1, bl = bytes[off + 1], bytes[off + ptrSize]
            local complete = (b1 ~= nil and bl ~= nil)
            if complete then for b = 2, ptrSize - 1 do if bytes[off + b] == nil then complete = false; break end end end
            if complete then
                local val = (ptrSize == 8)
                    and (b1 | (bytes[off+2]<<8) | (bytes[off+3]<<16) | (bytes[off+4]<<24) | (bytes[off+5]<<32) | (bytes[off+6]<<40) | (bytes[off+7]<<48) | (bl<<56))
                    or (b1 + bytes[off+2]*0x100 + bytes[off+3]*0x10000 + bl*0x1000000)
                stack[i + 1], anyReadable = toHex(val), true
            else allPresent = false end
        end
        if anyReadable and allPresent then return stack end
    end
    local reader = arch.is64bit and readQword or readInteger
    local hasReader = type(reader) == "function"
    for i = 0, depth - 1 do
        local idx = i + 1
        if stack[idx] == nil then
            local okR, rv = false, nil
            if hasReader then okR, rv = pcall(reader, stackPtr + i * ptrSize) end
            if okR and rv ~= nil then stack[idx], anyReadable = toHex(rv), true else stack[idx] = JSON_NULL end
        end
    end
    return anyReadable and stack or {}
end

-- ============================================================================
-- MEMSCAN / SAVEFIRSTSCANTHREAD & BREAKPOINT LIFECYCLE HELPERS
-- ============================================================================
local invalidateScanCaches
local scanLife = {}
do
    local DEFAULT_SAVE_STALL_TIMEOUT_MS = 5000
    local function isLockError(errMsg, errCode)
        if errCode == 13 or errCode == 32 or errCode == 33 then return true end
        if type(errMsg) == "string" then
            local low = errMsg:lower()
            if sfind(low, "permission denied", 1, true) or sfind(low, "sharing", 1, true)
               or sfind(low, "being used", 1, true) or sfind(low, "locked", 1, true)
               or sfind(low, "access is denied", 1, true) then return true end
        end
        return false
    end
    local function probeFileSizeAndUnlocked(path)
        if type(io) ~= "table" or type(io.open) ~= "function" then return nil, false, false end
        local f, errMsg, errCode = io.open(path, "rb")
        if not f then return nil, false, isLockError(errMsg, errCode) end
        local sz = f:seek("end"); f:close()
        -- Opening with "r+b" fails on Windows while SaveFirstScanThread holds a write handle.
        local fw = io.open(path, "r+b")
        if fw then fw:close(); return sz, true, false end
        return sz, false, true
    end
    function scanLife.getFirstScanSaveState(job)
        if not job or not job.done or job.only_one or job.has_refined or job.first_scan_saved or not job.memscan then return "saved" end
        local ms = job.memscan
        local okProp, customSaving = pcall(function()
            if type(ms.isSavingFirstScan) == "function" then return ms.isSavingFirstScan() end
            return ms.SavingFirstScan
        end)
        if okProp and customSaving ~= nil then
            if customSaving == false then job.first_scan_saved = true; return "saved" end
            return customSaving == true and "saving" or "unknown"
        end
        local okFolder, folder = pcall(function()
            local f = ms.ScanresultFolder
            if (type(f) ~= "string" or f == "") and type(getProperty) == "function" then f = getProperty(ms, "ScanresultFolder") end
            return f
        end)
        if (not okFolder) or type(folder) ~= "string" or folder == "" or type(io) ~= "table" or type(io.open) ~= "function" then return "unknown" end
        if not smatch(folder, "[/\\]$") then folder = folder .. "\\" end
        local tmpAddrSz, _, tmpAddrLocked = probeFileSizeAndUnlocked(folder .. "ADDRESSES.TMP")
        local tmpMemSz, _, tmpMemLocked = probeFileSizeAndUnlocked(folder .. "MEMORY.TMP")
        if tmpAddrSz == nil and tmpMemSz == nil and not tmpAddrLocked and not tmpMemLocked then job.first_scan_saved = true; return "saved" end
        local firstAddrSz, addrUnlocked, addrLocked = probeFileSizeAndUnlocked(folder .. "ADDRESSES.FIRST")
        local firstMemSz, memUnlocked, memLocked = probeFileSizeAndUnlocked(folder .. "MEMORY.FIRST")
        local filesLocked = addrLocked or memLocked or tmpAddrLocked or tmpMemLocked
        local complete = (firstAddrSz ~= nil and firstMemSz ~= nil and addrUnlocked and memUnlocked and not tmpAddrLocked and not tmpMemLocked)
        if complete and job.scan_option ~= "unknown" and ((tmpAddrSz and firstAddrSz < tmpAddrSz) or (tmpMemSz and firstMemSz < tmpMemSz)) then complete = false end
        if complete then job.first_scan_saved = true; return "saved" end
        -- Release stall if SaveFirstScanThread aborted (e.g. disk full) with unlocked static sizes.
        local now, sig = getTickCount(), tostring(firstAddrSz or -1) .. ":" .. tostring(firstMemSz or -1)
        if filesLocked or job.save_last_sig ~= sig or job.save_last_progress_at == nil then
            job.save_last_sig, job.save_last_progress_at = sig, now; return "saving"
        end
        local ov = tonumber(rawget(_G, "CE_MCP_SAVE_STALL_TIMEOUT_MS"))
        if tickDiffMs(now, job.save_last_progress_at) >= ((ov and ov >= 0) and mfloor(ov) or DEFAULT_SAVE_STALL_TIMEOUT_MS) then
            job.first_scan_saved, job.first_scan_save_stalled = true, true; return "saved"
        end
        return "saving"
    end
    function scanLife.isSaving(job) return scanLife.getFirstScanSaveState(job) == "saving" end
    local function finishPendingJob(pending, job)
        pending[job.id] = nil
        local m, tm = job.memscan, job.reap_timer
        job.memscan, job.reap_timer, job.state = nil, nil, "cancelled"
        safeDestroy(tm); safeDestroy(m)
    end
    local function scheduleDeferredDestroy(job)
        local pending = serverState.pending_cancelled_scans
        pending[job.id], job.state, job.native_terminated = job, "draining", false
        if type(createTimer) == "function" and not job.reap_timer then
            pcall(function()
                local tm = createTimer(nil, false)
                if tm then
                    tm.Interval = 100
                    tm.OnTimer = function()
                        if not pending[job.id] then safeDestroy(tm); job.reap_timer = nil; return end
                        if job.done and not scanLife.isSaving(job) then finishPendingJob(pending, job) end
                    end
                    tm.Enabled = true; job.reap_timer = tm
                end
            end)
        end
    end
    function scanLife.drainPending()
        local pending = serverState.pending_cancelled_scans
        for _, job in pairs(pending) do if job and job.done and not scanLife.isSaving(job) then finishPendingJob(pending, job) end end
    end
    function scanLife.countPending()
        scanLife.drainPending()
        local total, draining = 0, 0
        for _, job in pairs(serverState.pending_cancelled_scans) do total = total + 1; if job and job.native_terminated ~= true then draining = draining + 1 end end
        return total, draining
    end
    local function retireAsyncScanJob(job)
        if not job then return 0, false, true end
        local ms, fl = job.memscan, job.foundlist
        job.foundlist = nil; safeDestroy(fl)
        if not ms then job.cancelled, job.state = true, "cancelled"; return 0, true, true end
        job.cancelled = true
        if job.done then
            if scanLife.isSaving(job) then scheduleDeferredDestroy(job); return 1, false, false end
            job.memscan, job.state = nil, "cancelled"; safeDestroy(ms); return 1, true, true
        end
        local nativeTerm = (type(ms.terminateScan) == "function") and (pcall(function() ms.terminateScan() end) == true) or false
        job.native_terminated, job.state = nativeTerm, nativeTerm and "cancelling" or "draining"
        local pending = serverState.pending_cancelled_scans; pending[job.id] = job
        pcall(function()
            ms.OnGuiUpdate = nil
            ms.OnScanDone = function()
                job.done = true
                if scanLife.isSaving(job) then scheduleDeferredDestroy(job) else finishPendingJob(pending, job) end
            end
        end)
        return 1, false, nativeTerm
    end
    function scanLife.cleanup()
        local cleaned = { memscan = 0, foundlist = 0, async_cancelled = 0, native_terminated = true, draining = false }
        if serverState.async_scan then
            local job = serverState.async_scan; serverState.async_scan = nil
            if serverState.scan_foundlist == job.foundlist then serverState.scan_foundlist = nil end
            if serverState.scan_memscan == job.memscan then serverState.scan_memscan = nil end
            if job.foundlist ~= nil then cleaned.foundlist = cleaned.foundlist + 1 end
            local retired, destroyedNow, nativeTerm = retireAsyncScanJob(job)
            if retired > 0 then
                cleaned.memscan, cleaned.async_cancelled = cleaned.memscan + retired, 1
                if not destroyedNow then cleaned.native_terminated, cleaned.draining = nativeTerm, not nativeTerm end
            end
        end
        if serverState.scan_foundlist then safeDestroy(serverState.scan_foundlist); serverState.scan_foundlist = nil; cleaned.foundlist = cleaned.foundlist + 1 end
        if serverState.scan_memscan then safeDestroy(serverState.scan_memscan); serverState.scan_memscan = nil; cleaned.memscan = cleaned.memscan + 1 end
        serverState.scan_pid, serverState.scan_vtype, serverState.scan_unicode, serverState.scan_case_sensitive = nil, nil, false, false
        return cleaned
    end
    function scanLife.ensureProcessContext()
        local ok, p = pcall(getOpenedProcessID)
        local pid, expected = ok and (p or 0) or 0, (serverState.async_scan and serverState.async_scan.pid) or serverState.scan_pid
        if expected ~= nil and expected ~= pid then
            scanLife.cleanup(); if invalidateScanCaches then invalidateScanCaches() end
            return false, "Target process changed since scan started; previous scan state cleared"
        end
        return true
    end
end

local bpUtil = {}
do
    local function bpAddrFromEntry(v)
        local tv = type(v)
        if tv == "number" then return v end
        if tv == "string" then local h = smatch(v, "^0[xX](%x+)$"); return h and tonumber(h, 16) or tonumber(v) end
        if tv == "table" then return bpAddrFromEntry(v.address or v.Address or v[1]) end
    end
    function bpUtil.isCeInstalled(addr)
        if type(debug_getBreakpointList) ~= "function" then return nil, "debug_getBreakpointList is unavailable" end
        local ok, list = pcall(debug_getBreakpointList)
        if not ok then return nil, "debug_getBreakpointList failed: " .. tostring(list) end
        if list == nil then return false end
        if type(list) ~= "table" then return nil, "debug_getBreakpointList returned " .. type(list) end
        for k, v in pairs(list) do if (bpAddrFromEntry(v) or bpAddrFromEntry(k)) == addr then return true end end
        return false
    end
    function bpUtil.removeCeVerified(addr)
        local installed, err = bpUtil.isCeInstalled(addr)
        if installed == nil then return false, err end
        if not installed then return true end
        local ok, res = pcall(debug_removeBreakpoint, addr)
        if not ok then return false, "debug_removeBreakpoint raised: " .. tostring(res) end
        local still, verr = bpUtil.isCeInstalled(addr)
        if still == nil then return false, verr end
        if still then return false, "debug_removeBreakpoint did not remove " .. toHex(addr) end
        return true
    end
    function bpUtil.clearById(bpId, removeCe)
        if not bpId then return false end
        local bp = serverState.breakpoints[bpId]
        local existed = bp ~= nil or serverState.breakpoint_results[bpId] ~= nil or serverState.breakpoint_hits[bpId] ~= nil
        if bp and removeCe and bp.address then
            local removed, err = bpUtil.removeCeVerified(bp.address)
            if not removed then bp.remove_error = err; return false, err end
        end
        if bp and bp.slot then serverState.hw_bp_slots[bp.slot] = nil end
        serverState.breakpoints[bpId], serverState.breakpoint_hits[bpId], serverState.breakpoint_results[bpId] = nil, nil, nil
        return existed
    end
    function bpUtil.recordHit(bpId, hitData)
        local bucket = serverState.breakpoint_hits[bpId]
        if not bucket then bucket = {}; serverState.breakpoint_hits[bpId] = bucket end
        if #bucket >= MAX_BP_HITS then tremove(bucket, 1); hitData.dropped_older_hits = true end
        bucket[#bucket + 1] = hitData
    end
    function bpUtil.retireById(bpId, reason)
        local bp = serverState.breakpoints[bpId]; if not bp then return false end
        if bp.address then
            local removed, err = bpUtil.removeCeVerified(bp.address)
            if not removed then bp.retire_error = err; return false, err end
        end
        if bp.slot then serverState.hw_bp_slots[bp.slot] = nil end
        bp.active, bp.slot, bp.retired_reason, bp.retired_at = false, nil, reason or "completed", os.time()
        serverState.breakpoint_results[bpId], serverState.breakpoints[bpId] = bp, nil
        local count, oldestId, oldestTime = 0, nil, HUGE
        for id, r in pairs(serverState.breakpoint_results) do
            count = count + 1
            local t = tonumber(r.retired_at) or 0
            if t < oldestTime then oldestId, oldestTime = id, t end
        end
        if count > MAX_BP_RESULTS and oldestId then serverState.breakpoint_results[oldestId], serverState.breakpoint_hits[oldestId] = nil, nil end
        return true
    end
    function bpUtil.clearByAddress(addr, removeCe)
        if not addr then return 0, {} end
        local ids, removed, failures = {}, 0, {}
        for id, bp in pairs(serverState.breakpoints) do if bp.address == addr then ids[#ids + 1] = id end end
        for i = 1, #ids do
            local ok, err = bpUtil.clearById(ids[i], removeCe)
            if ok then removed = removed + 1 else failures[#failures + 1] = { id = ids[i], error = err or "remove failed" } end
        end
        return removed, failures
    end
    function bpUtil.ensureProcessContext()
        local ok, pid = pcall(getOpenedProcessID)
        if not ok then return nil, "getOpenedProcessID failed: " .. tostring(pid) end
        pid = pid or 0
        local prev = serverState.breakpoint_process_id
        if prev == -1 then serverState.breakpoint_process_id = pid; return pid end
        if (prev or 0) ~= pid then
            serverState.breakpoints, serverState.breakpoint_hits, serverState.breakpoint_results, serverState.hw_bp_slots, serverState.aa_scripts = {}, {}, {}, {}, {}
            serverState.breakpoint_generation, serverState.breakpoint_process_id = (serverState.breakpoint_generation or 0) + 1, pid
        end
        return pid
    end
    function bpUtil.getDebuggerState()
        if type(debug_isDebugging) ~= "function" then return nil, "debug_isDebugging is unavailable" end
        local ok, started = pcall(debug_isDebugging)
        if not ok or type(started) ~= "boolean" then return nil, "Cannot query debugger state: " .. tostring(started) end
        return started
    end
    function bpUtil.formatSummary(id, bp, active)
        local out = {
            id = id, address = toHex(bp.address), type = bp.type or "execute", active = active,
            process_id = bp.process_id, generation = bp.generation,
            trigger_count = bp.trigger_count or 0, matched_count = bp.matched_count or 0,
            buffered_hits = #(serverState.breakpoint_hits[id] or {}), continue_error = bp.continue_error,
        }
        if active then
            out.slot, out.one_shot, out.max_hits, out.max_triggers = bp.slot, bp.one_shot, bp.max_hits, bp.max_triggers
            out.condition_count, out.remove_error, out.retire_error = #(bp.conditions or {}), bp.remove_error, bp.retire_error
            out.retirement_pending, out.install_verification_error = bp.retirement_pending, bp.install_verification_error
        else
            out.retired_reason, out.callback_errors = bp.retired_reason, bp.callback_errors or 0
        end
        return out
    end
end

local function cleanupZombieState()
    log("Cleaning up zombie resources...")
    local cleaned = { breakpoints = 0, breakpoint_errors = {}, dbvm_watches = 0, scans = 0 }
    local _, contextErr = bpUtil.ensureProcessContext()
    if contextErr then cleaned.breakpoint_errors[1] = { id = "*", error = contextErr }
    elseif serverState.breakpoints then
        local ids = {}
        for id in pairs(serverState.breakpoints) do ids[#ids + 1] = id end
        for i = 1, #ids do
            local ok, err = bpUtil.clearById(ids[i], true)
            if ok then cleaned.breakpoints = cleaned.breakpoints + 1
            else cleaned.breakpoint_errors[#cleaned.breakpoint_errors + 1] = { id = ids[i], error = err or "remove failed" } end
        end
    end
    if serverState.active_watches then
        for _, w in pairs(serverState.active_watches) do
            if w.id and pcall(dbvm_watch_disable, w.id) then cleaned.dbvm_watches = cleaned.dbvm_watches + 1 end
        end
    end
    local sc = scanLife.cleanup(); cleaned.scans = sc.memscan + sc.foundlist
    if invalidateScanCaches then invalidateScanCaches() end
    serverState.breakpoint_results, serverState.active_watches = {}, {}
    for id in pairs(serverState.breakpoint_hits) do if not serverState.breakpoints[id] then serverState.breakpoint_hits[id] = nil end end
    if cleaned.breakpoints > 0 or cleaned.dbvm_watches > 0 or cleaned.scans > 0 then
        log(sformat("Cleaned: %d breakpoints, %d DBVM watches, %d scans", cleaned.breakpoints, cleaned.dbvm_watches, cleaned.scans))
    end
    return cleaned
end

-- ============================================================================
-- JSON LIBRARY (Self-Contained, Cached-Key Flat-Buffer Encoder & Byte Decoder)
-- ============================================================================
local json = {}
local unescapeJsonString, decode
do
    local ltype, lpairs, lnext, lerror = type, pairs, next, error
    local ltostring, ltonumber, lgetmetatable, lsetmetatable = tostring, tonumber, getmetatable, setmetatable
    local lsbyte, lschar, lsfind, lsformat, lsgsub, lsmatch, lssub = string.byte, string.char, string.find, string.format, string.gsub, string.match, string.sub
    local ltconcat, lmfloor, lmabs, lmtype, lhuge = table.concat, math.floor, math.abs, math.type, math.huge

    local ENC_ESC = { ["\\"] = "\\\\", ['"'] = '\\"', ["\b"] = "\\b", ["\f"] = "\\f", ["\n"] = "\\n", ["\r"] = "\\r", ["\t"] = "\\t" }
    local MAX_JSON_DEPTH = 64
    local MAX_JSON_NODES = math.min(2000000, math.max(1024, lmfloor(ltonumber(_G and _G.CE_MCP_MAX_JSON_NODES) or 80000)))
    for b = 0, 31 do local c = lschar(b); if not ENC_ESC[c] then ENC_ESC[c] = lsformat("\\u%04x", b) end end
    local DEC_ESC = { ["\\"] = "\\", ['"'] = '"', ["/"] = "/", b = "\b", f = "\f", n = "\n", r = "\r", t = "\t" }
    local SMALL_INT, SMALL_INT_C = {}, {}
    for i = 0, 255 do local s = ltostring(i); SMALL_INT[i] = s; SMALL_INT_C[i] = "," .. s end
    local KEY_CACHE, KEY_CACHE_C, keyCacheN = {}, {}, 0
    local ARRAY_MT = {}
    local RAW_MT = {}
    local RAW_JSON = lsetmetatable({}, { __mode = "k" })

    local function encode_float(val)
        if val ~= val or val <= -lhuge or val >= lhuge then return "null" end
        if val == lmfloor(val) and lmabs(val) < 9.2233720368547758e18 then return lsformat("%.0f", val) end
        local short = lsformat("%.14g", val)
        if ltonumber(short) == val then return short end
        return lsformat("%.17g", val)
    end

    local function encode_str(s)
        local q = lsformat("%q", s)
        if #q == #s + 2 then return q end
        return '"' .. lsgsub(s, '[%z\1-\31\\"]', ENC_ESC) .. '"'
    end

    local function encode_table(val, buf, bn, stack, depth)
        if depth > MAX_JSON_DEPTH then lerror("JSON nesting depth exceeded") end
        if stack[val] then lerror("circular reference") end
        local mt = lgetmetatable(val)
        local isArr, n = false, 0
        if mt == RAW_MT then
            local raw = RAW_JSON[val]
            if raw then bn = bn + 1; buf[bn] = raw; return bn end
            stack[val] = true
        elseif mt == ARRAY_MT then
            n = #val
            if n == 0 then bn = bn + 1; buf[bn] = "[]"; return bn end
            stack[val] = true
            isArr = true
        elseif mt == nil then
            if lnext(val) == nil then bn = bn + 1; buf[bn] = "[]"; return bn end
            stack[val] = true
            if val[1] ~= nil then
                n = #val
                local count = 0
                isArr = true
                for k in lpairs(val) do
                    count = count + 1
                    if lmtype(k) ~= "integer" or k < 1 or k > n then isArr = false; break end
                end
                if count ~= n then isArr = false end
            end
        else
            stack[val] = true
            local count, maxIdx = 0, 0
            isArr = true
            for k in lpairs(val) do
                count = count + 1
                if ltype(k) ~= "number" or k < 1 or k % 1 ~= 0 then isArr = false; break end
                if k > maxIdx then maxIdx = k end
            end
            if isArr and count == 0 then stack[val] = nil; bn = bn + 1; buf[bn] = "[]"; return bn end
            if isArr and maxIdx == count then n = count else isArr = false end
        end

        if isArr then
            bn = bn + 1; buf[bn] = "["
            local v1 = val[1]
            local s1 = SMALL_INT[v1]
            if s1 then bn = bn + 1; buf[bn] = s1
            else
                local tv = ltype(v1)
                if tv == "table" then bn = encode_table(v1, buf, bn, stack, depth + 1)
                elseif tv == "string" then bn = bn + 1; buf[bn] = encode_str(v1)
                elseif tv == "number" then bn = bn + 1; buf[bn] = (lmtype(v1) == "integer") and ltostring(v1) or encode_float(v1)
                elseif tv == "boolean" then bn = bn + 1; buf[bn] = v1 and "true" or "false"
                elseif tv == "nil" or tv == "function" or tv == "userdata" then bn = bn + 1; buf[bn] = "null"
                else lerror("unexpected type '" .. tv .. "'") end
            end
            for i = 2, n do
                local v = val[i]
                local sc = SMALL_INT_C[v]
                if sc then
                    bn = bn + 1; buf[bn] = sc
                else
                    local tv = ltype(v)
                    if tv == "table" then bn = bn + 1; buf[bn] = ","; bn = encode_table(v, buf, bn, stack, depth + 1)
                    elseif tv == "string" then buf[bn + 1] = ","; buf[bn + 2] = encode_str(v); bn = bn + 2
                    elseif tv == "number" then buf[bn + 1] = ","; buf[bn + 2] = (lmtype(v) == "integer") and ltostring(v) or encode_float(v); bn = bn + 2
                    elseif tv == "boolean" then bn = bn + 1; buf[bn] = v and ",true" or ",false"
                    elseif tv == "nil" or tv == "function" or tv == "userdata" then bn = bn + 1; buf[bn] = ",null"
                    else lerror("unexpected type '" .. tv .. "'") end
                end
            end
            stack[val] = nil
            bn = bn + 1; buf[bn] = "]"
            return bn
        end

        bn = bn + 1; buf[bn] = "{"
        local first = true
        for k, v in lpairs(val) do
            local ks = (ltype(k) == "string") and k or ltostring(k)
            local kq = first and KEY_CACHE[ks] or KEY_CACHE_C[ks]
            if not kq then
                local q = encode_str(ks)
                local k1, k2 = q .. ":", "," .. q .. ":"
                if #ks <= 48 then
                    if keyCacheN >= 512 then KEY_CACHE, KEY_CACHE_C, keyCacheN = {}, {}, 0 end
                    KEY_CACHE[ks], KEY_CACHE_C[ks], keyCacheN = k1, k2, keyCacheN + 1
                end
                kq = first and k1 or k2
            end
            first = false
            bn = bn + 1; buf[bn] = kq
            local tv = ltype(v)
            if tv == "string" then
                bn = bn + 1; buf[bn] = encode_str(v)
            elseif tv == "number" then
                bn = bn + 1; buf[bn] = (lmtype and lmtype(v) == "integer") and (SMALL_INT[v] or ltostring(v)) or encode_float(v)
            elseif tv == "table" then
                bn = encode_table(v, buf, bn, stack, depth + 1)
            elseif tv == "boolean" then
                bn = bn + 1; buf[bn] = v and "true" or "false"
            elseif tv == "nil" or tv == "function" or tv == "userdata" then
                bn = bn + 1; buf[bn] = "null"
            else
                lerror("unexpected type '" .. tv .. "'")
            end
        end
        stack[val] = nil
        bn = bn + 1; buf[bn] = "}"
        return bn
    end

    local function encode(val)
        local tv = ltype(val)
        if tv == "table" then
            local buf = {}
            local bn = encode_table(val, buf, 0, {}, 1)
            return ltconcat(buf, nil, 1, bn)
        elseif tv == "string" then return encode_str(val)
        elseif tv == "number" then return (lmtype and lmtype(val) == "integer") and (SMALL_INT[val] or ltostring(val)) or encode_float(val)
        elseif tv == "boolean" then return val and "true" or "false"
        elseif tv == "nil" or tv == "function" or tv == "userdata" then return "null" end
        lerror("unexpected type '" .. tv .. "'")
    end
    json.encode = encode
    json.array = function(t) return lsetmetatable(t, ARRAY_MT) end
    json.raw = function(t, encoded) RAW_JSON[t] = encoded; return lsetmetatable(t, RAW_MT) end

    local function codepointToUtf8(n)
        if n < 0x80 then return lschar(n)
        elseif n < 0x800 then return lschar(0xC0 + (n >> 6), 0x80 + (n & 0x3F))
        elseif n < 0x10000 then return lschar(0xE0 + (n >> 12), 0x80 + ((n >> 6) & 0x3F), 0x80 + (n & 0x3F))
        else return lschar(0xF0 + (n >> 18), 0x80 + ((n >> 12) & 0x3F), 0x80 + ((n >> 6) & 0x3F), 0x80 + (n & 0x3F)) end
    end

    unescapeJsonString = function(s, firstEsc)
        local nextEsc = firstEsc or lsfind(s, "\\", 1, true)
        if not nextEsc then return s end
        local out, nOut, i, len = {}, 0, 1, #s
        while nextEsc do
            if nextEsc > i then nOut = nOut + 1; out[nOut] = lssub(s, i, nextEsc - 1) end
            if nextEsc == len then return nil, "trailing backslash" end
            local e = lssub(s, nextEsc + 1, nextEsc + 1)
            if e == "u" then
                local hex = lssub(s, nextEsc + 2, nextEsc + 5)
                if not lsmatch(hex, "^%x%x%x%x$") then return nil, "invalid \\u escape" end
                local cp = ltonumber(hex, 16)
                i = nextEsc + 6
                if cp >= 0xD800 and cp <= 0xDBFF then
                    if lssub(s, i, i + 1) ~= "\\u" then return nil, "invalid surrogate" end
                    local lowHex = lssub(s, i + 2, i + 5)
                    if not lsmatch(lowHex, "^%x%x%x%x$") then return nil, "invalid \\u escape" end
                    local low = ltonumber(lowHex, 16)
                    if low < 0xDC00 or low > 0xDFFF then return nil, "invalid surrogate" end
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                    i = i + 6
                elseif cp >= 0xDC00 and cp <= 0xDFFF then
                    return nil, "invalid surrogate"
                end
                nOut = nOut + 1; out[nOut] = codepointToUtf8(cp)
            else
                nOut = nOut + 1; out[nOut] = DEC_ESC[e] or e; i = nextEsc + 2
            end
            nextEsc = lsfind(s, "\\", i, true)
        end
        if i <= len then nOut = nOut + 1; out[nOut] = lssub(s, i) end
        return ltconcat(out)
    end

    local function skipws(str, pos, len)
        local b = lsbyte(str, pos)
        if b == 32 or b == 9 or b == 10 or b == 13 then
            pos = lsfind(str, "%S", pos + 1) or (len + 1)
            b = lsbyte(str, pos)
        end
        return pos, b
    end

    local function decode_string(str, pos, firstEsc)
        local startpos = pos + 1
        local endpos = firstEsc
        if endpos == nil then
            endpos = lsfind(str, '["\\]', startpos)
            if not endpos then return nil, "expected closing quote" end
            if lsbyte(str, endpos) == 34 then return lssub(str, startpos, endpos - 1), endpos + 1 end
        end
        local firstEscRel = endpos - startpos + 1
        while true do
            endpos = lsfind(str, '["\\]', endpos + 2)
            if not endpos then return nil, "expected closing quote" end
            if lsbyte(str, endpos) == 34 then break end
        end
        local s, err = unescapeJsonString(lssub(str, startpos, endpos - 1), firstEscRel)
        if not s then return nil, err end
        return s, endpos + 1
    end

    local decode_value

    local function decode_array(str, pos, len, depth, budget)
        if depth > MAX_JSON_DEPTH then return nil, "JSON nesting depth exceeded" end
        local arr, n, hasNull = {}, 0, false
        pos = pos + 1
        local b = lsbyte(str, pos)
        if b and b <= 32 then pos, b = skipws(str, pos, len) end
        if b == 93 then return arr, pos + 1 end
        while true do
            local val
            val, pos = decode_value(str, pos, len, depth + 1, budget)
            if ltype(pos) ~= "number" then return nil, pos or "invalid array value" end
            n = n + 1
            if val == nil then hasNull = true else arr[n] = val end
            b = lsbyte(str, pos)
            if b and b <= 32 then pos, b = skipws(str, pos, len) end
            if b == 93 then
                if hasNull then lsetmetatable(arr, { __json_array_len = n }) end
                return arr, pos + 1
            end
            if b ~= 44 then return nil, "expected ']' or ','" end
            pos = pos + 1
        end
    end

    local function decode_object(str, pos, len, depth, budget)
        if depth > MAX_JSON_DEPTH then return nil, "JSON nesting depth exceeded" end
        local obj = {}
        pos = pos + 1
        local b = lsbyte(str, pos)
        if b and b <= 32 then pos, b = skipws(str, pos, len) end
        if b == 125 then return obj, pos + 1 end
        while true do
            if b ~= 34 then return nil, "expected string key" end
            local key
            local e = lsfind(str, '["\\]', pos + 1)
            if e and lsbyte(str, e) == 34 then
                key, pos = lssub(str, pos + 1, e - 1), e + 1
            elseif not e then
                return nil, "expected closing quote"
            else
                key, pos = decode_string(str, pos, e)
                if not key then return nil, pos or "expected string key" end
            end
            b = lsbyte(str, pos)
            if b and b <= 32 then pos, b = skipws(str, pos, len) end
            if b ~= 58 then return nil, "expected ':'" end
            pos = pos + 1
            local val
            val, pos = decode_value(str, pos, len, depth + 1, budget)
            if ltype(pos) ~= "number" then return nil, pos or "invalid object value" end
            obj[key] = val
            b = lsbyte(str, pos)
            if b and b <= 32 then pos, b = skipws(str, pos, len) end
            if b == 125 then return obj, pos + 1 end
            if b ~= 44 then return nil, "expected '}' or ','" end
            pos = pos + 1
            b = lsbyte(str, pos)
            if b and b <= 32 then pos, b = skipws(str, pos, len) end
        end
    end

    local function isAlpha(b) return b ~= nil and ((b >= 65 and b <= 90) or (b >= 97 and b <= 122)) end

    decode_value = function(str, pos, len, depth, budget)
        pos = pos or 1
        depth = depth or 1
        if depth > MAX_JSON_DEPTH then return nil, "JSON nesting depth exceeded" end
        if budget then
            local n = budget[1] + 1
            if n > MAX_JSON_NODES then return nil, "JSON node limit exceeded" end
            budget[1] = n
        end
        local b = lsbyte(str, pos)
        if b and b <= 32 then pos, b = skipws(str, pos, len) end
        if pos > len then return nil, "unexpected end of input" end
        if b == 34 then
            local e = lsfind(str, '["\\]', pos + 1)
            if e and lsbyte(str, e) == 34 then return lssub(str, pos + 1, e - 1), e + 1 end
            if not e then return nil, "expected closing quote" end
            return decode_string(str, pos, e)
        elseif b == 123 then return decode_object(str, pos, len, depth, budget)
        elseif b == 91 then return decode_array(str, pos, len, depth, budget)
        elseif (b >= 48 and b <= 57) or b == 45 then
            local _, e = lsfind(str, "^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
            if not e then return nil, "invalid number" end
            local val = ltonumber(lssub(str, pos, e))
            if not val then return nil, "invalid number" end
            return val, e + 1
        elseif b == 116 and lssub(str, pos, pos + 3) == "true" and not isAlpha(lsbyte(str, pos + 4)) then return true, pos + 4
        elseif b == 102 and lssub(str, pos, pos + 4) == "false" and not isAlpha(lsbyte(str, pos + 5)) then return false, pos + 5
        elseif b == 110 and lssub(str, pos, pos + 3) == "null" and not isAlpha(lsbyte(str, pos + 4)) then return nil, pos + 4 end
        return nil, "invalid literal"
    end

    local function skip_json_string(str, pos)
        local e = lsfind(str, '["\\]', pos + 1)
        if not e then return nil end
        if lsbyte(str, e) == 34 then return e + 1 end
        while true do
            e = lsfind(str, '["\\]', e + 2)
            if not e then return nil end
            if lsbyte(str, e) == 34 then return e + 1 end
        end
    end

    local function skip_json_value(str, pos, len)
        local b = lsbyte(str, pos)
        if b and b <= 32 then pos, b = skipws(str, pos, len) end
        if pos > len then return nil end
        if b == 34 then return skip_json_string(str, pos)
        elseif b == 123 or b == 91 then
            local depth = 1
            pos = pos + 1
            while pos <= len and depth > 0 do
                local p = lsfind(str, '["{}%[%]]', pos)
                if not p then return nil end
                local c = lsbyte(str, p)
                if c == 34 then
                    pos = skip_json_string(str, p)
                    if not pos then return nil end
                elseif c == 123 or c == 91 then
                    depth = depth + 1
                    if depth > MAX_JSON_DEPTH then return nil end
                    pos = p + 1
                else
                    depth = depth - 1
                    pos = p + 1
                end
            end
            return depth == 0 and pos or nil
        else
            local nextDelim = lsfind(str, "[,}%s]", pos)
            return nextDelim or (len + 1)
        end
    end

    -- Linear-time, zero-allocation top-level auth_token extractor for PipeWorker pre-auth checks.
    json.extractAuthToken = function(str)
        if ltype(str) ~= "string" then return nil end
        local len = #str
        local pos, b = skipws(str, 1, len)
        if b ~= 123 then return nil end
        pos = pos + 1
        pos, b = skipws(str, pos, len)
        if b == 125 then return nil end
        local keys = 0
        while pos <= len do
            if b ~= 34 then return nil end
            keys = keys + 1
            if keys > 64 then return nil end
            local key
            local e = lsfind(str, '["\\]', pos + 1)
            if e and lsbyte(str, e) == 34 then
                key, pos = lssub(str, pos + 1, e - 1), e + 1
            elseif not e then
                return nil
            else
                key, pos = decode_string(str, pos, e)
                if not key then return nil end
            end
            pos, b = skipws(str, pos, len)
            if b ~= 58 then return nil end
            pos = pos + 1
            pos, b = skipws(str, pos, len)
            if key == "auth_token" then
                if b ~= 34 then return nil end
                local tok, nextPos = decode_string(str, pos)
                if not tok or ltype(nextPos) ~= "number" then return nil end
                return tok
            end
            pos = skip_json_value(str, pos, len)
            if not pos then return nil end
            pos, b = skipws(str, pos, len)
            if b == 125 then return nil end
            if b ~= 44 then return nil end
            pos = pos + 1
            pos, b = skipws(str, pos, len)
        end
        return nil
    end

    decode = function(str, pos)
        if ltype(str) ~= "string" then return nil, "expected string" end
        local len = #str
        local budget = { 0 }
        if pos ~= nil then return decode_value(str, pos, len, 1, budget) end
        local val, nextPos = decode_value(str, 1, len, 1, budget)
        if ltype(nextPos) ~= "number" then return nil, nextPos end
        if skipws(str, nextPos, len) <= len then return nil, "trailing data" end
        return val, nextPos
    end
end
json.decode = decode

local commandHandlers = {}

-- COMMAND HANDLERS - PROCESS & MODULES
-- ============================================================================
local function fetchModules(pid)
    local m = enumModules(pid)
    return (m and #m > 0) and m or enumModules()
end

function commandHandlers.get_process_info(params)
    if params.refresh_symbols == true then pcall(reinitializeSymbolhandler) end
    local pid = getOpenedProcessID()
    if not pid or pid <= 0 then return errResp("No process attached") end
    local modules, moduleList, mainModuleName = fetchModules(pid), {}, nil
    if modules and #modules > 0 then
        for i = 1, mmin(#modules, 50) do
            local m = modules[i]
            if m then
                moduleList[#moduleList + 1] = { name = m.Name or "???", address = toHex(m.Address or 0), size = m.Size or 0 }
                if i == 1 then mainModuleName = m.Name end
            end
        end
    end
    local fallbackSkipped = (#moduleList == 0)
    local name = (type(process) == "string" and process ~= "") and process or ((mainModuleName and mainModuleName ~= "") and mainModuleName or nil)
    local ok64, v64 = pcall(targetIs64Bit); local is64 = ok64 and (v64 == true) or false
    return {
        success = true, process_id = pid, process_name = name or "unknown", process_name_resolved = name ~= nil,
        architecture = is64 and "x64" or "x86", is_64bit = is64, pointer_size = is64 and 8 or 4,
        module_count = #moduleList, total_modules = modules and #modules or 0,
        modules_truncated = (modules and #modules or 0) > #moduleList, modules = moduleList,
        module_fallback_skipped = fallbackSkipped,
        module_fallback_reason = fallbackSkipped and "global MZ AOB scan disabled by 200000 scan budget" or nil,
    }
end

function commandHandlers.enum_modules(params)
    local maxCount, offset = clampInt(params.max, 200, 1, 2000), clampInt(params.offset, 0, 0)
    local modules, valid = fetchModules(getOpenedProcessID()), {}
    if modules and #modules > 0 then
        for i = 1, #modules do
            local m = modules[i]
            if m then valid[#valid + 1] = m end
        end
    end
    local totalModules = #valid
    if totalModules == 0 then
        return {
            success = true, modules = {}, count = 0, total_modules = 0, offset = offset, truncated = false,
            fallback_skipped = true, fallback_reason = "global MZ AOB scan disabled by 200000 scan budget",
        }
    end
    local result, lastIdx = {}, mmin(totalModules, offset + maxCount)
    for i = offset + 1, lastIdx do
        local m = valid[i]
        result[#result + 1] = { name = m.Name or "???", address = toHex(m.Address or 0), size = m.Size or 0, is_64bit = m.Is64Bit or false, path = m.PathToFile or "" }
    end
    return {
        success = true, modules = result, count = #result, total_modules = totalModules,
        offset = offset, truncated = (offset + #result) < totalModules, fallback_used = false,
    }
end

function commandHandlers.get_symbol_address(params)
    local symbol = params.symbol or params.name
    if not symbol then return errResp("No symbol name") end
    local addr = getAddressSafe(symbol)
    return addr and { success = true, symbol = symbol, address = toHex(addr), value = addr } or errResp("Symbol not found: " .. symbol)
end

-- ============================================================================
-- COMMAND HANDLERS - MEMORY READ & WRITE
-- ============================================================================
function commandHandlers.read_memory(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local bytes = readBytes(addr, clampInt(params.size, 256, 1, 65536), true)
    if not bytes then return errResp("Failed to read at " .. toHex(addr)) end
    local n = #bytes
    local resp = { success = true, address = toHex(addr), size = n, data = formatBytesHex(bytes, 1, n) }
    if params.include_bytes == true then resp.bytes = json.array(bytes) end
    return resp
end

function commandHandlers.read_integer(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local itype, val = params.type or "dword", nil
    if itype == "byte" then local b = readBytes(addr, 1, true); if b and #b > 0 then val = b[1] end
    elseif itype == "word" then val = readSmallInteger(addr)
    elseif itype == "dword" then val = readInteger(addr)
    elseif itype == "qword" then val = readQword(addr)
    elseif itype == "float" then val = readFloat(addr)
    elseif itype == "double" then val = readDouble(addr)
    else return errResp("Unknown type: " .. tostring(itype)) end
    if val == nil then return errResp("Failed to read at " .. toHex(addr)) end
    return { success = true, address = toHex(addr), value = val, type = itype, hex = (itype ~= "float" and itype ~= "double") and toHex(val) or nil }
end

function commandHandlers.read_string(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local maxlen, wide = clampInt(params.max_length, 256, 1, 65536), params.wide or false
    local ok, str = pcall(readString, addr, maxlen, wide)
    if not ok or str == nil then return { success = false, address = toHex(addr), error = "Failed to read string at " .. toHex(addr) } end
    local sanitized, escaped = sanitizeForJson(str)
    return { success = true, address = toHex(addr), value = sanitized, wide = wide, length = #str, display_length = #sanitized, contains_escaped_bytes = escaped, truncated = (#str >= maxlen) }
end

local function parsePointerOffsets(offsets)
    if offsets == nil then return {} end
    if type(offsets) ~= "table" then return nil, "Invalid offsets: expected array" end
    local mt = getmetatable(offsets)
    local expectedLen, count, maxIdx = (mt and mt.__json_array_len) or #offsets, 0, 0
    if expectedLen > MAX_POINTER_CHAIN_DEPTH then return nil, "Invalid offsets: length exceeds maximum of " .. MAX_POINTER_CHAIN_DEPTH end
    for k in pairs(offsets) do
        if type(k) ~= "number" or k < 1 or k % 1 ~= 0 then return nil, "Invalid offsets: expected dense array" end
        count = count + 1; if k > maxIdx then maxIdx = k end
    end
    if count ~= expectedLen or maxIdx ~= expectedLen then return nil, "Invalid offsets: array must not contain null or missing elements" end
    local parsed = {}
    for i = 1, expectedLen do
        local off = parseIntegerValue(offsets[i])
        if off == nil then return nil, "Invalid offset at index " .. i .. ": " .. tostring(offsets[i]) end
        parsed[i] = off
    end
    return parsed
end

function commandHandlers.read_pointer(params)
    local parsedOffsets, err = parsePointerOffsets(params.offsets); if not parsedOffsets then return errResp(err) end
    local base = resolveAddr(params.base or params.address); if not base then return errResp("Invalid base address") end
    local cur, path = base, { toHex(base) }
    for i = 1, #parsedOffsets do
        local ptr = readPointer(cur)
        if not ptr then return { success = false, error = "Failed to read pointer at " .. toHex(cur), path = path } end
        cur = ptr + parsedOffsets[i]; path[#path + 1] = toHex(cur)
    end
    return { success = true, base = toHex(base), final_address = toHex(cur), value = readPointer(cur), path = path }
end

function commandHandlers.read_pointer_chain(params)
    local parsedOffsets, err = parsePointerOffsets(params.offsets); if not parsedOffsets then return errResp(err) end
    local base = resolveAddr(params.base); if not base then return errResp("Invalid base address") end
    local cur, chain = base, { { step = 0, address = toHex(base), description = "base" } }
    for i = 1, #parsedOffsets do
        local offset, ptr = parsedOffsets[i], readPointer(cur)
        if not ptr then return { success = false, error = "Failed to read pointer at step " .. i, partial_chain = chain, failed_at_address = toHex(cur) } end
        cur = ptr + offset
        chain[#chain + 1] = { step = i, address = toHex(cur), offset = offset, hex_offset = (offset >= 0) and sformat("+0x%X", offset) or sformat("-0x%X", -offset), pointer_value = toHex(ptr) }
    end
    local okVal, finalValue = pcall(readPointer, cur)
    return { success = true, base = toHex(base), offsets = parsedOffsets, final_address = toHex(cur), final_value = okVal and finalValue or nil, chain = chain }
end

function commandHandlers.write_integer(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local value, vtype = params.value, params.type or "dword"
    if value == nil then return { success = false, error = "No value provided", address = toHex(addr) } end
    local ok, writeOk
    if vtype == "byte" then ok, writeOk = pcall(writeByte, addr, value)
    elseif vtype == "word" or vtype == "2bytes" then ok, writeOk = pcall(writeSmallInteger, addr, value)
    elseif vtype == "dword" or vtype == "4bytes" then ok, writeOk = pcall(writeInteger, addr, value)
    elseif vtype == "qword" or vtype == "8bytes" then ok, writeOk = pcall(writeQword, addr, value)
    elseif vtype == "float" then ok, writeOk = pcall(writeFloat, addr, value)
    elseif vtype == "double" then ok, writeOk = pcall(writeDouble, addr, value)
    else return errResp("Unknown type: " .. tostring(vtype)) end
    if not ok then return { success = false, error = "Write failed: " .. tostring(writeOk), address = toHex(addr) } end
    if writeOk == false then return { success = false, error = "Write failed at " .. toHex(addr), address = toHex(addr) } end
    return { success = true, address = toHex(addr), value = value, type = vtype }
end

function commandHandlers.write_memory(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local bytes = params.bytes; if type(bytes) ~= "table" then return errResp("bytes must be an array") end
    local mt = getmetatable(bytes); local count = (mt and mt.__json_array_len) or #bytes
    if count < 1 or count > 65536 then return errResp("bytes length must be between 1 and 65536") end
    for i = 1, count do
        local b = bytes[i]
        if type(b) ~= "number" or b < 0 or b > 255 or b % 1 ~= 0 then return errResp("Invalid byte at index " .. i .. ": expected integer 0..255") end
    end
    local ok, res = pcall(writeBytes, addr, bytes)
    if not ok then return { success = false, error = "Write failed: " .. tostring(res), address = toHex(addr), bytes_written = 0, bytes_requested = count } end
    if res == false or res == nil then return { success = false, error = "Write failed at " .. toHex(addr), address = toHex(addr), bytes_written = 0, bytes_requested = count } end
    if type(res) == "number" then
        if res < count then return { success = false, error = sformat("Partial or failed write at %s: wrote %d of %d bytes", toHex(addr), res, count), address = toHex(addr), bytes_written = res, bytes_requested = count } end
    elseif res ~= true then return { success = false, error = "Write returned unexpected status: " .. tostring(res), address = toHex(addr), bytes_written = 0, bytes_requested = count } end
    return { success = true, address = toHex(addr), bytes_written = count }
end

function commandHandlers.write_string(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local str, wide = params.value or params.string, params.wide or false
    if str == nil then return errResp("No string provided") end
    if type(str) ~= "string" then str = tostring(str) end
    if #str > MAX_WRITE_STRING_BYTES then return errResp("String too large (max " .. MAX_WRITE_STRING_BYTES .. " bytes)") end
    local ok, writeOk = pcall(writeString, addr, str, wide)
    if not ok then return { success = false, error = "Write failed: " .. tostring(writeOk), address = toHex(addr) } end
    if writeOk == false then return { success = false, error = "Write failed at " .. toHex(addr), address = toHex(addr) } end
    return { success = true, address = toHex(addr), length = #str, wide = wide }
end

-- ============================================================================
-- MEMORY REGIONS CACHE & UNIFIED PATTERN / REFERENCE / STRING SCANNER
-- ============================================================================
local REGION_CACHE_TTL_MS, MODULE_CACHE_TTL_MS = 15000, 15000
local regionCache = { regions = nil, readable = nil, writable = nil, executable = nil, pid = nil, at = 0 }
local boundedRegionCache = { pid = nil, start_addr = nil, end_addr = nil, at = 0, regions = nil }
local moduleRangesCache = { pid = nil, at = 0, list = {}, bases = {}, ends = {}, count = 0, minBase = HUGE, maxEnd = -HUGE, minB6 = 0, maxB6 = 0 }

invalidateScanCaches = function()
    regionCache.regions, regionCache.readable, regionCache.writable, regionCache.executable, regionCache.pid, regionCache.at = nil, nil, nil, nil, nil, 0
    boundedRegionCache.pid, boundedRegionCache.start_addr, boundedRegionCache.end_addr, boundedRegionCache.at, boundedRegionCache.regions = nil, nil, nil, 0, nil
    moduleRangesCache.pid, moduleRangesCache.at, moduleRangesCache.list, moduleRangesCache.bases, moduleRangesCache.ends, moduleRangesCache.count, moduleRangesCache.minBase, moduleRangesCache.maxEnd = nil, 0, {}, {}, {}, 0, HUGE, -HUGE
    if serverState.rtti_cache then serverState.rtti_cache.pid, serverState.rtti_cache.map, serverState.rtti_cache.count = nil, {}, 0 end
end

local regUtil = {}
do
    function regUtil.isReadableCommitted(r)
        local st, pr = tonumber(r.State or 0) or 0, tonumber(r.Protect or 0) or 0
        return st == 0x1000 and (pr & 0x101) == 0 and (pr & 0xEE) ~= 0
    end
    function regUtil.hasWrite(r) return ((tonumber(r.Protect or 0) or 0) & 0xCC) ~= 0 end
    function regUtil.hasExec(r) return ((tonumber(r.Protect or 0) or 0) & 0xF0) ~= 0 end
    local protMaskCache, protMaskCount = {}, 0
    local function getProtMask(prot)
        if prot == nil or prot == "" then return 0 end
        local m = protMaskCache[prot]
        if m ~= nil then return m end
        local p = tostring(prot)
        m = (sfind(p, "%+R") and 1 or 0) | (sfind(p, "%+W") and 2 or 0) | (sfind(p, "%+X") and 4 or 0) | (sfind(p, "%-W") and 8 or 0) | (sfind(p, "%-X") and 16 or 0)
        if protMaskCount >= 64 then protMaskCache, protMaskCount = {}, 0 end
        protMaskCache[prot] = m; protMaskCount = protMaskCount + 1
        return m
    end
    function regUtil.needsMetadata(prot) return (getProtMask(prot) & 30) ~= 0 end
    local function matchFlags(isR, isW, isX, prot)
        local m = getProtMask(prot)
        if m == 0 then return true end
        return not (((m & 1) ~= 0 and not isR) or ((m & 2) ~= 0 and not isW) or ((m & 4) ~= 0 and not isX) or ((m & 8) ~= 0 and isW) or ((m & 16) ~= 0 and isX))
    end
    function regUtil.matchesProt(r, prot) return matchFlags(regUtil.isReadableCommitted(r), regUtil.hasWrite(r), regUtil.hasExec(r), prot) end
    function regUtil.tableMatchesProt(pt, prot) return type(pt) == "table" and matchFlags(pt.r, pt.w, pt.x, prot) end
    function regUtil.cacheModeForProt(prot)
        local m = getProtMask(prot)
        if (m & 2) ~= 0 and (m & 8) == 0 then return "writable" end
        if (m & 4) ~= 0 and (m & 16) == 0 then return "executable" end
        return "readable"
    end
    local function selectFromCache(mode)
        if mode == true or mode == "readable" then return regionCache.readable
        elseif mode == "writable" then return regionCache.writable
        elseif mode == "executable" then return regionCache.executable end
        return regionCache.regions
    end
    function regUtil.getBounded(startAddr, endAddr, reuseCache)
        local pid = getOpenedProcessID() or 0
        if reuseCache and boundedRegionCache.regions and boundedRegionCache.pid == pid and boundedRegionCache.start_addr == startAddr
           and boundedRegionCache.end_addr == endAddr and tickDiffMs(getTickCount(), boundedRegionCache.at) < REGION_CACHE_TTL_MS then
            return boundedRegionCache.regions
        end
        local ok, raw = pcall(enumMemoryRegions, endAddr)
        if not ok or type(raw) ~= "table" then return nil, "enumMemoryRegions failed" end
        local filtered, sorted, prevBase = {}, true, -HUGE
        for i = 1, #raw do
            local r = raw[i]; local base, rSize = tonumber(r.BaseAddress or 0) or 0, tonumber(r.RegionSize or 0) or 0
            if rSize > 0 and (base + rSize) > startAddr and base < endAddr and regUtil.isReadableCommitted(r) then
                if base < prevBase then sorted = false end; prevBase = base; filtered[#filtered + 1] = r
            end
        end
        if not sorted then tsort(filtered, function(a, b) return (a.BaseAddress or 0) < (b.BaseAddress or 0) end) end
        boundedRegionCache.pid, boundedRegionCache.start_addr, boundedRegionCache.end_addr, boundedRegionCache.at, boundedRegionCache.regions = pid, startAddr, endAddr, getTickCount(), filtered
        return filtered
    end
    function regUtil.getSorted(forceRefresh, mode)
        local pid = getOpenedProcessID() or 0
        if (not forceRefresh) and regionCache.regions and regionCache.pid == pid and tickDiffMs(getTickCount(), regionCache.at) < REGION_CACHE_TTL_MS then
            return selectFromCache(mode)
        end
        local ok, regions = pcall(enumMemoryRegions)
        if not ok or not regions then return nil, "enumMemoryRegions failed" end
        local sorted, prevBase = true, -HUGE
        for i = 1, #regions do local b = regions[i].BaseAddress or 0; if b < prevBase then sorted = false; break end; prevBase = b end
        if not sorted then tsort(regions, function(a, b) return (a.BaseAddress or 0) < (b.BaseAddress or 0) end) end
        local readable, writable, executable = {}, {}, {}
        for i = 1, #regions do
            local r = regions[i]
            if regUtil.isReadableCommitted(r) then
                readable[#readable + 1] = r
                if regUtil.hasWrite(r) then writable[#writable + 1] = r end
                if regUtil.hasExec(r) then executable[#executable + 1] = r end
            end
        end
        regionCache.regions, regionCache.readable, regionCache.writable, regionCache.executable, regionCache.pid, regionCache.at = regions, readable, writable, executable, pid, getTickCount()
        return selectFromCache(mode)
    end
    function regUtil.findFirstIndex(regions, cursor)
        local lo, hi, ans = 1, #regions, #regions + 1
        while lo <= hi do
            local mid = (lo + hi) >> 1; local r = regions[mid]
            if (tonumber(r.BaseAddress or 0) or 0) + (tonumber(r.RegionSize or 0) or 0) > cursor then ans = mid; hi = mid - 1 else lo = mid + 1 end
        end
        return ans
    end
    function regUtil.chooseWindow(params)
        local explicitStart = nil
        if params.start_address ~= nil and params.start_address ~= "" then
            explicitStart = parseAddressValue(params.start_address)
            if not explicitStart then return nil, "Invalid start_address: " .. tostring(params.start_address) end
        end
        local requestedSize = tonumber(params.size or params.scan_size)
        local budget = clampInt(params.max_scan or requestedSize, MAX_SCAN_BUDGET, 1, MAX_SCAN_BUDGET)
        if explicitStart and requestedSize and requestedSize > 0 then
            local actualSize = clampInt(requestedSize, MAX_SCAN_BUDGET, 1, MAX_SCAN_BUDGET)
            return { start = explicitStart, size = actualSize, explicit = true, truncated = requestedSize > actualSize, next_start = explicitStart + actualSize, region_end = explicitStart + actualSize }
        end
        local cursor = explicitStart or parseAddressValue(params.cursor) or 0
        local regions, err = regUtil.getSorted(params.refresh == true, regUtil.cacheModeForProt(params.protection))
        if not regions then return nil, err or "enumMemoryRegions failed" end
        local startIdx = (params.region_index_hint and params.region_index_hint >= 1) and params.region_index_hint or regUtil.findFirstIndex(regions, cursor)
        for idx = startIdx, #regions do
            local r = regions[idx]
            local base, rSize = tonumber(r.BaseAddress or 0) or 0, tonumber(r.RegionSize or 0) or 0
            local regionEnd = base + rSize
            if rSize > 0 and regionEnd > cursor and regUtil.matchesProt(r, params.protection) then
                local startAddr = mmax(base, cursor); local avail = regionEnd - startAddr
                if avail > 0 then
                    local actualSize = mmin(budget, avail); local nextStart = startAddr + actualSize
                    return { start = startAddr, size = actualSize, explicit = false, truncated = avail > actualSize, next_start = nextStart, next_region_index = (nextStart >= regionEnd) and (idx + 1) or idx, region_base = base, region_size = rSize, region_end = regionEnd }
                end
            end
        end
        return nil, "No readable committed memory region found at or after the requested cursor"
    end
end

local aobUtil = {}
do
    local COMMON_ANCHOR_BYTES = { [0x00] = true, [0x90] = true, [0xCC] = true, [0xFF] = true }

    local function parseAobPattern(pattern)
        local tokens, fixed, wildcards = {}, 0, 0
        for rawToken in tostring(pattern):gmatch("%S+") do
            local token = rawToken:upper()
            local wildcard = (token == "?" or token == "??" or token == "*" or token == "**")
            local val = nil
            if wildcard then
                wildcards = wildcards + 1
            else
                val = tonumber(token, 16)
                if not val or val < 0 or val > 0xFF then return nil, "Invalid AOB token: " .. rawToken end
                fixed = fixed + 1
            end
            tokens[#tokens + 1] = { wildcard = wildcard, value = val }
        end
        if #tokens == 0 then return nil, "Empty AOB pattern" end
        return { tokens = tokens, length = #tokens, fixed = fixed, wildcards = wildcards }, nil
    end

    local function classifyUnsafeGlobalAob(stats)
        if stats.fixed == 0 then return true, "pattern has no fixed bytes" end
        if stats.length <= 8 and stats.fixed <= 2 then return true, "short pattern has too few fixed bytes" end
        if (stats.wildcards / stats.length) >= 0.70 and stats.fixed <= 4 then return true, "pattern wildcard ratio is too high" end
        return false, nil
    end

    local function compilePatternMatcher(stats)
        local fixedOffs, fixedVals, anchorIdx = {}, {}, nil
        local bestRunOff, bestRunLen, curRunOff, curRunLen = nil, 0, nil, 0
        local tokens = stats.tokens
        for j = 1, stats.length do
            local t = tokens[j]
            if not t.wildcard then
                local k = #fixedOffs + 1
                fixedOffs[k], fixedVals[k] = j - 1, t.value
                if not anchorIdx or (COMMON_ANCHOR_BYTES[fixedVals[anchorIdx]] and not COMMON_ANCHOR_BYTES[t.value]) then
                    anchorIdx = k
                end
                if curRunOff == nil then curRunOff, curRunLen = j - 1, 1 else curRunLen = curRunLen + 1 end
                if curRunLen > bestRunLen or (curRunLen == bestRunLen and bestRunLen == 1 and COMMON_ANCHOR_BYTES[tokens[bestRunOff + 1].value] and not COMMON_ANCHOR_BYTES[t.value]) then
                    bestRunOff, bestRunLen = curRunOff, curRunLen
                end
            else
                curRunOff, curRunLen = nil, 0
            end
        end
        if not anchorIdx then
            return { length = stats.length, anchorOff = 0, anchorVal = nil, fixedCount = 0, fixedVals = {}, relOffs = {} }
        end
        local anchorOff = fixedOffs[anchorIdx]
        local remVals, relOffs = {}, {}
        for k = 1, #fixedOffs do
            if k ~= anchorIdx then
                remVals[#remVals + 1] = fixedVals[k]
                relOffs[#relOffs + 1] = fixedOffs[k] - anchorOff
            end
        end
        -- Contiguous literal run for C-speed string.find when alignment == 1 (capped at 64B and selective).
        local anchorVal, runHasSelective = fixedVals[anchorIdx], false
        if bestRunLen > 0 and bestRunLen <= 64 then
            for k = 1, bestRunLen do
                if not COMMON_ANCHOR_BYTES[tokens[bestRunOff + k].value] then runHasSelective = true; break end
            end
        end
        local runStr, runRemRel, runRemVals = nil, nil, nil
        if bestRunLen > 0 and bestRunLen <= 64 and (runHasSelective or COMMON_ANCHOR_BYTES[anchorVal]) then
            local runBytes = {}
            for k = 1, bestRunLen do runBytes[k] = tokens[bestRunOff + k].value end
            runStr, runRemRel, runRemVals = schar(tunpack(runBytes)), {}, {}
            local runEnd = bestRunOff + bestRunLen - 1
            for k = 1, #fixedOffs do
                local off = fixedOffs[k]
                if off < bestRunOff or off > runEnd then
                    runRemRel[#runRemRel + 1] = off - bestRunOff
                    runRemVals[#runRemVals + 1] = fixedVals[k]
                end
            end
        end
        return {
            length = stats.length, anchorOff = anchorOff, anchorVal = anchorVal,
            fixedCount = #remVals, fixedVals = remVals, relOffs = relOffs,
            runOff = bestRunOff, runLen = bestRunLen, runStr = runStr,
            runRemCount = runRemVals and #runRemVals or 0, runRemRel = runRemRel, runRemVals = runRemVals,
        }
    end

    -- Shared paged chunk reader with strict 4 KB fallback + page-seam overlap (used by aob_scan & find_call_references).
    local function scanPagedRange(startAddr, scanSize, patLen, overlap, maxReadEnd, timeBudgetMs, scanBufFn)
        local chunkSize, scanned, started, usePageFallback = 0x20000, 0, getTickCount(), false
        local lastYield = started
        while scanned < scanSize do
            if tickDiffMs(getTickCount(), started) > timeBudgetMs then
                return scanned, true, startAddr + scanned
            end
            local chunkAddr, remaining = startAddr + scanned, scanSize - scanned
            local avail = maxReadEnd - chunkAddr
            if avail < patLen then scanned = scanSize; break end
            local bytesToPageEnd = 4096 - (chunkAddr % 4096)
            local ownedLen = usePageFallback and mmin(bytesToPageEnd, remaining) or mmin(chunkSize, remaining)
            local readSize = usePageFallback and ownedLen or mmin(ownedLen + overlap, avail)
            local ok, bytes = pcall(readBytes, chunkAddr, readSize, true)
            if ok and type(bytes) == "table" and #bytes > 0 then
                local nBytes = #bytes
                local readableOwned = mmin(ownedLen, nBytes)
                local maxIdx = mmin(readableOwned, nBytes - patLen + 1)
                if maxIdx >= 1 then
                    local stop, resAddr, trunc = scanBufFn(bytes, chunkAddr, maxIdx, started)
                    if stop then return mmin(scanSize, resAddr - startAddr), trunc, resAddr end
                end
                if overlap > 0 and maxIdx < readableOwned and (usePageFallback or nBytes < readSize) then
                    local seamStart = chunkAddr + mmax(maxIdx, 0)
                    local seamStarts = (chunkAddr + readableOwned) - seamStart
                    local seamNeed = mmin(seamStarts + overlap, maxReadEnd - seamStart)
                    if seamStarts > 0 and seamNeed >= patLen then
                        local okS, sBytes = pcall(readBytes, seamStart, seamNeed, true)
                        if okS and type(sBytes) == "table" and #sBytes >= patLen then
                            local sMax = mmin(seamStarts, #sBytes - patLen + 1)
                            if sMax >= 1 then
                                local stop, resAddr, trunc = scanBufFn(sBytes, seamStart, sMax, started)
                                if stop then return mmin(scanSize, resAddr - startAddr), trunc, resAddr end
                            end
                        end
                    end
                end
                scanned = scanned + readableOwned
                usePageFallback = (nBytes < readSize)
            elseif (not usePageFallback) and readSize > bytesToPageEnd then
                usePageFallback = true
            else
                scanned = scanned + mmin(remaining, bytesToPageEnd)
                usePageFallback = true
            end
            lastYield = maybePumpUi(lastYield, 25)
        end
        return mmin(scanned, scanSize), false, nil
    end

    local function scanAobRange(startAddr, scanSize, stats, limit, timeBudgetMs, alignment, regionEnd)
        local addresses, patLen = {}, stats.length
        local overlap = mmax(patLen - 1, 0)
        local winEnd = startAddr + scanSize
        local maxReadEnd = (regionEnd and regionEnd > winEnd) and mmin(regionEnd, winEnd + overlap) or winEnd
        alignment = clampInt(alignment, 1, 1, 16)
        local matcher = stats._compiled
        if not matcher then matcher = compilePatternMatcher(stats); stats._compiled = matcher end
        local anchorOff, anchorVal, fixedCount, fixedVals, relOffs = matcher.anchorOff, matcher.anchorVal, matcher.fixedCount, matcher.fixedVals, matcher.relOffs
        local runOff, runLen, runStr, runRemCount, runRemRel, runRemVals = matcher.runOff, matcher.runLen, matcher.runStr, matcher.runRemCount, matcher.runRemRel, matcher.runRemVals

        local function pushMatch(addr, step)
            addresses[#addresses + 1] = { address = toHex(addr), value = addr }
            if #addresses >= limit then
                local r = addr + step
                return true, r, r < winEnd
            end
            return false
        end

        local scanned, truncated, resumeAddr = scanPagedRange(startAddr, scanSize, patLen, overlap, maxReadEnd, timeBudgetMs, function(bytes, chunkAddr, maxIndex, scanStarted)
            local iStart = 1 + ((alignment > 1) and ((alignment - (chunkAddr % alignment)) % alignment) or 0)
            if maxIndex < iStart then return false end
            if anchorVal == nil then
                for i = iStart, maxIndex, alignment do
                    local stop, r, t = pushMatch(chunkAddr + i - 1, alignment)
                    if stop then return true, r, t end
                end
            elseif alignment == 1 and runStr ~= nil then
                -- C-speed plain string.find on 2048-byte string slices with deadline check.
                local rEnd, winStart, rRem1, vRem1, hits = maxIndex + runOff, 1 + runOff, runRemRel[1], runRemVals[1], 0
                while winStart <= rEnd do
                    if winStart > (1 + runOff) and tickDiffMs(getTickCount(), scanStarted) > timeBudgetMs then
                        return true, chunkAddr + (winStart - runOff) - 1, true
                    end
                    local winLast = mmin(winStart + 2047, rEnd)
                    local s = schar(tunpack(bytes, winStart, winLast + runLen - 1))
                    local f = sfind(s, runStr, 1, true)
                    while f do
                        local r = winStart + f - 1
                        if r > winLast then break end
                        hits = hits + 1
                        if (hits & 255) == 0 and tickDiffMs(getTickCount(), scanStarted) > timeBudgetMs then
                            return true, chunkAddr + (r - runOff) - 1, true
                        end
                        local ok = true
                        if runRemCount > 0 then
                            if bytes[r + rRem1] ~= vRem1 then ok = false
                            else for k = 2, runRemCount do if bytes[r + runRemRel[k]] ~= runRemVals[k] then ok = false; break end end end
                        end
                        if ok then
                            local stop, ra, tr = pushMatch(chunkAddr + (r - runOff) - 1, 1)
                            if stop then return true, ra, tr end
                        end
                        f = sfind(s, runStr, f + 1, true)
                    end
                    winStart = winLast + 1
                end
            elseif fixedCount == 0 then
                local addrBase = chunkAddr - anchorOff - 1
                for a = iStart + anchorOff, maxIndex + anchorOff, alignment do
                    if bytes[a] == anchorVal then
                        local stop, r, t = pushMatch(addrBase + a, alignment)
                        if stop then return true, r, t end
                    end
                end
            else
                local rel1, val1, addrBase = relOffs[1], fixedVals[1], chunkAddr - anchorOff - 1
                for a = iStart + anchorOff, maxIndex + anchorOff, alignment do
                    if bytes[a] == anchorVal and bytes[a + rel1] == val1 then
                        local ok = true
                        for k = 2, fixedCount do if bytes[a + relOffs[k]] ~= fixedVals[k] then ok = false; break end end
                        if ok then
                            local stop, r, t = pushMatch(addrBase + a, alignment)
                            if stop then return true, r, t end
                        end
                    end
                end
            end
            return false
        end)
        return addresses, scanned, truncated, resumeAddr
    end

    local function walkScanWindows(params, limit, timeBudgetMs, scanWindowFn)
        local maxWindows = clampInt(params.max_windows, 1, 1, 64)
        local results, scannedTotal, windowsScanned = {}, 0, 0
        local firstStart, nextStart, truncated, explicit, stopped = nil, nil, false, false, false
        local startedAt, cursorParams = nil, params
        for _ = 1, maxWindows do
            local window, windowErr = regUtil.chooseWindow(cursorParams)
            if not window then
                if windowsScanned == 0 then return nil, windowErr end
                stopped = true; break
            end
            -- Start budget clock after initial region lookup so slow enumMemoryRegions does not abort with 0 scanned.
            if startedAt == nil then startedAt = getTickCount() end
            if firstStart == nil then firstStart = window.start end
            explicit, nextStart = window.explicit, window.next_start
            local remBudget = timeBudgetMs - tickDiffMs(getTickCount(), startedAt)
            if remBudget <= 0 then truncated = true; nextStart = window.start; break end

            local found, scanned, winTrunc, resumeAddr = scanWindowFn(window, limit - #results, remBudget)
            for i = 1, #found do results[#results + 1] = found[i] end
            scannedTotal, windowsScanned = scannedTotal + scanned, windowsScanned + 1
            truncated = truncated or winTrunc or window.truncated
            if resumeAddr ~= nil then nextStart = resumeAddr end

            local nextCursor = { cursor = nextStart, region_index_hint = window.next_region_index, protection = params.protection, max_scan = params.max_scan }
            if #results >= limit or window.explicit or winTrunc or resumeAddr ~= nil then
                if #results >= limit and (not window.explicit) and (not truncated) and regUtil.chooseWindow(nextCursor) ~= nil then
                    truncated = true
                end
                stopped = true; break
            end
            if tickDiffMs(getTickCount(), startedAt) >= timeBudgetMs then truncated = true; break end
            cursorParams = nextCursor
        end
        if not stopped and windowsScanned >= maxWindows then truncated = true end
        return { results = results, scanned_bytes = scannedTotal, windows_scanned = windowsScanned, start_address = firstStart, next_start_address = nextStart, truncated = truncated, explicit = explicit }
    end

    local function normalizeStartAddress(params)
        local s = params.start_address
        if s == "" then params.start_address = nil; return nil, nil end
        if s ~= nil then
            local resolved = parseAddressValue(s)
            if not resolved then return nil, "Invalid start_address: " .. tostring(s) end
            params.start_address = resolved
            return resolved, nil
        end
        return nil, nil
    end

    local function runPatternScan(params, stats, limit, timeBudgetMs)
        return walkScanWindows(params, limit, timeBudgetMs, function(window, remLimit, remBudget)
            return scanAobRange(window.start, window.size, stats, remLimit, remBudget, params.alignment, window.region_end)
        end)
    end

    local function fillScanMeta(resp, scan)
        resp.start_address = toHex(scan.start_address)
        resp.scanned_bytes = scan.scanned_bytes
        resp.windows_scanned = scan.windows_scanned
        resp.max_scan_budget = MAX_SCAN_BUDGET
        resp.auto_window = not scan.explicit
        resp.truncated = scan.truncated
        resp.next_start_address = toHex(scan.next_start_address)
        return resp
    end

    function commandHandlers.aob_scan(params)
        local pattern = params.pattern
        params.protection = params.protection or "+X"
        if not pattern then return { success = false, error = "No pattern provided" } end
        local stats, parseErr = parseAobPattern(pattern)
        if not stats then return { success = false, error = parseErr } end
        local startAddr, startErr = normalizeStartAddress(params)
        if startErr then return { success = false, error = startErr, pattern = pattern } end
        local scanSize = params.size or params.scan_size
        if scanSize == "" then scanSize = nil elseif type(scanSize) == "string" then scanSize = tonumber(scanSize) end
        local limit = clampInt(params.limit, 100, 1, 1000)
        local timeBudgetMs = clampInt(params.time_budget_ms, 1500, 100, 10000)
        local alignment = clampInt(params.alignment, 1)
        if alignment ~= 1 and alignment ~= 2 and alignment ~= 4 and alignment ~= 8 and alignment ~= 16 then
            return { success = false, error = "alignment must be 1, 2, 4, 8, or 16", pattern = pattern }
        end
        params.alignment = alignment
        if scanSize then scanSize = mmin(scanSize, MAX_SCAN_BUDGET); params.size = scanSize end
        if not (startAddr ~= nil and scanSize ~= nil and scanSize > 0) then
            local unsafe, reason = classifyUnsafeGlobalAob(stats)
            if unsafe and not params.allow_unsafe_global then
                return { success = false, error = "Refusing unbounded scan for a low-entropy pattern: " .. reason, pattern = pattern, fixed_bytes = stats.fixed, wildcard_bytes = stats.wildcards, hint = "Add fixed bytes, pass start_address+size to bound the scan, or set allow_unsafe_global=true" }
            end
        end
        local scan, scanErr = runPatternScan(params, stats, limit, timeBudgetMs)
        if not scan then return { success = false, error = scanErr, pattern = pattern } end
        return fillScanMeta({ success = true, count = #scan.results, pattern = pattern, addresses = scan.results, bounded = scan.explicit }, scan)
    end

    function commandHandlers.search_string(params)
        local searchStr = params.string or params.pattern
        if not searchStr then return errResp("No search string") end
        local wide = params.wide or false
        local limit, timeBudgetMs = clampInt(params.limit, 100, 1, 1000), clampInt(params.time_budget_ms, 1500, 100, 10000)
        local parts = {}
        if wide then
            local okUtf = type(utf8) == "table" and type(utf8.codes) == "function" and pcall(function()
                for _, cp in utf8.codes(searchStr) do
                    if cp <= 0xFFFF then
                        parts[#parts + 1] = HEX_BYTE[cp & 0xFF]; parts[#parts + 1] = HEX_BYTE[(cp >> 8) & 0xFF]
                    else
                        local u = cp - 0x10000
                        local hi, lo = 0xD800 + (u >> 10), 0xDC00 + (u & 0x3FF)
                        parts[#parts + 1] = HEX_BYTE[hi & 0xFF]; parts[#parts + 1] = HEX_BYTE[(hi >> 8) & 0xFF]
                        parts[#parts + 1] = HEX_BYTE[lo & 0xFF]; parts[#parts + 1] = HEX_BYTE[(lo >> 8) & 0xFF]
                    end
                end
            end)
            if not okUtf then
                parts = {}
                for i = 1, #searchStr do local b = sbyte(searchStr, i); parts[#parts + 1] = HEX_BYTE[b]; parts[#parts + 1] = "00" end
            end
        else
            for i = 1, #searchStr do parts[i] = HEX_BYTE[sbyte(searchStr, i)] end
        end
        local stats, parseErr = parseAobPattern(tconcat(parts, " "))
        if not stats then return errResp(parseErr) end
        local scan, scanErr = runPatternScan(params, stats, limit, timeBudgetMs)
        if not scan then return { success = false, error = scanErr, addresses = {} } end
        local addresses = {}
        for i = 1, #scan.results do
            local addr = scan.results[i].value
            local okP, prev = pcall(readString, addr, 50, wide)
            addresses[i] = { address = toHex(addr), preview = sanitizeForJson(okP and prev or "") }
        end
        return fillScanMeta({ success = true, count = #addresses, addresses = addresses }, scan)
    end

    function commandHandlers.find_references(params)
        local targetAddr = resolveAddr(params.address); if not targetAddr then return errResp("Invalid address") end
        if mtype and mtype(targetAddr) ~= "integer" then targetAddr = mfloor(targetAddr) end
        local limit, timeBudgetMs = clampInt(params.limit, 50, 1, 1000), clampInt(params.time_budget_ms, 1500, 100, 10000)
        local is64, bytes = targetIs64Bit(), {}
        for i = 1, (is64 and (targetAddr > 0xFFFFFFFF or targetAddr < 0)) and 8 or 4 do
            bytes[i] = HEX_BYTE[(targetAddr >> ((i - 1) * 8)) & 0xFF]
        end
        params.protection = params.protection or "+X"
        local stats, parseErr = parseAobPattern(tconcat(bytes, " "))
        if not stats then return errResp(parseErr) end
        local scan, scanErr = runPatternScan(params, stats, limit, timeBudgetMs)
        if not scan then return { success = false, error = scanErr, target = toHex(targetAddr), references = {} } end
        local refs = {}
        for i = 1, #scan.results do
            local refAddr = scan.results[i].value
            local okD, disasm = pcall(disassemble, refAddr)
            refs[i] = { address = toHex(refAddr), instruction = (okD and disasm) or "???" }
        end
        return fillScanMeta({ success = true, target = toHex(targetAddr), count = #refs, references = refs, arch = is64 and "x64" or "x86" }, scan)
    end

    function commandHandlers.find_call_references(params)
        local funcAddr = resolveAddr(params.address or params.function_address)
        if not funcAddr then return errResp("Invalid function address") end
        local _, startErr = normalizeStartAddress(params)
        if startErr then return { success = false, error = startErr, function_address = toHex(funcAddr), callers = {} } end
        if type(params.size or params.scan_size) == "string" then params.size = tonumber(params.size or params.scan_size) end
        params.protection = params.protection or "+X"
        local limit, timeBudgetMs = clampInt(params.limit, 20, 1, 50), clampInt(params.time_budget_ms, 1500, 100, 10000)
        local scan, scanErr = walkScanWindows(params, limit, timeBudgetMs, function(window, remLimit, remBudget)
            local found, winEnd = {}, window.start + window.size
            local maxReadEnd = (window.region_end and window.region_end > winEnd) and mmin(window.region_end, winEnd + 4) or winEnd
            local scanned, trunc, resumeAddr = scanPagedRange(window.start, window.size, 5, 4, maxReadEnd, remBudget, function(bytes, chunkAddr, maxStart)
                if (funcAddr >= 0) == (chunkAddr >= 0) then
                    local relBase = funcAddr - chunkAddr - 4
                    local iLo = mmax(1, relBase - 0x7FFFFFFF)
                    local iHi = mmin(maxStart, relBase + 0x80000000)
                    if iLo > iHi then return false end
                    for i = iLo, iHi do
                        if bytes[i] == 0xE8 then
                            local targetRel = relBase - i
                            if bytes[i + 1] == (targetRel & 0xFF) then
                                local rel = bytes[i + 1] | (bytes[i + 2] << 8) | (bytes[i + 3] << 16) | (bytes[i + 4] << 24)
                                if rel >= 0x80000000 then rel = rel - 0x100000000 end
                                if rel == targetRel then
                                    local callAddr = chunkAddr + i - 1
                                    local okD, disasm = pcall(disassemble, callAddr)
                                    found[#found + 1] = { caller_address = toHex(callAddr), instruction = (okD and disasm) or "???" }
                                    if #found >= remLimit then return true, callAddr + 1, true end
                                end
                            end
                        end
                    end
                    return false
                end
                for i = 1, maxStart do
                    if bytes[i] == 0xE8 then
                        local rel = bytes[i + 1] | (bytes[i + 2] << 8) | (bytes[i + 3] << 16) | (bytes[i + 4] << 24)
                        if rel >= 0x80000000 then rel = rel - 0x100000000 end
                        local callAddr = chunkAddr + i - 1
                        if (callAddr + 5 + rel) == funcAddr then
                            local okD, disasm = pcall(disassemble, callAddr)
                            found[#found + 1] = { caller_address = toHex(callAddr), instruction = (okD and disasm) or "???" }
                            if #found >= remLimit then return true, callAddr + 1, true end
                        end
                    end
                end
                return false
            end)
            return found, scanned, trunc, resumeAddr
        end)
        if not scan then return { success = false, error = scanErr, function_address = toHex(funcAddr), callers = {} } end
        return fillScanMeta({ success = true, function_address = toHex(funcAddr), count = #scan.results, callers = scan.results }, scan)
    end

    -- Single-pass LCP scanner for generate_signature: matches targetBytes[1..minBytes] once and tracks LCP.
    local function scanSignatureLcpRange(startAddr, scanSize, targetBytes, minBytes, availLen, targetAddr, regionEnd, timeBudgetMs, state, prefixStr)
        local overlap = mmax(availLen - 1, 0)
        local winEnd = startAddr + scanSize
        local effectiveRegionEnd = (regionEnd and regionEnd > winEnd) and regionEnd or winEnd
        local maxReadEnd = mmin(effectiveRegionEnd, winEnd + overlap)
        prefixStr = prefixStr or schar(tunpack(targetBytes, 1, minBytes))

        local scanned, truncated = scanPagedRange(startAddr, scanSize, minBytes, overlap, maxReadEnd, timeBudgetMs, function(bytes, chunkAddr, maxIndex, scanStarted)
            local nBytes = #bytes
            local winStart, hits = 1, 0
            while winStart <= maxIndex do
                if serverState.shutdownRequested then
                    state.aborted = true
                    return true, chunkAddr + winStart - 1, true
                end
                if winStart > 1 and tickDiffMs(getTickCount(), scanStarted) > timeBudgetMs then
                    state.timedOut = true
                    return true, chunkAddr + winStart - 1, true
                end
                local winLast = mmin(winStart + 2047, maxIndex)
                local s = schar(tunpack(bytes, winStart, winLast + minBytes - 1))
                local f = sfind(s, prefixStr, 1, true)
                while f do
                    local i = winStart + f - 1
                    if i > winLast then break end
                    hits = hits + 1
                    if (hits & 255) == 0 then
                        if serverState.shutdownRequested then
                            state.aborted = true
                            return true, chunkAddr + i - 1, true
                        end
                        if tickDiffMs(getTickCount(), scanStarted) > timeBudgetMs then
                            state.timedOut = true
                            return true, chunkAddr + i - 1, true
                        end
                    end
                    local matchAddr = chunkAddr + i - 1
                    local maxLcp = mmin(availLen, effectiveRegionEnd - matchAddr)
                    local lcp = minBytes
                    local availInBuf = mmin(maxLcp, nBytes - i + 1)
                    while lcp < availInBuf and bytes[i + lcp] == targetBytes[lcp + 1] do
                        lcp = lcp + 1
                    end
                    if lcp == availInBuf and lcp < maxLcp then
                        local need = maxLcp - lcp
                        local okExtra, extra = pcall(readBytes, matchAddr + lcp, need, true)
                        if okExtra and type(extra) == "table" and #extra > 0 then
                            local nExtra = mmin(need, #extra)
                            for k = 1, nExtra do
                                if extra[k] ~= targetBytes[lcp + 1] then break end
                                lcp = lcp + 1
                            end
                        end
                    end
                    if matchAddr == targetAddr then
                        if lcp > state.selfLcp then state.selfLcp = lcp end
                    else
                        if lcp > state.maxOtherLcp then state.maxOtherLcp = lcp end
                    end
                    if lcp >= availLen then
                        state.fullMatchCount = state.fullMatchCount + 1
                        if state.fullMatchCount >= 2 then
                            return true, matchAddr + 1, false
                        end
                    end
                    f = sfind(s, prefixStr, f + 1, true)
                end
                winStart = winLast + 1
            end
            return false
        end)
        if truncated and (not state.aborted) and state.fullMatchCount < 2 then
            state.timedOut = true
        end
        return scanned
    end

    aobUtil.parseAobPattern = parseAobPattern
    aobUtil.scanAobRange = scanAobRange
    aobUtil.scanSignatureLcpRange = scanSignatureLcpRange
end

-- ============================================================================
-- COMMAND HANDLERS - NATIVE MEMSCAN (SYNC & ASYNC)
-- ============================================================================
do
    local MAX_AUTO_INIT_FOUNDLIST = 500000
    local VT_SPEC = {
        byte = { "vtByte", "byte", false }, word = { "vtWord", "word", false }, ["2bytes"] = { "vtWord", "word", false },
        dword = { "vtDword", "dword", false }, ["4bytes"] = { "vtDword", "dword", false },
        qword = { "vtQword", "qword", false }, ["8bytes"] = { "vtQword", "qword", false },
        float = { "vtSingle", "float", false }, single = { "vtSingle", "float", false },
        double = { "vtDouble", "double", false }, string = { "vtString", "string", false },
        wstring = { "vtString", "wstring", true }, unicode = { "vtString", "wstring", true },
        aob = { "vtByteArray", "bytearray", false }, bytearray = { "vtByteArray", "bytearray", false },
    }
    local START_OPTS = { exact = { "soExactValue", true, false }, unknown = { "soUnknownValue", false, false }, bigger = { "soBiggerThan", true, false }, smaller = { "soSmallerThan", true, false }, between = { "soValueBetween", true, true } }
    local NEXT_OPTS = {
        exact = { "soExactValue", true, false }, increased = { "soIncreasedValue", false, false },
        decreased = { "soDecreasedValue", false, false }, changed = { "soChanged", false, false },
        unchanged = { "soUnchanged", false, false }, bigger = { "soBiggerThan", true, false },
        smaller = { "soSmallerThan", true, false }, between = { "soValueBetween", true, true },
    }

    local function initFoundList(ms)
        local fl, count = nil, 0
        local ok, err = pcall(function()
            fl = createFoundList(ms); if not fl then error("createFoundList returned nil") end
            fl.initialize(); count = fl.getCount()
        end)
        if not ok then safeDestroy(fl); return nil, 0, err end
        return fl, count, nil
    end

    local function computeCeStopCeiling(is64)
        local ceIs64 = is64
        if type(cheatEngineIs64Bit) == "function" then
            local ok, v = pcall(cheatEngineIs64Bit); if ok and type(v) == "boolean" then ceIs64 = v end
        end
        return (ceIs64 and is64) and 0x7FFFFFFFFFFFFFFF or 0xFFFFFFFF
    end

    local function computeSizedRange(startAddr, scanSize, ceiling, is64)
        if is64 and ceiling > 0xFFFFFFFF and startAddr < 0 then
            local rem = -1 - startAddr
            if scanSize > rem then return -1, -1 end
            local excl = startAddr + scanSize
            return excl - 1, excl
        end
        if startAddr < 0 or startAddr >= ceiling or scanSize > (ceiling - startAddr) then return ceiling, ceiling end
        local excl = startAddr + scanSize
        return excl - 1, excl
    end

    local function resolveMemScanVarType(vtype, is64)
        local t = tostring(vtype or "dword"):lower()
        if t == "pointer" then if is64 then return vtQword, "qword", false else return vtDword, "dword", false end end
        local sp = VT_SPEC[t]
        if not sp then return nil, t, false end
        return rawget(_G, sp[1]), sp[2], sp[3]
    end

    local function resolveMemScanAlignment(alignment, vtypeName)
        local align = alignment
        if align == nil then
            align = (vtypeName == "qword" or vtypeName == "double") and 8 or (vtypeName == "dword" or vtypeName == "float") and 4 or (vtypeName == "word") and 2 or 1
        else
            align = parseIntegerValue(align); if align == nil then return nil, nil, nil end
        end
        if align == 1 then return fsmNotAligned, "1", 1 end
        if align ~= 2 and align ~= 4 and align ~= 8 and align ~= 16 then return nil, nil, nil end
        -- CE parses FastScanParameter as hexadecimal ("10" = 16).
        return fsmAligned, sformat("%X", align), align
    end

    local function normalizeMemScanPair(val1, val2, vtypeName, explicitHex)
        local isHex = explicitHex == true
        if vtypeName == "bytearray" then return (val1 ~= nil and tostring(val1) or nil), (val2 ~= nil and tostring(val2) or nil), true, nil end
        if vtypeName ~= "byte" and vtypeName ~= "word" and vtypeName ~= "dword" and vtypeName ~= "qword" then
            return (val1 ~= nil and tostring(val1) or nil), (val2 ~= nil and tostring(val2) or nil), isHex, nil
        end
        if isHex then
            local function strip(v) if v == nil then return nil end; local s = tostring(v); return smatch(s, "^%s*0[xX](%x+)%s*$") or s end
            return strip(val1), strip(val2), true, nil
        end
        local h1 = (type(val1) == "string" and smatch(val1, "^%s*[+-]?0[xX]%x+%s*$") ~= nil)
        local h2 = (type(val2) == "string" and smatch(val2, "^%s*[+-]?0[xX]%x+%s*$") ~= nil)
        if not (h1 or h2) then return (val1 ~= nil and tostring(val1) or nil), (val2 ~= nil and tostring(val2) or nil), false, nil end
        local n1, n2 = (val1 ~= nil) and parseIntegerValue(val1) or nil, (val2 ~= nil) and parseIntegerValue(val2) or nil
        if (val1 ~= nil and n1 == nil) or (val2 ~= nil and n2 == nil) then return nil, nil, false, "Invalid integer bound for hexadecimal/mixed-radix scan" end
        if (n1 ~= nil and n1 < 0) or (n2 ~= nil and n2 < 0) then return (n1 ~= nil and tostring(n1) or nil), (n2 ~= nil and tostring(n2) or nil), false, nil end
        return (n1 ~= nil and sformat("%X", n1) or nil), (n2 ~= nil and sformat("%X", n2) or nil), true, nil
    end

    local function readMemScanProgress(ms)
        if not ms or type(ms.getProgress) ~= "function" then return nil end
        local ok, p = pcall(function() return ms.getProgress() end)
        if not ok or type(p) ~= "table" then return nil end
        local total, current, found = tonumber(p.TotalAddressesToScan or 0) or 0, tonumber(p.CurrentlyScanned or 0) or 0, tonumber(p.ResultsFound or 0) or 0
        return { total_addresses = total, currently_scanned = current, results_found = found, percent = (total > 0) and mmin(100.0, (current / total) * 100.0) or nil }
    end

    local function noteJobPeak(job, found) if found and found > (job.peak_results_found or 0) then job.peak_results_found = found end end

    local function attachAsyncScanCallbacks(ms, job)
        pcall(function()
            ms.OnGuiUpdate = function(_, total, current, found)
                if job.cancelled or serverState.async_scan ~= job then return end
                local f, t, c = tonumber(found), tonumber(total), tonumber(current)
                noteJobPeak(job, f)
                if f and t and t > 0 and c and c >= t then job.completed_results_found = f end
            end
        end)
        pcall(function()
            ms.OnScanDone = function()
                if job.cancelled or serverState.async_scan ~= job then return end
                local p = readMemScanProgress(ms)
                if p then
                    noteJobPeak(job, p.results_found)
                    if p.total_addresses > 0 and p.currently_scanned >= p.total_addresses and p.results_found > 0 then job.completed_results_found = p.results_found end
                end
                job.done, job.state, job.completed_at = true, "done", getTickCount()
            end
        end)
    end

    local function pumpUntilScanDone(job, waitMs)
        if waitMs <= 0 or job.done then return true end
        local waitStart = getTickCount()
        while (not job.done) and tickDiffMs(getTickCount(), waitStart) < waitMs do
            local p = readMemScanProgress(job.memscan); if p then noteJobPeak(job, p.results_found) end
            if processMessages then pcall(processMessages) end
            local ctxOk, ctxErr = scanLife.ensureProcessContext(); if not ctxOk then return false, ctxErr end
            if job.done then break end
            if sleep then pcall(sleep, 10) end
        end
        return true
    end

    local function finalizeAsyncScanJob(job, forceInit, autoInitLimit)
        local ms, progress = job.memscan, readMemScanProgress(job.memscan)
        local elapsedMs = tickDiffMs(job.completed_at or getTickCount(), job.started_at)
        if not job.done then
            if progress then noteJobPeak(job, progress.results_found) end
            return {
                success = true, job_id = job.id, status = "running", elapsed_ms = elapsedMs,
                progress = progress, peak_results_found = job.peak_results_found, foundlist_initialized = false,
                note = "Native multi-threaded MemScan running in background; call poll_mem_scan or cancel_mem_scan",
            }
        end
        if not job.finalized then pcall(function() ms.waitTillDone() end); job.finalized = true; serverState.scan_memscan = ms end
        if job.only_one then
            local okR, onlyAddr = pcall(function() if type(ms.getOnlyResult) == "function" then return ms.getOnlyResult() end; return ms.Result end)
            local foundAddr = (okR and onlyAddr and onlyAddr ~= 0) and onlyAddr or nil
            return {
                success = true, job_id = job.id, status = "done", only_one = true, found = foundAddr ~= nil,
                address = foundAddr and toHex(foundAddr) or nil, value = foundAddr,
                saving_first_scan = false, saving_first_scan_state = "saved",
                elapsed_ms = elapsedMs, progress = progress, foundlist_initialized = false,
            }
        end

        local observedPeak, postFound = job.peak_results_found, progress and progress.results_found or nil
        local postCompleteNonzero = (progress and progress.total_addresses > 0 and progress.currently_scanned >= progress.total_addresses and postFound and postFound > 0) and postFound or nil
        local confirmedFinal = job.completed_results_found or postCompleteNonzero
        local observedLowerBound = ((observedPeak and observedPeak > 0) or (postFound and postFound > 0)) and mmax(observedPeak or 0, postFound or 0) or nil

        local fl = job.foundlist or serverState.scan_foundlist
        local initialized, count, initSkippedReason = (fl ~= nil), nil, nil
        if initialized then
            local okCnt, cnt = pcall(function() return fl.getCount() end); if okCnt then count = cnt end
        else
            local limit = clampInt(autoInitLimit, MAX_AUTO_INIT_FOUNDLIST, 0, 5000000)
            -- Float arithmetic + sign check prevent signed int64 overflow on full [0, 0x7FFFFFFFFFFFFFFF] and high-bit x64 ranges.
            local rangeBytes = HUGE
            if job.end_address ~= nil and job.start_address ~= nil and not (job.end_address < 0 and job.start_address >= 0) then
                rangeBytes = (job.end_address - job.start_address + 0.0) + 1.0
            end
            local maxPossibleHits, canAutoInit = mceil(rangeBytes / mmax(job.alignment or 1, 1)), false
            if forceInit then canAutoInit = true
            elseif job.scan_option == "unknown" then initSkippedReason = "Initial unknown-value scan completed; skipped eager FoundList.initialize() to prevent CE freeze. Narrow with next_scan or call poll_mem_scan(force_initialize=true)."
            elseif observedLowerBound ~= nil and observedLowerBound > limit then initSkippedReason = sformat("Observed at least %d results (> auto_init_limit %d); skipped eager FoundList.initialize() to prevent CE freeze. Narrow with next_scan or call poll_mem_scan(force_initialize=true).", observedLowerBound, limit)
            elseif confirmedFinal ~= nil and mmax(confirmedFinal, observedLowerBound or 0) <= limit then canAutoInit = true
            elseif maxPossibleHits <= limit and limit > 0 then canAutoInit = true
            else initSkippedReason = sformat("Completed large-range MemScan with unconfirmed final count (CE resets GetProgress().ResultsFound after OnScanDone; mid-scan progress is only a lower bound); skipped eager FoundList.initialize() (auto_init_limit=%d) to prevent CE freeze. Narrow with next_scan or call poll_mem_scan(force_initialize=true).", limit) end

            if canAutoInit then
                local newFl, flCnt, flErr = initFoundList(ms)
                if not newFl then return { success = false, job_id = job.id, status = "error", error = "FoundList initialize failed: " .. tostring(flErr), elapsed_ms = elapsedMs, progress = progress } end
                job.foundlist, serverState.scan_foundlist, initialized, count = newFl, newFl, true, flCnt
            else count = confirmedFinal or observedLowerBound end
        end

        local saveState, savingFirstScan = scanLife.getFirstScanSaveState(job), nil
        if saveState == "saving" then savingFirstScan = true elseif saveState == "saved" then savingFirstScan = false end
        return {
            success = true, job_id = job.id, status = "done", count = count,
            results_found = initialized and count or (confirmedFinal or observedLowerBound),
            observed_min_results = (not initialized) and observedLowerBound or nil,
            count_authoritative = initialized, foundlist_initialized = initialized,
            saving_first_scan = savingFirstScan, saving_first_scan_state = saveState,
            saving_first_scan_stalled = job.first_scan_save_stalled == true or nil,
            save_state_note = (saveState == "unknown") and "MemScan did not expose ScanresultFolder or isSavingFirstScan; cannot confirm whether CE's SaveFirstScanThread has finished writing .FIRST files." or nil,
            start_address = toHex(job.start_address), end_address = toHex(job.end_address),
            alignment = job.alignment, elapsed_ms = elapsedMs, progress = progress, hint = initSkippedReason,
        }
    end

    function commandHandlers.scan_all(params)
        local vtype = params.type or "dword"
        local sp = (vtype == "byte" or vtype == "word" or vtype == "dword" or vtype == "qword" or vtype == "float" or vtype == "double" or vtype == "string") and VT_SPEC[vtype] or nil
        if not sp then return errResp("Unknown scan type: " .. tostring(vtype)) end
        if params.value == nil then return errResp("No value provided") end
        local window, wErr = regUtil.chooseWindow(params); if not window then return errResp(wErr) end

        scanLife.cleanup()
        local okCreate, ms = pcall(createMemScan)
        if not okCreate or not ms then return errResp("Failed to create MemScan: " .. tostring(ms)) end
        local ok64, v64 = pcall(targetIs64Bit)
        local is64 = ok64 and (v64 == true) or false
        local _, stopAddr = computeSizedRange(window.start, window.size, computeCeStopCeiling(is64), is64)
        local varType = rawget(_G, sp[1])
        local okScan, scanErr = pcall(function()
            ms.firstScan(soExactValue, varType, rtRounded, tostring(params.value), nil, window.start, stopAddr, params.protection or "+W-C", fsmNotAligned, "1", false, false, false, false)
            ms.waitTillDone()
        end)
        if not okScan then safeDestroy(ms); return errResp("scan_all failed: " .. tostring(scanErr)) end
        local fl, count, flErr = initFoundList(ms)
        if not fl then safeDestroy(ms); return errResp("scan_all failed: " .. tostring(flErr)) end
        serverState.scan_memscan, serverState.scan_foundlist, serverState.scan_pid, serverState.scan_vtype = ms, fl, getOpenedProcessID() or 0, vtype
        serverState.scan_unicode, serverState.scan_case_sensitive = false, false
        return {
            success = true, count = count, start_address = toHex(window.start), scanned_addresses = window.size,
            max_scan_budget = MAX_SCAN_BUDGET, auto_window = not window.explicit, truncated = window.truncated, next_start_address = toHex(window.next_start),
        }
    end

    function commandHandlers.start_mem_scan(params)
        local pid = getOpenedProcessID() or 0; if pid <= 0 then return errResp("No process attached") end
        local pendingTotal, pendingDraining = scanLife.countPending()
        if pendingDraining > 0 or pendingTotal >= 2 then
            return { success = false, pending_cancelled_scans = pendingTotal, draining = pendingDraining > 0, error = "A previously released MemScan is still draining in CE (pending_cancelled_scans=" .. tostring(pendingTotal) .. "). Wait until poll_mem_scan reports pending_cancelled_scans=0 before starting another full-process scan." }
        end
        if serverState.async_scan and not serverState.async_scan.done then
            local activeMs = serverState.async_scan.memscan
            if params.replace == true then
                if not (activeMs and type(activeMs.terminateScan) == "function") then
                    return { success = false, job_id = serverState.async_scan.id, status = "running", draining = false, error = "Cannot replace in-flight MemScan (job_id=" .. tostring(serverState.async_scan.id) .. ") because this Cheat Engine version does not expose MemScan.terminateScan; wait for poll_mem_scan status='done' or call cancel_mem_scan and wait until pending_cancelled_scans=0." }
                end
                scanLife.cleanup()
            else
                return { success = false, job_id = serverState.async_scan.id, status = "running", error = "A background MemScan is already running (job_id=" .. tostring(serverState.async_scan.id) .. "). Call poll_mem_scan, cancel_mem_scan, or pass replace=true." }
            end
        end

        local ok64, v64 = pcall(targetIs64Bit); local is64 = ok64 and (v64 == true) or false
        local varType, vtypeName, isUnicode = resolveMemScanVarType(params.type, is64)
        if not varType then return errResp("Unknown scan type: " .. tostring(params.type)) end
        local scanOptName = tostring(params.scan_option or "exact"):lower()
        local optSpec = START_OPTS[scanOptName]; if not optSpec then return errResp("Unknown scan_option: " .. tostring(params.scan_option)) end
        local scanOpt, needsValue1, needsValue2 = rawget(_G, optSpec[1]), optSpec[2], optSpec[3]
        if scanOpt == nil then return errResp("Cheat Engine scan option constant unavailable for: " .. scanOptName) end
        if needsValue1 and (params.value == nil or params.value == "") then return errResp("scan_option '" .. scanOptName .. "' requires a value") end
        if needsValue2 and (params.value2 == nil or params.value2 == "") then return errResp("scan_option 'between' requires value2") end
        local alignType, alignParam, alignNum = resolveMemScanAlignment(params.alignment, vtypeName)
        if not alignType then return errResp("alignment must be 1, 2, 4, 8, or 16") end

        local ceStopCeiling, defaultEnd, startAddr = computeCeStopCeiling(is64), is64 and 0x7FFFFFFFFFFF or 0xFFFFFFFF, 0
        if params.start_address ~= nil and params.start_address ~= "" then
            startAddr = parseAddressValue(params.start_address); if not startAddr then return errResp("Invalid start_address: " .. tostring(params.start_address)) end
        end
        local endAddr, ceStopAddr = defaultEnd, defaultEnd
        if params.end_address ~= nil and params.end_address ~= "" then
            endAddr = parseAddressValue(params.end_address); if not endAddr then return errResp("Invalid end_address: " .. tostring(params.end_address)) end
            if is64 and endAddr < 0 then ceStopAddr = (endAddr ~= -1) and (endAddr + 1) or -1
            else ceStopAddr = (endAddr < ceStopCeiling) and (endAddr + 1) or ceStopCeiling end
        elseif params.size ~= nil and tonumber(params.size) and tonumber(params.size) > 0 then
            endAddr, ceStopAddr = computeSizedRange(startAddr, mfloor(tonumber(params.size)), ceStopCeiling, is64)
        else ceStopAddr = (endAddr < ceStopCeiling) and (endAddr + 1) or ceStopCeiling end
        local badOrder
        if is64 and mtype(endAddr) == "integer" and mtype(startAddr) == "integer" then badOrder = math.ult(endAddr, startAddr)
        else badOrder = endAddr < startAddr end
        if badOrder then return errResp("end_address must be >= start_address") end

        local input1, input2, isHex, normErr = normalizeMemScanPair(needsValue1 and params.value or nil, needsValue2 and params.value2 or nil, vtypeName, params.hex == true)
        if normErr then return errResp(normErr) end
        local protect, onlyOne, caseSensitive, waitMs = tostring(params.protection or "+W-C"), params.only_one == true, params.case_sensitive == true, clampInt(params.wait_ms, 2000, 0, 10000)

        scanLife.cleanup()
        local okCreate, ms = pcall(createMemScan)
        if not okCreate or not ms then return errResp("Failed to create MemScan: " .. tostring(ms)) end
        if params.mem_private ~= nil or params.mem_image ~= nil or params.mem_mapped ~= nil then
            if type(ms.setSpecialScanOptionsOverride) ~= "function" then safeDestroy(ms); return errResp("This Cheat Engine version does not support MemScan.setSpecialScanOptionsOverride; cannot apply mem_private/mem_image/mem_mapped filter") end
            local opts = {}
            if params.mem_private ~= nil then opts.MEM_PRIVATE = params.mem_private == true end
            if params.mem_image ~= nil then opts.MEM_IMAGE = params.mem_image == true end
            if params.mem_mapped ~= nil then opts.MEM_MAPPED = params.mem_mapped == true end
            local okOv, ovErr = pcall(function() ms.setSpecialScanOptionsOverride(opts) end)
            if not okOv then safeDestroy(ms); return errResp("setSpecialScanOptionsOverride failed: " .. tostring(ovErr)) end
        end
        if onlyOne then pcall(function() if type(ms.setOnlyOneResult) == "function" then ms.setOnlyOneResult(true) else ms.OnlyOneResult = true end end) end

        serverState.async_scan_generation = (serverState.async_scan_generation or 0) + 1
        local job = {
            id = serverState.async_scan_generation, pid = pid, memscan = ms, foundlist = nil,
            done = false, finalized = false, cancelled = false, state = "running",
            scan_option = scanOptName, only_one = onlyOne, is_unicode = isUnicode, case_sensitive = caseSensitive,
            start_address = startAddr, end_address = endAddr, alignment = alignNum,
            peak_results_found = nil, completed_results_found = nil, started_at = getTickCount(), completed_at = nil,
        }
        serverState.async_scan, serverState.scan_pid, serverState.scan_vtype = job, pid, vtypeName
        serverState.scan_unicode, serverState.scan_case_sensitive = isUnicode, caseSensitive
        attachAsyncScanCallbacks(ms, job)

        local okStart, startErr = pcall(function()
            ms.firstScan(scanOpt, varType, rtRounded, needsValue1 and input1 or "", needsValue2 and input2 or nil, startAddr, ceStopAddr, protect, alignType, alignParam, isHex, false, isUnicode, caseSensitive)
        end)
        if not okStart then
            serverState.async_scan, serverState.scan_pid, serverState.scan_vtype, serverState.scan_unicode, serverState.scan_case_sensitive = nil, nil, nil, false, false
            safeDestroy(ms); return errResp("start_mem_scan failed: " .. tostring(startErr))
        end
        local okPump, pumpErr = pumpUntilScanDone(job, waitMs)
        if not okPump then return { success = false, process_changed = true, error = pumpErr } end
        return finalizeAsyncScanJob(job, params.force_initialize == true, params.auto_init_limit)
    end

    function commandHandlers.poll_mem_scan(params)
        local ctxOk, ctxErr = scanLife.ensureProcessContext()
        if not ctxOk then return { success = false, status = "idle", error = ctxErr } end
        local job = serverState.async_scan
        if not job then
            local pendingTotal, pendingDraining = scanLife.countPending()
            return { success = true, status = "idle", foundlist_initialized = serverState.scan_foundlist ~= nil, pending_cancelled_scans = pendingTotal, draining_scans = pendingDraining }
        end
        local okPump, pumpErr = pumpUntilScanDone(job, clampInt(params.wait_ms, 0, 0, 10000))
        if not okPump then return { success = false, status = "idle", process_changed = true, error = pumpErr } end
        return finalizeAsyncScanJob(job, params.force_initialize == true, params.auto_init_limit)
    end

    function commandHandlers.cancel_mem_scan(params)
        local job = serverState.async_scan
        if not job and not serverState.scan_memscan and not serverState.scan_foundlist then
            local pendingTotal, pendingDraining = scanLife.countPending()
            return {
                success = true, cancelled = false, released = false, draining = pendingDraining > 0, pending_cancelled_scans = pendingTotal,
                message = pendingDraining > 0 and "No active scan, but a previously released scan is still draining in CE" or "No active or retained scan objects",
            }
        end
        local wasRunning, cleaned = (job ~= nil and not job.done), scanLife.cleanup()
        local pendingTotal, isDraining = scanLife.countPending(), (cleaned.draining == true)
        return {
            success = true, cancelled = not isDraining, released = true, was_running = wasRunning, native_terminated = not isDraining,
            draining = isDraining, released_scan_objects = cleaned.memscan + cleaned.foundlist, pending_cancelled_scans = pendingTotal,
            note = isDraining and "Scan handle was detached and is draining in the background (waiting for scanner or SaveFirstScanThread) until it can self-destroy safely off the UI thread." or nil,
        }
    end

    function commandHandlers.get_scan_results(params)
        local ctxOk, ctxErr = scanLife.ensureProcessContext(); if not ctxOk then return errResp(ctxErr) end
        if serverState.async_scan and not serverState.async_scan.done then return errResp("Background MemScan is still running; wait for poll_mem_scan status='done' first.") end
        local max, offset, timeBudgetMs = clampInt(params.max, 100, 1, 10000), clampInt(params.offset, 0, 0), clampInt(params.time_budget_ms, 3000, 100, 10000)
        if not serverState.scan_foundlist and serverState.async_scan and serverState.async_scan.done then
            local res = finalizeAsyncScanJob(serverState.async_scan, params.force_initialize == true, params.auto_init_limit)
            if not res.success then return res end
            if not res.foundlist_initialized then return { success = false, error = res.hint or "FoundList is not initialized yet", results_found = res.results_found, foundlist_initialized = false } end
        elseif not serverState.scan_foundlist and serverState.scan_memscan then
            local progress, lim = readMemScanProgress(serverState.scan_memscan), clampInt(params.auto_init_limit, MAX_AUTO_INIT_FOUNDLIST, 0, 5000000)
            local rf = progress and progress.results_found or nil
            if params.force_initialize ~= true and rf ~= nil and rf > lim then
                return { success = false, error = sformat("Found %d results (> auto_init_limit %d); narrow with next_scan or call get_scan_results(force_initialize=true).", rf, lim), results_found = rf, foundlist_initialized = false }
            end
            local newFl, _, flErr = initFoundList(serverState.scan_memscan)
            if not newFl then return errResp("FoundList initialize failed: " .. tostring(flErr)) end
            serverState.scan_foundlist = newFl
        end
        local fl = serverState.scan_foundlist
        if not fl then return errResp("No scan results. Run scan_all or start_mem_scan first.") end
        local total = fl.getCount()
        if offset >= total then return { success = true, results = {}, total = total, offset = offset, returned = 0, next_offset = total, truncated = false } end
        local results, okP, p = {}, pcall(getOpenedProcessID)
        local expectedPid, endIdx = okP and (p or 0) or 0, mmin(total - 1, offset + max - 1)
        local started, truncatedByBudget, lastReadIdx = getTickCount(), false, offset - 1
        local lastYield = started
        for i = offset, endIdx do
            if i > offset and ((i - offset) & 255) == 0 then
                if tickDiffMs(getTickCount(), started) > timeBudgetMs then truncatedByBudget = true; break end
                local pidChanged; lastYield, pidChanged = maybePumpUi(lastYield, 25, expectedPid)
                if pidChanged then scanLife.cleanup(); if invalidateScanCaches then invalidateScanCaches() end; return { success = false, process_changed = true, error = "Target process changed while reading scan results; partial results discarded" } end
            end
            local addrStr = fl.getAddress(i)
            if addrStr and ssub(addrStr, 1, 2) ~= "0x" and ssub(addrStr, 1, 2) ~= "0X" then addrStr = "0x" .. addrStr end
            results[#results + 1] = { address = addrStr, value = fl.getValue(i) }
            lastReadIdx = i
        end
        local nextOffset = lastReadIdx + 1
        return { success = true, results = json.array(results), total = total, offset = offset, returned = #results, next_offset = nextOffset, truncated = truncatedByBudget or (nextOffset < total) }
    end

    function commandHandlers.next_scan(params)
        local ctxOk, ctxErr = scanLife.ensureProcessContext(); if not ctxOk then return errResp(ctxErr) end
        if serverState.async_scan and not serverState.async_scan.done then return errResp("Background MemScan is still running; wait for poll_mem_scan status='done' first.") end
        if serverState.async_scan and serverState.async_scan.only_one then return errResp("Cannot run next_scan on an only_one scan; start a regular MemScan instead.") end
        if not serverState.scan_memscan and serverState.async_scan and serverState.async_scan.done and serverState.async_scan.memscan then
            local doneJob = serverState.async_scan
            if not doneJob.finalized then pcall(function() doneJob.memscan.waitTillDone() end); doneJob.finalized = true end
            serverState.scan_memscan = doneJob.memscan
        end
        local ms = serverState.scan_memscan; if not ms then return errResp("No previous scan. Run scan_all or start_mem_scan first.") end
        local scanType = tostring(params.scan_type or "exact"):lower()
        local optSpec = NEXT_OPTS[scanType]; if not optSpec then return errResp("Unknown scan_type: " .. tostring(scanType)) end
        local scanOpt, needsValue, needsValue2 = rawget(_G, optSpec[1]), optSpec[2], optSpec[3]
        if needsValue and params.value == nil then return errResp("scan_type '" .. scanType .. "' requires a value") end
        if needsValue2 and params.value2 == nil then return errResp("scan_type 'between' requires value2") end
        local isUnicode, caseSensitive = serverState.scan_unicode == true, serverState.scan_case_sensitive == true
        local input1, input2, isHex, normErr = normalizeMemScanPair(needsValue and params.value or nil, needsValue2 and params.value2 or nil, serverState.scan_vtype or "dword", params.hex == true)
        if normErr then return errResp(normErr) end

        local job = serverState.async_scan
        if job and job.memscan == ms then
            local waitMs, waitStarted = clampInt(params.wait_ms, 2000, 0, 10000), getTickCount()
            if scanLife.isSaving(job) then
                while scanLife.isSaving(job) and tickDiffMs(getTickCount(), waitStarted) < waitMs do
                    if processMessages then pcall(processMessages) end
                    local stillOk, stillErr = scanLife.ensureProcessContext(); if not stillOk then return { success = false, process_changed = true, error = stillErr } end
                    if not scanLife.isSaving(job) then break end
                    if sleep then pcall(sleep, 10) end
                end
                local stillOk, stillErr = scanLife.ensureProcessContext(); if not stillOk then return { success = false, process_changed = true, error = stillErr } end
                if scanLife.isSaving(job) then
                    return { success = true, job_id = job.id, status = "saving_first_scan", saving_first_scan = true, saving_first_scan_state = "saving", retry_after_ms = 250, note = "CE SaveFirstScanThread is still copying first-scan results to disk; retry next_scan shortly without blocking CE UI." }
                end
            end
            safeDestroy(serverState.scan_foundlist); serverState.scan_foundlist = nil
            job.foundlist, job.done, job.finalized, job.has_refined, job.state, job.scan_option = nil, false, false, true, "running", scanType
            job.peak_results_found, job.completed_results_found, job.started_at, job.completed_at = nil, nil, getTickCount(), nil
            attachAsyncScanCallbacks(ms, job)
            local okNext, nextErr = pcall(function() ms.nextScan(scanOpt, rtRounded, needsValue and input1 or nil, needsValue2 and input2 or nil, isHex, false, isUnicode, caseSensitive, false) end)
            if not okNext then job.done, job.finalized, job.state = true, true, "error"; return errResp("next_scan failed: " .. tostring(nextErr)) end
            local okPump, pumpErr = pumpUntilScanDone(job, mmax(0, waitMs - tickDiffMs(getTickCount(), waitStarted)))
            if not okPump then return { success = false, process_changed = true, error = pumpErr } end
            return finalizeAsyncScanJob(job, params.force_initialize == true, params.auto_init_limit)
        end

        safeDestroy(serverState.scan_foundlist); serverState.scan_foundlist = nil
        local okScan, scanErr = pcall(function()
            ms.nextScan(scanOpt, rtRounded, needsValue and input1 or nil, needsValue2 and input2 or nil, isHex, false, isUnicode, caseSensitive, false)
            ms.waitTillDone()
        end)
        if not okScan then return errResp("next_scan failed: " .. tostring(scanErr)) end
        local fl, count, flErr = initFoundList(ms)
        if not fl then return errResp("next_scan foundlist failed: " .. tostring(flErr)) end
        serverState.scan_foundlist = fl
        return { success = true, count = count, results_found = count, count_authoritative = true, foundlist_initialized = true }
    end
end

-- ============================================================================
-- COMMAND HANDLERS - DISASSEMBLY & FUNCTION ANALYSIS
-- ============================================================================
do
    function commandHandlers.disassemble(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local count = clampInt(params.count, 20, 1, 1000)
        local okBulk, bulkBytes = pcall(readBytes, addr, count * 15, true); if not okBulk then bulkBytes = nil end
        local instructions, cur = {}, addr
        for _ = 1, count do
            local ok, disasm = pcall(disassemble, cur); if not ok or not disasm then break end
            local instSize, relOff = getInstructionSize(cur) or 1, cur - addr
            local bytesStr
            if bulkBytes and (relOff + instSize) <= #bulkBytes then bytesStr = formatBytesHex(bulkBytes, relOff + 1, instSize)
            else local instBytes = readBytes(cur, instSize, true) or {}; bytesStr = formatBytesHex(instBytes, 1, #instBytes) end
            instructions[#instructions + 1] = { address = toHex(cur), offset = relOff, size = instSize, bytes = bytesStr, instruction = disasm }
            cur = cur + instSize
        end
        return { success = true, start_address = toHex(addr), count = #instructions, instructions = instructions }
    end

    function commandHandlers.get_instruction_info(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local ok, disasm = pcall(disassemble, addr)
        if not ok or not disasm then return errResp("Failed to disassemble at " .. toHex(addr)) end
        local size = getInstructionSize(addr)
        local bytes, prevAddr = readBytes(addr, size or 1, true) or {}, getPreviousOpcode(addr)
        return { success = true, address = toHex(addr), instruction = disasm, size = size, bytes = formatBytesHex(bytes, 1, #bytes), previous_instruction = prevAddr and toHex(prevAddr) or nil }
    end

    local function findFunctionStart(addr, maxSearch)
        maxSearch = clampInt(maxSearch, 4096, 0, 1048576)
        local is64, top, remaining, readAnything = targetIs64Bit(), addr, maxSearch + 1, false
        while remaining > 0 do
            local thisCount = mmin(0x1000, remaining)
            -- Clamp low user-space addresses at 0 without breaking high-bit signed-negative kernel addresses.
            if top >= 0 and (top - thisCount + 1) < 0 then thisCount = top + 1; if thisCount <= 0 then break end end
            local chunkStart = top - thisCount + 1
            local okBlock, block = pcall(readBytes, chunkStart, thisCount + 3, true)
            if not okBlock or not block then break end
            readAnything = true
            for i = thisCount, 1, -1 do
                local b1, b2, b3, b4 = block[i], block[i + 1], block[i + 2], block[i + 3]
                if b1 == 0x55 and b2 == 0x8B and b3 == 0xEC then return chunkStart + i - 1, "x86_standard" end
                if is64 and b1 == 0x55 and b2 == 0x48 and b3 == 0x89 and b4 == 0xE5 then return chunkStart + i - 1, "x64_standard" end
                if is64 and b1 == 0x48 and b2 == 0x83 and b3 == 0xEC then return chunkStart + i - 1, "x64_leaf" end
            end
            remaining = remaining - thisCount
            if top >= 0 and chunkStart == 0 then break end
            top = chunkStart - 1
        end
        if not readAnything then return nil, nil, "Could not read memory around " .. toHex(addr) end
        return nil, nil, nil
    end

    local function findFunctionEnd(funcStart, maxSearch)
        maxSearch = clampInt(maxSearch, 4096, 0, 1048576); if maxSearch <= 0 then return nil end
        local okBlock, block = pcall(readBytes, funcStart, maxSearch, true)
        if not okBlock or not block then return nil end
        local offset, n = 0, #block
        while offset < n do
            local b = block[offset + 1]; if b == 0xC3 or b == 0xC2 then return funcStart + offset end
            local size = getInstructionSize(funcStart + offset); if not size or size == 0 then return nil end
            offset = offset + size
        end
        return nil
    end

    function commandHandlers.find_function_boundaries(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local maxSearch, is64 = params.max_search or 4096, targetIs64Bit()
        local funcStart, prologueType, startErr = findFunctionStart(addr, maxSearch)
        if startErr then return { success = false, error = startErr, query_address = toHex(addr) } end
        local funcEnd = funcStart and findFunctionEnd(funcStart, maxSearch) or nil
        return {
            success = true, found = funcStart ~= nil, query_address = toHex(addr),
            function_start = funcStart and toHex(funcStart) or nil, function_end = funcEnd and toHex(funcEnd) or nil,
            function_size = (funcStart and funcEnd) and (funcEnd - funcStart + 1) or nil,
            prologue_type = prologueType, arch = is64 and "x64" or "x86",
            note = not funcStart and "No standard function prologue found within search range" or nil,
        }
    end

    function commandHandlers.analyze_function(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local is64, maxInst, bodyLimit = targetIs64Bit(), clampInt(params.max_instructions, 2000, 1, 20000), clampInt(params.max_bytes, 0x2000, 0x100, 0x10000)
        local funcStart, prologueType, startErr = findFunctionStart(addr, params.max_search or 4096)
        if not funcStart then return { success = false, error = startErr or "Could not find function start", arch = is64 and "x64" or "x86", query_address = toHex(addr) } end
        local okBody, body = pcall(readBytes, funcStart, bodyLimit, true)
        if not okBody or not body then return { success = false, error = "Could not read function body at " .. toHex(funcStart), arch = is64 and "x64" or "x86", function_start = toHex(funcStart) } end
        local calls, funcEnd, offset, instCount, truncated, n = {}, nil, 0, 0, false, #body
        while offset < n do
            if instCount >= maxInst then truncated = true; break end
            instCount = instCount + 1
            local cur = funcStart + offset
            local instSize = getInstructionSize(cur); if not instSize or instSize == 0 then break end
            local b1 = body[offset + 1]; if b1 == 0xC3 or b1 == 0xC2 then funcEnd = cur; break end
            if b1 == 0xE8 and body[offset + 5] then
                local rel = body[offset + 2] + body[offset + 3] * 0x100 + body[offset + 4] * 0x10000 + body[offset + 5] * 0x1000000
                if rel >= 0x80000000 then rel = rel - 0x100000000 end
                calls[#calls + 1] = { call_site = toHex(cur), target = toHex(cur + 5 + rel), type = "relative" }
            elseif b1 == 0xFF then
                local b2 = body[offset + 2]
                if b2 and b2 >= 0x10 and b2 <= 0x1F then
                    local okD, disasm = pcall(disassemble, cur)
                    calls[#calls + 1] = { call_site = toHex(cur), instruction = (okD and disasm) or "???", type = "indirect" }
                end
            end
            offset = offset + instSize
        end
        return {
            success = true, function_start = toHex(funcStart), function_end = funcEnd and toHex(funcEnd) or nil,
            prologue_type = prologueType, arch = is64 and "x64" or "x86", instructions_analyzed = instCount,
            bytes_analyzed = offset, truncated = truncated or (funcEnd == nil), call_count = #calls, calls = calls,
        }
    end
end

-- ============================================================================
-- COMMAND HANDLERS - BREAKPOINTS (UNIFIED EXECUTE & DATA)
-- ============================================================================
do
    local BP_REGS = { RAX=true,RBX=true,RCX=true,RDX=true,RSI=true,RDI=true,RBP=true,RSP=true,RIP=true,R8=true,R9=true,R10=true,R11=true,R12=true,R13=true,R14=true,R15=true,EAX=true,EBX=true,ECX=true,EDX=true,ESI=true,EDI=true,EBP=true,ESP=true,EIP=true }
    local BP_OPS = { eq=true, ne=true, lt=true, le=true, gt=true, ge=true, ["in"]=true, mask_eq=true }

    local function parseBpNumber(v)
        if type(v) == "number" then return v end
        if type(v) ~= "string" then return nil end
        local text = smatch(v, "^%s*(.-)%s*$"); local hex = smatch(text, "^0[xX](%x+)$")
        return hex and tonumber(hex, 16) or tonumber(text)
    end
    local function normBpReg(v) if type(v) ~= "string" then return nil end; local n = v:upper(); return BP_REGS[n] and n or nil end

    local function normalizeBreakpointConditions(rawConditions)
        if rawConditions == nil then return {} end
        if type(rawConditions) ~= "table" then return nil, "conditions must be an array" end
        if rawConditions.kind ~= nil then rawConditions = { rawConditions } end
        local count, listErr = boundedArrayLength(rawConditions, "conditions", 32)
        if not count then return nil, listErr end
        local conditions = {}
        for index, raw in ipairs(rawConditions) do
            if type(raw) ~= "table" then return nil, "condition #" .. index .. " must be an object" end
            local c = { kind = tostring(raw.kind or "register"):lower(), operator = tostring(raw.operator or "eq"):lower() }
            if not BP_OPS[c.operator] then return nil, "condition #" .. index .. " has unsupported operator: " .. c.operator end
            if c.kind == "register" then
                c.register = normBpReg(raw.register); if not c.register then return nil, "condition #" .. index .. " has an invalid register" end
            elseif c.kind == "memory" then
                c.base_register, c.address = normBpReg(raw.base_register or raw.register), parseAddressValue(raw.address)
                if not c.base_register and not c.address then return nil, "condition #" .. index .. " needs base_register or address" end
                if raw.offset ~= nil then c.offset = parseIntegerValue(raw.offset); if c.offset == nil then return nil, "condition #" .. index .. " has invalid offset" end else c.offset = 0 end
                local sz = 1; if raw.size ~= nil then sz = parseIntegerValue(raw.size) end
                if sz ~= 1 and sz ~= 2 and sz ~= 4 and sz ~= 8 then return nil, "condition #" .. index .. " size must be 1, 2, 4, or 8" end
                c.size = sz
            else return nil, "condition #" .. index .. " has unsupported kind: " .. c.kind end
            if c.operator == "in" then
                local valueCount, valueErr = boundedArrayLength(raw.values, "condition #" .. index .. " values", 256)
                if not valueCount then return nil, valueErr end
                if valueCount == 0 then return nil, "condition #" .. index .. " operator 'in' needs values" end
                c.values = {}
                for vi, rv in ipairs(raw.values) do local val = parseBpNumber(rv); if val == nil then return nil, "condition #" .. index .. " has invalid values[" .. vi .. "]" end; c.values[vi] = val end
            elseif c.operator == "mask_eq" then
                c.value, c.mask = parseIntegerValue(raw.value ~= nil and raw.value or raw.equals), parseIntegerValue(raw.mask)
                if c.value == nil or c.mask == nil then return nil, "condition #" .. index .. " operator 'mask_eq' requires integer value and mask" end
            else
                c.value = parseBpNumber(raw.value ~= nil and raw.value or raw.equals)
                if c.value == nil then return nil, "condition #" .. index .. " needs a numeric value" end
            end
            conditions[index] = c
        end
        return conditions
    end

    local function readBpReg(name)
        local v = _G[name]; if v == nil then return nil, "register " .. tostring(name) .. " is unavailable" end
        v = tonumber(v); if v == nil then return nil, "register " .. tostring(name) .. " is not numeric" end
        return v
    end

    local function readBpUnsigned(addr, size)
        local ok, bytes = pcall(readBytes, addr, size, true)
        if not ok or type(bytes) ~= "table" or #bytes < size then return nil, "failed to read " .. size .. " byte(s) at " .. toHex(addr) end
        local val = 0; for i = size, 1, -1 do val = val * 0x100 + (tonumber(bytes[i]) or 0) end
        return val
    end

    local function compareBpValue(actual, c)
        local op = c.operator
        if op == "eq" then return actual == c.value elseif op == "ne" then return actual ~= c.value
        elseif op == "lt" then return actual < c.value elseif op == "le" then return actual <= c.value
        elseif op == "gt" then return actual > c.value elseif op == "ge" then return actual >= c.value
        elseif op == "mask_eq" then return (actual & c.mask) == (c.value & c.mask)
        elseif op == "in" then for i = 1, #c.values do if actual == c.values[i] then return true end end end
        return false
    end

    local function evalBpConditions(conditions)
        local obs = {}
        for idx = 1, #conditions do
            local c, actual, readErr = conditions[idx], nil, nil
            if c.kind == "register" then actual, readErr = readBpReg(c.register)
            else
                local addr = c.address
                if c.base_register then local base; base, readErr = readBpReg(c.base_register); if base then addr = base + c.offset end else addr = addr + c.offset end
                if not readErr then actual, readErr = readBpUnsigned(addr, c.size) end
            end
            if readErr then return false, readErr, obs end
            obs[idx] = { index = idx, kind = c.kind, actual = toHex(actual) }
            if not compareBpValue(actual, c) then return false, nil, obs end
        end
        return true, nil, obs
    end

    local function buildBpOptions(params)
        local conditions, err = normalizeBreakpointConditions(params.conditions); if not conditions then return nil, err end
        local oneShot = params.one_shot ~= false
        return {
            capture_registers = params.capture_registers ~= false, capture_stack = params.capture_stack == true,
            stack_depth = clampInt(params.stack_depth, 16, 1, MAX_BP_STACK_DEPTH), one_shot = oneShot,
            max_hits = oneShot and 1 or clampInt(params.max_hits, 0, 0, MAX_BP_HITS),
            max_triggers = clampInt(params.max_triggers, 256, 0, 10000), conditions = conditions,
        }
    end

    local function runBpCallback(bpId, expectedAddr, expectedGen, buildHit)
        local retireReason = nil
        local okBody, bodyErr = pcall(function()
            local bp = serverState.breakpoints[bpId]
            if not bp or bp.address ~= expectedAddr or bp.generation ~= expectedGen then return end
            bp.trigger_count = (bp.trigger_count or 0) + 1
            local matched, condErr, obs = evalBpConditions(bp.conditions or {})
            if condErr then
                bp.callback_errors = (bp.callback_errors or 0) + 1
                bpUtil.recordHit(bpId, { id = bpId, address = toHex(bp.address), timestamp = os.time(), breakpoint_type = "condition_error", error = condErr, trigger_count = bp.trigger_count })
                retireReason = "condition_error"; return
            end
            if matched then
                bp.matched_count = (bp.matched_count or 0) + 1
                local hit = buildHit(bp, obs)
                hit.trigger_count, hit.matched_count, hit.condition_observations = bp.trigger_count, bp.matched_count, obs
                bpUtil.recordHit(bpId, hit)
                if bp.one_shot or (bp.max_hits > 0 and bp.matched_count >= bp.max_hits) then retireReason = bp.one_shot and "one_shot_complete" or "max_hits_reached" end
            end
            if not retireReason and bp.max_triggers > 0 and bp.trigger_count >= bp.max_triggers then retireReason = "max_triggers_reached" end
        end)
        if not okBody then
            local bp = serverState.breakpoints[bpId]
            if bp then
                bp.callback_errors = (bp.callback_errors or 0) + 1
                bpUtil.recordHit(bpId, { id = bpId, address = toHex(bp.address), timestamp = os.time(), breakpoint_type = "callback_error", error = tostring(bodyErr), trigger_count = bp.trigger_count or 0 })
                retireReason = "callback_error"
            end
        end
        if retireReason then
            local retired, rErr = bpUtil.retireById(bpId, retireReason)
            if not retired then local bp = serverState.breakpoints[bpId]; if bp then bp.retire_error, bp.retirement_pending = rErr or "auto-retirement failed", true end; return 0 end
        end
        local okCont, contErr = pcall(debug_continueFromBreakpoint, co_run)
        if not okCont then local bp = serverState.breakpoints[bpId] or serverState.breakpoint_results[bpId]; if bp then bp.continue_error = tostring(contErr) end; return 0 end
        return 1
    end

    local function prepareBpInstall(addr, bpId)
        local pid, ctxErr = bpUtil.ensureProcessContext(); if not pid then return nil, ctxErr end
        if pid <= 0 then return nil, "No process attached" end
        -- Preflight: never invoke debug_setBreakpoint when debugger is not started (blocks CE main thread).
        local started, dbgErr = bpUtil.getDebuggerState()
        if started ~= true then return nil, dbgErr or "Debugger is not started. Start debugging in CE first (debugProcess() in CE's Lua console), finish attachment, then retry. MCP does not auto-start the debugger." end
        local _, addrFails = bpUtil.clearByAddress(addr, true)
        if #addrFails > 0 then return nil, "Failed to remove existing breakpoint at address: " .. tostring(addrFails[1].error) end
        if serverState.breakpoints[bpId] then
            local removed, rErr = bpUtil.clearById(bpId, true); if not removed then return nil, "Failed to replace breakpoint id '" .. bpId .. "': " .. tostring(rErr) end
        elseif serverState.breakpoint_results[bpId] or serverState.breakpoint_hits[bpId] then bpUtil.clearById(bpId, false) end
        local already, listErr = bpUtil.isCeInstalled(addr)
        if already == nil then return nil, "Cannot verify CE breakpoint list: " .. tostring(listErr) end
        if already then return nil, "An unmanaged CE breakpoint already exists at " .. toHex(addr) end
        return pid
    end

    local function verifyBpInstall(bpId, addr, callOk, callResult)
        if not serverState.breakpoints[bpId] and serverState.breakpoint_results[bpId] then return true end
        local installed, vErr = bpUtil.isCeInstalled(addr)
        if installed == true then
            if not callOk or callResult == false then return true, "CE breakpoint list confirms installation despite API return: " .. tostring(callResult) end
            return true
        end
        if installed == false then bpUtil.clearById(bpId, false); return false, (not callOk and tostring(callResult)) or ("CE breakpoint list does not contain " .. toHex(addr)), false end
        local bp = serverState.breakpoints[bpId]; if bp then bp.install_verification_error = vErr end
        return false, "Could not verify breakpoint installation: " .. tostring(vErr), true
    end

    local function installBreakpoint(params, isData)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local accessType, size, bpTrigger = nil, 1, bptExecute
        if isData then
            accessType, size = tostring(params.access_type or "w"):lower(), mfloor(tonumber(params.size) or 4)
            if accessType ~= "r" and accessType ~= "w" and accessType ~= "rw" then return errResp("access_type must be 'r', 'w', or 'rw'") end
            if size ~= 1 and size ~= 2 and size ~= 4 and size ~= 8 then return errResp("Hardware data breakpoint size must be 1, 2, 4, or 8") end
            if size == 8 and not targetIs64Bit() then return errResp("8-byte hardware data breakpoints require a 64-bit target") end
            if addr % size ~= 0 then return errResp("Hardware data breakpoint address must be naturally aligned to size") end
            bpTrigger = (accessType == "w") and bptWrite or bptAccess
        end
        local bpId = params.id or tostring(addr)
        local options, optErr = buildBpOptions(params); if not options then return errResp(optErr) end
        local processId, prepErr = prepareBpInstall(addr, bpId); if not processId then return errResp(prepErr) end
        local slot = nil; for i = 1, 4 do if not serverState.hw_bp_slots[i] then slot = i; break end end
        if not slot then return errResp("No free hardware breakpoint slots (max 4 debug registers)") end

        serverState.breakpoint_hits[bpId], serverState.breakpoint_results[bpId] = {}, nil
        serverState.breakpoint_generation = serverState.breakpoint_generation + 1
        local generation = serverState.breakpoint_generation
        serverState.hw_bp_slots[slot] = { id = bpId, address = addr }
        serverState.breakpoints[bpId] = {
            address = addr, slot = slot, type = isData and "data" or "execute", access_type = accessType, watch_size = isData and size or nil,
            active = true, process_id = processId, generation = generation, created_at = os.time(),
            trigger_count = 0, matched_count = 0, callback_errors = 0, capture_registers = options.capture_registers, capture_stack = options.capture_stack,
            stack_depth = options.stack_depth, one_shot = options.one_shot, max_hits = options.max_hits, max_triggers = options.max_triggers, conditions = options.conditions,
        }

        local okSet, setRes = pcall(debug_setBreakpoint, addr, size, bpTrigger, bpmDebugRegister, function()
            return runBpCallback(bpId, addr, generation, function(activeBp)
                local hitData
                if isData then
                    local arch, instr = getArchInfo(), "???"
                    if arch.instPtr then local okD, d = pcall(disassemble, arch.instPtr); if okD and d then instr = d end end
                    local val, valErr = readBpUnsigned(addr, size)
                    hitData = { id = bpId, type = "data_" .. accessType, address = toHex(addr), timestamp = os.time(), breakpoint_type = "hardware_data", value = val and toHex(val) or nil, value_error = valErr, instruction = instr, arch = arch.is64bit and "x64" or "x86" }
                else
                    hitData = { id = bpId, address = toHex(addr), timestamp = os.time(), breakpoint_type = "hardware_execute" }
                end
                if activeBp.capture_registers then hitData.registers = captureRegisters() end
                if activeBp.capture_stack then hitData.stack = captureStack(activeBp.stack_depth) end
                return hitData
            end)
        end)

        local installed, installErr, stateRetained = verifyBpInstall(bpId, addr, okSet, setRes)
        if not installed then return { success = false, address = toHex(addr), error = installErr, state_retained = stateRetained == true } end
        local active, result = serverState.breakpoints[bpId] ~= nil, serverState.breakpoint_results[bpId]
        return {
            success = true, id = bpId, address = toHex(addr), slot = active and slot or nil, active = active, access_type = accessType,
            method = "hardware_debug_register", one_shot = options.one_shot, max_hits = options.max_hits, max_triggers = options.max_triggers,
            condition_count = #options.conditions, retired_reason = result and result.retired_reason or nil, install_warning = installErr,
            max_buffered_hits = MAX_BP_HITS, note = (accessType == "r") and "Hardware debug registers cannot trap reads only; this also fires on writes" or nil,
        }
    end

    function commandHandlers.set_breakpoint(params) return installBreakpoint(params, false) end
    function commandHandlers.set_data_breakpoint(params) return installBreakpoint(params, true) end

    function commandHandlers.remove_breakpoint(params)
        local _, ctxErr = bpUtil.ensureProcessContext(); if ctxErr then return errResp(ctxErr) end
        local bpId = params.id
        if bpId and (serverState.breakpoints[bpId] or serverState.breakpoint_results[bpId] or serverState.breakpoint_hits[bpId]) then
            local wasActive, removed, rErr = serverState.breakpoints[bpId] ~= nil, bpUtil.clearById(bpId, true)
            if not removed then return { success = false, id = bpId, error = rErr or "Failed to remove breakpoint", state_retained = true } end
            return { success = true, id = bpId, was_active = wasActive }
        end
        return errResp("Breakpoint not found: " .. tostring(bpId))
    end

    function commandHandlers.get_breakpoint_hits(params)
        local _, ctxErr = bpUtil.ensureProcessContext(); if ctxErr then return errResp(ctxErr) end
        local bpId, clear = params.id, params.clear ~= false
        local maxHits, offset = clampInt(params.max_hits, 200, 1, 2000), clampInt(params.offset, 0, 0)
        local allHits
        if bpId then
            allHits = serverState.breakpoint_hits[bpId] or {}; if clear then serverState.breakpoint_hits[bpId] = {} end
        else
            allHits = {}
            for id, bucket in pairs(serverState.breakpoint_hits) do
                for i = 1, #bucket do allHits[#allHits + 1] = bucket[i] end
                if clear then serverState.breakpoint_hits[id] = {} end
            end
        end
        local totalHits = #allHits
        local hits, lastIdx = {}, mmin(totalHits, offset + maxHits)
        for i = offset + 1, lastIdx do hits[#hits + 1] = allHits[i] end
        local activeBp, completedBp = bpId and serverState.breakpoints[bpId] or nil, bpId and serverState.breakpoint_results[bpId] or nil
        local s = activeBp or completedBp
        return {
            success = true, count = #hits, total_hits = totalHits, offset = offset, truncated = (offset + #hits) < totalHits,
            hits = hits, active = activeBp ~= nil, retired_reason = completedBp and completedBp.retired_reason or nil,
            process_id = s and s.process_id or nil, generation = s and s.generation or nil,
            trigger_count = s and (s.trigger_count or 0) or nil, matched_count = s and (s.matched_count or 0) or nil,
            callback_errors = s and (s.callback_errors or 0) or nil, remove_error = s and s.remove_error or nil,
            retire_error = s and s.retire_error or nil, retirement_pending = s and s.retirement_pending or nil,
            continue_error = s and s.continue_error or nil, max_buffered_hits = MAX_BP_HITS,
        }
    end

    function commandHandlers.list_breakpoints(params)
        local _, ctxErr = bpUtil.ensureProcessContext(); if ctxErr then return errResp(ctxErr) end
        local list = {}
        for id, bp in pairs(serverState.breakpoints) do
            local entry = bpUtil.formatSummary(id, bp, true); if not bp.type then entry.type = "execution" end
            list[#list + 1] = entry
        end
        return { success = true, count = #list, breakpoints = list }
    end

    function commandHandlers.clear_all_breakpoints(params)
        local _, ctxErr = bpUtil.ensureProcessContext(); if ctxErr then return errResp(ctxErr) end
        local ids, count, failures = {}, 0, {}
        for id in pairs(serverState.breakpoints) do ids[#ids + 1] = id end
        for i = 1, #ids do local ok, err = bpUtil.clearById(ids[i], true); if ok then count = count + 1 else failures[#failures + 1] = { id = ids[i], error = err or "remove failed" } end end
        serverState.breakpoint_results = {}
        for id in pairs(serverState.breakpoint_hits) do if not serverState.breakpoints[id] then serverState.breakpoint_hits[id] = nil end end
        local resp = { success = #failures == 0, removed = count, failures = failures, remaining_active = #failures }
        if #failures > 0 then
            resp.error = sformat("Failed to clear %d of %d %s", #failures, #ids, #ids == 1 and "breakpoint" or "breakpoints")
        end
        return resp
    end
end

-- ============================================================================
-- HIGH-THROUGHPUT ANTI-FREEZE OBJECT SCANNER (UNIFIED 5 MODES)
-- ============================================================================
do
    local MAX_RTTI_CACHE, RTTI_NEG_CACHE_TTL_MS, DEFAULT_MAX_SCAN_RESPONSE_BYTES = 32768, 5000, 16 * 1024 * 1024
    -- Integer type/op IDs avoid repeated string comparisons in inner loops.
    local TYPE_ID = { byte=1, int8=2, word=3, int16=4, dword=5, int32=6, qword=7, int64=7, pointer=8, float=9, double=10 }
    local TYPE_SZ = { 1, 1, 2, 2, 4, 4, 8, 8, 4, 8 }
    local OP_ID = { eq=1, ne=2, lt=3, le=4, gt=5, ge=6, between=7, ["in"]=8, mask_eq=9, valid_ptr=10 }
    local STRING_OPS = { eq=true, ne=true, contains=true, prefix=true }

    local function getSortedModuleRanges(forceRefresh)
        local pid = getOpenedProcessID() or 0
        if (not forceRefresh) and moduleRangesCache.pid == pid and tickDiffMs(getTickCount(), moduleRangesCache.at) < MODULE_CACHE_TTL_MS then return moduleRangesCache end
        local ok, mods = pcall(enumModules, pid)
        if (not ok) or (not mods) or (#mods == 0) then ok, mods = pcall(enumModules) end
        local list, minBase, maxEnd = {}, HUGE, -HUGE
        if ok and type(mods) == "table" then
            for i = 1, #mods do
                local m = mods[i]
                if m and type(m.Address) == "number" then
                    local mSize = tonumber(m.Size)
                    if (not mSize or mSize <= 0) and type(getModuleSize) == "function" and type(m.Name) == "string" and m.Name ~= "" then
                        local okSz, sz = pcall(getModuleSize, m.Name); if okSz and type(sz) == "number" and sz > 0 then mSize = sz end
                    end
                    if mSize and mSize > 0 then
                        local b, e = m.Address, m.Address + mSize
                        list[#list + 1] = { base = b, endAddr = e, name = m.Name or "" }
                        if b < minBase then minBase = b end; if e > maxEnd then maxEnd = e end
                    end
                end
            end
            tsort(list, function(a, b) return a.base < b.base end)
        end
        local bases, ends = {}, {}
        for i = 1, #list do bases[i], ends[i] = list[i].base, list[i].endAddr end
        moduleRangesCache.pid, moduleRangesCache.at = pid, getTickCount()
        moduleRangesCache.list, moduleRangesCache.bases, moduleRangesCache.ends, moduleRangesCache.count = list, bases, ends, #list
        moduleRangesCache.minBase, moduleRangesCache.maxEnd = minBase, maxEnd
        if #list > 0 and minBase >= 0 and maxEnd > 0 and maxEnd <= 0x7FFFFFFFFFFF then
            moduleRangesCache.canCheckB6, moduleRangesCache.minB6, moduleRangesCache.maxB6 = true, (minBase >> 40) & 0xFF, ((maxEnd - 1) >> 40) & 0xFF
        else moduleRangesCache.canCheckB6 = false end
        return moduleRangesCache
    end

    local function isAddressInModuleRanges(ranges, addr)
        local n = ranges.count
        if n == 0 or type(addr) ~= "number" or addr < ranges.minBase or addr >= ranges.maxEnd then return false end
        local bases, ends, lo, hi = ranges.bases, ranges.ends, 1, n
        while lo <= hi do
            local mid = (lo + hi) >> 1
            if addr < bases[mid] then hi = mid - 1 elseif addr >= ends[mid] then lo = mid + 1 else return true end
        end
        return false
    end

    local function isPlausibleUserPointer(ptr, is64)
        return type(ptr) == "number" and ptr >= 0x10000 and ptr <= (is64 and 0x7FFFFFFFFFFF or 0xFFFF0000)
    end

    local function decodePointerFromBuf(buf, idx, is64)
        if is64 then
            local b1, b8 = buf[idx], buf[idx + 7]; if not b1 or not b8 then return nil end
            return b1 | (buf[idx + 1] << 8) | (buf[idx + 2] << 16) | (buf[idx + 3] << 24) | (buf[idx + 4] << 32) | (buf[idx + 5] << 40) | (buf[idx + 6] << 48) | (b8 << 56)
        end
        local b1, b4 = buf[idx], buf[idx + 3]; if not b1 or not b4 then return nil end
        return b1 + buf[idx + 1] * 0x100 + buf[idx + 2] * 0x10000 + b4 * 0x1000000
    end

    local function decodeScalarById(buf, idx, tid, is64)
        if tid == 5 then
            local b1, b4 = buf[idx], buf[idx + 3]; return (b1 and b4) and (b1 + buf[idx + 1] * 0x100 + buf[idx + 2] * 0x10000 + b4 * 0x1000000) or nil
        elseif tid == 7 then
            local b1, b8 = buf[idx], buf[idx + 7]; if not b1 or not b8 then return nil end
            return b1 | (buf[idx + 1] << 8) | (buf[idx + 2] << 16) | (buf[idx + 3] << 24) | (buf[idx + 4] << 32) | (buf[idx + 5] << 40) | (buf[idx + 6] << 48) | (b8 << 56)
        elseif tid == 8 then return decodePointerFromBuf(buf, idx, is64)
        elseif tid == 1 then return buf[idx]
        elseif tid == 6 then
            local b1, b4 = buf[idx], buf[idx + 3]; if not b1 or not b4 then return nil end
            local v = b1 + buf[idx + 1] * 0x100 + buf[idx + 2] * 0x10000 + b4 * 0x1000000
            return (v >= 0x80000000) and (v - 0x100000000) or v
        elseif tid == 9 then
            local b1, b4 = buf[idx], buf[idx + 3]; if not b1 or not b4 or not sunpack then return nil end
            return sunpack("<f", schar(b1, buf[idx + 1], buf[idx + 2], b4))
        elseif tid == 10 then
            local b1, b8 = buf[idx], buf[idx + 7]; if not b1 or not b8 or not sunpack then return nil end
            return sunpack("<d", schar(b1, buf[idx + 1], buf[idx + 2], buf[idx + 3], buf[idx + 4], buf[idx + 5], buf[idx + 6], b8))
        elseif tid == 2 then local v = buf[idx]; return v and ((v >= 0x80) and (v - 0x100) or v) or nil
        elseif tid == 3 then local b1, b2 = buf[idx], buf[idx + 1]; return (b1 and b2) and (b1 + b2 * 0x100) or nil
        elseif tid == 4 then local b1, b2 = buf[idx], buf[idx + 1]; if not b1 or not b2 then return nil end; local v = b1 + b2 * 0x100; return (v >= 0x8000) and (v - 0x10000) or v end
        return nil
    end

    local function readScalarDirect(addr, tid, sz, is64)
        if tid == 9 then local ok, v = pcall(readFloat, addr); return ok and v or nil
        elseif tid == 10 then local ok, v = pcall(readDouble, addr); return ok and v or nil end
        local ok, bytes = pcall(readBytes, addr, sz, true)
        return (ok and type(bytes) == "table" and #bytes >= sz) and decodeScalarById(bytes, 1, tid, is64) or nil
    end

    local function compareScalarFilter(actual, f, is64)
        if actual == nil or actual ~= actual then return false end
        local op = f.opId
        if op == 1 then return actual == f.value elseif op == 2 then return actual ~= f.value
        elseif op == 3 then return actual < f.value elseif op == 4 then return actual <= f.value
        elseif op == 5 then return actual > f.value elseif op == 6 then return actual >= f.value
        elseif op == 7 then return actual >= f.value and actual <= f.value2 elseif op == 8 then return f.valueSet[actual] == true
        elseif op == 9 then return (actual & f.mask) == f.maskedVal elseif op == 10 then return isPlausibleUserPointer(actual, is64) end
        return false
    end

    local function parseObjectNumber(v)
        if type(v) == "number" then return v end
        if type(v) ~= "string" then return nil end
        local hex = smatch(v, "^%s*0[xX](%x+)%s*$"); return hex and tonumber(hex, 16) or tonumber(v) or parseAddressValue(v)
    end

    local function pickRareByte(val, nBytes)
        local bytes, rareOff = {}, nil
        for k = 0, nBytes - 1 do
            local b = (val >> (k * 8)) & 0xFF; bytes[k] = b
            if b ~= 0x00 and b ~= 0xFF and b ~= 0x7F then rareOff = k end
        end
        if rareOff == nil then for k = nBytes - 1, 0, -1 do if bytes[k] ~= 0x00 then rareOff = k; break end end end
        rareOff = rareOff or 0; return rareOff, bytes[rareOff], bytes
    end

    local function compileObjectSpec(params, is64)
        local ptrSize, vtableOffset = is64 and 8 or 4, parseIntegerValue(params.vtable_offset)
        if params.vtable_offset ~= nil and vtableOffset == nil then return nil, "Invalid vtable_offset" end
        vtableOffset = vtableOffset or 0
        local vtableSet, vtList = nil, nil
        if params.vtable_values ~= nil then
            local count, listErr = boundedArrayLength(params.vtable_values, "vtable_values", 4096)
            if not count then return nil, listErr end
            vtableSet, vtList = {}, {}
            for i, raw in ipairs(params.vtable_values) do
                local addr = parseAddressValue(raw); if not addr then return nil, "Invalid vtable_values[" .. i .. "]: " .. tostring(raw) end
                if not vtableSet[addr] then vtableSet[addr] = true; vtList[#vtList + 1] = addr end
            end
            if #vtList == 0 then vtableSet, vtList = nil, nil end
        end

        local rttiContains = (type(params.rtti_contains) == "string" and params.rtti_contains ~= "") and params.rtti_contains:lower() or nil
        local rttiExact = (type(params.rtti_exact) == "string" and params.rtti_exact ~= "") and params.rtti_exact or nil
        local includeRtti = params.include_rtti == true or rttiContains ~= nil or rttiExact ~= nil
        local needsVtable = (vtableSet ~= nil) or includeRtti
        local scalarFilters, stringFilters, filterMinOff, filterMaxEnd = {}, {}, nil, nil
        local function noteRange(off, sz)
            if filterMinOff == nil or off < filterMinOff then filterMinOff = off end
            local e = off + sz; if filterMaxEnd == nil or e > filterMaxEnd then filterMaxEnd = e end
        end
        if needsVtable then noteRange(vtableOffset, ptrSize) end

        if params.filters ~= nil then
            local count, listErr = boundedArrayLength(params.filters, "filters", 32)
            if not count then return nil, listErr end
            for idx, raw in ipairs(params.filters) do
                if type(raw) ~= "table" then return nil, "filters[" .. idx .. "] must be an object" end
                local off = parseIntegerValue(raw.offset); if off == nil then return nil, "filters[" .. idx .. "] requires integer offset" end
                local ftype, op = tostring(raw.type or "dword"):lower(), tostring(raw.op or raw.operator or "eq"):lower()
                local opId = OP_ID[op]
                if not opId and not STRING_OPS[op] then return nil, "filters[" .. idx .. "] unsupported op: " .. op end
                if ftype == "string" or ftype == "wstring" then
                    if not STRING_OPS[op] then return nil, "filters[" .. idx .. "] string type only supports eq/ne/contains/prefix" end
                    if raw.value == nil then return nil, "filters[" .. idx .. "] requires value" end
                    local cs, ts = raw.case_sensitive == true, tostring(raw.value)
                    stringFilters[#stringFilters + 1] = { offset = off, wide = (ftype == "wstring"), op = op, value = cs and ts or ts:lower(), case_sensitive = cs, max_length = clampInt(raw.max_length, 128, 1, 4096) }
                else
                    local tid = TYPE_ID[ftype]
                    if not tid or not opId then return nil, tid and ("filters[" .. idx .. "] unsupported op: " .. op) or ("filters[" .. idx .. "] unsupported type: " .. ftype) end
                    local sz = (tid == 8) and ptrSize or TYPE_SZ[tid]
                    local f = { offset = off, type = ftype, typeId = tid, size = sz, op = op, opId = opId }
                    if opId == 10 then
                    elseif opId == 8 then
                        local valueCount, valueErr = boundedArrayLength(raw.values, "filters[" .. idx .. "] values", 4096)
                        if not valueCount then return nil, valueErr end
                        if valueCount == 0 then return nil, "filters[" .. idx .. "] op 'in' requires non-empty values array" end
                        f.valueSet = {}
                        for vi, rv in ipairs(raw.values) do local n = parseObjectNumber(rv); if n == nil then return nil, "filters[" .. idx .. "] invalid values[" .. vi .. "]" end; f.valueSet[n] = true end
                    elseif opId == 7 then
                        f.value, f.value2 = parseObjectNumber(raw.value ~= nil and raw.value or raw.min), parseObjectNumber(raw.value2 ~= nil and raw.value2 or raw.max)
                        if f.value == nil or f.value2 == nil then return nil, "filters[" .. idx .. "] op 'between' requires value/value2 (or min/max)" end
                    elseif opId == 9 then
                        if tid == 9 or tid == 10 then return nil, "filters[" .. idx .. "] op 'mask_eq' is only supported on integer/pointer types" end
                        f.value, f.mask = parseIntegerValue(raw.value), parseIntegerValue(raw.mask)
                        if f.value == nil or f.mask == nil then return nil, "filters[" .. idx .. "] op 'mask_eq' requires integer value and mask" end
                        f.maskedVal = f.value & f.mask
                    else
                        f.value = parseObjectNumber(raw.value); if f.value == nil then return nil, "filters[" .. idx .. "] requires numeric value" end
                    end
                    scalarFilters[#scalarFilters + 1] = f; noteRange(off, sz)
                end
            end
        end

        local extractors, extractMinOff, extractMaxEnd = {}, nil, nil
        if params.extract ~= nil then
            local count, listErr = boundedArrayLength(params.extract, "extract", 32)
            if not count then return nil, listErr end
            for idx, raw in ipairs(params.extract) do
                if type(raw) ~= "table" then return nil, "extract[" .. idx .. "] must be an object" end
                local off = parseIntegerValue(raw.offset); if off == nil then return nil, "extract[" .. idx .. "] requires integer offset" end
                local ftype, name = tostring(raw.type or "dword"):lower(), tostring(raw.name or sformat("off_0x%X", off))
                if ftype == "string" or ftype == "wstring" then
                    extractors[#extractors + 1] = { name = name, offset = off, type = ftype, isString = true, wide = (ftype == "wstring"), max_length = clampInt(raw.max_length, 128, 1, 4096) }
                else
                    local tid = TYPE_ID[ftype]; if not tid then return nil, "extract[" .. idx .. "] unsupported type: " .. ftype end
                    local sz = (tid == 8) and ptrSize or TYPE_SZ[tid]
                    extractors[#extractors + 1] = { name = name, offset = off, type = ftype, typeId = tid, isPointer = (tid == 8), size = sz }
                    if extractMinOff == nil or off < extractMinOff then extractMinOff = off end
                    local e = off + sz; if extractMaxEnd == nil or e > extractMaxEnd then extractMaxEnd = e end
                end
            end
        end

        -- Precompute 1-byte fast-reject metadata for inner loops (vtable or first eq integer filter).
        local fastKind, fastOff, fastEndNeed, fastByte, fastByteMap, singleVt, singleVtBytes = 0, 0, 0, 0, nil, nil, nil
        if vtList and vtableOffset >= 0 then
            if #vtList == 1 then
                local rareOff, rareByte, vtBytes = pickRareByte(vtList[1], ptrSize)
                fastKind, fastOff, fastEndNeed, fastByte, singleVt, singleVtBytes = 1, vtableOffset + rareOff, vtableOffset + ptrSize, rareByte, vtList[1], vtBytes
            else
                local bestK, bestDistinct, bestMap = 0, 257, nil
                for k = 0, ptrSize - 1 do
                    local m, cnt, hasZero = {}, 0, false
                    for i = 1, #vtList do local b = (vtList[i] >> (k * 8)) & 0xFF; if not m[b] then m[b] = true; cnt = cnt + 1; if b == 0 then hasZero = true end end end
                    local score = cnt + (hasZero and 16 or 0)
                    if score < bestDistinct then bestDistinct, bestK, bestMap = score, k, m end
                end
                fastKind, fastOff, fastEndNeed, fastByteMap = 2, vtableOffset + bestK, vtableOffset + ptrSize, bestMap
            end
        elseif (rttiContains ~= nil or rttiExact ~= nil) and vtableOffset >= 0 then
            fastKind, fastOff, fastEndNeed = 3, vtableOffset, vtableOffset + ptrSize
        elseif #scalarFilters > 0 then
            local f1 = scalarFilters[1]
            if f1.offset >= 0 and f1.opId == 1 and f1.typeId <= 8 then
                local iv = parseIntegerValue(f1.value)
                if iv ~= nil then local rareOff, rareByte = pickRareByte(iv, f1.size); fastKind, fastOff, fastEndNeed, fastByte = 4, f1.offset + rareOff, f1.offset + f1.size, rareByte end
            end
        end

        return {
            ptrSize = ptrSize, vtableOffset = vtableOffset, vtableSet = vtableSet,
            rttiContains = rttiContains, rttiExact = rttiExact, rttiPass = (rttiContains ~= nil) and {} or nil,
            includeRtti = includeRtti, needsRttiPredicate = (rttiContains ~= nil) or (rttiExact ~= nil), needsVtable = needsVtable,
            scalarFilters = scalarFilters, stringFilters = stringFilters,
            filterMinOff = filterMinOff, filterMaxEnd = filterMaxEnd,
            filterBulkSpan = (filterMinOff ~= nil and (filterMaxEnd - filterMinOff) <= 4096) and (filterMaxEnd - filterMinOff) or nil,
            extractors = extractors, extractMinOff = extractMinOff, extractMaxEnd = extractMaxEnd,
            extractBulkSpan = (extractMinOff ~= nil and (extractMaxEnd - extractMinOff) <= 4096) and (extractMaxEnd - extractMinOff) or nil,
            hasConstraint = (vtableSet ~= nil) or (rttiContains ~= nil) or (rttiExact ~= nil) or (#scalarFilters > 0) or (#stringFilters > 0),
            fastKind = fastKind, fastOff = fastOff, fastEndNeed = fastEndNeed, fastByte = fastByte, fastByteMap = fastByteMap, singleVt = singleVt, singleVtBytes = singleVtBytes,
        }
    end

    local function getMaxScanResponseBytes(params)
        local cap, g, p = DEFAULT_MAX_SCAN_RESPONSE_BYTES, tonumber(rawget(_G, "CE_MCP_MAX_SCAN_RESPONSE_BYTES")), params and tonumber(params.max_response_bytes) or nil
        if g and g >= 1024 then cap = mmin(cap, mfloor(g)) end
        if p and p >= 1024 then cap = mmin(cap, mfloor(p)) end
        return cap
    end

    local function encodeMatchWithSize(match)
        local ok, encoded = pcall(json.encode, match)
        if ok and type(encoded) == "string" then return #encoded + 2, encoded end
        return 256, nil
    end

    local function buildOversizedMatchError(mode, mBytes, maxRespBytes, match, nextCursor, scannedEntries, validPointers, started)
        return {
            success = false, mode = mode, response_size_exceeded = true, match_bytes = mBytes, max_response_bytes = maxRespBytes,
            match_address = match and match.address or nil, next_cursor = nextCursor, scanned_entries = scannedEntries,
            valid_pointers = validPointers, elapsed_ms = tickDiffMs(getTickCount(), started),
            error = sformat("Single matched object (%d bytes + envelope) exceeds max_response_bytes (%d); reduce extract fields/max_length or raise CE_MCP_MAX_RESPONSE_BYTES", mBytes, maxRespBytes),
        }
    end

    local function abortScanOnProcessChange()
        if invalidateScanCaches then invalidateScanCaches() end
        return { success = false, process_changed = true, error = "Target process changed during scan; partial results discarded" }
    end

    local function lookupRttiCached(objAddr, vtableAddr, pid, stats, modRanges, vtInModRange)
        local cache = serverState.rtti_cache
        if cache.pid ~= pid then cache.pid, cache.map, cache.count = pid, {}, 0 end
        local cmap = cache.map
        local existing = (vtableAddr ~= nil) and cmap[vtableAddr] or nil
        if existing ~= nil then
            -- Fast positive cache hit: zero getTickCount() syscalls.
            if type(existing) == "string" then stats.rtti_cache_hits = stats.rtti_cache_hits + 1; return existing
            elseif type(existing) == "table" and existing.fails and existing.fails >= 2 and tickDiffMs(getTickCount(), existing.at or 0) < RTTI_NEG_CACHE_TTL_MS then
                stats.rtti_cache_hits = stats.rtti_cache_hits + 1; return nil
            end
        end
        if (not vtInModRange) and vtableAddr ~= nil and modRanges and modRanges.count > 0 and not isAddressInModuleRanges(modRanges, vtableAddr) then return nil end
        stats.rtti_cache_misses = stats.rtti_cache_misses + 1
        local ok, name = pcall(getRTTIClassName, objAddr)
        local resolved = (ok and type(name) == "string" and name ~= "") and name or nil
        if vtableAddr ~= nil then
            if existing == nil then
                if cache.count >= MAX_RTTI_CACHE then cmap = {}; cache.map = cmap; cache.count = 0 end
                cache.count = cache.count + 1
            end
            if resolved then cmap[vtableAddr] = resolved
            else
                -- Require two consecutive failures before short-TTL negative caching so one freed object cannot poison a class.
                cmap[vtableAddr] = { fails = ((type(existing) == "table" and existing.fails) or 0) + 1, at = getTickCount() }
            end
        end
        return resolved
    end

    local function evaluateObjectCandidate(objAddr, is64, pid, spec, stats, modRanges, inlineBuf, inlineBase, inlineLen, preVt, vtInModRange)
        local filterBuf, filterBufBase, filterBufEnd = nil, 0, 0
        if spec.filterBulkSpan and (preVt == nil or #spec.scalarFilters > 0) then
            local needStart, needEnd = objAddr + spec.filterMinOff, objAddr + spec.filterMaxEnd
            if inlineBuf and inlineBase and needStart >= inlineBase and needEnd <= (inlineBase + inlineLen) then
                filterBuf, filterBufBase, filterBufEnd = inlineBuf, inlineBase, inlineBase + inlineLen
            else
                local ok, bytes = pcall(readBytes, needStart, spec.filterBulkSpan, true)
                if not ok or type(bytes) ~= "table" or #bytes < spec.filterBulkSpan then return nil end
                filterBuf, filterBufBase, filterBufEnd = bytes, needStart, needStart + #bytes
            end
        end

        local vtableAddr = preVt
        if spec.needsVtable and vtableAddr == nil then
            local tAddr = objAddr + spec.vtableOffset
            if filterBuf and tAddr >= filterBufBase and (tAddr + spec.ptrSize) <= filterBufEnd then
                local p = (tAddr - filterBufBase) + 1
                if spec.fastKind == 1 and filterBuf[(objAddr + spec.fastOff - filterBufBase) + 1] ~= spec.fastByte then return nil end
                if is64 then
                    local b1, b8 = filterBuf[p], filterBuf[p + 7]; if not b1 or not b8 then return nil end
                    vtableAddr = b1 | (filterBuf[p+1] << 8) | (filterBuf[p+2] << 16) | (filterBuf[p+3] << 24) | (filterBuf[p+4] << 32) | (filterBuf[p+5] << 40) | (filterBuf[p+6] << 48) | (b8 << 56)
                else vtableAddr = decodePointerFromBuf(filterBuf, p, false) end
            else vtableAddr = readScalarDirect(tAddr, 8, spec.ptrSize, is64) end
            if not vtableAddr then return nil end
            if spec.vtableSet and not spec.vtableSet[vtableAddr] then return nil end
        end

        local scalarFilters = spec.scalarFilters
        for i = 1, #scalarFilters do
            local f = scalarFilters[i]; local tAddr = objAddr + f.offset
            local actual = (filterBuf and tAddr >= filterBufBase and (tAddr + f.size) <= filterBufEnd)
                and decodeScalarById(filterBuf, (tAddr - filterBufBase) + 1, f.typeId, is64)
                or readScalarDirect(tAddr, f.typeId, f.size, is64)
            if not compareScalarFilter(actual, f, is64) then return nil end
        end

        local rttiName = nil
        if spec.includeRtti then
            rttiName = lookupRttiCached(objAddr + spec.vtableOffset, vtableAddr, pid, stats, modRanges, vtInModRange)
            if spec.rttiExact and rttiName ~= spec.rttiExact then return nil end
            if spec.rttiContains then
                if not rttiName then return nil end
                local rttiPass = spec.rttiPass; local pass = rttiPass[rttiName]
                if pass == nil then pass = (sfind(rttiName:lower(), spec.rttiContains, 1, true) ~= nil); rttiPass[rttiName] = pass end
                if not pass then return nil end
            end
        end

        local stringFilters = spec.stringFilters
        for i = 1, #stringFilters do
            local sf = stringFilters[i]
            local okS, rawStr = pcall(readString, objAddr + sf.offset, sf.max_length, sf.wide)
            if not okS or type(rawStr) ~= "string" then return nil end
            local cmp, op = sf.case_sensitive and rawStr or rawStr:lower(), sf.op
            if (op == "eq" and cmp ~= sf.value) or (op == "ne" and cmp == sf.value)
               or (op == "contains" and not sfind(cmp, sf.value, 1, true)) or (op == "prefix" and ssub(cmp, 1, #sf.value) ~= sf.value) then return nil end
        end

        local match = { address = toHex(objAddr) }
        if vtableAddr ~= nil then match.vtable = toHex(vtableAddr) end
        if rttiName ~= nil then match.rtti = rttiName end

        local extractors = spec.extractors
        if #extractors > 0 then
            local extBuf, extBase, extEnd = nil, 0, 0
            if spec.extractBulkSpan then
                local needStart, needEnd = objAddr + spec.extractMinOff, objAddr + spec.extractMaxEnd
                if filterBuf and needStart >= filterBufBase and needEnd <= filterBufEnd then extBuf, extBase, extEnd = filterBuf, filterBufBase, filterBufEnd
                elseif inlineBuf and inlineBase and needStart >= inlineBase and needEnd <= (inlineBase + inlineLen) then extBuf, extBase, extEnd = inlineBuf, inlineBase, inlineBase + inlineLen
                else local ok, bytes = pcall(readBytes, needStart, spec.extractBulkSpan, true); if ok and type(bytes) == "table" then extBuf, extBase, extEnd = bytes, needStart, needStart + #bytes end end
            end
            local fields = {}
            for i = 1, #extractors do
                local ex = extractors[i]
                if ex.isString then
                    local okS, rawStr = pcall(readString, objAddr + ex.offset, ex.max_length, ex.wide)
                    if okS and type(rawStr) == "string" then fields[ex.name] = sanitizeForJson(rawStr) end
                else
                    local tAddr = objAddr + ex.offset
                    local val = (extBuf and tAddr >= extBase and (tAddr + ex.size) <= extEnd)
                        and decodeScalarById(extBuf, (tAddr - extBase) + 1, ex.typeId, is64)
                        or readScalarDirect(tAddr, ex.typeId, ex.size, is64)
                    if val ~= nil then fields[ex.name] = ex.isPointer and toHex(val) or val end
                end
            end
            match.fields = fields
        end
        return match
    end

    local function acceptScanMatch(ms, match, curCursor, mode, maxRespBytes, limit, started)
        local mBytes, encoded = encodeMatchWithSize(match)
        if (ms.approxBytes + mBytes) > maxRespBytes then
            if #ms.matches == 0 then ms.oversizedErr = buildOversizedMatchError(mode, mBytes, maxRespBytes, match, curCursor, ms.scannedEntries, ms.validPointers, started); return "oversized" end
            ms.truncated, ms.responseSizeCapped = true, true; return "capped"
        end
        ms.matches[#ms.matches + 1] = encoded and json.raw(match, encoded) or match; ms.approxBytes = ms.approxBytes + mBytes
        return (#ms.matches >= limit) and "limit" or "ok"
    end

    local function probeStraddlingTableEntry(sliceBase, bytesToPageEnd, stride, ptrOffset, deref, is64, pid, spec, stats, modRanges)
        if deref then
            local okP, pBytes = pcall(readBytes, sliceBase + ptrOffset, spec.ptrSize, true)
            if not okP or type(pBytes) ~= "table" or #pBytes < spec.ptrSize then return false, false, nil end
            local objAddr = decodePointerFromBuf(pBytes, 1, is64)
            if not isPlausibleUserPointer(objAddr, is64) then return true, false, nil end
            return true, true, evaluateObjectCandidate(objAddr, is64, pid, spec, stats, modRanges)
        end
        local probeLen = mmin(bytesToPageEnd, stride); if probeLen < 1 then return false, false, nil end
        local okP, partBuf = pcall(readBytes, sliceBase, probeLen, true)
        if not okP or type(partBuf) ~= "table" or #partBuf < 1 then return false, false, nil end
        if not (sliceBase and sliceBase > 0) then return true, false, nil end
        return true, true, evaluateObjectCandidate(sliceBase, is64, pid, spec, stats, modRanges, partBuf, sliceBase, #partBuf)
    end

    -- Unified strided table / 2-level chunked_table scanner with 4096-item blocked fast paths & strict 4KB fallback.
    local function scanObjectsTableEngine(params, ctx, isChunked)
        local mode, is64, pid, ptrSize = isChunked and "chunked_table" or "table", ctx.is64, ctx.pid, ctx.ptrSize
        local limit, timeBudgetMs, maxEntries, maxRespBytes = ctx.limit, ctx.timeBudgetMs, ctx.maxEntries, ctx.maxRespBytes
        local spec, modRanges, stats, started, lastYield = ctx.spec, ctx.modRanges, ctx.stats, ctx.started, ctx.started

        local baseAddr = parseAddressValue(isChunked and (params.chunks_address or params.table_address or params.address) or (params.table_address or params.address))
        if not baseAddr then return errResp(isChunked and "chunked_table mode requires valid chunks_address" or "table mode requires valid table_address") end
        local totalCount = mfloor(tonumber(isChunked and (params.total_count or params.count) or (params.count or params.total_count)) or 0)
        if totalCount < 1 or totalCount > 10000000 then return errResp((isChunked and "total_count" or "count") .. " must be between 1 and 10000000") end
        local chunkElements = isChunked and mfloor(tonumber(params.chunk_elements) or 65536) or 0
        if isChunked and (chunkElements < 1 or chunkElements > 1048576) then return errResp("chunk_elements must be between 1 and 1048576") end
        local stride = mfloor(tonumber(params.stride) or (isChunked and 24 or ptrSize))
        if stride < 1 or stride > 65536 then return errResp("stride must be between 1 and 65536") end
        local ptrOffset, deref = mfloor(tonumber(params.pointer_offset) or 0), params.deref ~= false
        if deref and (ptrOffset < 0 or ptrOffset + ptrSize > stride) then return errResp("pointer_offset + pointer_size must fit within stride") end

        local cursor = mmax(mfloor(tonumber(params.cursor) or 0), 0)
        local endIdx, sliceItems = mmin(totalCount, cursor + maxEntries), mmax(1, mfloor(262144 / stride))
        local usePageFallback, idx, unreadableEntries, cachedChunkIdx, cachedChunkBase, pidChanged, evals = false, cursor, 0, -1, nil, false, 0
        local ms = { matches = {}, approxBytes = 512, truncated = false, responseSizeCapped = false, scannedEntries = 0, validPointers = 0, oversizedErr = nil }
        local fastKind, fastOff, fastEndNeed, fastByte, fastByteMap = spec.fastKind, spec.fastOff, spec.fastEndNeed, spec.fastByte, spec.fastByteMap

        local function handleTableMatch(match, itemIdx, blkDone, addValidOnStop)
            match.index = itemIdx
            local st = acceptScanMatch(ms, match, itemIdx, mode, maxRespBytes, limit, started)
            if st == "oversized" then return "oversized" end
            if st == "capped" then ms.scannedEntries = ms.scannedEntries + blkDone; if addValidOnStop then ms.validPointers = ms.validPointers + blkDone end; idx = itemIdx; return "stop" end
            if not addValidOnStop then ms.validPointers = ms.validPointers + 1 end
            if st == "limit" then ms.scannedEntries = ms.scannedEntries + blkDone + 1; if addValidOnStop then ms.validPointers = ms.validPointers + blkDone + 1 end; idx = itemIdx + 1; ms.truncated = idx < totalCount; return "stop" end
            return "ok"
        end

        while idx < endIdx and #ms.matches < limit do
            if tickDiffMs(getTickCount(), started) > timeBudgetMs then ms.truncated = true; break end
            local sliceStartIdx, sliceBase, maxBatch = idx, nil, 0
            if isChunked then
                local chunkIdx = mfloor(sliceStartIdx / chunkElements); local elemInChunk = sliceStartIdx - chunkIdx * chunkElements
                if chunkIdx ~= cachedChunkIdx then
                    cachedChunkIdx, usePageFallback = chunkIdx, false
                    local okPtr, cBase = pcall(readPointer, baseAddr + chunkIdx * ptrSize)
                    cachedChunkBase = (okPtr and isPlausibleUserPointer(cBase, is64)) and cBase or nil
                end
                maxBatch = mmin(chunkElements - elemInChunk, endIdx - sliceStartIdx)
                if not cachedChunkBase then ms.scannedEntries = ms.scannedEntries + maxBatch; idx = sliceStartIdx + maxBatch
                else sliceBase = cachedChunkBase + elemInChunk * stride end
            else
                sliceBase, maxBatch = baseAddr + sliceStartIdx * stride, endIdx - sliceStartIdx
            end

            if sliceBase then
                local bytesToPageEnd = 4096 - (sliceBase % 4096)
                local pageBoundedItems = mmax(1, mfloor(bytesToPageEnd / stride))
                local batchCount = mmin(usePageFallback and pageBoundedItems or sliceItems, maxBatch)
                local ok, sliceBuf = pcall(readBytes, sliceBase, batchCount * stride, true)

                if ok and type(sliceBuf) == "table" and #sliceBuf >= stride then
                    local bufLen = #sliceBuf
                    local readableItems, j, stopped = mmin(batchCount, mfloor(bufLen / stride)), 0, false
                    while j < readableItems do
                        if j > 0 then
                            local now = getTickCount()
                            if tickDiffMs(now, started) > timeBudgetMs then ms.truncated = true; stopped = true; break end
                            if tickDiffMs(now, lastYield) >= 25 then lastYield, pidChanged = pumpUiNow(pid); if pidChanged then return abortScanOnProcessChange() end end
                        end
                        local blockEnd = mmin(readableItems, j + 4096); local nBlk = blockEnd - j
                        if deref and is64 then
                            -- Tight 64-bit pointer-table block: zero multiply + single-branch 4-byte NULL skip.
                            local p0, pEnd = j * stride + ptrOffset + 1, (blockEnd - 1) * stride + ptrOffset + 1
                            for pos = p0, pEnd, stride do
                                if (sliceBuf[pos + 2] | sliceBuf[pos + 3] | sliceBuf[pos + 4] | sliceBuf[pos + 5]) ~= 0 then
                                    if sliceBuf[pos + 6] == 0 and sliceBuf[pos + 7] == 0 then
                                        local b6 = sliceBuf[pos + 5]
                                        if b6 <= 0x7F then
                                            local objAddr = sliceBuf[pos] | (sliceBuf[pos + 1] << 8) | (sliceBuf[pos + 2] << 16) | (sliceBuf[pos + 3] << 24) | (sliceBuf[pos + 4] << 32) | (b6 << 40)
                                            local blkDone = (pos - p0) // stride
                                            evals = evals + 1
                                            if (evals & 63) == 0 then
                                                local now = getTickCount()
                                                if tickDiffMs(now, started) > timeBudgetMs then ms.scannedEntries = ms.scannedEntries + blkDone; idx = sliceStartIdx + j + blkDone; ms.truncated = true; stopped = true; break end
                                                if tickDiffMs(now, lastYield) >= 25 then lastYield, pidChanged = pumpUiNow(pid); if pidChanged then return abortScanOnProcessChange() end end
                                            end
                                            local match = evaluateObjectCandidate(objAddr, true, pid, spec, stats, modRanges)
                                            if match then
                                                local r = handleTableMatch(match, sliceStartIdx + j + blkDone, blkDone, false)
                                                if r == "oversized" then return ms.oversizedErr elseif r == "stop" then stopped = true; break end
                                            else ms.validPointers = ms.validPointers + 1 end
                                        end
                                    end
                                end
                            end
                            if stopped then break end
                            ms.scannedEntries = ms.scannedEntries + nBlk; idx = sliceStartIdx + blockEnd
                        elseif (not deref) and sliceBase > 0 and (fastKind == 1 or fastKind == 2 or fastKind == 4) and ((blockEnd - 1) * stride + fastEndNeed) <= bufLen then
                            -- Tight inline-struct block: zero multiply + 1-byte pre-filter.
                            local p0, pEnd = j * stride + fastOff + 1, (blockEnd - 1) * stride + fastOff + 1
                            for pos = p0, pEnd, stride do
                                local b = sliceBuf[pos]
                                if (fastKind == 2 and fastByteMap[b]) or (fastKind ~= 2 and b == fastByte) then
                                    local blkDone = (pos - p0) // stride; local k = j + blkDone
                                    evals = evals + 1
                                    if (evals & 63) == 0 then
                                        local now = getTickCount()
                                        if tickDiffMs(now, started) > timeBudgetMs then ms.scannedEntries, ms.validPointers, idx, ms.truncated, stopped = ms.scannedEntries + blkDone, ms.validPointers + blkDone, sliceStartIdx + k, true, true; break end
                                        if tickDiffMs(now, lastYield) >= 25 then lastYield, pidChanged = pumpUiNow(pid); if pidChanged then return abortScanOnProcessChange() end end
                                    end
                                    local match = evaluateObjectCandidate(sliceBase + k * stride, is64, pid, spec, stats, modRanges, sliceBuf, sliceBase, bufLen)
                                    if match then
                                        local r = handleTableMatch(match, sliceStartIdx + k, blkDone, true)
                                        if r == "oversized" then return ms.oversizedErr elseif r == "stop" then stopped = true; break end
                                    end
                                end
                            end
                            if stopped then break end
                            ms.scannedEntries, ms.validPointers, idx = ms.scannedEntries + nBlk, ms.validPointers + nBlk, sliceStartIdx + blockEnd
                        else
                            for k = j, blockEnd - 1 do
                                local itemIdx, objAddr, inlineBuf, inlineBase, inlineLen, addrValid = sliceStartIdx + k
                                if deref then objAddr = decodePointerFromBuf(sliceBuf, k * stride + ptrOffset + 1, is64); addrValid = isPlausibleUserPointer(objAddr, is64)
                                else objAddr, inlineBuf, inlineBase, inlineLen = sliceBase + k * stride, sliceBuf, sliceBase, bufLen; addrValid = (objAddr ~= nil and objAddr > 0) end
                                if addrValid then
                                    evals = evals + 1
                                    if (evals & 63) == 0 then
                                        local now = getTickCount()
                                        if tickDiffMs(now, started) > timeBudgetMs then idx, ms.truncated, stopped = itemIdx, true, true; break end
                                        if tickDiffMs(now, lastYield) >= 25 then lastYield, pidChanged = pumpUiNow(pid); if pidChanged then return abortScanOnProcessChange() end end
                                    end
                                    local match = evaluateObjectCandidate(objAddr, is64, pid, spec, stats, modRanges, inlineBuf, inlineBase, inlineLen)
                                    if match then
                                        local r = handleTableMatch(match, itemIdx, 0, false)
                                        if r == "oversized" then return ms.oversizedErr elseif r == "stop" then stopped = true; break end
                                        ms.scannedEntries = ms.scannedEntries + 1
                                    else ms.scannedEntries = ms.scannedEntries + 1; ms.validPointers = ms.validPointers + 1 end
                                else ms.scannedEntries = ms.scannedEntries + 1 end
                                idx = itemIdx + 1
                            end
                            if stopped then break end
                        end
                        j = blockEnd
                    end
                    if ms.truncated or #ms.matches >= limit then break end
                    usePageFallback = (readableItems < batchCount)
                elseif (not usePageFallback) and batchCount > pageBoundedItems then
                    usePageFallback = true
                else
                    -- Probe pointer slot / readable prefix before skipping a straddling entry at page boundary.
                    local probed, addrValid, match = probeStraddlingTableEntry(sliceBase, bytesToPageEnd, stride, ptrOffset, deref, is64, pid, spec, stats, modRanges)
                    if probed then
                        if match then
                            match.index = sliceStartIdx
                            local st = acceptScanMatch(ms, match, sliceStartIdx, mode, maxRespBytes, limit, started)
                            if st == "oversized" then return ms.oversizedErr elseif st == "capped" then idx = sliceStartIdx; break end
                        end
                        ms.scannedEntries = ms.scannedEntries + 1; if addrValid then ms.validPointers = ms.validPointers + 1 end
                        idx = sliceStartIdx + 1; if #ms.matches >= limit then ms.truncated = idx < totalCount; break end; usePageFallback = true
                    else
                        local skipItems = mmax(1, mmin(batchCount, mceil(bytesToPageEnd / stride)))
                        unreadableEntries, idx, usePageFallback = unreadableEntries + skipItems, sliceStartIdx + skipItems, true
                    end
                end
            end
            lastYield, pidChanged = maybePumpUi(lastYield, 25, pid); if pidChanged then return abortScanOnProcessChange() end
        end

        local done = (idx >= totalCount); if not done and idx >= endIdx then ms.truncated = true end
        return {
            success = true, mode = mode, count = #ms.matches, matches = json.array(ms.matches), scanned_entries = ms.scannedEntries,
            unreadable_entries = unreadableEntries, valid_pointers = ms.validPointers, total_entries = totalCount,
            next_cursor = idx, done = done, truncated = ms.truncated, response_size_capped = ms.responseSizeCapped,
            rtti_cache_hits = stats.rtti_cache_hits, rtti_cache_misses = stats.rtti_cache_misses, elapsed_ms = tickDiffMs(getTickCount(), started),
        }
    end

    -- Unified list scanner for foundlist & addresses modes.
    local function scanObjectsList(params, ctx, isFoundlist)
        local mode, fl, rawList, totalCount, baseOffset, deref = isFoundlist and "foundlist" or "addresses", nil, nil, 0, 0, false
        if isFoundlist then
            local ctxOk, ctxErr = scanLife.ensureProcessContext(); if not ctxOk then return errResp(ctxErr) end
            if serverState.async_scan and not serverState.async_scan.done then return errResp("Background MemScan is still running; wait for poll_mem_scan status='done' first.") end
            fl = serverState.scan_foundlist; if not fl then return errResp("No FoundList available. Run scan_all, start_mem_scan, or poll_mem_scan(force_initialize=true) first.") end
            totalCount, baseOffset, deref = fl.getCount(), parseIntegerValue(params.base_offset) or 0, params.deref == true
        else
            rawList = params.addresses
            local count, listErr = boundedArrayLength(rawList, "addresses", 10000)
            if not count then return errResp(listErr) end
            if count == 0 then return errResp("addresses mode requires non-empty addresses array") end
            totalCount = count
        end

        local is64, pid, maxUserPtr = ctx.is64, ctx.pid, ctx.is64 and 0x7FFFFFFFFFFF or 0xFFFF0000
        local limit, timeBudgetMs, maxEntries, maxRespBytes = ctx.limit, ctx.timeBudgetMs, ctx.maxEntries, ctx.maxRespBytes
        local spec, modRanges, stats, started, lastYield = ctx.spec, ctx.modRanges, ctx.stats, ctx.started, ctx.started
        local cursor = mmax(mfloor(tonumber(params.cursor) or 0), 0)
        local endIdx, idx = mmin(totalCount, cursor + maxEntries), cursor
        local ms = { matches = {}, approxBytes = 512, truncated = false, responseSizeCapped = false, scannedEntries = 0, validPointers = 0, oversizedErr = nil }

        while idx < endIdx and #ms.matches < limit do
            if idx > cursor and ((idx - cursor) & 127) == 0 then
                if tickDiffMs(getTickCount(), started) > timeBudgetMs then ms.truncated = true; break end
                local pidChanged; lastYield, pidChanged = maybePumpUi(lastYield, 25, pid)
                if pidChanged then if isFoundlist then scanLife.cleanup() end; return abortScanOnProcessChange() end
            end
            local objAddr = nil
            if isFoundlist then
                local rawAddrStr = fl.getAddress(idx)
                local candAddr = rawAddrStr and tonumber(sgsub(rawAddrStr, "^0[xX]", ""), 16) or nil
                if candAddr then objAddr = candAddr + baseOffset; if deref then local okP, p = pcall(readPointer, objAddr); objAddr = okP and p or nil end end
            else
                local item = rawList[idx + 1]; objAddr = (type(item) == "number") and item or parseAddressValue(item)
            end
            if objAddr and objAddr >= 0x10000 and objAddr <= maxUserPtr then
                local match = evaluateObjectCandidate(objAddr, is64, pid, spec, stats, modRanges)
                if match then
                    if isFoundlist then match.foundlist_index = idx else match.index = idx end
                    local st = acceptScanMatch(ms, match, idx, mode, maxRespBytes, limit, started)
                    if st == "oversized" then return ms.oversizedErr elseif st == "capped" then break end
                    ms.scannedEntries = ms.scannedEntries + 1; ms.validPointers = ms.validPointers + 1
                    if st == "limit" then idx = idx + 1; ms.truncated = idx < totalCount; break end
                else ms.scannedEntries = ms.scannedEntries + 1; ms.validPointers = ms.validPointers + 1 end
            else ms.scannedEntries = ms.scannedEntries + 1 end
            idx = idx + 1
        end

        local done = (idx >= totalCount); if not done and idx >= endIdx then ms.truncated = true end
        return {
            success = true, mode = mode, count = #ms.matches, matches = json.array(ms.matches), scanned_entries = ms.scannedEntries,
            valid_pointers = ms.validPointers, total_entries = totalCount, next_cursor = idx, done = done,
            truncated = ms.truncated, response_size_capped = ms.responseSizeCapped,
            rtti_cache_hits = stats.rtti_cache_hits, rtti_cache_misses = stats.rtti_cache_misses, elapsed_ms = tickDiffMs(getTickCount(), started),
        }
    end

    -- Unified full-heap / bounded memory scanner with 32 KB blocked fast paths & single window walker.
    local function scanObjectsMemory(params, ctx)
        local is64, pid, ptrSize = ctx.is64, ctx.pid, ctx.ptrSize
        local limit, timeBudgetMs, maxEntries, maxRespBytes = ctx.limit, ctx.timeBudgetMs, ctx.maxEntries, ctx.maxRespBytes
        local spec, modRanges, stats, started, lastYield = ctx.spec, ctx.modRanges, ctx.stats, ctx.started, ctx.started

        if not spec.hasConstraint then return errResp("memory mode requires at least one constraint (vtable_values, rtti_contains, rtti_exact, or filters)") end
        local alignment = ptrSize
        if params.alignment ~= nil then
            alignment = parseIntegerValue(params.alignment)
            if alignment ~= 1 and alignment ~= 2 and alignment ~= 4 and alignment ~= 8 and alignment ~= 16 then return errResp("alignment must be 1, 2, 4, 8, or 16") end
        end
        local maxWindows, windowSize = clampInt(params.max_windows, 16, 1, 256), clampInt(params.window_size, 1048576, 4096, 4194304)
        local explicitProtection = (type(params.protection) == "string") and params.protection or nil
        local explicitStart, explicitCursor = nil, nil
        if params.start_address ~= nil and params.start_address ~= "" then
            explicitStart = parseAddressValue(params.start_address); if not explicitStart then return errResp("Invalid start_address: " .. tostring(params.start_address)) end
        end
        if params.cursor ~= nil and params.cursor ~= "" then
            explicitCursor = parseAddressValue(params.cursor); if not explicitCursor then return errResp("Invalid cursor: " .. tostring(params.cursor)) end
        end
        local explicitSize = tonumber(params.size); local isBounded = (explicitStart ~= nil and explicitSize ~= nil and explicitSize > 0)
        local protection = explicitProtection or (isBounded and "+R" or "+W")
        local chunkSize, tailNeed = 0x20000, mmin(mmax(spec.filterMaxEnd or ptrSize, ptrSize), 4096)
        local ms = { matches = {}, approxBytes = 512, truncated = false, responseSizeCapped = false, scannedEntries = 0, validPointers = 0, oversizedErr = nil }
        local scannedBytes, unreadableBytes, windowsScanned, nextAddr, done, abortedByPid = 0, 0, 0, explicitCursor or explicitStart or 0, false, false

        local fastKind, fastOff1, fastEndNeed = spec.fastKind, spec.fastOff + 1, spec.fastEndNeed
        local fastByte, fastByteMap, singleVtBytes, vtOff1 = spec.fastByte, spec.fastByteMap, spec.singleVtBytes, spec.vtableOffset + 1
        local modCanB6, modMinB6, modMaxB6 = modRanges and modRanges.canCheckB6, modRanges and modRanges.minB6 or 0, modRanges and modRanges.maxB6 or 0
        local modMinBase, modMaxEnd = modRanges and modRanges.minBase or HUGE, modRanges and modRanges.maxEnd or -HUGE

        local evals, usedLiveProbe = 0, false
        local function scanMemorySpan(spanStart, spanSize)
            local off, resume, spanEnd, usePageChunk = 0, nil, spanStart + spanSize, false
            local function checkCand(candAddr, rel, blockRel, buf, chunkAddr, bufLen, preVt, vtInModRange)
                evals = evals + 1
                if (evals & 63) == 0 then
                    local now = getTickCount()
                    if tickDiffMs(now, started) > timeBudgetMs then
                        ms.scannedEntries = ms.scannedEntries + ((rel - blockRel) // alignment)
                        ms.truncated, resume = true, candAddr
                        return 1
                    end
                    if tickDiffMs(now, lastYield) >= 25 then
                        local pidChanged; lastYield, pidChanged = pumpUiNow(pid)
                        if pidChanged then abortedByPid = true; return 2 end
                    end
                end
                local match = evaluateObjectCandidate(candAddr, is64, pid, spec, stats, modRanges, buf, chunkAddr, bufLen, preVt, vtInModRange)
                if not match then ms.validPointers = ms.validPointers + 1; return 0 end
                local st = acceptScanMatch(ms, match, toHex(candAddr), "memory", maxRespBytes, limit, ctx.started)
                if st == "oversized" then return 2 end
                if st == "capped" then ms.scannedEntries = ms.scannedEntries + ((rel - blockRel) // alignment); resume = candAddr; return 1 end
                ms.validPointers = ms.validPointers + 1
                if st == "limit" then
                    ms.scannedEntries = ms.scannedEntries + ((rel - blockRel) // alignment) + 1
                    if (candAddr + alignment) < spanEnd then resume = candAddr + alignment; ms.truncated = true end
                    return 1
                end
                return 0
            end

            while off < spanSize and #ms.matches < limit do
                if ms.scannedEntries >= maxEntries or ((not (usedLiveProbe and off == 0 and windowsScanned == 0)) and tickDiffMs(getTickCount(), started) > timeBudgetMs) then ms.truncated = true; resume = spanStart + off; break end
                local chunkAddr, rem = spanStart + off, spanSize - off
                local bytesToPageEnd = 4096 - (chunkAddr % 4096)
                local ownedLen = usePageChunk and mmin(bytesToPageEnd, rem) or mmin(chunkSize, rem)
                local readLen = usePageChunk and ownedLen or mmin(chunkSize + tailNeed, rem)
                local ok, buf = pcall(readBytes, chunkAddr, readLen, true)
                local bufLen = (ok and type(buf) == "table") and #buf or 0
                if bufLen >= 1 then
                    local readableOwned = mmin(ownedLen, bufLen); local maxOffInChunk = readableOwned - 1
                    local firstAligned, fastMaxRel = (alignment - (chunkAddr % alignment)) % alignment, (fastKind > 0) and (bufLen - fastEndNeed) or -1
                    local blockRel = firstAligned
                    while blockRel <= maxOffInChunk do
                        if ms.scannedEntries >= maxEntries then ms.truncated = true; resume = chunkAddr + blockRel; break end
                        if blockRel > firstAligned then
                            local now = getTickCount()
                            if tickDiffMs(now, started) > timeBudgetMs then ms.truncated = true; resume = chunkAddr + blockRel; break end
                            if tickDiffMs(now, lastYield) >= 25 then local pidChanged; lastYield, pidChanged = pumpUiNow(pid); if pidChanged then abortedByPid = true; return nil end end
                        end
                        local blockEnd = mmin(maxOffInChunk, blockRel + 32768 - alignment, blockRel + (maxEntries - ms.scannedEntries - 1) * alignment)
                        local useFast, hitBreak = (fastKind > 0) and (blockEnd <= fastMaxRel), false

                        if useFast and fastKind == 1 and is64 then
                            -- Single-vtable 64-bit fast scan: 1 rare byte rejects 99.6% of candidates.
                            local b0,b1,b2,b3,b4,b5,b6,b7,sVt = singleVtBytes[0],singleVtBytes[1],singleVtBytes[2],singleVtBytes[3],singleVtBytes[4],singleVtBytes[5],singleVtBytes[6],singleVtBytes[7],spec.singleVt
                            for rel = blockRel, blockEnd, alignment do
                                if buf[rel + fastOff1] == fastByte then
                                    local p = rel + vtOff1
                                    if buf[p]==b0 and buf[p+1]==b1 and buf[p+2]==b2 and buf[p+3]==b3 and buf[p+4]==b4 and buf[p+5]==b5 and buf[p+6]==b6 and buf[p+7]==b7 then
                                        local rc = checkCand(chunkAddr + rel, rel, blockRel, buf, chunkAddr, bufLen, sVt, false)
                                        if rc == 2 then return nil elseif rc == 1 then hitBreak = true; break end
                                    end
                                end
                            end
                        elseif useFast and fastKind == 3 and is64 and modCanB6 then
                            -- RTTI-predicate 64-bit fast scan: b7==0 and b8==0 and b6 in module range.
                            local vt5, vt6, vt7 = vtOff1 + 5, vtOff1 + 6, vtOff1 + 7
                            for rel = blockRel, blockEnd, alignment do
                                if buf[rel + vt7] == 0 and buf[rel + vt6] == 0 then
                                    local b6 = buf[rel + vt5]
                                    if b6 >= modMinB6 and b6 <= modMaxB6 then
                                        local p = rel + vtOff1
                                        local vt = buf[p] | (buf[p+1] << 8) | (buf[p+2] << 16) | (buf[p+3] << 24) | (buf[p+4] << 32) | (b6 << 40)
                                        if vt >= modMinBase and vt < modMaxEnd and isAddressInModuleRanges(modRanges, vt) then
                                            local rc = checkCand(chunkAddr + rel, rel, blockRel, buf, chunkAddr, bufLen, vt, true)
                                            if rc == 2 then return nil elseif rc == 1 then hitBreak = true; break end
                                        end
                                    end
                                end
                            end
                        elseif useFast and (fastKind == 1 or fastKind == 2 or fastKind == 4) then
                            local checkVt = (spec.vtableSet ~= nil) and (spec.vtableOffset >= 0)
                            for rel = blockRel, blockEnd, alignment do
                                local b = buf[rel + fastOff1]
                                if (fastKind == 2 and fastByteMap[b]) or (fastKind ~= 2 and b == fastByte) then
                                    local preVt = nil
                                    if checkVt then
                                        local vt = decodePointerFromBuf(buf, rel + vtOff1, is64)
                                        if spec.vtableSet[vt] then preVt = vt else preVt = false end
                                    end
                                    if preVt ~= false then
                                        local rc = checkCand(chunkAddr + rel, rel, blockRel, buf, chunkAddr, bufLen, preVt, false)
                                        if rc == 2 then return nil elseif rc == 1 then hitBreak = true; break end
                                    end
                                end
                            end
                        else
                            local hasModRanges = modRanges and modRanges.count > 0
                            for rel = blockRel, blockEnd, alignment do
                                local skip, preVt, vtInMod = false, nil, false
                                if (spec.vtableSet or spec.needsRttiPredicate) and spec.vtableOffset >= 0 and (rel + spec.vtableOffset + ptrSize) <= bufLen then
                                    local vt = decodePointerFromBuf(buf, rel + vtOff1, is64)
                                    if spec.vtableSet and not spec.vtableSet[vt] then skip = true
                                    elseif spec.needsRttiPredicate and (not isPlausibleUserPointer(vt, is64) or (hasModRanges and not isAddressInModuleRanges(modRanges, vt))) then skip = true
                                    else preVt, vtInMod = vt, (spec.needsRttiPredicate and hasModRanges) or false end
                                end
                                if not skip then
                                    local rc = checkCand(chunkAddr + rel, rel, blockRel, buf, chunkAddr, bufLen, preVt, vtInMod)
                                    if rc == 2 then return nil elseif rc == 1 then hitBreak = true; break end
                                end
                            end
                        end
                        if abortedByPid or ms.oversizedErr then return nil end
                        if hitBreak then break end
                        ms.scannedEntries = ms.scannedEntries + ((blockEnd - blockRel) // alignment) + 1
                        blockRel = blockEnd + alignment
                    end
                    if abortedByPid or ms.oversizedErr then return nil end
                    if resume ~= nil then scannedBytes = scannedBytes + mmax(0, resume - chunkAddr); return resume end
                    scannedBytes, off, usePageChunk = scannedBytes + readableOwned, off + readableOwned, (readableOwned < ownedLen)
                elseif (not usePageChunk) and readLen > bytesToPageEnd then usePageChunk = true
                else
                    local pageStep = mmin(rem, bytesToPageEnd); if pageStep <= 0 then pageStep = mmin(rem, 4096) end
                    unreadableBytes, off, usePageChunk = unreadableBytes + pageStep, off + pageStep, true
                end
                local pidChanged; lastYield, pidChanged = maybePumpUi(lastYield, 25, pid); if pidChanged then abortedByPid = true; return nil end
            end
            return resume
        end

        -- Unified window walker covering bounded (direct / getMemoryProtection / bounded-enum) and unbounded scans.
        local totalEnd = isBounded and (explicitStart + mfloor(explicitSize)) or nil
        local scanFrom = isBounded and (explicitCursor and mmax(explicitStart, explicitCursor) or explicitStart) or (explicitCursor or explicitStart or 0)
        nextAddr = scanFrom
        if isBounded and scanFrom >= totalEnd then
            done = true
        else
            local boundEnd = isBounded and mmin(totalEnd, scanFrom + 16777216) or nil
            local nextSpan, hasMoreAfter, budgetHitInProbe
            if isBounded and not regUtil.needsMetadata(protection) then
                -- Direct bounded scan: zero enumMemoryRegions calls, sees newly allocated pages live.
                local pos = scanFrom
                nextSpan = function() if pos >= boundEnd then return nil end; local s, len = pos, mmin(windowSize, boundEnd - pos); pos = pos + len; return s, len, pos end
                hasMoreAfter = function() return pos < boundEnd end
            elseif isBounded and type(getMemoryProtection) == "function" then
                usedLiveProbe = true
                local probeAddr, pageChecks = scanFrom, 0
                nextSpan = function()
                    local sStart, sEnd = nil, nil
                    while probeAddr < boundEnd do
                        if pageChecks > 0 and (pageChecks & 15) == 0 then
                            if tickDiffMs(getTickCount(), started) >= timeBudgetMs then
                                if sStart then break end
                                budgetHitInProbe = probeAddr; return nil
                            end
                            local pidChanged; lastYield, pidChanged = maybePumpUi(lastYield, 25, pid); if pidChanged then abortedByPid = true; return nil end
                        end
                        local pageBase = probeAddr - (probeAddr % 4096); local segEnd = mmin(pageBase + 4096, boundEnd)
                        pageChecks = pageChecks + 1
                        local okP, prot = pcall(getMemoryProtection, pageBase)
                        if okP and regUtil.tableMatchesProt(prot, protection) then
                            if not sStart then sStart = probeAddr end; sEnd, probeAddr = segEnd, segEnd
                            if (sEnd - sStart) >= windowSize then break end
                        else probeAddr = segEnd; if sStart then break end end
                    end
                    if not sStart then return nil end
                    return sStart, sEnd - sStart, probeAddr
                end
                hasMoreAfter = function() return probeAddr < boundEnd end
            else
                local regions, rErr
                if isBounded then
                    regions, rErr = regUtil.getBounded(explicitStart, boundEnd, explicitCursor ~= nil and params.refresh ~= true)
                    if params.refresh == true then started = getTickCount(); lastYield = started end
                else
                    regions, rErr = regUtil.getSorted(params.refresh == true, regUtil.cacheModeForProt(protection))
                    -- Reset scan budget clock after unbounded enumMemoryRegions so a slow refresh never starves window #1.
                    started = getTickCount(); lastYield = started
                end
                if not regions then return errResp(rErr or "enumMemoryRegions failed") end
                local regIdx, curAddr = regUtil.findFirstIndex(regions, scanFrom), scanFrom
                local function peekRegionSpan(fromIdx, fromAddr)
                    for i = fromIdx, #regions do
                        local r = regions[i]; local base = tonumber(r.BaseAddress or 0) or 0
                        if boundEnd and base >= boundEnd then return nil end
                        local rSize = tonumber(r.RegionSize or 0) or 0; local rEnd = base + rSize
                        if rSize > 0 and rEnd > fromAddr and regUtil.matchesProt(r, protection) then
                            local s = mmax(base, fromAddr); local e = boundEnd and mmin(rEnd, boundEnd) or (s + mmin(windowSize, rEnd - s))
                            if e > s then return s, e - s, e, (e >= rEnd) and (i + 1) or i end
                        end
                    end
                    return nil
                end
                nextSpan = function() local s, sz, ne, ni = peekRegionSpan(regIdx, curAddr); if not s then return nil end; curAddr, regIdx = ne, ni; return s, sz, ne end
                hasMoreAfter = function() return peekRegionSpan(regIdx, curAddr) ~= nil end
            end

            local reachedEnd, maxIter = false, isBounded and HUGE or maxWindows
            while windowsScanned < maxIter do
                if isBounded and (ms.scannedEntries >= maxEntries or tickDiffMs(getTickCount(), started) >= timeBudgetMs) and not regUtil.needsMetadata(protection) then ms.truncated = true; break end
                local s, sz, spanNext = nextSpan()
                if abortedByPid then return abortScanOnProcessChange() end
                if not s then
                    if budgetHitInProbe and boundEnd and budgetHitInProbe < boundEnd then ms.truncated, nextAddr = true, budgetHitInProbe
                    else if boundEnd then nextAddr = boundEnd end; reachedEnd = true end
                    break
                end
                if ms.scannedEntries >= maxEntries or ((not (usedLiveProbe and windowsScanned == 0)) and tickDiffMs(getTickCount(), started) >= timeBudgetMs) then ms.truncated, nextAddr = true, s; break end
                local resume = scanMemorySpan(s, sz)
                if abortedByPid then return abortScanOnProcessChange() end
                if ms.oversizedErr then return ms.oversizedErr end
                windowsScanned = windowsScanned + 1
                if resume ~= nil then nextAddr, ms.truncated = resume, true; break end
                nextAddr = spanNext
                if #ms.matches >= limit or ms.scannedEntries >= maxEntries or ms.responseSizeCapped then
                    if hasMoreAfter() then ms.truncated = true else if boundEnd then nextAddr = boundEnd end; reachedEnd = true end; break
                end
            end
            if (not reachedEnd) and (not ms.truncated) then if hasMoreAfter() then ms.truncated = true else if boundEnd then nextAddr = boundEnd end; reachedEnd = true end end
            if isBounded and boundEnd < totalEnd then ms.truncated, done = true, false else done = reachedEnd and (not ms.truncated) end
        end

        return {
            success = true, mode = "memory", count = #ms.matches, matches = json.array(ms.matches), scanned_entries = ms.scannedEntries,
            scanned_bytes = scannedBytes, unreadable_bytes = unreadableBytes, windows_scanned = windowsScanned,
            valid_pointers = ms.validPointers, next_cursor = toHex(nextAddr), done = done, truncated = ms.truncated,
            response_size_capped = ms.responseSizeCapped, rtti_cache_hits = stats.rtti_cache_hits,
            rtti_cache_misses = stats.rtti_cache_misses, elapsed_ms = tickDiffMs(getTickCount(), ctx.started),
        }
    end

    function commandHandlers.scan_objects(params)
        local mode = tostring(params.mode or "table"):lower()
        local ok64, v64 = pcall(targetIs64Bit); local is64, pid = ok64 and (v64 == true) or false, getOpenedProcessID() or 0
        local spec, specErr = compileObjectSpec(params, is64); if not spec then return errResp(specErr) end
        if params.refresh_modules == true and serverState.rtti_cache then serverState.rtti_cache.map, serverState.rtti_cache.count = {}, 0 end
        local ctx = {
            is64 = is64, pid = pid, ptrSize = is64 and 8 or 4,
            limit = clampInt(params.limit, 100, 1, 2000), timeBudgetMs = clampInt(params.time_budget_ms, 1500, 100, 10000),
            maxEntries = clampInt(params.max_entries, 500000, 1, 5000000), maxRespBytes = getMaxScanResponseBytes(params),
            spec = spec, modRanges = spec.includeRtti and getSortedModuleRanges(params.refresh_modules == true) or nil,
            stats = { rtti_cache_hits = 0, rtti_cache_misses = 0 }, started = getTickCount(),
        }
        if mode == "table" then return scanObjectsTableEngine(params, ctx, false)
        elseif mode == "chunked_table" then return scanObjectsTableEngine(params, ctx, true)
        elseif mode == "foundlist" then return scanObjectsList(params, ctx, true)
        elseif mode == "addresses" then return scanObjectsList(params, ctx, false)
        elseif mode == "memory" then return scanObjectsMemory(params, ctx) end
        return errResp("Unknown scan_objects mode: " .. tostring(mode) .. " (expected table, chunked_table, foundlist, memory, or addresses)")
    end
end

-- ============================================================================
-- COMMAND HANDLERS - LUA EVALUATION, MEMORY REGIONS, UTILITY & ANALYSIS
-- ============================================================================
function commandHandlers.evaluate_lua(params)
    local code = params.code; if not code then return errResp("No code provided") end
    local fn, err = (loadstring or load)(code); if not fn then return errResp("Compile error: " .. tostring(err)) end
    local timeBudgetMs = (params.time_budget_ms == nil) and 30000 or clampInt(params.time_budget_ms, 30000, 0, 300000)
    local started = getTickCount()
    local lastYield, timedOut, aborted, yielded, ok, result = started, false, false, false

    if timeBudgetMs > 0 and type(coroutine) == "table" and type(coroutine.create) == "function" and type(debug) == "table" and type(debug.sethook) == "function" then
        -- Isolated coroutine watchdog with count-1 re-arm escapes nested pcall loops without touching main thread hook.
        local co = coroutine.create(fn)
        local function abortHook()
            error(aborted and "__MCP_LUA_ABORTED__: bridge shutdown requested" or ("__MCP_LUA_TIMEOUT__: evaluate_lua exceeded time_budget_ms (" .. tostring(timeBudgetMs) .. " ms)"), 0)
        end
        debug.sethook(co, function()
            local now = getTickCount()
            if serverState.shutdownRequested then aborted = true; debug.sethook(co, abortHook, "", 1); error("__MCP_LUA_ABORTED__: bridge shutdown requested", 0) end
            if tickDiffMs(now, started) > timeBudgetMs then timedOut = true; debug.sethook(co, abortHook, "", 1); error("__MCP_LUA_TIMEOUT__: evaluate_lua exceeded time_budget_ms (" .. tostring(timeBudgetMs) .. " ms)", 0) end
            if tickDiffMs(now, lastYield) >= 50 then lastYield = now; if processMessages then pcall(processMessages) end end
        end, "", 100000)
        ok, result = coroutine.resume(co); pcall(debug.sethook, co)
        if ok and coroutine.status(co) == "suspended" then yielded = true end
    else ok, result = pcall(fn) end

    local elapsedMs = tickDiffMs(getTickCount(), started)
    local nativeOverrun = false
    if timeBudgetMs > 0 and elapsedMs > timeBudgetMs and (not timedOut) and (not aborted) and (not yielded) then timedOut, nativeOverrun = true, true end
    if timedOut then
        return {
            success = false, timed_out = true, native_call_overrun = nativeOverrun, elapsed_ms = elapsedMs, time_budget_ms = timeBudgetMs,
            error = nativeOverrun
                and ("evaluate_lua exceeded time_budget_ms (" .. tostring(timeBudgetMs) .. " ms) during a blocking native call (" .. tostring(elapsedMs) .. " ms); Lua hooks cannot interrupt native C calls mid-execution")
                or ("evaluate_lua exceeded time_budget_ms (" .. tostring(timeBudgetMs) .. " ms); split large loops into cursor batches or use scan_objects / start_mem_scan"),
        }
    end
    if aborted then return { success = false, aborted = true, elapsed_ms = elapsedMs, error = "evaluate_lua aborted: bridge shutdown requested" } end
    if yielded then return { success = false, yielded = true, elapsed_ms = elapsedMs, error = "evaluate_lua code yielded via coroutine.yield(), which is not supported; return a value directly instead" } end
    if not ok then return { success = false, error = "Runtime error: " .. tostring(result), elapsed_ms = elapsedMs } end
    local serialize = params.serialize_result or false
    local maxResultBytes = clampInt(params.max_result_bytes, 65536, 1024, 1048576)
    local outRes, truncated = nil, false
    if serialize then
        local budget, visited = maxResultBytes, {}
        local function boundValue(val, depth)
            local tv = type(val)
            if tv == "nil" or tv == "boolean" or tv == "number" then
                budget = budget - 12
                return val
            elseif tv == "string" then
                local need = #val + 2
                if need <= budget then
                    budget = budget - need
                    return val
                end
                truncated = true
                local take = mmax(0, budget - 2)
                budget = 0
                return ssub(val, 1, take)
            elseif tv == "table" then
                if visited[val] then truncated = true; return "[circular]" end
                if depth >= 16 then truncated = true; return "[max depth]" end
                if budget <= 4 then truncated = true; return "[truncated]" end
                visited[val] = true
                budget = budget - 2
                local out = {}
                local nArr = #val
                local isArr = (nArr > 0)
                if isArr then
                    for k in pairs(val) do
                        if type(k) ~= "number" or k < 1 or k > nArr or k % 1 ~= 0 then isArr = false; break end
                    end
                end
                if isArr then
                    for i = 1, nArr do
                        if budget <= 0 then truncated = true; break end
                        budget = budget - 1
                        out[i] = boundValue(val[i], depth + 1)
                    end
                else
                    for k, v in pairs(val) do
                        if budget <= 0 then truncated = true; break end
                        local ks = tostring(k)
                        budget = budget - (#ks + 4)
                        if budget < 0 then truncated = true; break end
                        out[k] = boundValue(v, depth + 1)
                    end
                end
                visited[val] = nil
                return out
            else
                local s = tostring(val)
                if #s + 2 > budget then
                    truncated = true
                    local take = mmax(0, budget - 2)
                    budget = 0
                    return ssub(s, 1, take)
                end
                budget = budget - (#s + 2)
                return s
            end
        end
        outRes = boundValue(result, 0)
    elseif result ~= nil then
        local s = tostring(result)
        if #s > maxResultBytes then
            outRes = ssub(s, 1, maxResultBytes)
            truncated = true
        else
            outRes = s
        end
    end
    return {
        success = true, result = outRes, result_type = type(result), serialized = serialize,
        truncated = truncated, max_result_bytes = maxResultBytes, elapsed_ms = elapsedMs,
    }
end

function commandHandlers.get_memory_regions(params)
    local maxRegions, protection = clampInt(params.max, 100, 1, 5000), params.protection
    local readable, err = regUtil.getSorted(params.refresh == true, true)
    if not readable then return errResp(err or "enumMemoryRegions failed") end
    local regions, matched = {}, 0
    for i = 1, #readable do
        local r = readable[i]
        if not protection or regUtil.matchesProt(r, protection) then
            matched = matched + 1
            if #regions < maxRegions then
                local w, x = regUtil.hasWrite(r), regUtil.hasExec(r)
                regions[#regions + 1] = { base = toHex(r.BaseAddress or 0), size = r.RegionSize or 0, protection = "R" .. (w and "W" or "") .. (x and "X" or ""), protect_flags = r.Protect or 0, readable = true, writable = w, executable = x }
            end
        end
    end
    return { success = true, count = #regions, total_matching = matched, truncated = matched > #regions, filter = protection, regions = regions }
end

do
    local BASE_PROT_NAMES = { [0x01]="NOACCESS", [0x02]="R", [0x04]="RW", [0x08]="W", [0x10]="X", [0x20]="RX", [0x40]="RWX", [0x80]="WX" }
    function commandHandlers.enum_memory_regions_full(params)
        local maxRegions = clampInt(params.max, 500, 1, 5000)
        local regions, err = regUtil.getSorted(params.refresh == true, false)
        if not regions then return errResp(err or "enumMemoryRegions failed") end
        local result, lim = {}, mmin(#regions, maxRegions)
        for i = 1, lim do
            local r = regions[i]; local prot, state = tonumber(r.Protect or 0) or 0, tonumber(r.State or 0) or 0
            local baseProt = prot & 0xFF; local ps = BASE_PROT_NAMES[baseProt] or sformat("0x%X", baseProt)
            if (prot & 0x100) ~= 0 then ps = ps .. "+GUARD" end
            if (prot & 0x200) ~= 0 then ps = ps .. "+NOCACHE" end
            if (prot & 0x400) ~= 0 then ps = ps .. "+WRITECOMBINE" end
            result[i] = { base = toHex(r.BaseAddress or 0), allocation_base = toHex(r.AllocationBase or 0), size = r.RegionSize or 0, state = state, protect = prot, protect_string = ps, type = r.Type or 0, is_committed = state == 0x1000, is_reserved = state == 0x2000, is_free = state == 0x10000 }
        end
        return { success = true, count = #result, total_regions = #regions, truncated = #regions > #result, regions = result }
    end
end

function commandHandlers.ping(params)
    return { success = true, version = VERSION, timestamp = os.time(), process_id = getOpenedProcessID() or 0, message = "CE MCP Bridge v" .. VERSION .. " alive" }
end

function commandHandlers.status(params)
    local _, ctxErr = bpUtil.ensureProcessContext()
    if ctxErr then return { success = false, version = VERSION, pipe_name = PIPE_NAME, error = ctxErr } end
    local breakpoints, completedBreakpoints, watches, aaScripts, slotsUsed, nowSec = {}, {}, {}, {}, 0, os.time()
    for id, bp in pairs(serverState.breakpoints) do breakpoints[#breakpoints + 1] = bpUtil.formatSummary(id, bp, true) end
    for id, bp in pairs(serverState.breakpoint_results) do completedBreakpoints[#completedBreakpoints + 1] = bpUtil.formatSummary(id, bp, false) end
    for i = 1, 4 do if serverState.hw_bp_slots[i] then slotsUsed = slotsUsed + 1 end end
    for key, w in pairs(serverState.active_watches) do watches[#watches + 1] = { virtual_address = key, watch_id = w.id, mode = w.mode, uptime_seconds = nowSec - (w.start_time or nowSec) } end
    for id in pairs(serverState.aa_scripts) do aaScripts[#aaScripts + 1] = id end
    local pid = getOpenedProcessID() or 0
    local ok64, is64 = pcall(targetIs64Bit); is64 = ok64 and is64 or false
    local okDbk, dbkLoaded = pcall(dbk_initialized); dbkLoaded = okDbk and (dbkLoaded == true) or false
    local okDbvm, dbvmActive = pcall(dbvm_initialized); dbvmActive = okDbvm and (dbvmActive == true) or false
    local dbgStarted, dbgErr = bpUtil.getDebuggerState()
    local dbgIface = nil; if dbgStarted then local okI, di = pcall(debug_getCurrentDebuggerInterface); if okI then dbgIface = di end end
    local asyncJob = serverState.async_scan
    return {
        success = true, version = VERSION, pipe_name = PIPE_NAME, auth_required = getAuthToken() ~= nil,
        client_connected = serverState.connected == true, idle_kick_ms = IDLE_KICK_MS, pre_auth_kick_ms = PRE_AUTH_KICK_MS,
        client_idle_ms = (serverState.connected == true and serverState.lastActivityTick) and tickDiffMs(getTickCount(), serverState.lastActivityTick) or nil,
        worker_running = serverState.workerDone ~= true, worker_generation = serverState.workerGeneration or 0,
        worker_version = serverState.workerVersion, worker_transport_version = serverState.workerTransportVersion,
        worker_pipe_name = serverState.workerPipeName, worker_hot_reload = serverState.workerHotReload == true,
        dispatcher_version = serverState.dispatcherVersion, dispatch_in_progress = serverState.dispatchInProgress == true,
        process_id = pid, process_attached = pid > 0, debugger_started = dbgStarted, debugger_state_error = dbgErr, debugger_interface = dbgIface,
        breakpoint_requires_started_debugger = true, breakpoint_process_id = serverState.breakpoint_process_id,
        architecture = is64 and "x64" or "x86", dbk_loaded = dbkLoaded, dbvm_active = dbvmActive,
        hw_breakpoint_slots_used = slotsUsed, hw_breakpoint_slots_total = 4,
        breakpoints = breakpoints, completed_breakpoints = completedBreakpoints, dbvm_watches = watches, auto_assemble_scripts = aaScripts,
        scan_results_available = serverState.scan_foundlist ~= nil,
        async_scan = asyncJob and { job_id = asyncJob.id, status = asyncJob.done and "done" or "running", foundlist_initialized = asyncJob.foundlist ~= nil, elapsed_ms = tickDiffMs(asyncJob.completed_at or getTickCount(), asyncJob.started_at) } or nil,
        rtti_cache_entries = serverState.rtti_cache and serverState.rtti_cache.count or 0,
        max_scan_budget = MAX_SCAN_BUDGET, max_buffered_hits = MAX_BP_HITS, max_completed_breakpoints = MAX_BP_RESULTS,
    }
end

function commandHandlers.cleanup(params)
    local c = cleanupZombieState()
    local failedBps = #c.breakpoint_errors
    local resp = {
        success = failedBps == 0, removed_breakpoints = c.breakpoints, breakpoint_cleanup_errors = c.breakpoint_errors,
        remaining_active_breakpoints = failedBps, stopped_dbvm_watches = c.dbvm_watches, released_scan_objects = c.scans,
        note = "AutoAssembler scripts are left untouched; disable them explicitly with auto_assemble(disable=true)",
    }
    if failedBps > 0 then
        resp.error = sformat("Cleanup failed to clear %d %s", failedBps, failedBps == 1 and "breakpoint" or "breakpoints")
    end
    return resp
end

function commandHandlers.dissect_structure(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local size = clampInt(params.size, 256, 1, 65536)
    local maxElements, offset = clampInt(params.max_elements, 256, 1, 2000), clampInt(params.offset, 0, 0)
    local ok, struct = pcall(createStructure, "MCP_TempStruct"); if not ok or not struct then return errResp("Failed to create structure") end
    local elements, totalElements = {}, 0
    local okBody, bodyErr = pcall(function()
        struct.autoGuess(addr, 0, size)
        totalElements = struct.Count or 0
        local lastIdx = mmin(totalElements - 1, offset + maxElements - 1)
        for i = offset, lastIdx do
            local elem = struct.Element[i]
            if elem then
                local okV, val = pcall(function() return elem.getValue(addr) end); if not okV then val = nil end
                local off = elem.Offset or 0
                elements[#elements + 1] = { offset = off, hex_offset = sformat("+0x%X", off), name = elem.Name or "", vartype = elem.Vartype, vartype_name = vartypeName(elem.Vartype), bytesize = elem.Bytesize, current_value = type(val) == "string" and sanitizeForJson(val) or val }
            end
        end
    end)
    safeDestroy(struct)
    if not okBody then return { success = false, base_address = toHex(addr), error = "dissect_structure failed: " .. tostring(bodyErr) } end
    return {
        success = true, base_address = toHex(addr), size_analyzed = size,
        element_count = #elements, total_elements = totalElements, offset = offset,
        truncated = (offset + #elements) < totalElements, elements = elements,
    }
end

function commandHandlers.get_thread_list(params)
    local maxThreads, offset = clampInt(params.max, 200, 1, 2000), clampInt(params.offset, 0, 0)
    local okCreate, list = pcall(createStringlist); if not okCreate or not list then return errResp("Failed to create string list: " .. tostring(list)) end
    local threads, totalThreads = {}, 0
    local okBody, bodyErr = pcall(function()
        getThreadlist(list)
        totalThreads = list.Count or 0
        local lastIdx = mmin(totalThreads - 1, offset + maxThreads - 1)
        for i = offset, lastIdx do local idHex = list[i]; threads[#threads + 1] = { id_hex = idHex, id_int = tonumber(idHex, 16) } end
    end)
    safeDestroy(list)
    if not okBody then return errResp("get_thread_list failed: " .. tostring(bodyErr)) end
    return {
        success = true, count = #threads, total_threads = totalThreads, offset = offset,
        truncated = (offset + #threads) < totalThreads, threads = threads,
    }
end

function commandHandlers.auto_assemble(params)
    local script, disable, scriptId = params.script or params.code, params.disable or false, params.id or "last"
    if disable then
        local saved = serverState.aa_scripts[scriptId]
        if not saved then
            local known = {}; for id in pairs(serverState.aa_scripts) do known[#known + 1] = id end
            return { success = false, error = "No enabled script stored under id '" .. tostring(scriptId) .. "'", known_ids = known }
        end
        local okD, dOk, dErr = pcall(autoAssemble, saved.script, saved.disableInfo)
        if not okD then return { success = false, id = scriptId, error = "AutoAssemble disable crashed: " .. tostring(dOk) } end
        if dOk == false then return { success = false, id = scriptId, error = "AutoAssemble disable failed: " .. tostring(dErr or "unknown error") } end
        serverState.aa_scripts[scriptId] = nil
        return { success = true, id = scriptId, disabled = true }
    end
    if not script then return errResp("No script provided") end
    local okRun, success, disableInfo, warnings = pcall(autoAssemble, script)
    if not okRun then return errResp("AutoAssemble crashed: " .. tostring(success)) end
    if not success then return errResp("AutoAssemble failed: " .. tostring(disableInfo)) end
    local result = { success = true, executed = true, id = scriptId, warnings = warnings and tostring(warnings) or nil, disable_available = false }
    if type(disableInfo) == "table" then
        serverState.aa_scripts[scriptId] = { script = script, disableInfo = disableInfo }
        result.disable_available, result.disable_hint = true, "Call auto_assemble with disable=true and id='" .. tostring(scriptId) .. "' to run the [DISABLE] section"
        if not pcall(function() if disableInfo.symbols then result.symbols = {}; for name, a in pairs(disableInfo.symbols) do if type(a) == "number" then result.symbols[name] = toHex(a) end end end end) then result.symbols = nil end
        pcall(function() if disableInfo.allocs then result.allocations = {}; for name, info in pairs(disableInfo.allocs) do result.allocations[#result.allocations + 1] = { name = tostring(name), address = type(info) == "table" and info.address and toHex(info.address) or nil, size = type(info) == "table" and info.size or nil } end end end)
    end
    return result
end

function commandHandlers.get_rtti_classname(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local className = getRTTIClassName(addr)
    return { success = true, address = toHex(addr), class_name = className or nil, found = className ~= nil, note = (not className) and "No RTTI information found at this address" or nil }
end

function commandHandlers.get_address_info(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local incMod, incSym, incSec = params.include_modules ~= false, params.include_symbols ~= false, params.include_sections or false
    local symName = getNameFromAddress(addr, incMod, incSym, incSec)
    local okM, inMod = pcall(inModule, addr)
    local isInMod = (okM and inMod) or (symName ~= nil and smatch(symName, "%+") ~= nil)
    if symName and smatch(symName, "^%x+$") then symName = "0x" .. symName end
    return { success = true, address = toHex(addr), symbolic_name = symName or toHex(addr), is_in_module = isInMod == true, options_used = { include_modules = incMod, include_symbols = incSym, include_sections = incSec } }
end

function commandHandlers.checksum_memory(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    local size = clampInt(params.size, 256, 1, 16777216)
    local ok, hash = pcall(md5memory, addr, size)
    if ok and hash then return { success = true, address = toHex(addr), size = size, md5_hash = hash } end
    return { success = false, address = toHex(addr), size = size, error = "Failed to calculate MD5: " .. tostring(hash) }
end

function commandHandlers.generate_signature(params)
    local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
    if params.use_native == true then
        local ok, sig, offset = pcall(getUniqueAOB, addr)
        if not ok then return { success = false, address = toHex(addr), method = "native", error = "getUniqueAOB failed: " .. tostring(sig) } end
        if not sig or sig == "" then return { success = false, address = toHex(addr), method = "native", error = "Could not generate unique signature - pattern not unique enough" } end
        local byteCount = 0; for _ in sig:gmatch("%S+") do byteCount = byteCount + 1 end
        return { success = true, address = toHex(addr), signature = sig, offset_from_start = offset or 0, byte_count = byteCount, method = "native", usage_hint = sformat("aob_scan('%s') then add offset %d to reach target", sig, offset or 0) }
    end

    local timeBudgetMs = clampInt(params.time_budget_ms, 3000, 100, 10000)
    local maxBytes = clampInt(params.max_bytes, 64, 4, 256)
    local minBytes = clampInt(params.min_bytes, 8, 4, 64)
    local started = getTickCount()
    local lastYield = started

    -- Read up to maxBytes at target address (fall back to remaining page bytes if crossing into unmapped memory).
    local okRead, targetBytes = pcall(readBytes, addr, maxBytes, true)
    if not okRead or type(targetBytes) ~= "table" or #targetBytes < 4 then
        local toPageEnd = 4096 - (addr % 4096)
        local fallbackLen = mmin(maxBytes, toPageEnd)
        if fallbackLen >= 4 and fallbackLen < maxBytes then
            okRead, targetBytes = pcall(readBytes, addr, fallbackLen, true)
        end
    end
    if not okRead or type(targetBytes) ~= "table" or #targetBytes < 4 then
        return { success = false, address = toHex(addr), method = "budgeted", error = "Failed to read bytes at " .. toHex(addr) }
    end
    local availLen = #targetBytes
    if minBytes > availLen then minBytes = availLen end

    -- Scope uniqueness scan to the containing module (if any), else executable readable regions.
    local scopeRegions = {}
    local scopeName = nil
    local modules = fetchModules(getOpenedProcessID())
    local modBase, modEnd = nil, nil
    if modules then
        for i = 1, #modules do
            local m = modules[i]
            if m and m.Address and m.Size and m.Size > 0 then
                local b, e = m.Address, m.Address + m.Size
                if addr >= b and addr < e then
                    modBase, modEnd, scopeName = b, e, m.Name
                    break
                end
            end
        end
    end
    local readable, regErr = regUtil.getSorted(false, true)
    if readable and #readable > 0 then
        for i = 1, #readable do
            local r = readable[i]
            local rb = r.BaseAddress or 0
            local rs = r.RegionSize or 0
            local re = rb + rs
            if rs > 0 then
                if modBase ~= nil then
                    local s, e = mmax(rb, modBase), mmin(re, modEnd)
                    if e > s then scopeRegions[#scopeRegions + 1] = { start = s, size = e - s, region_end = e } end
                elseif regUtil.hasExec(r) or (addr >= rb and addr < re) then
                    scopeRegions[#scopeRegions + 1] = { start = rb, size = rs, region_end = re }
                end
            end
        end
    end
    if #scopeRegions == 0 and modBase ~= nil then
        scopeRegions[1] = { start = modBase, size = modEnd - modBase, region_end = modEnd }
    end
    if #scopeRegions == 0 then
        return { success = false, address = toHex(addr), method = "budgeted", error = regErr or "No readable memory regions available to verify signature uniqueness" }
    end

    -- Build ascending candidate lengths from minBytes up to availLen.
    local lengths = {}
    local cur = minBytes
    while cur < availLen do
        lengths[#lengths + 1] = cur
        cur = (cur < 16) and (cur + 4) or (cur < 32 and (cur + 8) or (cur + 16))
    end
    if lengths[#lengths] ~= availLen then lengths[#lengths + 1] = availLen end

    local state = { selfLcp = 0, maxOtherLcp = 0, fullMatchCount = 0, aborted = false, timedOut = false }
    local prefixStr = schar(tunpack(targetBytes, 1, minBytes))
    for ri = 1, #scopeRegions do
        if serverState.shutdownRequested then state.aborted = true; break end
        local remBudget = timeBudgetMs - tickDiffMs(getTickCount(), started)
        if remBudget <= 0 then state.timedOut = true; break end
        local reg = scopeRegions[ri]
        aobUtil.scanSignatureLcpRange(reg.start, reg.size, targetBytes, minBytes, availLen, addr, reg.region_end, remBudget, state, prefixStr)
        if state.aborted or state.timedOut or state.fullMatchCount >= 2 then break end
        lastYield = maybePumpUi(lastYield, 25)
    end

    local totalElapsed = tickDiffMs(getTickCount(), started)
    if state.aborted then
        return { success = false, address = toHex(addr), method = "budgeted", aborted = true, truncated = true, elapsed_ms = totalElapsed, error = "generate_signature aborted: bridge shutdown requested" }
    end
    if state.timedOut then
        local bestLen = availLen
        for li = 1, #lengths do
            if lengths[li] > state.maxOtherLcp then bestLen = lengths[li]; break end
        end
        local bestSig = formatBytesHex(targetBytes, 1, bestLen)
        return {
            success = false, address = toHex(addr), method = "budgeted", timed_out = true, truncated = true,
            elapsed_ms = totalElapsed, time_budget_ms = timeBudgetMs, last_candidate = bestSig, last_byte_count = bestLen,
            error = "generate_signature exceeded time_budget_ms (" .. tostring(timeBudgetMs) .. " ms) before proving uniqueness",
        }
    end
    for li = 1, #lengths do
        local candLen = lengths[li]
        if state.selfLcp >= candLen and candLen > state.maxOtherLcp then
            local sig = formatBytesHex(targetBytes, 1, candLen)
            return {
                success = true, address = toHex(addr), signature = sig, offset_from_start = 0,
                byte_count = candLen, method = "budgeted", scope = scopeName or "executable_regions",
                elapsed_ms = totalElapsed, time_budget_ms = timeBudgetMs,
                usage_hint = sformat("aob_scan('%s') then add offset 0 to reach target", sig),
            }
        end
    end
    local bestSig = formatBytesHex(targetBytes, 1, availLen)
    return {
        success = false, address = toHex(addr), method = "budgeted", truncated = false,
        elapsed_ms = totalElapsed, time_budget_ms = timeBudgetMs, last_candidate = bestSig, last_byte_count = availLen, matches_found = state.fullMatchCount,
        error = "Could not generate unique signature within " .. tostring(availLen) .. " bytes - pattern not unique enough",
    }
end

-- ============================================================================
-- DBVM HYPERVISOR TOOLS (UNIFIED WATCH LIFECYCLE)
-- ============================================================================
do
    local DBVM_32_MAP = { { "ESP","RSP" }, { "EIP","RIP" }, { "EAX","RAX" }, { "ECX","RCX" }, { "EDX","RDX" }, { "EBX","RBX" }, { "ESI","RSI" }, { "EDI","RDI" } }
    local function formatDbvmRegs(entry, flat32)
        local out = {}
        if flat32 then for i = 1, #DBVM_32_MAP do local v = entry[DBVM_32_MAP[i][2]]; if v then out[DBVM_32_MAP[i][1]] = v % 0x100000000 end end end
        for i = 1, #REGS_64 do local r = REGS_64[i]; local v = entry[r]; if v then out[r] = toHex(v) end end
        return out
    end
    local function trimRing(list, cap)
        if #list <= cap then return list end
        local out = {}; for i = #list - cap + 1, #list do out[#out + 1] = list[i] end; return out
    end
    local function resolveActiveWatch(params, notFoundMsg)
        local addr = resolveAddr(params.address); if not addr then return nil, nil, nil, errResp("Invalid address") end
        local key = toHex(addr); local info = serverState.active_watches[key]
        if not info then return nil, nil, nil, { success = false, virtual_address = key, error = notFoundMsg } end
        return addr, key, info, nil
    end

    function commandHandlers.get_physical_address(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local ok, phys = pcall(dbk_getPhysicalAddress, addr)
        if not ok then return { success = false, virtual_address = toHex(addr), error = "DBK driver not loaded. Run dbk_initialize() first or load it via CE settings." } end
        if not phys or phys == 0 then return { success = false, virtual_address = toHex(addr), error = "Could not resolve physical address. Page may not be present in RAM." } end
        return { success = true, virtual_address = toHex(addr), physical_address = toHex(phys), physical_int = phys }
    end

    function commandHandlers.start_dbvm_watch(params)
        local addr = resolveAddr(params.address); if not addr then return errResp("Invalid address") end
        local mode = tostring(params.mode or "w"):lower()
        if mode ~= "w" and mode ~= "r" and mode ~= "rw" and mode ~= "x" then return errResp("mode must be 'w', 'r', 'rw', or 'x'") end
        local maxEntries = clampInt(params.max_entries, 1000, 1, 100000)
        local okDbk, dbkOk = pcall(function() return type(dbk_initialized) == "function" and dbk_initialized() == true end)
        if not okDbk or not dbkOk then return errResp("DBK driver not loaded. Go to Settings -> Debugger -> Kernelmode") end
        local okDbvm, dbvmOk = pcall(function() return type(dbvm_initialized) == "function" and dbvm_initialized() == true end)
        if not okDbvm or not dbvmOk then
            if type(dbvm_initialize) == "function" then pcall(dbvm_initialize) end
            okDbvm, dbvmOk = pcall(function() return type(dbvm_initialized) == "function" and dbvm_initialized() == true end)
            if not okDbvm or not dbvmOk then return errResp("DBVM not running. Go to Settings -> Debugger -> Use DBVM") end
        end
        local okPhys, phys = pcall(dbk_getPhysicalAddress, addr)
        if not okPhys or not phys or phys == 0 then return { success = false, virtual_address = toHex(addr), error = "Could not resolve physical address. Page might be paged out or invalid." } end
        local watchKey = toHex(addr)
        if serverState.active_watches[watchKey] then return { success = false, virtual_address = watchKey, error = "Already watching this address. Call stop_dbvm_watch first." } end

        log(sformat("Starting DBVM watch on Phys: 0x%X (Mode: %s)", phys, mode))
        local watchFn
        if mode == "x" then watchFn = dbvm_watch_executes elseif mode == "r" or mode == "rw" then watchFn = dbvm_watch_reads else watchFn = dbvm_watch_writes end
        if mode == "x" and not watchFn then return errResp("dbvm_watch_executes function missing from CE Lua engine") end
        local okWatch, res = pcall(watchFn, phys, 1, 1 + 2 + 8, maxEntries)
        if not okWatch then return { success = false, virtual_address = watchKey, physical_address = toHex(phys), error = "DBVM watch CRASHED/FAILED: " .. tostring(res) } end
        if not res then return { success = false, virtual_address = watchKey, physical_address = toHex(phys), error = "DBVM watch returned nil (check CE console for details)" } end
        serverState.active_watches[watchKey] = { id = res, physical = phys, mode = mode, start_time = os.time() }
        return { success = true, status = "monitoring", virtual_address = watchKey, physical_address = toHex(phys), watch_id = res, mode = mode, note = "Call poll_dbvm_watch to get logs without stopping, or stop_dbvm_watch to end" }
    end

    function commandHandlers.poll_dbvm_watch(params)
        local _, watchKey, watchInfo, err = resolveActiveWatch(params, "No active watch found for this address. Call start_dbvm_watch first.")
        if err then return err end
        local clear, maxResults = params.clear ~= false, clampInt(params.max_results, 1000, 1, 10000)
        watchInfo.buffered_logs = watchInfo.buffered_logs or {}
        local buffer, okLog, logs = watchInfo.buffered_logs, pcall(dbvm_watch_retrievelog, watchInfo.id)
        if okLog and logs and #logs > 0 then
            if #logs >= 10000 then buffer = trimRing(logs, 10000)
            else for i = 1, #logs do buffer[#buffer + 1] = logs[i] end; buffer = trimRing(buffer, 10000) end
            watchInfo.buffered_logs = buffer
        end
        local results, count = {}, mmin(#buffer, maxResults)
        for i = 1, count do local hit = formatDbvmRegs(buffer[i], true); hit.hit_number = i; results[i] = hit end
        if clear then watchInfo.buffered_logs = {} end
        return {
            success = true, status = "active", virtual_address = watchKey, physical_address = toHex(watchInfo.physical), mode = watchInfo.mode,
            clear_requested = clear, uptime_seconds = os.time() - (watchInfo.start_time or os.time()),
            hit_count = #results, buffered_total = clear and 0 or #buffer, hits = results,
            note = "Watch still active. Call again to get more logs, or stop_dbvm_watch to end.",
        }
    end

    function commandHandlers.stop_dbvm_watch(params)
        local _, watchKey, watchInfo, err = resolveActiveWatch(params, "No active watch found for this address")
        if err then return err end
        local maxResults = clampInt(params.max_results, 1000, 1, 10000)
        local buffered = watchInfo.buffered_logs
        local okLog, logs = pcall(dbvm_watch_retrievelog, watchInfo.id)
        pcall(dbvm_watch_disable, watchInfo.id)
        serverState.active_watches[watchKey] = nil
        local nBuf = (type(buffered) == "table") and #buffered or 0
        local nLog = (okLog and type(logs) == "table") and #logs or 0
        local totalHits = nBuf + nLog
        local limit = mmin(totalHits, maxResults)
        local results, disasmCache, lastYield = {}, {}, getTickCount()
        for i = 1, limit do
            if (i & 63) == 0 then lastYield = maybePumpUi(lastYield, 25) end
            local entry = (i <= nBuf) and buffered[i] or logs[i - nBuf]
            local instr = "???"
            if entry.RIP then
                local cached = disasmCache[entry.RIP]
                if cached == nil then local okD, d = pcall(disassemble, entry.RIP); cached = (okD and d) or "???"; disasmCache[entry.RIP] = cached end
                instr = cached
            end
            results[i] = { hit_number = i, instruction_address = entry.RIP and toHex(entry.RIP) or nil, instruction = instr, registers = formatDbvmRegs(entry, false) }
        end
        return {
            success = true, virtual_address = watchKey, physical_address = toHex(watchInfo.physical), mode = watchInfo.mode,
            hit_count = #results, total_hits = totalHits, truncated = totalHits > #results,
            duration_seconds = os.time() - (watchInfo.start_time or os.time()), hits = json.array(results),
            note = #results > 0 and "Found instructions that accessed the memory" or "No accesses detected during monitoring",
        }
    end
end

-- Legacy & semantic command aliases
commandHandlers.read_bytes = commandHandlers.read_memory
commandHandlers.pattern_scan = commandHandlers.aob_scan
commandHandlers.set_execution_breakpoint = commandHandlers.set_breakpoint
commandHandlers.set_write_breakpoint = commandHandlers.set_data_breakpoint
commandHandlers.find_what_writes_safe = commandHandlers.start_dbvm_watch
commandHandlers.find_what_accesses_safe = commandHandlers.start_dbvm_watch
commandHandlers.get_watch_results = commandHandlers.stop_dbvm_watch
commandHandlers.get_status = commandHandlers.status

-- ============================================================================
-- MAIN COMMAND PROCESSOR
-- ============================================================================
local function encodeId(id)
    if id == nil then return "null" end
    local ok, encoded = pcall(json.encode, id)
    return (ok and encoded) or "null"
end

local function encodeRpcError(code, message, id)
    local idJson = encodeId(id)
    local okMsg, msgJson = pcall(json.encode, tostring(message or ""))
    if okMsg and msgJson then
        return '{"jsonrpc":"2.0","id":' .. idJson .. ',"error":{"code":' .. tostring(code) .. ',"message":' .. msgJson .. '}}', code
    end
    return '{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Response serialization failed"}}', code
end

local function encodeResponse(result, id)
    local ok, encoded = pcall(json.encode, result)
    if ok and encoded then
        return '{"jsonrpc":"2.0","id":' .. encodeId(id) .. ',"result":' .. encoded .. '}'
    end
    local errJson = encodeRpcError(-32603, "Response serialization failed: " .. tostring(encoded), id)
    return errJson
end

local function dispatchRequest(jsonRequest)
    local ok, request = pcall(json.decode, jsonRequest)
    if not ok or type(request) ~= "table" then return encodeRpcError(-32700, "Parse error") end
    local method, params, rawId, authToken = request.method, request.params, request.id, getAuthToken()
    local id = (type(rawId) == "number" or (type(rawId) == "string" and #rawId <= 128)) and rawId or nil
    if not authToken or not tokensEqual(request.auth_token, authToken) then return encodeRpcError(-32001, "Unauthorized: missing or invalid auth_token", id) end
    serverState.clientAuthenticated = true
    if type(method) ~= "string" or method == "" or #method > 128 then return encodeRpcError(-32600, "Invalid Request: method must be a non-empty string (max 128 chars)", id) end
    if params == nil then params = {} end
    if type(params) ~= "table" or rawget(params, 1) ~= nil or getmetatable(params) ~= nil then return encodeRpcError(-32602, "params must be an object", id) end
    local handler = commandHandlers[method]
    if not handler then return encodeRpcError(-32601, "Method not found: " .. ssub(method, 1, 128), id) end
    local ok2, result = pcall(handler, params)
    if not ok2 then return encodeRpcError(-32603, "Internal error: " .. tostring(result), id) end
    return encodeResponse(result, id)
end

local function executeCommand(jsonRequest)
    serverState.lastActivityTick = getTickCount()
    local response, errorCode = dispatchRequest(jsonRequest)
    serverState.lastActivityTick = getTickCount()
    return response, errorCode
end
_G.__CE_MCP_BRIDGE_DISPATCHER = executeCommand
serverState.dispatcherVersion = VERSION

-- ============================================================================
-- THREAD-BASED PIPE SERVER (NON-BLOCKING GUI) & IDLE WATCHDOG
-- ============================================================================
local function PipeWorker(thread)
    local generation = serverState.workerGeneration or 0
    local consecutiveUnauth, lastUnauthWarnTick = 0, nil
    log("Worker Thread Started #" .. tostring(generation) .. " - Waiting for connection...")
    local function writePipeResponse(pipe, response)
        local rLen = #response
        serverState.workerWriting = true
        local okWH, hdrWritten = pcall(function() return pipe.writeBytes({ rLen & 0xFF, (rLen >> 8) & 0xFF, (rLen >> 16) & 0xFF, (rLen >> 24) & 0xFF }) end)
        if (not okWH) or (not pipe.Connected) or type(hdrWritten) ~= "number" or hdrWritten < 4 then
            serverState.workerWriting = false
            if not thread.Terminated then log("Thread: writeBytes failed (" .. tostring(hdrWritten) .. "), reconnecting client") end
            return false
        end
        local okWB, bodyWritten = pcall(function() return pipe.writeString(response) end)
        serverState.workerWriting = false
        if (not okWB) or (not pipe.Connected) or type(bodyWritten) ~= "number" or bodyWritten < rLen then
            if not thread.Terminated then log("Thread: writeString failed (" .. tostring(bodyWritten) .. "), reconnecting client") end
            return false
        end
        return true
    end
    while not thread.Terminated and serverState.workerGeneration == generation do
        local pipe = createPipe(PIPE_NAME, 65536, 65536)
        if not pipe then log("Fatal: Failed to create pipe"); if serverState.workerGeneration == generation then serverState.workerDone = true end; return end
        if serverState.workerGeneration == generation then serverState.workerPipe = pipe end
        local okAccept, acceptErr = pcall(function() pipe.acceptConnection() end)
        if (not okAccept) and (not thread.Terminated) then log("Thread: acceptConnection failed: " .. tostring(acceptErr)) end
        local connAuthenticated = false
        local hadClient = false
        if pipe.Connected and not thread.Terminated and serverState.workerGeneration == generation then
            hadClient = true
            serverState.clientAuthenticated = false
            serverState.connectTick = getTickCount()
            serverState.connected = true
            log("Client Connected")
            local consecutiveBad = 0
            while not thread.Terminated and pipe.Connected and serverState.workerGeneration == generation do
                local ok, lenBytes = pcall(function() return pipe.readBytes(4) end)
                if ok and lenBytes and #lenBytes == 4 then
                    local len = lenBytes[1] + (lenBytes[2] * 256) + (lenBytes[3] * 65536) + (lenBytes[4] * 16777216)
                    local maxLen = connAuthenticated and MAX_REQUEST_BYTES or PRE_AUTH_MAX_REQUEST_BYTES
                    if (not connAuthenticated) and len >= PRE_AUTH_MAX_REQUEST_BYTES then
                        local errRespJson = encodeRpcError(-32001, "Unauthorized: pre-auth frame exceeds size limit")
                        writePipeResponse(pipe, errRespJson)
                        if not thread.Terminated then log("Thread: rejecting oversized pre-auth payload (" .. tostring(len) .. " bytes), disconnecting client") end
                        break
                    elseif len > 0 and len < maxLen then
                        local okPayload, payload = pcall(function() return pipe.readString(len) end)
                        if okPayload and payload and #payload == len then
                            local response, errorCode
                            if not connAuthenticated then
                                local expectedTok = getAuthToken()
                                local providedTok = json.extractAuthToken(payload)
                                if not expectedTok or not tokensEqual(providedTok, expectedTok) then
                                    response, errorCode = encodeRpcError(-32001, "Unauthorized: missing or invalid auth_token")
                                    writePipeResponse(pipe, response)
                                    if not thread.Terminated then log("Thread: disconnecting unauthorized client") end
                                    break
                                end
                            end
                            thread.synchronize(function()
                                if serverState.shutdownRequested or serverState.workerGeneration ~= generation then return end
                                serverState.dispatchInProgress = true
                                local okD, dRes, dCode = pcall(_G.__CE_MCP_BRIDGE_DISPATCHER or executeCommand, payload)
                                if okD then response, errorCode = dRes, dCode
                                else response, errorCode = encodeRpcError(-32603, "Dispatcher failed: " .. tostring(dRes)) end
                                serverState.dispatchInProgress = false
                            end)
                            if response and not thread.Terminated and serverState.workerGeneration == generation then
                                if not writePipeResponse(pipe, response) then break end
                                if errorCode == -32001 then
                                    if not thread.Terminated then log("Thread: disconnecting unauthorized client") end
                                    break
                                elseif errorCode == -32700 or errorCode == -32600 then
                                    consecutiveBad = consecutiveBad + 1
                                    if consecutiveBad >= MAX_CONSECUTIVE_BAD_REQUESTS then
                                        if not thread.Terminated then log("Thread: disconnecting client after repeated malformed requests") end
                                        break
                                    end
                                else
                                    if serverState.clientAuthenticated == true then
                                        connAuthenticated = true
                                        consecutiveUnauth = 0
                                    end
                                    consecutiveBad = 0
                                end
                            end
                        else if not thread.Terminated then log("Thread: readString failed, reconnecting client") end; break end
                    else if not thread.Terminated then log("Thread: invalid payload length (" .. tostring(len) .. "), reconnecting client") end; break end
                elseif pipe.Connected and not thread.Terminated then log("Thread: readBytes failed while connected, reconnecting client"); break end
            end
            serverState.connected = false
            serverState.clientAuthenticated = false
            serverState.connectTick = nil
            log("Client Disconnected")
        end
        if serverState.workerGeneration == generation and serverState.workerPipe == pipe then serverState.workerPipe = nil end
        local destroyedMap = serverState.destroyedPipes
        if not (destroyedMap and destroyedMap[pipe]) then pcall(function() pipe.disconnect() end); safeDestroy(pipe) else destroyedMap[pipe] = nil end
        if hadClient and (not connAuthenticated) and (not thread.Terminated) and serverState.workerGeneration == generation then
            consecutiveUnauth = consecutiveUnauth + 1
            local backoffMs = mmin(2000, 100 * (1 << mmin(consecutiveUnauth - 1, 5)))
            local nowTick = getTickCount()
            if lastUnauthWarnTick == nil or tickDiffMs(nowTick, lastUnauthWarnTick) >= 5000 then
                lastUnauthWarnTick = nowTick
                log("Warning: " .. tostring(consecutiveUnauth) .. " consecutive unauthenticated client disconnect(s); backing off " .. tostring(backoffMs) .. "ms")
            end
            local slept = 0
            while slept < backoffMs and not thread.Terminated and serverState.workerGeneration == generation do
                local step = mmin(50, backoffMs - slept)
                sleep(step)
                slept = slept + step
            end
        else
            if connAuthenticated then consecutiveUnauth = 0 end
            if not thread.Terminated and serverState.workerGeneration == generation then sleep(10) end
        end
    end
    if serverState.workerGeneration == generation then serverState.workerDone = true end
    log("Worker Thread Terminated #" .. tostring(generation))
end

local function idleWatchdogTick()
    pcall(scanLife.drainPending)
    local pipe = serverState.workerPipe
    if not pipe or serverState.connected ~= true or serverState.dispatchInProgress == true or serverState.workerWriting == true then serverState.idleWatchPipe = nil; return end
    local now = getTickCount()
    if serverState.idleWatchPipe ~= pipe then serverState.idleWatchPipe, serverState.idleWatchSince = pipe, now end
    if serverState.clientAuthenticated ~= true then
        if PRE_AUTH_KICK_MS <= 0 then return end
        local since = serverState.connectTick or serverState.idleWatchSince or now
        local elapsed = tickDiffMs(now, since)
        if elapsed >= PRE_AUTH_KICK_MS then
            log("Disconnecting unauthenticated MCP client after " .. tostring(elapsed) .. "ms pre-auth timeout")
            serverState.idleWatchPipe = nil; pcall(function() pipe.disconnect() end)
        end
        return
    end
    if IDLE_KICK_MS <= 0 then return end
    local last, act = serverState.idleWatchSince or now, serverState.lastActivityTick
    if act and tickDiffMs(now, act) < tickDiffMs(now, last) then last = act end
    local elapsed = tickDiffMs(now, last)
    if elapsed >= IDLE_KICK_MS then
        log("Disconnecting MCP client idle for " .. tostring(mfloor(elapsed / 1000)) .. "s so other clients can connect")
        serverState.idleWatchPipe = nil; pcall(function() pipe.disconnect() end)
    end
end

local function startIdleWatchdog()
    safeDestroy(serverState.idleTimer); serverState.idleTimer = nil
    if (IDLE_KICK_MS <= 0 and PRE_AUTH_KICK_MS <= 0) or type(createTimer) ~= "function" then return end
    local ok, timer = pcall(createTimer, nil, false); if not ok or not timer then return end
    timer.Interval, timer.OnTimer, timer.Enabled = 500, function() pcall(idleWatchdogTick) end, true
    serverState.idleTimer = timer
end

-- ============================================================================
-- MAIN CONTROL
-- ============================================================================
function StopMCPBridge()
    if serverState.dispatchInProgress == true then log("StopMCPBridge refused: an MCP command is executing on the CE main thread."); return false end
    safeDestroy(serverState.idleTimer); serverState.idleTimer = nil
    if serverState.workerThread then
        log("Stopping Server (force-disconnect client + terminate worker)...")
        local t = serverState.workerThread
        serverState.shutdownRequested, serverState.destroyedPipes = true, serverState.destroyedPipes or {}
        pcall(function() t.terminate() end)
        local waited = 0
        while (serverState.workerDone ~= true) and (waited < 3000) do
            if CheckSynchronize then pcall(CheckSynchronize) end
            local pipe = serverState.workerPipe
            if pipe then
                pcall(function() pipe.disconnect() end)
                if waited >= 150 and serverState.workerPipe == pipe then serverState.destroyedPipes[pipe] = true; serverState.workerPipe = nil; safeDestroy(pipe) end
            end
            sleep(50); waited = waited + 50
        end
        if serverState.workerDone ~= true then
            log("Warning: worker did not confirm exit within 3s; restart aborted to avoid duplicate pipe workers")
            serverState.running, serverState.connected = false, false
            local pipe = serverState.workerPipe
            if pipe then serverState.destroyedPipes[pipe] = true; serverState.workerPipe = nil; pcall(function() pipe.disconnect() end); safeDestroy(pipe) end
            return false
        end
        safeDestroy(t); serverState.workerThread, serverState.running, serverState.connected = nil, false, false
    end
    if serverState.workerPipe then local pipe = serverState.workerPipe; serverState.workerPipe = nil; pcall(function() pipe.disconnect() end); safeDestroy(pipe) end
    safeDestroy(serverState.timer); serverState.timer = nil
    serverState.workerVersion, serverState.workerTransportVersion, serverState.workerPipeName, serverState.workerHotReload, serverState.workerWriting = nil, nil, nil, false, false
    serverState.clientAuthenticated, serverState.connectTick = false, nil
    cleanupZombieState(); log("Server Stopped")
    return true
end

function StartMCPBridge(forceRestart)
    if not getAuthToken() then
        log("MCP Bridge start skipped: configure CE_MCP_AUTH_TOKEN in Cheat Engine before starting the bridge.")
        return false
    end
    forceRestart = (forceRestart == true)
    if (not forceRestart) and serverState.workerThread and serverState.workerDone ~= true then
        if serverState.workerHotReload == true and serverState.workerTransportVersion == TRANSPORT_VERSION and serverState.workerPipeName == PIPE_NAME then
            log((previousDispatcherVersion ~= VERSION) and ("MCP command dispatcher hot-reloaded from " .. tostring(previousDispatcherVersion or "unknown") .. " to " .. VERSION .. "; pipe worker preserved.") or ("MCP Bridge v" .. VERSION .. " already running; dispatcher refreshed in place."))
        else log("MCP worker transport or pipe is incompatible with this script; automatic restart skipped to protect CE. Restart CE once.") end
        return true
    end
    if StopMCPBridge() == false then log("MCP Bridge start skipped: previous worker is still shutting down. Re-run after it exits."); return false end
    log("Starting MCP Bridge v" .. VERSION)
    serverState.running, serverState.connected, serverState.clientAuthenticated, serverState.connectTick, serverState.shutdownRequested, serverState.workerWriting, serverState.destroyedPipes = true, false, false, nil, false, false, {}
    startIdleWatchdog()
    serverState.workerGeneration = (serverState.workerGeneration or 0) + 1
    serverState.workerDone, serverState.workerVersion, serverState.workerTransportVersion, serverState.workerPipeName, serverState.workerHotReload, serverState.dispatchInProgress = false, VERSION, TRANSPORT_VERSION, PIPE_NAME, true, false
    serverState.workerThread = createThread(PipeWorker)
    if not serverState.workerThread then
        serverState.running, serverState.workerDone, serverState.workerHotReload, serverState.workerVersion, serverState.workerTransportVersion, serverState.workerPipeName = false, true, false, nil, nil, nil
        log("Fatal: failed to create MCP worker thread"); return false
    end
    log("MCP Server Listening on: " .. PIPE_NAME .. " (Threaded I/O + Synchronized Execution)")
    return true
end

function RestartMCPBridge() return StartMCPBridge(true) end

startIdleWatchdog()
StartMCPBridge(false)
