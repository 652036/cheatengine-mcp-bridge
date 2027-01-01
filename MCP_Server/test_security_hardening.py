"""Cross-platform defensive security hardening tests for check_pipe.py, mcp_cheatengine.py, and ce_mcp_bridge.lua.

Uses synthetic fixtures and mocked Win32/CE boundaries; requires no live Cheat Engine or external systems.
"""

import io
import json
import os
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

MCP_SERVER_DIR = str(Path(__file__).resolve().parent)
if MCP_SERVER_DIR not in sys.path:
    sys.path.insert(0, MCP_SERVER_DIR)


def _install_pywin32_stubs_if_missing():
    """Install minimal pywin32 stubs on non-Windows hosts so pure-Python logic can be tested."""
    try:
        import pywintypes  # noqa: F401
        return
    except ImportError:
        pass

    class _WinError(Exception):
        def __init__(self, winerror=0, funcname="", strerror=""):
            super().__init__(winerror, funcname, strerror)
            self.winerror = winerror
            self.funcname = funcname
            self.strerror = strerror

    class _Overlapped:
        def __init__(self):
            self.hEvent = None

    pywintypes = types.ModuleType("pywintypes")
    pywintypes.error = _WinError
    pywintypes.OVERLAPPED = _Overlapped

    win32api = types.ModuleType("win32api")
    win32api.CloseHandle = lambda _h: None

    win32con = types.ModuleType("win32con")
    win32con.FILE_FLAG_OVERLAPPED = 0x40000000
    win32con.SECURITY_SQOS_PRESENT = 0x00100000
    win32con.SECURITY_ANONYMOUS = 0x00000000
    win32con.WAIT_OBJECT_0 = 0
    win32con.WAIT_TIMEOUT = 258
    win32con.WAIT_FAILED = 0xFFFFFFFF

    win32event = types.ModuleType("win32event")
    win32event.CreateEvent = lambda *args: object()
    win32event.ResetEvent = lambda _h: None
    win32event.WaitForSingleObject = lambda _h, _ms: win32con.WAIT_OBJECT_0

    win32file = types.ModuleType("win32file")
    win32file.GENERIC_READ = 0x80000000
    win32file.GENERIC_WRITE = 0x40000000
    win32file.OPEN_EXISTING = 3
    win32file.CreateFile = lambda *args: object()
    win32file.CloseHandle = lambda _h: None
    win32file.CancelIo = lambda _h: None
    win32file.GetOverlappedResult = lambda *args: 0
    win32file.ReadFile = lambda *args: (0, b"")
    win32file.WriteFile = lambda *args: (0, 0)
    win32file.AllocateReadBuffer = lambda n: bytearray(n)

    win32pipe = types.ModuleType("win32pipe")
    win32pipe.WaitNamedPipe = lambda *args: None

    for name, mod in (
        ("pywintypes", pywintypes),
        ("win32api", win32api),
        ("win32con", win32con),
        ("win32event", win32event),
        ("win32file", win32file),
        ("win32pipe", win32pipe),
    ):
        sys.modules.setdefault(name, mod)


_install_pywin32_stubs_if_missing()

import check_pipe  # noqa: E402
import mcp_cheatengine as server  # noqa: E402

try:
    from lupa import LuaRuntime
    _HAS_LUPA = True
except ImportError:
    _HAS_LUPA = False


class PipeNameValidationTests(unittest.TestCase):
    def test_valid_pipe_names_accepted(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(check_pipe.normalize_pipe_name(None), r"\\.\pipe\CE_MCP_Bridge_v99")
            self.assertEqual(check_pipe.normalize_pipe_name("  CE_MCP_alt-1.2  "), r"\\.\pipe\CE_MCP_alt-1.2")
            self.assertEqual(check_pipe.normalize_pipe_name(r"\\.\pipe\MyPipe_01"), r"\\.\pipe\MyPipe_01")
            self.assertEqual(check_pipe.normalize_pipe_name(r"\\.\PIPE\UpperPrefix"), r"\\.\PIPE\UpperPrefix")

    def test_invalid_pipe_names_rejected_at_boundary(self):
        bad_names = [
            r"\\evil-host\pipe\CE_MCP_Bridge_v99",
            r"\\.\pipe\\",
            r"\\.\pipe\..",
            r"\\.\pipe\.",
            r"\\.\pipe\foo\..\bar",
            r"..\Windows\System32\cmd",
            "foo/bar",
            r"foo\bar",
            "pipe with spaces",
            "pipe\x00null",
            "pipe\nnewline",
            "pipe:colon",
            "a" * (check_pipe.MAX_PIPE_SHORT_NAME_LEN + 1),
            12345,
        ]
        with patch.dict(os.environ, {}, clear=True):
            for bad in bad_names:
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        check_pipe.normalize_pipe_name(bad)

    def test_main_rejects_invalid_pipe_name_with_exit_2(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            rc = check_pipe.main(["--pipe", r"\\evil-host\pipe\test", "--ping"])
        self.assertEqual(rc, 2)
        self.assertIn("Invalid pipe name", stderr.getvalue())


class SecretHandlingTests(unittest.TestCase):
    def test_cli_auth_token_option_is_rejected_with_migration_hint(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            with self.assertRaises(SystemExit) as ctx:
                check_pipe.parse_args(["--auth-token", "synthetic-secret", "--ping"])
        self.assertEqual(ctx.exception.code, 2)
        msg = stderr.getvalue()
        self.assertIn("CWE-214", msg)
        self.assertIn("--auth-token-file", msg)
        self.assertIn("--auth-token-stdin", msg)

    def test_auth_token_loaded_from_file_and_stdin(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tok_path = Path(tmpdir) / "token.txt"
            tok_path.write_text("synthetic-file-token\n", encoding="utf-8")
            self.assertEqual(check_pipe.load_auth_token_from_file(str(tok_path)), "synthetic-file-token")

            empty_path = Path(tmpdir) / "empty.txt"
            empty_path.write_text("   \n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "empty"):
                check_pipe.load_auth_token_from_file(str(empty_path))

            multiline_path = Path(tmpdir) / "multi.txt"
            multiline_path.write_text("line1\nline2\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "single-line"):
                check_pipe.load_auth_token_from_file(str(multiline_path))

        self.assertEqual(
            check_pipe.load_auth_token_from_stdin(io.StringIO("synthetic-stdin-token\r\n")),
            "synthetic-stdin-token",
        )
        with self.assertRaisesRegex(ValueError, "No auth token"):
            check_pipe.load_auth_token_from_stdin(io.StringIO("   "))
        with self.assertRaisesRegex(ValueError, "exceeds"):
            check_pipe.load_auth_token_from_stdin(io.StringIO("x" * (check_pipe.MAX_AUTH_TOKEN_BYTES + 10)))

    def test_auth_token_file_and_stdin_are_mutually_exclusive(self):
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            with self.assertRaises(SystemExit) as ctx:
                check_pipe.parse_args(["--auth-token-file", "tok.txt", "--auth-token-stdin"])
        self.assertEqual(ctx.exception.code, 2)

    def test_secret_redacted_in_repr_and_logs(self):
        secret = "synthetic-top-secret-value"
        client = check_pipe.PipeClient("test_pipe", auth_token=secret)
        self.assertNotIn(secret, repr(client))
        self.assertIn("auth_configured=True", repr(client))

        stderr = io.StringIO()
        with patch.object(server, "CE_AUTH_TOKEN", secret), patch("sys.stderr", stderr):
            server.debug_log(f"Failure with token={secret}")
        out = stderr.getvalue()
        self.assertNotIn(secret, out)
        self.assertIn("[REDACTED]", out)

    def test_repeat_is_bounded(self):
        args = check_pipe.parse_args(["--repeat", "999999"])
        self.assertEqual(args.repeat, check_pipe.MAX_REPEAT_COUNT)
        args_low = check_pipe.parse_args(["--repeat", "-5"])
        self.assertEqual(args_low.repeat, 1)


class PipeIdentityAndImpersonationTests(unittest.TestCase):
    def test_connect_uses_anti_impersonation_flags(self):
        client = check_pipe.PipeClient("CE_MCP_test_flags", connect_wait_ms=200)
        fake_handle = object()
        with patch.object(check_pipe.win32file, "CreateFile", return_value=fake_handle) as create_file, \
             patch.object(client, "_verify_pipe_server_identity", return_value=True):
            self.assertTrue(client.connect())
        flags = create_file.call_args[0][5]
        self.assertEqual(flags, check_pipe._PIPE_OPEN_FLAGS)
        self.assertTrue(flags & check_pipe.win32con.FILE_FLAG_OVERLAPPED)
        self.assertTrue(flags & getattr(check_pipe.win32con, "SECURITY_SQOS_PRESENT", 0x00100000))

    def test_verify_pipe_server_identity_rejects_mismatched_user_sid_and_closes(self):
        client = check_pipe.PipeClient("CE_MCP_test_sid", connect_wait_ms=200, auth_token="synthetic-tok")
        with patch.object(check_pipe.sys, "platform", "win32"), \
             patch.object(check_pipe.win32file, "CreateFile", return_value=4242), \
             patch.object(check_pipe.PipeClient, "_get_pipe_server_pid", return_value=7777), \
             patch.object(check_pipe.PipeClient, "_get_process_user_sid", side_effect=["S-1-5-21-1000", "S-1-5-21-2000"]), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle, \
             patch.dict(os.environ, {}, clear=True):
            self.assertFalse(client.connect())
        self.assertIsNone(client.handle)
        close_handle.assert_called_once_with(4242)
        self.assertIn("different Windows account", client.last_connect_error)

    def test_verify_pipe_server_identity_allows_same_user_and_expected_pid(self):
        client = check_pipe.PipeClient("CE_MCP_test_ok", connect_wait_ms=200)
        with patch.object(check_pipe.sys, "platform", "win32"), \
             patch.object(check_pipe.win32file, "CreateFile", return_value=4242), \
             patch.object(check_pipe.PipeClient, "_get_pipe_server_pid", return_value=7777), \
             patch.object(check_pipe.PipeClient, "_get_process_user_sid", side_effect=["S-1-5-21-1000", "S-1-5-21-1000"]), \
             patch.dict(os.environ, {"CE_MCP_EXPECTED_SERVER_PID": "7777"}, clear=True):
            self.assertTrue(client.connect())
        self.assertEqual(client.handle, 4242)

    def test_verify_pipe_server_identity_rejects_pid_mismatch(self):
        client = check_pipe.PipeClient("CE_MCP_test_pid", connect_wait_ms=200)
        with patch.object(check_pipe.sys, "platform", "win32"), \
             patch.object(check_pipe.win32file, "CreateFile", return_value=4242), \
             patch.object(check_pipe.PipeClient, "_get_pipe_server_pid", return_value=8888), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle, \
             patch.dict(os.environ, {"CE_MCP_EXPECTED_SERVER_PID": "7777"}, clear=True):
            self.assertFalse(client.connect())
        self.assertIsNone(client.handle)
        close_handle.assert_called_once_with(4242)
        self.assertIn("PID mismatch", client.last_connect_error)

    def test_cross_user_pipe_requires_an_explicit_matching_pid(self):
        client = check_pipe.PipeClient("CE_MCP_test_cross_user")
        with patch.object(check_pipe.sys, "platform", "win32"), \
             patch.object(client, "_get_pipe_server_pid", return_value=7777), \
             patch.dict(os.environ, {"CE_MCP_ALLOW_CROSS_USER_PIPE": "1"}, clear=True):
            self.assertFalse(client._verify_pipe_server_identity(4242))
            self.assertIn("requires CE_MCP_EXPECTED_SERVER_PID", client.last_connect_error)
            with patch.dict(os.environ, {"CE_MCP_EXPECTED_SERVER_PID": "7777"}):
                self.assertTrue(client._verify_pipe_server_identity(4242))

    @unittest.skipUnless(sys.platform == "win32", "requires Windows handles")
    def test_windows_identity_metadata_is_required(self):
        client = check_pipe.PipeClient("CE_MCP_test_identity")
        self.assertFalse(client._verify_pipe_server_identity(object()))
        self.assertIn("pipe server identity check failed", client.last_connect_error)
        self.assertEqual(client._get_process_user_sid(os.getpid()), client._get_process_user_sid(None))


class LocalFileRootRestrictionTests(unittest.TestCase):
    def test_mcp_file_tools_fail_closed_without_allowed_roots(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            script = Path(tmpdir) / "helper.lua"
            script.write_text("return 1\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True), \
                 patch.object(server.ce_client, "send_command") as send:
                with self.assertRaises(PermissionError):
                    server.evaluate_lua_file(str(script))
                with self.assertRaises(PermissionError):
                    server.auto_assemble_file(str(script))
                send.assert_not_called()

    def test_mcp_file_tools_allow_files_inside_root_and_reject_outside_or_symlink_escape(self):
        with tempfile.TemporaryDirectory() as allowed_dir, tempfile.TemporaryDirectory() as outside_dir:
            allowed_script = Path(allowed_dir) / "ok.lua"
            allowed_script.write_text("return 42\n", encoding="utf-8")
            outside_script = Path(outside_dir) / "secret.lua"
            outside_script.write_text("return 99\n", encoding="utf-8")

            link_path = Path(allowed_dir) / "escape.lua"
            try:
                link_path.symlink_to(outside_script)
                has_symlink = True
            except OSError:
                has_symlink = False

            with patch.dict(os.environ, {"CE_MCP_ALLOWED_FILE_ROOTS": allowed_dir}, clear=True), \
                 patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
                res = json.loads(server.evaluate_lua_file(str(allowed_script)))
                self.assertTrue(res["success"])
                send.assert_called_once()

                with self.assertRaises(PermissionError):
                    server.evaluate_lua_file(str(outside_script))

                traversal = os.path.join(allowed_dir, "..", Path(outside_dir).name, "secret.lua")
                with self.assertRaises(PermissionError):
                    server.auto_assemble_file(traversal)

                if has_symlink:
                    with self.assertRaises(PermissionError):
                        server.evaluate_lua_file(str(link_path))

    def test_unc_device_and_nul_paths_rejected(self):
        for bad in (r"\\server\share\script.lua", "//server/share/script.lua", r"\\.\COM1", "foo\x00bar.lua", "   "):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    check_pipe.validate_local_file_path(bad)

    @unittest.skipUnless(sys.platform == "win32", "requires a Windows file handle")
    def test_file_reader_checks_opened_handle_policy_before_decoding(self):
        with tempfile.TemporaryDirectory() as work:
            allowed = Path(work) / "allowed"
            allowed.mkdir()
            script = allowed / "script.lua"
            script.write_text("return 1\n", encoding="utf-8")
            text, _, resolved = check_pipe.read_text_file_with_path(script, allowed_roots=[allowed])
            self.assertIn("return 1", text)
            self.assertEqual(resolved, script.resolve())

            for path, error, message in (
                ("\\\\?\\" + str(Path(work).resolve() / "other.lua"), PermissionError, "outside"),
                (r"\\?\UNC\files\tools\script.lua", PermissionError, "local Windows drive path"),
            ):
                with self.subTest(path=path), \
                     patch.object(check_pipe.win32file, "GetFinalPathNameByHandle", return_value=path), \
                     patch.object(check_pipe, "decode_text_bytes") as decode:
                    with self.assertRaisesRegex(error, message):
                        check_pipe.read_text_file(script, allowed_roots=[allowed])
                    decode.assert_not_called()


class MalformedRequestBoundsTests(unittest.TestCase):
    def test_python_pointer_offsets_write_string_and_breakpoint_bounds(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            with self.assertRaises(ValueError):
                server.read_pointer_chain("0x401000", [0] * (server.MAX_POINTER_CHAIN_DEPTH + 1))
            with self.assertRaises(ValueError):
                server.read_pointer("0x401000", [0] * (server.MAX_POINTER_CHAIN_DEPTH + 1))
            with self.assertRaises(ValueError):
                server.write_string("0x401000", "A" * (server.MAX_WRITE_STRING_BYTES + 1))
            with self.assertRaises(ValueError):
                server.set_breakpoint("0x401000", conditions=[{"kind": "register"}] * (server.MAX_BP_CONDITIONS + 1))
            send.assert_not_called()

            with self.assertRaises(ValueError):
                server.set_breakpoint("0x401000", stack_depth=999999)
            with self.assertRaises(ValueError):
                server.set_breakpoint("0x401000", max_triggers=999999)
            with self.assertRaises(ValueError):
                server.set_breakpoint("0x401000", max_hits=999999)
            send.assert_not_called()

            server.set_breakpoint("0x401000", stack_depth=server.MAX_BP_STACK_DEPTH, max_triggers=10000, max_hits=500)
            params = send.call_args.args[1]
            self.assertEqual(params["stack_depth"], server.MAX_BP_STACK_DEPTH)
            self.assertEqual(params["max_triggers"], 10000)
            self.assertEqual(params["max_hits"], 500)

    def test_python_preserves_breakpoint_zero_sentinels_and_limits_nested_sizes(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            server.set_breakpoint("0x401000", one_shot=False, max_hits=0, max_triggers=0)
            params = send.call_args.args[1]
            self.assertEqual((params["max_hits"], params["max_triggers"]), (0, 0))
            send.reset_mock()
            with self.assertRaisesRegex(ValueError, "maximum of 256"):
                server.set_breakpoint("0x401000", conditions=[{"operator": "in", "values": list(range(257))}])
            with self.assertRaisesRegex(ValueError, "maximum of 4096"):
                server.scan_objects(filters=[{"op": "in", "values": list(range(4097))}])
            send.assert_not_called()


@unittest.skipUnless(_HAS_LUPA, "lupa not installed")
class LuaBridgeHardeningTests(unittest.TestCase):
    @staticmethod
    def _load_bridge(extra_globals=None, *, fixture=""):
        rt = LuaRuntime(unpack_returned_tuples=True)
        g = rt.globals()
        g["CE_MCP_AUTH_TOKEN"] = "synthetic-test-token"
        g["getTickCount"] = lambda: 1000
        g["getOpenedProcessID"] = lambda: 1234
        g["targetIs64Bit"] = lambda: True
        g["getAddressSafe"] = lambda s: int(s, 16) if isinstance(s, str) and s.startswith("0x") else None
        g["createThread"] = lambda fn: types.SimpleNamespace(Terminated=True, terminate=lambda: None, destroy=lambda: None)
        g["createTimer"] = lambda *args: None
        g["print"] = lambda *args: None
        if extra_globals:
            for k, v in extra_globals.items():
                g[k] = v
        lua_src = (Path(MCP_SERVER_DIR) / "ce_mcp_bridge.lua").read_text(encoding="utf-8")
        rt.execute(lua_src + "\n" + fixture)
        return rt

    def test_lua_rejects_invalid_pipe_name_at_startup(self):
        for bad in (r"..\evil", r"\\evil\pipe\x", "foo/bar", "", "a" * 248):
            with self.subTest(bad=bad):
                with self.assertRaises(Exception):
                    self._load_bridge({"CE_MCP_PIPE_NAME": bad})

    def test_lua_json_depth_and_malformed_request_bounds(self):
        rt = self._load_bridge()
        dispatch = rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"]

        # Deeply nested JSON returns -32700 Parse error cleanly instead of stack overflow
        deep_json = "[" * 80 + "]" * 80
        raw, code = dispatch(deep_json)
        resp = json.loads(raw)
        self.assertEqual(resp["error"]["code"], -32700)
        self.assertEqual(code, -32700)

        def request(method, params, req_id):
            raw, _ = dispatch(json.dumps({
                "jsonrpc": "2.0", "id": req_id, "method": method, "params": params,
                "auth_token": "synthetic-test-token",
            }))
            return json.loads(raw)

        # Oversized method name rejected with -32600 and not echoed back
        huge_method = "m" * 500
        resp2 = request(huge_method, {}, 1)
        self.assertEqual(resp2["error"]["code"], -32600)
        self.assertNotIn(huge_method, resp2["error"]["message"])

        # Oversized/table id normalized to null
        resp3 = request("ping", {}, {"huge": "obj"})
        self.assertIsNone(resp3.get("id"))

        # Pointer chain > 64 offsets rejected
        resp4 = request("read_pointer_chain", {"base": "0x1000", "offsets": [0] * 65}, 2)
        self.assertFalse(resp4["result"]["success"])
        self.assertIn("exceeds maximum", resp4["result"]["error"])

        # write_string > 65536 bytes rejected
        resp5 = request("write_string", {"address": "0x1000", "value": "A" * 65537}, 3)
        self.assertFalse(resp5["result"]["success"])
        self.assertIn("too large", resp5["result"]["error"])
        for params in (False, [False], [None]):
            with self.subTest(params=params):
                self.assertEqual(request("ping", params, 4)["error"]["code"], -32602)
        conditions = [{"register": "RAX", "operator": "in", "values": list(range(257))}]
        bp = request("set_breakpoint", {"address": "0x1000", "conditions": conditions}, 5)
        self.assertIn("maximum of 256", bp["result"]["error"])
        scan = request("scan_objects", {"mode": "addresses", "addresses": ["0x1000"], "vtable_values": [0] * 4097}, 6)
        self.assertIn("maximum of 4096", scan["result"]["error"])

    def test_lua_success_keeps_nested_result_codes_separate_from_dispatch_errors(self):
        rt = self._load_bridge(fixture="""
            commandHandlers.test_status = function()
                return { success = true, detail = { code = -32001 } }
            end
        """)
        dispatch = rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"]
        raw, code = dispatch(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "test_status",
            "auth_token": "synthetic-test-token",
        }))
        result = json.loads(raw)["result"]
        self.assertTrue(result["success"])
        self.assertEqual(result["detail"]["code"], -32001)
        self.assertIsNone(code)

    def test_lua_requires_token_before_starting_and_on_each_request(self):
        create_thread = Mock(return_value=types.SimpleNamespace(Terminated=True))
        rt = self._load_bridge({"CE_MCP_AUTH_TOKEN": "", "createThread": create_thread})
        create_thread.assert_not_called()
        dispatch = rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"]
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "auth_token": "synthetic-local-token"})
        raw, denial_code = dispatch(payload)
        self.assertEqual(denial_code, -32001)
        self.assertEqual(json.loads(raw)["error"]["code"], denial_code)

        rt.globals()["CE_MCP_AUTH_TOKEN"] = "synthetic-local-token"
        self.assertTrue(rt.globals()["StartMCPBridge"](False))
        create_thread.assert_called_once()
        raw, success_code = dispatch(payload)
        self.assertIsNone(success_code)
        self.assertTrue(json.loads(raw)["result"]["success"])

    def test_lua_auth_token_constant_time_and_different_lengths(self):
        rt = self._load_bridge({"CE_MCP_AUTH_TOKEN": "synthetic-secret-1234"})
        dispatch = rt.globals()["__CE_MCP_BRIDGE_DISPATCHER"]

        for bad_tok in (None, "", "short", "synthetic-secret-123", "synthetic-secret-12345", "synthetic-secret-1235"):
            req = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}}
            if bad_tok is not None:
                req["auth_token"] = bad_tok
            raw, code = dispatch(json.dumps(req))
            resp = json.loads(raw)
            self.assertEqual(resp["error"]["code"], -32001)
            self.assertEqual(code, -32001)

        raw, code = dispatch(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}, "auth_token": "synthetic-secret-1234"}))
        ok_resp = json.loads(raw)
        self.assertTrue(ok_resp["result"]["success"])
        self.assertIsNone(code)

    def test_lua_pipe_worker_disconnects_on_unauthorized_request(self):
        rt = LuaRuntime(unpack_returned_tuples=True)
        g = rt.globals()
        worker_fn_holder = {}
        g["CE_MCP_AUTH_TOKEN"] = "synthetic-secret"
        g["getTickCount"] = lambda: 1000
        g["getOpenedProcessID"] = lambda: 1234
        g["targetIs64Bit"] = lambda: True
        g["getAddressSafe"] = lambda s: None
        g["createTimer"] = lambda *args: None
        g["print"] = lambda *args: None
        g["sleep"] = lambda _ms: None

        def capture_thread(fn):
            worker_fn_holder["fn"] = fn
            return types.SimpleNamespace(Terminated=False, terminate=lambda: None, destroy=lambda: None)

        g["createThread"] = capture_thread
        lua_src = (Path(MCP_SERVER_DIR) / "ce_mcp_bridge.lua").read_text(encoding="utf-8")
        rt.execute(lua_src)

        bad_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}, "auth_token": "wrong"}).encode("utf-8")
        good_req = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}, "auth_token": "synthetic-secret"}).encode("utf-8")
        frames = [bad_req, good_req]
        reads = {"count": 0}
        written = []
        disconnected = {"called": False}

        thread_obj = types.SimpleNamespace(Terminated=False, synchronize=lambda cb: cb())

        class FakePipe:
            Connected = True

            def acceptConnection(self):
                pass

            def readBytes(self, _n):
                if reads["count"] >= len(frames):
                    thread_obj.Terminated = True
                    return None
                frame = frames[reads["count"]]
                b = struct.pack("<I", len(frame))
                return rt.table_from([b[0], b[1], b[2], b[3]])

            def readString(self, _n):
                frame = frames[reads["count"]]
                reads["count"] += 1
                return frame.decode("utf-8")

            def writeBytes(self, _b):
                return 4

            def writeString(self, s):
                written.append(s)
                return len(s)

            def disconnect(self):
                disconnected["called"] = True
                thread_obj.Terminated = True

            def destroy(self):
                pass

        g["createPipe"] = lambda *args: FakePipe()
        worker_fn_holder["fn"](thread_obj)
        self.assertTrue(disconnected["called"])
        # Second frame must not be processed on the same connection after -32001
        self.assertEqual(reads["count"], 1)
        self.assertEqual(len(written), 1)
        self.assertEqual(json.loads(written[0])["error"]["code"], -32001)

    def _boot_lua_bridge_for_worker_tests(self, fixture="", **globals_override):
        rt = LuaRuntime(unpack_returned_tuples=True)
        g = rt.globals()
        worker_fn_holder = {}
        logs = []
        sleeps = []
        now = {"tick": 1000}
        g["CE_MCP_AUTH_TOKEN"] = "synthetic-secret"
        g["getTickCount"] = lambda: now["tick"]
        g["getOpenedProcessID"] = lambda: 1234
        g["targetIs64Bit"] = lambda: True
        g["getAddressSafe"] = lambda s: None
        g["createTimer"] = lambda *args: None
        g["print"] = lambda *args: logs.append(" ".join(str(a) for a in args))
        g["sleep"] = lambda ms: sleeps.append(int(ms))

        for k, v in globals_override.items():
            g[k] = v

        def capture_thread(fn):
            worker_fn_holder["fn"] = fn
            return types.SimpleNamespace(Terminated=False, terminate=lambda: None, destroy=lambda: None)

        g["createThread"] = capture_thread
        lua_src = (Path(MCP_SERVER_DIR) / "ce_mcp_bridge.lua").read_text(encoding="utf-8")
        lua_src += "\n_G.__TEST_WATCHDOG = idleWatchdogTick\n"
        if fixture:
            lua_src += "\n" + fixture + "\n"
        rt.execute(lua_src)
        return rt, g, worker_fn_holder, logs, sleeps, now

    def test_lua_pipe_worker_rejects_oversized_pre_auth_frame_without_synchronize(self):
        rt, g, worker_fn_holder, _logs, _sleeps, _now = self._boot_lua_bridge_for_worker_tests(
            CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES=4096
        )
        sync_calls = {"count": 0}
        read_string_calls = {"count": 0}
        written = []
        disconnected = {"called": False}

        def on_sync(cb):
            sync_calls["count"] += 1
            cb()

        thread_obj = types.SimpleNamespace(Terminated=False, synchronize=on_sync)

        class OversizedFakePipe:
            Connected = True

            def acceptConnection(self):
                pass

            def readBytes(self, _n):
                b = struct.pack("<I", 100_000)
                return rt.table_from([b[0], b[1], b[2], b[3]])

            def readString(self, _n):
                read_string_calls["count"] += 1
                return "A" * _n

            def writeBytes(self, _b):
                return 4

            def writeString(self, s):
                written.append(s)
                return len(s)

            def disconnect(self):
                disconnected["called"] = True
                thread_obj.Terminated = True

            def destroy(self):
                pass

        g["createPipe"] = lambda *args: OversizedFakePipe()
        worker_fn_holder["fn"](thread_obj)
        self.assertTrue(disconnected["called"])
        self.assertEqual(read_string_calls["count"], 0)
        self.assertEqual(sync_calls["count"], 0)
        self.assertEqual(len(written), 1)
        self.assertEqual(json.loads(written[0])["error"]["code"], -32001)

    def test_lua_pipe_worker_rejects_unauth_payload_before_synchronize_and_allows_large_post_auth(self):
        rt, g, worker_fn_holder, _logs, _sleeps, _now = self._boot_lua_bridge_for_worker_tests(
            CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES=4096
        )
        sync_calls = {"count": 0}

        def on_sync(cb):
            sync_calls["count"] += 1
            cb()

        # 1) Unauthenticated flat-array payload within pre-auth cap must never call thread.synchronize
        unauth_frame = ("[" + ",".join(["0"] * 1500) + "]").encode("utf-8")
        self.assertLess(len(unauth_frame), 4096)
        written_unauth = []
        thread_unauth = types.SimpleNamespace(Terminated=False, synchronize=on_sync)

        class UnauthPipe:
            Connected = True
            sent = False

            def acceptConnection(self):
                pass

            def readBytes(self, _n):
                if self.sent:
                    thread_unauth.Terminated = True
                    return None
                b = struct.pack("<I", len(unauth_frame))
                return rt.table_from([b[0], b[1], b[2], b[3]])

            def readString(self, _n):
                self.sent = True
                return unauth_frame.decode("utf-8")

            def writeBytes(self, _b):
                return 4

            def writeString(self, s):
                written_unauth.append(s)
                return len(s)

            def disconnect(self):
                thread_unauth.Terminated = True

            def destroy(self):
                pass

        g["createPipe"] = lambda *args: UnauthPipe()
        worker_fn_holder["fn"](thread_unauth)
        self.assertEqual(sync_calls["count"], 0)
        self.assertEqual(len(written_unauth), 1)
        self.assertEqual(json.loads(written_unauth[0])["error"]["code"], -32001)

        # 2) Once authenticated, a subsequent frame > PRE_AUTH_MAX_REQUEST_BYTES succeeds
        auth_ping = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}, "auth_token": "synthetic-secret"
        }).encode("utf-8")
        large_eval = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "ping",
            "params": {"pad": "X" * 8000}, "auth_token": "synthetic-secret"
        }).encode("utf-8")
        self.assertGreater(len(large_eval), 4096)
        frames = [auth_ping, large_eval]
        idx = {"i": 0}
        written_auth = []
        thread_auth = types.SimpleNamespace(Terminated=False, synchronize=on_sync)

        class AuthPipe:
            Connected = True

            def acceptConnection(self):
                pass

            def readBytes(self, _n):
                if idx["i"] >= len(frames):
                    thread_auth.Terminated = True
                    return None
                b = struct.pack("<I", len(frames[idx["i"]]))
                return rt.table_from([b[0], b[1], b[2], b[3]])

            def readString(self, _n):
                data = frames[idx["i"]].decode("utf-8")
                idx["i"] += 1
                return data

            def writeBytes(self, _b):
                return 4

            def writeString(self, s):
                written_auth.append(s)
                return len(s)

            def disconnect(self):
                pass

            def destroy(self):
                pass

        g["createPipe"] = lambda *args: AuthPipe()
        worker_fn_holder["fn"](thread_auth)
        self.assertEqual(sync_calls["count"], 2)
        self.assertEqual(len(written_auth), 2)
        self.assertTrue(json.loads(written_auth[0])["result"]["success"])
        self.assertTrue(json.loads(written_auth[1])["result"]["success"])

    def test_lua_json_decode_enforces_max_json_nodes_on_flat_array_and_object(self):
        rt, g, _worker_fn_holder, _logs, _sleeps, _now = self._boot_lua_bridge_for_worker_tests(
            CE_MCP_MAX_JSON_NODES=2048
        )
        dispatch = g["__CE_MCP_BRIDGE_DISPATCHER"]

        # Flat array exceeding MAX_JSON_NODES fails with -32700
        flat_arr = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "ping",
            "params": {"items": [0] * 3000}, "auth_token": "synthetic-secret"
        })
        raw_arr, code_arr = dispatch(flat_arr)
        self.assertEqual(code_arr, -32700)
        self.assertEqual(json.loads(raw_arr)["error"]["code"], -32700)

        # Flat object exceeding MAX_JSON_NODES fails with -32700
        flat_obj = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "ping",
            "params": {f"k{i}": i for i in range(3000)}, "auth_token": "synthetic-secret"
        })
        raw_obj, code_obj = dispatch(flat_obj)
        self.assertEqual(code_obj, -32700)
        self.assertEqual(json.loads(raw_obj)["error"]["code"], -32700)

        # Payload within MAX_JSON_NODES still succeeds
        ok_req = json.dumps({
            "jsonrpc": "2.0", "id": 3, "method": "ping",
            "params": {"items": [0] * 100}, "auth_token": "synthetic-secret"
        })
        raw_ok, code_ok = dispatch(ok_req)
        self.assertIsNone(code_ok)
        self.assertTrue(json.loads(raw_ok)["result"]["success"])

    def test_lua_pipe_worker_progressive_backoff_on_unauth_and_reset_on_auth(self):
        rt, g, worker_fn_holder, logs, sleeps, now = self._boot_lua_bridge_for_worker_tests()
        bad_req = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "ping", "params": {}, "auth_token": "wrong"
        }).encode("utf-8")
        good_req = json.dumps({
            "jsonrpc": "2.0", "id": 2, "method": "ping", "params": {}, "auth_token": "synthetic-secret"
        }).encode("utf-8")

        # Simulate 4 unauth disconnects, then 1 valid auth connection, then 1 more unauth disconnect
        plan = [bad_req, bad_req, bad_req, bad_req, good_req, bad_req]
        conn_idx = {"n": 0}
        per_conn_sleep = []
        current_sleep_bucket = {"ms": 0}
        thread_obj = types.SimpleNamespace(Terminated=False, synchronize=lambda cb: cb())

        def tracking_sleep(ms):
            sleeps.append(int(ms))
            current_sleep_bucket["ms"] += int(ms)
            now["tick"] += int(ms)

        g["sleep"] = tracking_sleep

        def make_pipe(*_args):
            if conn_idx["n"] > 0:
                per_conn_sleep.append(current_sleep_bucket["ms"])
                current_sleep_bucket["ms"] = 0
            if conn_idx["n"] >= len(plan):
                thread_obj.Terminated = True
                return None
            frame = plan[conn_idx["n"]]
            conn_idx["n"] += 1
            state = {"read": False}

            class SeqPipe:
                Connected = True

                def acceptConnection(self):
                    pass

                def readBytes(self, _n):
                    if state["read"]:
                        self.Connected = False
                        return None
                    b = struct.pack("<I", len(frame))
                    return rt.table_from([b[0], b[1], b[2], b[3]])

                def readString(self, _n):
                    state["read"] = True
                    return frame.decode("utf-8")

                def writeBytes(self, _b):
                    return 4

                def writeString(self, s):
                    return len(s)

                def disconnect(self):
                    self.Connected = False

                def destroy(self):
                    pass

            return SeqPipe()

        g["createPipe"] = make_pipe
        worker_fn_holder["fn"](thread_obj)
        # Backoff progression: 100, 200, 400, 800; then authenticated disconnect: 10; then reset to 100
        self.assertEqual(per_conn_sleep, [100, 200, 400, 800, 10, 100])
        # Every individual sleep slice is <= 50ms so StopMCPBridge stays responsive
        self.assertTrue(all(ms <= 50 for ms in sleeps), sleeps)
        # Token secret must never appear in logs
        self.assertFalse(any("synthetic-secret" in line for line in logs))

    def test_lua_pre_auth_watchdog_kicks_silent_unauth_client_even_when_idle_kick_disabled(self):
        rt, g, _worker_fn_holder, _logs, _sleeps, now = self._boot_lua_bridge_for_worker_tests(
            CE_MCP_IDLE_KICK_MS=0,
            CE_MCP_PRE_AUTH_KICK_MS=2000,
        )
        watchdog = g["__TEST_WATCHDOG"]
        state = g["__CE_MCP_BRIDGE_STATE"]
        kicks = {"count": 0}

        class WatchPipe:
            def disconnect(self):
                kicks["count"] += 1

        # Silent unauthenticated client is kicked at PRE_AUTH_KICK_MS (2000ms) even with IDLE_KICK_MS=0
        state["workerPipe"] = WatchPipe()
        state["connected"] = True
        state["clientAuthenticated"] = False
        state["connectTick"] = 1000
        state["dispatchInProgress"] = False
        state["workerWriting"] = False

        now["tick"] = 2500
        watchdog()
        self.assertEqual(kicks["count"], 0)

        now["tick"] = 3000
        watchdog()
        self.assertEqual(kicks["count"], 1)

        # Authenticated client keeps full IDLE_KICK_MS window (disabled here -> not kicked at 120s)
        state["workerPipe"] = WatchPipe()
        state["connected"] = True
        state["clientAuthenticated"] = True
        state["connectTick"] = 4000
        now["tick"] = 124000
        watchdog()
        self.assertEqual(kicks["count"], 1)

        # With default IDLE_KICK_MS=60000 and PRE_AUTH_KICK_MS=2500, authenticated client survives 30s
        rt2, g2, _w2, _l2, _s2, now2 = self._boot_lua_bridge_for_worker_tests(
            CE_MCP_IDLE_KICK_MS=60000,
            CE_MCP_PRE_AUTH_KICK_MS=2500,
        )
        watchdog2 = g2["__TEST_WATCHDOG"]
        state2 = g2["__CE_MCP_BRIDGE_STATE"]
        kicks2 = {"count": 0}

        class WatchPipe2:
            def disconnect(self):
                kicks2["count"] += 1

        state2["workerPipe"] = WatchPipe2()
        state2["connected"] = True
        state2["clientAuthenticated"] = True
        state2["connectTick"] = 1000
        now2["tick"] = 1000
        watchdog2()
        now2["tick"] = 31000
        watchdog2()
        self.assertEqual(kicks2["count"], 0)
        now2["tick"] = 61000
        watchdog2()
        self.assertEqual(kicks2["count"], 1)

    def test_lua_pipe_worker_end_to_end_lazy_ping_handshake_for_ce_client_and_pipe_client(self):
        import queue
        import threading

        # Stub commandHandlers.write_memory and evaluate_lua in Lua chunk scope so they succeed cleanly without a live CE target.
        rt, g, worker_fn_holder, _logs, _sleeps, _now = self._boot_lua_bridge_for_worker_tests(
            fixture="""
                commandHandlers.write_memory = function(params)
                    return { success = true, written = #(params.bytes or {}) }
                end
                commandHandlers.evaluate_lua = function(params)
                    return { success = true, code_len = #(params.code or "") }
                end
            """
        )

        conn_queue = queue.Queue()
        worker_errors = []
        observed_connections = []
        thread_obj = types.SimpleNamespace(Terminated=False, synchronize=lambda cb: cb())

        def make_pipe(*_args):
            item = conn_queue.get(timeout=5.0)
            if item is None:
                thread_obj.Terminated = True
                return None
            req_q, resp_q, conn_log = item
            observed_connections.append(conn_log)

            class QueuePipe:
                Connected = True

                def acceptConnection(self):
                    pass

                def readBytes(self, _n):
                    frame = req_q.get(timeout=5.0)
                    if frame is None:
                        self.Connected = False
                        return None
                    self._pending_body = frame
                    b = struct.pack("<I", len(frame))
                    return rt.table_from([b[0], b[1], b[2], b[3]])

                def readString(self, _n):
                    conn_log["read_string_lengths"].append(len(self._pending_body))
                    return self._pending_body.decode("utf-8")

                def writeBytes(self, _b):
                    return 4

                def writeString(self, s):
                    resp_q.put(s.encode("utf-8"))
                    return len(s)

                def disconnect(self):
                    self.Connected = False
                    conn_log["disconnected"] = True

                def destroy(self):
                    pass

            return QueuePipe()

        g["createPipe"] = make_pipe

        def run_worker():
            try:
                worker_fn_holder["fn"](thread_obj)
            except Exception as exc:
                worker_errors.append(exc)

        worker_thread = threading.Thread(target=run_worker, daemon=True)
        worker_thread.start()

        def open_session():
            req_q = queue.Queue()
            resp_q = queue.Queue()
            conn_log = {"read_string_lengths": [], "disconnected": False}
            conn_queue.put((req_q, resp_q, conn_log))
            return req_q, resp_q, conn_log

        try:
            # 1. CEBridgeClient: fresh 131,217-byte write_memory + second large call + post-idle 70,135-byte evaluate_lua
            ce_client = server.CEBridgeClient()
            sessions = []

            def fake_connect(*_args, **_kwargs):
                req_q, resp_q, conn_log = open_session()
                handle = (req_q, resp_q, conn_log)
                sessions.append(handle)
                ce_client.handle = handle
                ce_client._conn_authenticated = False
                return True

            def fake_close_handle(handle):
                if isinstance(handle, tuple) and len(handle) == 3:
                    handle[0].put(None)

            def fake_exchange_raw(frame, _deadline, *, max_response_bytes=None):
                req_q, resp_q, _ = ce_client.handle
                req_q.put(frame[4:])
                return resp_q.get(timeout=5.0)

            large_write_bytes = [0x90] * 32768
            large_lua_code = "--" + ("A" * 70000)

            with patch.object(server, "CE_AUTH_TOKEN", "synthetic-secret"), \
                 patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
                 patch.object(ce_client, "connect", side_effect=fake_connect), \
                 patch.object(ce_client, "_exchange_raw_frame", side_effect=fake_exchange_raw), \
                 patch.object(check_pipe.win32file, "CloseHandle", side_effect=fake_close_handle):
                # Fresh connection: 131,217+ byte write_memory succeeds via lazy ping handshake
                write_res = ce_client.send_command("write_memory", {"address": "0x401000", "bytes": large_write_bytes})
                self.assertTrue(write_res["success"])
                self.assertEqual(write_res["written"], 32768)
                self.assertTrue(ce_client._conn_authenticated)
                # Connection 0 saw [small ping, large write_memory]
                self.assertEqual(len(sessions[0][2]["read_string_lengths"]), 2)
                self.assertLess(sessions[0][2]["read_string_lengths"][0], 65536)
                self.assertGreaterEqual(sessions[0][2]["read_string_lengths"][1], 131072)

                # Second large call on same authenticated connection does NOT repeat ping
                eval_res1 = ce_client.send_command("evaluate_lua", {"code": large_lua_code})
                self.assertTrue(eval_res1["success"])
                self.assertEqual(eval_res1["code_len"], len(large_lua_code))
                self.assertEqual(len(sessions[0][2]["read_string_lengths"]), 3)

                # Simulate 30s idle disconnect -> handle closed, _conn_authenticated reset
                ce_client.close()
                self.assertIsNone(ce_client.handle)
                self.assertFalse(ce_client._conn_authenticated)

                # Post-idle 70,000+ byte evaluate_lua reconnects, handshakes lazily, and succeeds
                eval_res2 = ce_client.send_command("evaluate_lua", {"code": large_lua_code})
                self.assertTrue(eval_res2["success"])
                self.assertEqual(eval_res2["code_len"], len(large_lua_code))
                self.assertEqual(len(sessions), 2)
                self.assertEqual(len(sessions[1][2]["read_string_lengths"]), 2)
                self.assertLess(sessions[1][2]["read_string_lengths"][0], 65536)
                self.assertGreaterEqual(sessions[1][2]["read_string_lengths"][1], 70000)

                ce_client.close()

            # 2. PipeClient: fresh 70,000+ byte evaluate_lua succeeds via lazy ping handshake
            pipe_client = check_pipe.PipeClient("CE_MCP_e2e_pipe", auth_token="synthetic-secret")
            req_q, resp_q, conn_log = open_session()
            pipe_client.handle = (req_q, resp_q, conn_log)

            def fake_pipe_exchange_raw(frame, _deadline, *, max_response_bytes=None):
                req_q.put(frame[4:])
                return resp_q.get(timeout=5.0)

            with patch.object(pipe_client, "_exchange_raw_frame", side_effect=fake_pipe_exchange_raw), \
                 patch.object(check_pipe.win32file, "CloseHandle", side_effect=fake_close_handle):
                pipe_res = pipe_client.call("evaluate_lua", {"code": large_lua_code})
                self.assertTrue(pipe_res["success"])
                self.assertEqual(pipe_res["code_len"], len(large_lua_code))
                self.assertTrue(pipe_client._conn_authenticated)
                self.assertEqual(len(conn_log["read_string_lengths"]), 2)
                self.assertLess(conn_log["read_string_lengths"][0], 65536)
                self.assertGreaterEqual(conn_log["read_string_lengths"][1], 70000)
                pipe_client.close()

            # 3. Direct unauthenticated oversized frame is STILL rejected by Lua without readString
            req_q_bad, resp_q_bad, conn_log_bad = open_session()
            oversized_raw = json.dumps({
                "jsonrpc": "2.0", "id": 1, "method": "evaluate_lua",
                "params": {"code": large_lua_code}, "auth_token": "synthetic-secret",
            }).encode("utf-8")
            self.assertGreaterEqual(len(oversized_raw), 65536)
            req_q_bad.put(oversized_raw)
            err_resp = json.loads(resp_q_bad.get(timeout=5.0).decode("utf-8"))
            self.assertEqual(err_resp["error"]["code"], -32001)
            self.assertEqual(conn_log_bad["read_string_lengths"], [])
        finally:
            conn_queue.put(None)
            worker_thread.join(timeout=5.0)

        self.assertEqual(worker_errors, [])


class CEBridgeClientLazyPreAuthTests(unittest.TestCase):
    @staticmethod
    def _decode_frame(frame):
        body_len = struct.unpack("<I", frame[:4])[0]
        return json.loads(frame[4:].decode("utf-8")), body_len

    def test_small_request_raw_and_non_raw_sends_single_frame_without_handshake(self):
        client = server.CEBridgeClient()
        client.handle = object()
        sent = []

        def fake_exchange(frame, _deadline, *, max_response_bytes=None):
            req, body_len = self._decode_frame(frame)
            sent.append((req["method"], body_len))
            return f'{{"jsonrpc":"2.0","id":{req["id"]},"result":{{"ok":true}}}}'.encode("utf-8")

        with patch.object(server, "CE_AUTH_TOKEN", "tok-small"), \
             patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "_exchange_raw_frame", side_effect=fake_exchange):
            raw_res = client.send_command("status", raw=True)
            self.assertEqual(raw_res, '{"ok":true}')
            self.assertTrue(client._conn_authenticated)
            self.assertEqual([m for m, _ in sent], ["status"])

            # Subsequent large request reuses authenticated connection with no extra ping
            large_res = client.send_command("evaluate_lua", {"code": "X" * 70000}, raw=True)
            self.assertEqual(large_res, '{"ok":true}')
            self.assertEqual([m for m, _ in sent], ["status", "evaluate_lua"])

    def test_delayed_response_cannot_authenticate_another_connection(self):
        client = server.CEBridgeClient()
        previous = object()
        current = object()
        client.handle = current
        try:
            client._mark_authenticated_for_handle(previous)
            self.assertFalse(client._conn_authenticated)
            busy = Mock()
            busy.acquire.return_value = False
            with patch.object(client, "_lock", busy):
                client._mark_authenticated_for_handle(current)
            busy.acquire.assert_called_once_with(blocking=False)
            busy.release.assert_not_called()
            self.assertFalse(client._conn_authenticated)
            client._mark_authenticated_for_handle(current)
            self.assertTrue(client._conn_authenticated)
        finally:
            client.handle = None

    def test_unauthorized_error_closes_handle_resets_auth_and_redacts_token(self):
        secret = "synthetic-bridge-secret-999"
        client = server.CEBridgeClient()
        handles = []

        def fake_connect(*_args, **_kwargs):
            h = object()
            handles.append(h)
            client.handle = h
            client._conn_authenticated = False
            return True

        sent_methods = []
        mode = {"unauth": True}

        def fake_exchange(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_frame(frame)
            sent_methods.append(req["method"])
            if mode["unauth"]:
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": {
                        "code": -32001,
                        "message": f"Unauthorized: bad token {secret}",
                        "data": {"context": [{secret: f"token={secret}", "attempt": 1}]},
                    },
                }).encode("utf-8")
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(server, "CE_AUTH_TOKEN", secret), \
             patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "connect", side_effect=fake_connect), \
             patch.object(client, "_exchange_raw_frame", side_effect=fake_exchange), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle:
            # 1. -32001 on small request closes handle and resets auth state
            with self.assertRaises(server.CEBridgeError) as ctx1:
                client.send_command("status")
            self.assertEqual(ctx1.exception.error_code, -32001)
            self.assertNotIn(secret, str(ctx1.exception))
            self.assertEqual(
                ctx1.exception.error_data,
                {"context": [{"[REDACTED]": "token=[REDACTED]", "attempt": 1}]},
            )
            self.assertIn("[REDACTED]", str(ctx1.exception))
            self.assertIsNone(client.handle)
            self.assertFalse(client._conn_authenticated)
            close_handle.assert_called_once_with(handles[0])

            # 2. -32001 on lazy ping handshake before large request closes handle and does not send payload
            sent_methods.clear()
            with self.assertRaises(server.CEBridgeError) as ctx2:
                client.send_command("evaluate_lua", {"code": "Y" * 70000})
            self.assertEqual(ctx2.exception.error_code, -32001)
            self.assertNotIn(secret, str(ctx2.exception))
            self.assertNotIn(secret, repr(ctx2.exception.error_data))
            self.assertEqual(sent_methods, ["ping"])
            self.assertIsNone(client.handle)
            self.assertFalse(client._conn_authenticated)
            self.assertEqual(close_handle.call_count, 2)

            # 3. Subsequent call reconnects on a fresh handle and succeeds
            mode["unauth"] = False
            sent_methods.clear()
            res = client.send_command("evaluate_lua", {"code": "Z" * 70000})
            self.assertEqual(res, {"ok": True})
            self.assertEqual(sent_methods, ["ping", "evaluate_lua"])
            self.assertIs(client.handle, handles[2])
            self.assertTrue(client._conn_authenticated)

    def test_non_replay_safe_retries_on_ping_drop_but_not_after_payload_sent(self):
        client = server.CEBridgeClient()
        connect_count = {"n": 0}

        def fake_connect(*_args, **_kwargs):
            connect_count["n"] += 1
            client.handle = object()
            client._conn_authenticated = False
            return True

        # 1. Transport drop during ping handshake -> safe to retry non-replay-safe write_memory
        calls = []

        def drop_on_first_ping(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_frame(frame)
            calls.append(req["method"])
            if len(calls) == 1:
                raise ConnectionError("stale pipe closed before ping")
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(server, "CE_AUTH_TOKEN", "tok-retry"), \
             patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "connect", side_effect=fake_connect), \
             patch.object(client, "_exchange_raw_frame", side_effect=drop_on_first_ping):
            res = client.send_command("write_memory", {"address": "0x401000", "bytes": [0x90] * 32768})
        self.assertEqual(res, {"ok": True})
        self.assertEqual(calls, ["ping", "ping", "write_memory"])
        self.assertEqual(connect_count["n"], 2)

        # 2. Transport drop AFTER write_memory frame is written -> must NOT retry
        client.close()
        calls.clear()

        def drop_on_write_memory(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_frame(frame)
            calls.append(req["method"])
            if req["method"] == "write_memory":
                raise ConnectionError("pipe closed mid-response")
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(server, "CE_AUTH_TOKEN", "tok-retry"), \
             patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "connect", side_effect=fake_connect), \
             patch.object(client, "_exchange_raw_frame", side_effect=drop_on_write_memory):
            with self.assertRaisesRegex(ConnectionError, "may have reached CE"):
                client.send_command("write_memory", {"address": "0x401000", "bytes": [0x90] * 32768})
        self.assertEqual(calls, ["ping", "write_memory"])
        self.assertIsNone(client.handle)
        self.assertFalse(client._conn_authenticated)

    def test_malformed_request_errors_keep_pipe_open_and_unauthenticated_on_cold_connections(self):
        large_lua = "X" * 70000

        for error_code in (-32600, -32700):
            # 1. CEBridgeClient (both raw=False and raw=True)
            for raw in (False, True):
                with self.subTest(client="CEBridgeClient", error_code=error_code, raw=raw):
                    client = server.CEBridgeClient()
                    handle = object()
                    client.handle = handle
                    sent_methods = []
                    first = {"fail": True}

                    def fake_ce_exchange(frame, _deadline, *, max_response_bytes=None):
                        req, _ = self._decode_frame(frame)
                        sent_methods.append(req["method"])
                        if first["fail"]:
                            first["fail"] = False
                            return json.dumps({
                                "jsonrpc": "2.0",
                                "id": req["id"],
                                "error": {"code": error_code, "message": "Malformed request"},
                            }).encode("utf-8")
                        return json.dumps({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"ok": True},
                        }).encode("utf-8")

                    with patch.object(server, "CE_AUTH_TOKEN", "tok-malformed"), \
                         patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
                         patch.object(client, "_exchange_raw_frame", side_effect=fake_ce_exchange), \
                         patch.object(check_pipe.win32file, "CloseHandle") as close_handle:
                        with self.assertRaises(server.CEBridgeError) as ctx:
                            client.send_command("status", raw=raw)
                        self.assertEqual(ctx.exception.error_code, error_code)
                        self.assertIs(client.handle, handle)
                        self.assertFalse(client._conn_authenticated)
                        close_handle.assert_not_called()

                        # Subsequent large frame triggers lazy ping handshake on the same open handle
                        res = client.send_command("evaluate_lua", {"code": large_lua}, raw=raw)
                        self.assertEqual(res, '{"ok":true}' if raw else {"ok": True})
                        self.assertEqual(sent_methods, ["status", "ping", "evaluate_lua"])
                        self.assertIs(client.handle, handle)
                        self.assertTrue(client._conn_authenticated)

            # 2. PipeClient
            with self.subTest(client="PipeClient", error_code=error_code):
                pclient = check_pipe.PipeClient("CE_MCP_test_malformed", auth_token="tok-malformed")
                handle = object()
                pclient.handle = handle
                sent_methods = []
                first = {"fail": True}

                def fake_pipe_exchange(frame, _deadline, *, max_response_bytes=None):
                    req, _ = self._decode_frame(frame)
                    sent_methods.append(req["method"])
                    if first["fail"]:
                        first["fail"] = False
                        return json.dumps({
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "error": {"code": error_code, "message": "Malformed request"},
                        }).encode("utf-8")
                    return json.dumps({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": {"ok": True},
                    }).encode("utf-8")

                with patch.object(pclient, "_exchange_raw_frame", side_effect=fake_pipe_exchange), \
                     patch.object(check_pipe.win32file, "CloseHandle") as close_handle:
                    with self.assertRaisesRegex(RuntimeError, str(error_code)):
                        pclient.call("status")
                    self.assertIs(pclient.handle, handle)
                    self.assertFalse(pclient._conn_authenticated)
                    close_handle.assert_not_called()

                    res = pclient.call("evaluate_lua", {"code": large_lua})
                    self.assertEqual(res, {"ok": True})
                    self.assertEqual(sent_methods, ["status", "ping", "evaluate_lua"])
                    self.assertIs(pclient.handle, handle)
                    self.assertTrue(pclient._conn_authenticated)

        # 3. Other non--32001 RPC errors (e.g. -32601) still mark connection authenticated
        pclient_ok = check_pipe.PipeClient("CE_MCP_test_other_err", auth_token="tok-other")
        pclient_ok.handle = object()
        sent_other = []

        def fake_method_not_found(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_frame(frame)
            sent_other.append(req["method"])
            if req["method"] == "no_such_method":
                return json.dumps({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "error": {"code": -32601, "message": "Method not found"},
                }).encode("utf-8")
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(pclient_ok, "_exchange_raw_frame", side_effect=fake_method_not_found):
            with self.assertRaisesRegex(RuntimeError, "-32601"):
                pclient_ok.call("no_such_method")
            self.assertTrue(pclient_ok._conn_authenticated)
            self.assertEqual(pclient_ok.call("evaluate_lua", {"code": large_lua}), {"ok": True})
            self.assertEqual(sent_other, ["no_such_method", "evaluate_lua"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
