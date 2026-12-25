"""Offline and isolated-pipe tests for check_pipe.py (no Cheat Engine required)."""

import ast
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

MCP_SERVER_DIR = str(Path(__file__).resolve().parent)
if MCP_SERVER_DIR not in sys.path:
    sys.path.insert(0, MCP_SERVER_DIR)

import check_pipe


def _make_pipe(name, out_buf=4096, in_buf=4096):
    return check_pipe.win32pipe.CreateNamedPipe(
        name,
        check_pipe.win32pipe.PIPE_ACCESS_DUPLEX,
        check_pipe.win32pipe.PIPE_TYPE_BYTE | check_pipe.win32pipe.PIPE_WAIT,
        1,
        out_buf,
        in_buf,
        0,
        None,
    )


def _accept_pipe(pipe):
    try:
        check_pipe.win32pipe.ConnectNamedPipe(pipe, None)
    except check_pipe.pywintypes.error as exc:
        if exc.winerror != 535:  # ERROR_PIPE_CONNECTED
            raise


def _pipe_read_exact(pipe, size):
    chunks = []
    got = 0
    while got < size:
        _, data = check_pipe.win32file.ReadFile(pipe, size - got)
        if not data:
            raise EOFError("pipe closed")
        chunks.append(data)
        got += len(data)
    return b"".join(chunks)


def _pipe_write_framed(pipe, body_bytes, chunk_size=None):
    frame = struct.pack("<I", len(body_bytes)) + body_bytes
    if not chunk_size:
        check_pipe.win32file.WriteFile(pipe, frame)
        return
    for offset in range(0, len(frame), chunk_size):
        check_pipe.win32file.WriteFile(pipe, frame[offset : offset + chunk_size])


class CheckPipeDependencyAndCliTests(unittest.TestCase):
    def test_zero_mcp_dependency(self):
        source = Path(MCP_SERVER_DIR, "check_pipe.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("mcp", imported)

    def test_normalize_pipe_name_arg_env_and_full_path(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                check_pipe.normalize_pipe_name(None),
                r"\\.\pipe\CE_MCP_Bridge_v99",
            )
            self.assertEqual(
                check_pipe.normalize_pipe_name("custom_bridge"),
                r"\\.\pipe\custom_bridge",
            )
            self.assertEqual(
                check_pipe.normalize_pipe_name(r"\\.\pipe\full_path_pipe"),
                r"\\.\pipe\full_path_pipe",
            )

        with patch.dict(os.environ, {"CE_MCP_PIPE_NAME": "CE_MCP_Bridge_env"}, clear=True):
            self.assertEqual(
                check_pipe.normalize_pipe_name(None),
                r"\\.\pipe\CE_MCP_Bridge_env",
            )
            self.assertEqual(
                check_pipe.normalize_pipe_name(""),
                r"\\.\pipe\CE_MCP_Bridge_env",
            )
            self.assertEqual(
                check_pipe.normalize_pipe_name("arg_overrides_env"),
                r"\\.\pipe\arg_overrides_env",
            )

        with patch.dict(os.environ, {"CE_MCP_PIPE_NAME": r"\\.\pipe\env_full"}, clear=True):
            self.assertEqual(
                check_pipe.normalize_pipe_name(None),
                r"\\.\pipe\env_full",
            )

    def test_parse_args_timeout_default_and_minimum(self):
        default_args = check_pipe.parse_args([])
        self.assertEqual(default_args.timeout_ms, 15000)

        clamped_args = check_pipe.parse_args(["--timeout-ms", "200"])
        self.assertEqual(clamped_args.timeout_ms, 1000)

        custom_args = check_pipe.parse_args(["--timeout-ms", "30000"])
        self.assertEqual(custom_args.timeout_ms, 30000)


class PipeClientConnectTests(unittest.TestCase):
    def test_connect_rides_out_transient_file_not_found(self):
        client = check_pipe.PipeClient(r"\\.\pipe\CE_MCP_mock_gap", connect_wait_ms=1000)
        fake_handle = object()
        missing = check_pipe.pywintypes.error(
            check_pipe.ERROR_FILE_NOT_FOUND, "CreateFile", "not found"
        )
        with patch.object(
            check_pipe.win32file,
            "CreateFile",
            side_effect=[missing, missing, fake_handle],
        ) as create_file, patch.object(check_pipe.time, "sleep") as sleep_mock, \
             patch.object(client, "_verify_pipe_server_identity", return_value=True):
            self.assertTrue(client.connect())
        self.assertIs(client.handle, fake_handle)
        self.assertEqual(create_file.call_count, 3)
        self.assertEqual(sleep_mock.call_count, 2)
        flags = create_file.call_args[0][5]
        self.assertEqual(flags, check_pipe._PIPE_OPEN_FLAGS)
        self.assertTrue(flags & check_pipe.win32con.FILE_FLAG_OVERLAPPED)

    def test_connect_rides_out_transient_pipe_busy(self):
        client = check_pipe.PipeClient(r"\\.\pipe\CE_MCP_mock_busy", connect_wait_ms=2500)
        fake_handle = object()
        busy = check_pipe.pywintypes.error(
            check_pipe.ERROR_PIPE_BUSY, "CreateFile", "all pipe instances are busy"
        )
        with patch.object(
            check_pipe.win32file,
            "CreateFile",
            side_effect=[busy, fake_handle],
        ) as create_file, patch.object(check_pipe.win32pipe, "WaitNamedPipe") as wait_pipe, \
             patch.object(client, "_verify_pipe_server_identity", return_value=True):
            self.assertTrue(client.connect())
        self.assertIs(client.handle, fake_handle)
        self.assertEqual(create_file.call_count, 2)
        wait_pipe.assert_called_once()
        self.assertEqual(wait_pipe.call_args[0][0], r"\\.\pipe\CE_MCP_mock_busy")
        self.assertLessEqual(wait_pipe.call_args[0][1], 1000)
        self.assertGreater(wait_pipe.call_args[0][1], 0)

    def test_connect_real_pipe_busy_and_recreation_gap(self):
        name = rf"\\.\pipe\CE_MCP_check_gap_{os.getpid()}_{time.monotonic_ns()}"
        pipe = _make_pipe(name)
        first = check_pipe.PipeClient(name, connect_wait_ms=500)
        second = check_pipe.PipeClient(name, connect_wait_ms=1000)
        recreated = []
        try:
            self.assertTrue(first.connect())

            busy_client = check_pipe.PipeClient(name, connect_wait_ms=150)
            self.assertFalse(busy_client.connect())
            self.assertIsNotNone(busy_client.last_connect_error)
            self.assertIn("busy", busy_client.last_connect_error.lower())

            first.close()
            check_pipe.win32file.CloseHandle(pipe)
            pipe = None

            def recreate():
                time.sleep(0.12)
                recreated.append(_make_pipe(name))

            thread = threading.Thread(target=recreate)
            thread.start()
            try:
                self.assertTrue(second.connect(), second.last_connect_error)
            finally:
                thread.join(timeout=2)
                if recreated:
                    pipe = recreated[0]
        finally:
            first.close()
            second.close()
            if pipe is not None:
                check_pipe.win32file.CloseHandle(pipe)

    def test_connect_missing_pipe_and_unexpected_error_report_cleanly(self):
        missing_client = check_pipe.PipeClient(
            r"\\.\pipe\CE_MCP_does_not_exist_check_pipe",
            connect_wait_ms=150,
        )
        started = time.monotonic()
        self.assertFalse(missing_client.connect())
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIsNotNone(missing_client.last_connect_error)
        self.assertIn("does not exist", missing_client.last_connect_error)

        denied = check_pipe.pywintypes.error(5, "CreateFile", "access denied")
        err_client = check_pipe.PipeClient(r"\\.\pipe\CE_MCP_denied", connect_wait_ms=100)
        with patch.object(check_pipe.win32file, "CreateFile", side_effect=denied), patch.object(
            check_pipe.time, "sleep"
        ):
            self.assertFalse(err_client.connect())
        self.assertIsNotNone(err_client.last_connect_error)
        self.assertIn("CreateFile failed", err_client.last_connect_error)


class PipeClientRoundTripTests(unittest.TestCase):
    def test_real_pipe_small_and_multichunk_over_64kb_roundtrip(self):
        name = rf"\\.\pipe\CE_MCP_rt_{os.getpid()}_{time.monotonic_ns()}"
        pipe = _make_pipe(name, out_buf=4096, in_buf=4096)
        client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=5000)
        observed_requests = []
        server_errors = []

        def serve():
            try:
                _accept_pipe(pipe)
                for idx in range(2):
                    hdr = _pipe_read_exact(pipe, 4)
                    req_len = struct.unpack("<I", hdr)[0]
                    raw_req = _pipe_read_exact(pipe, req_len)
                    observed_requests.append(raw_req)
                    req = json.loads(raw_req.decode("utf-8"))
                    if idx == 0:
                        resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}
                        _pipe_write_framed(pipe, json.dumps(resp).encode("utf-8"))
                    else:
                        big_blob = "X" * 96 * 1024  # > 64 KB response
                        resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"blob": big_blob}}
                        _pipe_write_framed(
                            pipe,
                            json.dumps(resp).encode("utf-8"),
                            chunk_size=8192,
                        )
            except Exception as exc:
                server_errors.append(exc)

        thread = threading.Thread(target=serve)
        try:
            self.assertTrue(client.connect(), client.last_connect_error)
            thread.start()

            with patch.object(
                check_pipe.win32event,
                "CreateEvent",
                wraps=check_pipe.win32event.CreateEvent,
            ) as create_event:
                res1 = client.call("ping")
                res2 = client.call("big_payload", {"count": 1})

            self.assertEqual(res1, {"ok": True})
            self.assertEqual(len(res2["blob"]), 96 * 1024)
            self.assertEqual(res2["blob"], "X" * 96 * 1024)
            # Reused Win32 event handle across write + read calls.
            self.assertEqual(create_event.call_count, 1)
            # Compact JSON separators (",", ":").
            self.assertNotIn(b": ", observed_requests[0])
            self.assertNotIn(b", ", observed_requests[0])
        finally:
            client.close()
            thread.join(timeout=2)
            check_pipe.win32file.CloseHandle(pipe)
        self.assertEqual(server_errors, [])

    def test_partial_write_loops_until_all_bytes_sent(self):
        client = check_pipe.PipeClient(r"\\.\pipe\CE_MCP_partial_write")
        client.handle = object()
        payload = b"0123456789"
        writes = []

        def fake_write(_handle, chunk, _overlapped):
            writes.append(bytes(chunk))
            return (0, 0)

        with patch.object(check_pipe.win32file, "WriteFile", side_effect=fake_write), patch.object(
            check_pipe.win32event,
            "WaitForSingleObject",
            return_value=check_pipe.win32con.WAIT_OBJECT_0,
        ), patch.object(
            check_pipe.win32file,
            "GetOverlappedResult",
            side_effect=[3, 4, 3],
        ):
            client._write_exact(payload, timeout_ms=1000)

        self.assertEqual(writes, [b"0123456789", b"3456789", b"789"])
        client._discard_io_event()

    def test_real_pipe_read_timeout_cancels_then_recovers(self):
        name = rf"\\.\pipe\CE_MCP_to_{os.getpid()}_{time.monotonic_ns()}"
        pipe = _make_pipe(name)
        client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=1000)
        try:
            self.assertTrue(client.connect(), client.last_connect_error)
            _accept_pipe(pipe)

            with self.assertRaises(TimeoutError):
                client._read_exact(4, timeout_ms=30)

            check_pipe.win32file.WriteFile(pipe, b"test")
            self.assertEqual(client._read_exact(4, timeout_ms=1000), b"test")
        finally:
            client.close()
            check_pipe.win32file.CloseHandle(pipe)

    def test_timeout_cancels_and_drains_before_closing_event(self):
        client = check_pipe.PipeClient(r"\\.\pipe\CE_MCP_drain")
        client.handle = object()
        events = []

        def cancelled(*args):
            self.assertIs(args[2], True)
            events.append("completed")
            raise check_pipe.pywintypes.error(995, "GetOverlappedResult", "aborted")

        with patch.object(check_pipe.win32file, "ReadFile"), patch.object(
            check_pipe.win32event,
            "WaitForSingleObject",
            return_value=check_pipe.win32con.WAIT_TIMEOUT,
        ), patch.object(
            check_pipe.win32file,
            "CancelIo",
            side_effect=lambda *_: events.append("cancel"),
        ), patch.object(
            check_pipe.win32file,
            "GetOverlappedResult",
            side_effect=cancelled,
        ), patch.object(
            check_pipe.win32api,
            "CloseHandle",
            side_effect=lambda handle: (events.append("closed"), handle.Close()),
        ):
            with self.assertRaises(TimeoutError):
                client._read_exact(4, timeout_ms=1000)
        self.assertEqual(events, ["cancel", "completed", "closed"])

    def test_zero_length_response_rejected(self):
        name = rf"\\.\pipe\CE_MCP_zero_{os.getpid()}_{time.monotonic_ns()}"
        pipe = _make_pipe(name)
        client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=2000)
        server_errors = []

        def serve():
            try:
                _accept_pipe(pipe)
                req_len = struct.unpack("<I", _pipe_read_exact(pipe, 4))[0]
                _pipe_read_exact(pipe, req_len)
                check_pipe.win32file.WriteFile(pipe, struct.pack("<I", 0))
            except Exception as exc:
                server_errors.append(exc)

        thread = threading.Thread(target=serve)
        try:
            self.assertTrue(client.connect(), client.last_connect_error)
            thread.start()
            with self.assertRaisesRegex(ConnectionError, "Empty response"):
                client.call("ping")
        finally:
            client.close()
            thread.join(timeout=2)
            check_pipe.win32file.CloseHandle(pipe)
        self.assertEqual(server_errors, [])

    def test_mismatched_response_id_and_non_dict_rejected(self):
        for payload, pattern in (
            (b'{"jsonrpc":"2.0","id":999,"result":{"ok":true}}', "Mismatched response id"),
            (b"[1,2,3]", "expected object"),
        ):
            with self.subTest(pattern=pattern):
                name = rf"\\.\pipe\CE_MCP_bad_{os.getpid()}_{time.monotonic_ns()}"
                pipe = _make_pipe(name)
                client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=2000)
                server_errors = []

                def serve(body=payload):
                    try:
                        _accept_pipe(pipe)
                        req_len = struct.unpack("<I", _pipe_read_exact(pipe, 4))[0]
                        _pipe_read_exact(pipe, req_len)
                        _pipe_write_framed(pipe, body)
                    except Exception as exc:
                        server_errors.append(exc)

                thread = threading.Thread(target=serve)
                try:
                    self.assertTrue(client.connect(), client.last_connect_error)
                    thread.start()
                    with self.assertRaisesRegex(ConnectionError, pattern):
                        client.call("ping")
                finally:
                    client.close()
                    thread.join(timeout=2)
                    check_pipe.win32file.CloseHandle(pipe)
                self.assertEqual(server_errors, [])

    def test_oversized_response_rejected_and_null_id_error_vs_result(self):
        name = rf"\\.\pipe\CE_MCP_len_{os.getpid()}_{time.monotonic_ns()}"
        pipe = _make_pipe(name)
        client = check_pipe.PipeClient(name, connect_wait_ms=1000, timeout_ms=2000, auth_token="tok-123")
        server_errors = []
        seen_tokens = []

        def serve():
            try:
                _accept_pipe(pipe)
                # 1. JSON-RPC error with id=null is accepted and surfaces RuntimeError
                req_len = struct.unpack("<I", _pipe_read_exact(pipe, 4))[0]
                req1 = json.loads(_pipe_read_exact(pipe, req_len).decode("utf-8"))
                seen_tokens.append(req1.get("auth_token"))
                _pipe_write_framed(pipe, b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}')

                # 2. Oversized length rejected
                req_len = struct.unpack("<I", _pipe_read_exact(pipe, 4))[0]
                _pipe_read_exact(pipe, req_len)
                check_pipe.win32file.WriteFile(
                    pipe, struct.pack("<I", check_pipe.MAX_RESPONSE_BYTES + 1)
                )
            except Exception as exc:
                server_errors.append(exc)

        thread = threading.Thread(target=serve)
        try:
            self.assertTrue(client.connect(), client.last_connect_error)
            thread.start()
            with self.assertRaisesRegex(RuntimeError, "CE error"):
                client.call("ping")
            with self.assertRaisesRegex(ConnectionError, "too large"):
                client.call("ping")
        finally:
            client.close()
            thread.join(timeout=2)
            check_pipe.win32file.CloseHandle(pipe)
        self.assertEqual(server_errors, [])
        self.assertEqual(seen_tokens, ["tok-123"])

        # 3. Result frame with id=null must be rejected as mismatched id
        name2 = rf"\\.\pipe\CE_MCP_nullid_{os.getpid()}_{time.monotonic_ns()}"
        pipe2 = _make_pipe(name2)
        client2 = check_pipe.PipeClient(name2, connect_wait_ms=1000, timeout_ms=2000)
        server_errors2 = []

        def serve2():
            try:
                _accept_pipe(pipe2)
                req_len = struct.unpack("<I", _pipe_read_exact(pipe2, 4))[0]
                _pipe_read_exact(pipe2, req_len)
                _pipe_write_framed(pipe2, b'{"jsonrpc":"2.0","id":null,"result":{"ok":true}}')
            except Exception as exc:
                server_errors2.append(exc)

        t2 = threading.Thread(target=serve2)
        try:
            self.assertTrue(client2.connect(), client2.last_connect_error)
            t2.start()
            with self.assertRaisesRegex(ConnectionError, "Mismatched response id"):
                client2.call("ping")
        finally:
            client2.close()
            t2.join(timeout=2)
            check_pipe.win32file.CloseHandle(pipe2)
        self.assertEqual(server_errors2, [])


class FileAndSummaryTests(unittest.TestCase):
    def test_read_text_file_decodes_and_enforces_size_cap(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            lua_path = Path(tmpdir) / "helper.lua"
            lua_path.write_text("-- 你好世界\nreturn 42\n", encoding="utf-8")

            text, encoding = check_pipe.read_text_file(str(lua_path))
            self.assertIn(encoding, ("utf-8-sig", "utf-8"))
            self.assertIn("return 42", text)

            gbk_path = Path(tmpdir) / "gbk.lua"
            gbk_path.write_bytes("-- 中文编码\nreturn 7\n".encode("gb18030"))
            gbk_text, gbk_enc = check_pipe.read_text_file(str(gbk_path))
            self.assertEqual(gbk_enc, "gb18030")
            self.assertIn("中文编码", gbk_text)

            with patch.object(check_pipe, "MAX_LOCAL_FILE_BYTES", 8):
                with self.assertRaisesRegex(ValueError, "too large"):
                    check_pipe.read_text_file(str(lua_path))

    def test_main_prints_connect_failure_checklist(self):
        stderr = io.StringIO()
        with patch.object(
            check_pipe.PipeClient,
            "connect",
            return_value=False,
        ), patch("sys.stderr", stderr):
            rc = check_pipe.main(["--pipe", "missing_pipe", "--ping"])
        self.assertEqual(rc, 1)
        err_text = stderr.getvalue()
        self.assertIn("FAILED to connect", err_text)
        self.assertIn("Checklist:", err_text)
        self.assertIn("CE_MCP_PIPE_NAME", err_text)

    def test_print_summary_displays_new_bridge_fields(self):
        mock_client = Mock()
        mock_client.call.side_effect = [
            {
                "version": "11.6.3",
                "pipe_name": "CE_MCP_Bridge_v99",
                "worker_running": True,
                "worker_hot_reload": True,
                "idle_kick_ms": 60000,
                "process_id": 1234,
                "process_attached": True,
                "architecture": "x64",
                "debugger_started": True,
                "dbk_loaded": False,
                "dbvm_active": False,
                "hw_breakpoint_slots_used": 1,
                "hw_breakpoint_slots_total": 4,
                "breakpoints": [{"id": "bp1"}],
                "completed_breakpoints": [{"id": "bp_old1"}, {"id": "bp_old2"}],
                "dbvm_watches": [],
                "auto_assemble_scripts": [],
                "scan_results_available": False,
            },
            {
                "process_name": "game.exe",
                "process_name_resolved": True,
                "total_modules": 42,
            },
        ]
        buf = io.StringIO()
        with redirect_stdout(buf):
            check_pipe.print_summary(mock_client)
        out = buf.getvalue()
        self.assertIn("worker hot reload     : True", out)
        self.assertIn("idle kick ms          : 60000", out)
        self.assertIn("debugger started      : True", out)
        self.assertIn("completed breakpoints : 2", out)

    def test_multichunk_read_returns_bytearray_without_extra_copy(self):
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"pad": "x" * 100000}}).encode("utf-8")
        frame = struct.pack("<I", len(payload)) + payload
        pos = [0]

        def fake_readfile(_handle, target, _ov):
            step = min(len(target), 32768, len(frame) - pos[0])
            target[:step] = frame[pos[0] : pos[0] + step]
            pos[0] += step
            self._last_n = step

        client = check_pipe.PipeClient()
        client.handle = object()
        overlapped = Mock(hEvent=object())
        with patch.object(client, "_get_overlapped", return_value=overlapped), \
             patch.object(check_pipe.win32file, "ReadFile", side_effect=fake_readfile), \
             patch.object(check_pipe.win32event, "ResetEvent"), \
             patch.object(check_pipe.win32event, "WaitForSingleObject", return_value=check_pipe.win32con.WAIT_OBJECT_0), \
             patch.object(check_pipe.win32file, "GetOverlappedResult", side_effect=lambda *_: self._last_n):
            hdr = client._read(4, timeout_ms=5000)
            self.assertEqual(struct.unpack("<I", hdr)[0], len(payload))
            body = client._read(len(payload), timeout_ms=5000)
            self.assertIsInstance(body, bytearray)
            self.assertEqual(body, payload)
            decoded = json.loads(body.decode("utf-8", errors="replace"))
            self.assertEqual(decoded["result"]["pad"], "x" * 100000)


class ImportAndBackoffTests(unittest.TestCase):
    def test_missing_pywin32_raises_importerror_on_import_and_exits_2_as_cli(self):
        import subprocess
        script_dir = str(Path(check_pipe.__file__).resolve().parent)
        # 1. Importing check_pipe without pywin32 must raise ImportError (not sys.exit(2))
        import_code = (
            "import builtins, sys\n"
            "real_import = builtins.__import__\n"
            "def blocked(name, *a, **kw):\n"
            "    if name in ('win32file', 'win32pipe', 'win32api', 'win32con', 'win32event', 'pywintypes', 'winerror'):\n"
            "        raise ImportError(f'blocked {name}')\n"
            "    return real_import(name, *a, **kw)\n"
            "builtins.__import__ = blocked\n"
            f"sys.path.insert(0, {script_dir!r})\n"
            "try:\n"
            "    import check_pipe\n"
            "except ImportError:\n"
            "    sys.exit(0)\n"
            "sys.exit(99)\n"
        )
        proc_imp = subprocess.run([sys.executable, "-c", import_code], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc_imp.returncode, 0, proc_imp.stderr)

        # 2. Running check_pipe.py as __main__ without pywin32 prints install hint and exits 2
        cli_code = (
            "import builtins, runpy, sys\n"
            "real_import = builtins.__import__\n"
            "def blocked(name, *a, **kw):\n"
            "    if name in ('win32file', 'win32pipe', 'win32api', 'win32con', 'win32event', 'pywintypes', 'winerror'):\n"
            "        raise ImportError(f'blocked {name}')\n"
            "    return real_import(name, *a, **kw)\n"
            "builtins.__import__ = blocked\n"
            f"runpy.run_path({str(Path(check_pipe.__file__).resolve())!r}, run_name='__main__')\n"
        )
        proc_cli = subprocess.run([sys.executable, "-c", cli_code], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc_cli.returncode, 2, (proc_cli.returncode, proc_cli.stdout, proc_cli.stderr))
        self.assertIn("pywin32", proc_cli.stderr)

    def test_connect_uses_capped_exponential_backoff_and_respects_cancel_event(self):
        client = check_pipe.PipeClient(r"\\.\pipe\CE_BACKOFF_TEST", connect_wait_ms=2000)
        now = 100.0
        wait_slices = []
        sleeps = []

        busy = check_pipe.pywintypes.error(check_pipe.ERROR_PIPE_BUSY, "CreateFile", "busy")
        missing = check_pipe.pywintypes.error(check_pipe.ERROR_FILE_NOT_FOUND, "CreateFile", "missing")
        seq = [busy, busy, busy, busy, missing, missing, missing, missing, "OK_HANDLE"]
        idx = [0]

        def fake_cf(*_args):
            item = seq[idx[0]]
            idx[0] += 1
            if isinstance(item, Exception):
                raise item
            return item

        def fake_wnp(_name, ms):
            nonlocal now
            wait_slices.append(ms)
            now += ms / 1000.0

        def fake_sleep(sec):
            nonlocal now
            sleeps.append(round(sec * 1000))
            now += sec

        with patch.object(check_pipe.time, "monotonic", side_effect=lambda: now), \
             patch.object(check_pipe.time, "sleep", side_effect=fake_sleep), \
             patch.object(check_pipe.win32file, "CreateFile", side_effect=fake_cf), \
             patch.object(check_pipe.win32pipe, "WaitNamedPipe", side_effect=fake_wnp), \
             patch.object(client, "_verify_pipe_server_identity", return_value=True):
            ok = client.connect(connect_wait_ms=2000)
        self.assertTrue(ok)
        self.assertEqual(wait_slices, [50, 100, 200, 200])
        self.assertEqual(sleeps, [10, 20, 40, 50])
        client.handle = None

        # Pre-set cancel_event must abort immediately without sleeping
        cancel = threading.Event()
        cancel.set()
        with patch.object(check_pipe.win32file, "CreateFile", side_effect=missing), \
             patch.object(check_pipe.time, "sleep") as slp:
            ok2 = client.connect(connect_wait_ms=2000, cancel_event=cancel)
        self.assertFalse(ok2)
        self.assertIn("cancelled", client.last_connect_error.lower())
        slp.assert_not_called()

    def test_extract_raw_result_canonical_fast_path_skips_json_decode(self):
        cases = (
            (1, b'{"jsonrpc":"2.0","id":1,"result":{"success":true,"data":"48 8B 05"}}', '{"success":true,"data":"48 8B 05"}'),
            (2, b'{"jsonrpc":"2.0","id":2,"result":[1,2,3]}', "[1,2,3]"),
            (3, b'{"jsonrpc":"2.0","id":3,"result":"hello"}', '"hello"'),
            (4, b'{"jsonrpc":"2.0","id":4,"result":true}', "true"),
            (5, b'{"jsonrpc":"2.0","id":5,"result":false}', "false"),
            (6, b'{"jsonrpc":"2.0","id":6,"result":null}', "null"),
        )
        with patch.object(check_pipe, "_DECODE_JSON", side_effect=AssertionError("fast-path must not call _DECODE_JSON")):
            for req_id, raw_frame, expected_slice in cases:
                with self.subTest(req_id=req_id):
                    raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(raw_frame, req_id)
                    self.assertEqual(raw_res, expected_slice)
                    self.assertIsNone(decoded)
                    self.assertFalse(has_error)

    def test_extract_raw_result_falls_back_for_errors_non_canonical_and_invalid_frames(self):
        # 1. Error envelope with matching id
        raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(
            b'{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}}', 7
        )
        self.assertIsNone(raw_res)
        self.assertTrue(has_error)
        self.assertEqual(decoded["error"]["code"], -32601)

        # 2. Error envelope with null id
        raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(
            b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}', 7
        )
        self.assertIsNone(raw_res)
        self.assertTrue(has_error)
        self.assertIsNone(decoded["id"])

        # 3. Non-canonical key order
        raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(
            b'{"jsonrpc":"2.0","result":{"success":true},"id":8}', 8
        )
        self.assertIsNone(raw_res)
        self.assertFalse(has_error)
        self.assertEqual(decoded["result"], {"success": True})

        # 4. Whitespace / pretty-printed envelope
        raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(
            b'{"jsonrpc": "2.0", "id": 9, "result": {"ok": true}}', 9
        )
        self.assertIsNone(raw_res)
        self.assertFalse(has_error)
        self.assertEqual(decoded["result"], {"ok": True})

        # 5. Mismatched id raises ConnectionError
        with self.assertRaisesRegex(ConnectionError, "Mismatched response id"):
            check_pipe.PipeClient._extract_raw_result(b'{"jsonrpc":"2.0","id":99,"result":{"ok":true}}', 10)

        # 6. Truncated / invalid JSON raises ConnectionError
        for bad in (
            b'{"jsonrpc":"2.0","id":11,"result":{"ok":true',
            b'{"jsonrpc":"2.0","id":11,"result":bogus}',
            b'not json at all',
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ConnectionError, "Invalid JSON"):
                    check_pipe.PipeClient._extract_raw_result(bad, 11)

        # 7. Dual result+error envelope must NOT take the raw fast-path
        raw_res, decoded, has_error = check_pipe.PipeClient._extract_raw_result(
            b'{"jsonrpc":"2.0","id":12,"result":{"ok":true},"error":{"code":-32000,"message":"boom"}}', 12
        )
        self.assertIsNone(raw_res)
        self.assertTrue(has_error)
        self.assertEqual(decoded["error"]["code"], -32000)


class LazyPreAuthHandshakeTests(unittest.TestCase):
    @staticmethod
    def _decode_framed_request(frame):
        body_len = struct.unpack("<I", frame[:4])[0]
        body = frame[4:]
        assert len(body) == body_len
        return json.loads(body.decode("utf-8")), body_len

    def test_pre_auth_threshold_env_parsing_and_clamping(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(check_pipe._resolve_pre_auth_max_request_bytes(1024 * 1024), 65536)

        with patch.dict(os.environ, {"CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES": "100"}, clear=True):
            self.assertEqual(check_pipe._resolve_pre_auth_max_request_bytes(1024 * 1024), 4096)

        with patch.dict(os.environ, {"CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES": "16384"}, clear=True):
            self.assertEqual(check_pipe._resolve_pre_auth_max_request_bytes(1024 * 1024), 16384)

        with patch.dict(os.environ, {"CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES": "999999999"}, clear=True):
            self.assertEqual(check_pipe._resolve_pre_auth_max_request_bytes(131072), 131072)

        invalid_calls = []
        with patch.dict(os.environ, {"CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES": "not-an-int"}, clear=True):
            val = check_pipe._resolve_pre_auth_max_request_bytes(
                1024 * 1024,
                on_invalid=lambda n, v, d: invalid_calls.append((n, v, d)),
            )
            self.assertEqual(val, 65536)
            self.assertEqual(invalid_calls, [("CE_MCP_PRE_AUTH_MAX_REQUEST_BYTES", "not-an-int", 65536)])

    def test_conn_authenticated_resets_in_init_connect_and_close(self):
        client = check_pipe.PipeClient("CE_MCP_auth_state", connect_wait_ms=200)
        self.assertFalse(client._conn_authenticated)

        fake_handle = object()
        client._conn_authenticated = True
        with patch.object(check_pipe.win32file, "CreateFile", return_value=fake_handle), \
             patch.object(client, "_verify_pipe_server_identity", return_value=True):
            self.assertTrue(client.connect())
        self.assertIs(client.handle, fake_handle)
        self.assertFalse(client._conn_authenticated)

        client._conn_authenticated = True
        with patch.object(check_pipe.win32file, "CloseHandle") as close_handle:
            client.close()
        close_handle.assert_called_once_with(fake_handle)
        self.assertIsNone(client.handle)
        self.assertFalse(client._conn_authenticated)

    def test_small_request_sends_single_frame_and_avoids_handshake_on_followup_large_request(self):
        client = check_pipe.PipeClient("CE_MCP_small_first", auth_token="tok-small")
        client.handle = object()
        sent = []

        def fake_exchange(frame, _deadline, *, max_response_bytes=None):
            req, body_len = self._decode_framed_request(frame)
            sent.append((req["method"], body_len, req.get("auth_token")))
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(client, "_exchange_raw_frame", side_effect=fake_exchange):
            res1 = client.call("status")
            self.assertEqual(res1, {"ok": True})
            self.assertTrue(client._conn_authenticated)
            self.assertEqual([m for m, _, _ in sent], ["status"])

            # Follow-up large request on the already authenticated connection must NOT send ping
            res2 = client.call("evaluate_lua", {"code": "X" * 70000})
            self.assertEqual(res2, {"ok": True})
            self.assertEqual([m for m, _, _ in sent], ["status", "evaluate_lua"])
            self.assertGreaterEqual(sent[1][1], check_pipe.PRE_AUTH_MAX_REQUEST_BYTES)

    def test_large_request_triggers_lazy_ping_handshake_at_exact_boundary_and_above(self):
        # 1. Exactly PRE_AUTH_MAX_REQUEST_BYTES - 1 -> no ping handshake
        client_below = check_pipe.PipeClient("CE_MCP_below", auth_token="tok-bound")
        client_below.handle = object()
        limit = 8192
        overhead = len(client_below._encode_frame(1, "evaluate_lua", {"code": ""})) - 4
        below_code = "A" * (limit - 1 - overhead)
        sent_below = []

        def fake_exchange_below(frame, _deadline, *, max_response_bytes=None):
            req, body_len = self._decode_framed_request(frame)
            sent_below.append((req["method"], body_len))
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(check_pipe, "PRE_AUTH_MAX_REQUEST_BYTES", limit), \
             patch.object(client_below, "_exchange_raw_frame", side_effect=fake_exchange_below):
            client_below.call("evaluate_lua", {"code": below_code})
        self.assertEqual(sent_below, [("evaluate_lua", limit - 1)])
        self.assertTrue(client_below._conn_authenticated)

        # 2. Exactly PRE_AUTH_MAX_REQUEST_BYTES -> triggers ping handshake first
        client_exact = check_pipe.PipeClient("CE_MCP_exact", auth_token="tok-bound")
        client_exact.handle = object()
        exact_code = "B" * (limit - overhead)
        sent_exact = []

        def fake_exchange_exact(frame, _deadline, *, max_response_bytes=None):
            req, body_len = self._decode_framed_request(frame)
            sent_exact.append((req["method"], req.get("params"), req.get("auth_token"), body_len))
            return json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode("utf-8")

        with patch.object(check_pipe, "PRE_AUTH_MAX_REQUEST_BYTES", limit), \
             patch.object(client_exact, "_exchange_raw_frame", side_effect=fake_exchange_exact):
            res = client_exact.call("evaluate_lua", {"code": exact_code})
            self.assertEqual(res, {"ok": True})
            self.assertTrue(client_exact._conn_authenticated)
            # Second large request on same authenticated connection sends only 1 frame
            client_exact.call("evaluate_lua", {"code": "C" * (limit + 500)})

        self.assertEqual([m for m, _, _, _ in sent_exact], ["ping", "evaluate_lua", "evaluate_lua"])
        self.assertEqual(sent_exact[0][1], {})
        self.assertEqual(sent_exact[0][2], "tok-bound")
        self.assertLess(sent_exact[0][3], limit)
        self.assertEqual(sent_exact[1][3], limit)

    def test_unauthorized_error_closes_handle_resets_auth_and_redacts_token(self):
        secret = "synthetic-pipe-secret-xyz"
        # 1. -32001 during ping handshake for a large frame
        client = check_pipe.PipeClient("CE_MCP_unauth_ping", auth_token=secret)
        fake_handle = object()
        client.handle = fake_handle
        sent_methods = []

        def fake_unauth(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_framed_request(frame)
            sent_methods.append(req["method"])
            return json.dumps({
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": {"code": -32001, "message": f"Unauthorized token={secret}"},
            }).encode("utf-8")

        with patch.object(client, "_exchange_raw_frame", side_effect=fake_unauth), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle:
            with self.assertRaises(RuntimeError) as ctx:
                client.call("evaluate_lua", {"code": "X" * 70000})
        self.assertEqual(sent_methods, ["ping"])
        self.assertIsNone(client.handle)
        self.assertFalse(client._conn_authenticated)
        close_handle.assert_called_once_with(fake_handle)
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED]", str(ctx.exception))

        # 2. -32001 on a direct small request
        client2 = check_pipe.PipeClient("CE_MCP_unauth_small", auth_token=secret)
        fake_handle2 = object()
        client2.handle = fake_handle2
        with patch.object(client2, "_exchange_raw_frame", side_effect=fake_unauth), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle2:
            with self.assertRaises(RuntimeError) as ctx2:
                client2.call("status")
        self.assertIsNone(client2.handle)
        self.assertFalse(client2._conn_authenticated)
        close_handle2.assert_called_once_with(fake_handle2)
        self.assertNotIn(secret, str(ctx2.exception))

        # 3. Non--32001 JSON-RPC error keeps handle open and marks connection authenticated
        client3 = check_pipe.PipeClient("CE_MCP_other_err", auth_token=secret)
        fake_handle3 = object()
        client3.handle = fake_handle3

        def fake_method_not_found(frame, _deadline, *, max_response_bytes=None):
            req, _ = self._decode_framed_request(frame)
            return json.dumps({
                "jsonrpc": "2.0",
                "id": req["id"],
                "error": {"code": -32601, "message": "Method not found"},
            }).encode("utf-8")

        with patch.object(client3, "_exchange_raw_frame", side_effect=fake_method_not_found), \
             patch.object(check_pipe.win32file, "CloseHandle") as close_handle3:
            with self.assertRaises(RuntimeError):
                client3.call("unknown_method")
        self.assertIs(client3.handle, fake_handle3)
        self.assertTrue(client3._conn_authenticated)
        close_handle3.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
