"""Run with Python unittest or pytest: exercises installed FastMCP, without live CE.

No test attaches to or changes a process.
"""
import asyncio
import io
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

_MCP_SERVER_DIR = str(Path(__file__).resolve().parent)
if _MCP_SERVER_DIR not in sys.path:
    sys.path.insert(0, _MCP_SERVER_DIR)

import mcp_cheatengine as server


class ServerThreadingTests(unittest.IsolatedAsyncioTestCase):
    async def test_slow_pipe_does_not_block_protocol_loop(self):
        entered = threading.Event()
        release = threading.Event()
        calling_threads = []
        timed_out = []

        def slow_command(*args, **kwargs):
            calling_threads.append(threading.get_ident())
            entered.set()
            if not release.wait(2):
                timed_out.append(True)
            return {"success": True}

        with patch.object(server.ce_client, "send_command", side_effect=slow_command):
            tool = server.mcp._tool_manager.get_tool("set_breakpoint")
            task = asyncio.create_task(tool.run({"address": "0x401000"}))
            try:
                async with asyncio.timeout(1):
                    while not entered.is_set():
                        await asyncio.sleep(0.005)
                # This runs while the registered MCP tool is still waiting for CE.
                self.assertFalse(task.done())
                self.assertNotEqual(calling_threads, [threading.get_ident()])
                listed = await server.mcp.list_tools()
                self.assertTrue(any(t.name == "status" for t in listed))
            finally:
                release.set()
                result = await task
            self.assertFalse(timed_out)
            self.assertTrue(json.loads(result)["success"])

    async def test_tool_schema_and_breakpoint_deadline(self):
        tools = await server.mcp.list_tools()
        self.assertTrue(all(server.mcp._tool_manager.get_tool(t.name).is_async for t in tools))
        bp = next(t for t in tools if t.name == "set_breakpoint")
        self.assertEqual(bp.inputSchema["required"], ["address"])
        self.assertTrue(bp.inputSchema["properties"]["one_shot"]["default"])
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            for name in ("set_breakpoint", "set_data_breakpoint"):
                await server.mcp._tool_manager.get_tool(name).run({"address": "0x401000"})
                self.assertEqual(send.call_args.kwargs["timeout_ms"], server.CE_BREAKPOINT_TIMEOUT_MS)
                self.assertEqual(send.call_args.kwargs["max_retries"], 1)

    async def test_transport_error_is_tool_error_and_server_remains_usable(self):
        tool = server.mcp._tool_manager.get_tool("set_breakpoint")
        with patch.object(server.ce_client, "send_command", side_effect=ConnectionError("CE timeout")):
            with self.assertRaisesRegex(Exception, "CE timeout"):
                await tool.run({"address": "0x401000"})
        self.assertGreater(len(await server.mcp.list_tools()), 0)


class PipeSerializationTests(unittest.TestCase):
    def test_real_named_pipe_read_timeout_cancels_then_recovers(self):
        # An isolated pipe with no CE/target process. Hold a response to exercise
        # genuine overlapped cancellation, then read again on the same handle.
        name = rf"\\.\pipe\CE_MCP_test_{os.getpid()}_{time.monotonic_ns()}"
        pipe = server.win32pipe.CreateNamedPipe(
            name, server.win32pipe.PIPE_ACCESS_DUPLEX,
            server.win32pipe.PIPE_TYPE_BYTE | server.win32pipe.PIPE_WAIT,
            1, 4096, 4096, 0, None)
        client = server.CEBridgeClient()
        try:
            client.handle = server.win32file.CreateFile(
                name, server.win32file.GENERIC_READ | server.win32file.GENERIC_WRITE,
                0, None, server.win32file.OPEN_EXISTING,
                server.win32con.FILE_FLAG_OVERLAPPED, None)
            try:
                server.win32pipe.ConnectNamedPipe(pipe, None)
            except server.pywintypes.error as exc:
                if exc.winerror != 535:  # ERROR_PIPE_CONNECTED
                    raise
            with self.assertRaises(TimeoutError):
                client._read(4, timeout_ms=30)
            server.win32file.WriteFile(pipe, b"test")
            self.assertEqual(client._read(4, timeout_ms=1000), b"test")
        finally:
            client.close()
            server.win32file.CloseHandle(pipe)

    def test_timeout_waits_for_cancellation_before_closing_event(self):
        client = server.CEBridgeClient()
        client.handle = object()
        for operation in (lambda: client._read(4, timeout_ms=1000),
                          lambda: client._write(b"test", timeout_ms=1000)):
            events = []
            def cancelled(*args):
                self.assertIs(args[2], True)
                events.append("completed")
                raise server.pywintypes.error(995, "GetOverlappedResult", "aborted")
            with patch.object(server.win32file, "ReadFile"), patch.object(server.win32file, "WriteFile"), patch.object(server.win32event, "WaitForSingleObject", return_value=server.win32con.WAIT_TIMEOUT), patch.object(server.win32file, "CancelIo", side_effect=lambda *_: events.append("cancel")), patch.object(server.win32file, "GetOverlappedResult", side_effect=cancelled), patch.object(server.win32api, "CloseHandle", side_effect=lambda handle: (events.append("closed"), handle.Close())):
                with self.assertRaises(TimeoutError):
                    operation()
            self.assertEqual(events, ["cancel", "completed", "closed"])

    def test_failed_cancel_still_drains_pending_io_before_closing_event(self):
        client = server.CEBridgeClient()
        client.handle = object()
        events = []

        def cancel(_handle):
            events.append("cancel")
            raise server.pywintypes.error(1, "CancelIo", "cancel failed")

        def drain(_handle, _overlapped, wait):
            self.assertTrue(wait)
            events.append("completed")
            return 4

        def close(handle):
            events.append("closed")
            handle.Close()

        with patch.object(server.win32file, "ReadFile"), \
             patch.object(server.win32event, "WaitForSingleObject", return_value=server.win32con.WAIT_TIMEOUT), \
             patch.object(server.win32file, "CancelIo", side_effect=cancel), \
             patch.object(server.win32file, "GetOverlappedResult", side_effect=drain), \
             patch.object(server.win32api, "CloseHandle", side_effect=close):
            with self.assertRaisesRegex(server.pywintypes.error, "cancel failed"):
                client._read(4, timeout_ms=1000)
        self.assertEqual(events, ["cancel", "completed", "closed"])

    def test_busy_command_and_disconnect_do_not_touch_handle(self):
        client = server.CEBridgeClient()
        with patch.object(server, "CE_LOCK_TIMEOUT_MS", 20), patch.object(client, "connect") as connect, patch.object(client, "close") as close:
            client._lock.acquire()
            try:
                start = time.monotonic()
                with self.assertRaisesRegex(ConnectionError, "not sent"):
                    client.send_command("status")
                with self.assertRaisesRegex(ConnectionError, "not sent"):
                    client.disconnect()
                self.assertLess(time.monotonic() - start, 1)
                connect.assert_not_called()
                close.assert_not_called()
            finally:
                client._lock.release()
            client.disconnect()
            close.assert_called_once()

    def test_delivered_breakpoint_is_not_retried_after_timeout(self):
        client = server.CEBridgeClient()
        client.handle = object()
        with patch.object(client, "_write") as write, patch.object(client, "_read", side_effect=TimeoutError("no response")), patch.object(client, "close"):
            with self.assertRaisesRegex(ConnectionError, "not safe to retry"):
                client.send_command("set_breakpoint", {"address": "0x401000"})
            self.assertEqual(write.call_count, 1)  # combined header + body
        self.assertTrue(client._lock.acquire(blocking=False))
        client._lock.release()

    def test_queue_wait_is_capped_by_the_total_budget(self):
        client = server.CEBridgeClient()
        client._lock = Mock()
        client._lock.acquire.return_value = False
        with patch.object(server.time, "monotonic", return_value=0.0), \
             patch.object(server, "CE_LOCK_TIMEOUT_MS", 15000), \
             patch.object(client, "connect") as connect:
            with self.assertRaisesRegex(ConnectionError, "not sent"):
                client.send_command("status", timeout_ms=20)
        client._lock.acquire.assert_called_once_with(timeout=0.02)
        client._lock.release.assert_not_called()
        connect.assert_not_called()

    def test_request_stages_and_retry_share_one_deadline(self):
        client = server.CEBridgeClient()
        now = 10.0
        stages = []
        body = b'{"jsonrpc":"2.0","id":2,"result":{"success":true}}'
        client._lock = Mock()

        def step(stage, deadline=11.0):
            nonlocal now
            self.assertEqual(deadline, 11.0)
            self.assertLess(now, deadline)
            stages.append(stage)
            now += 0.125

        def acquire(*, timeout):
            self.assertEqual(timeout, 1.0)
            step("queue")
            return True

        def connect(*, deadline):
            step("connect", deadline)
            client.handle = object()
            return True

        def write(_data, *, deadline):
            step("write", deadline)

        def read(size, *, deadline):
            step("header" if size == 4 else "body", deadline)
            if client._next_request_id == 1:
                raise ConnectionError("pipe disconnected")
            return len(body).to_bytes(4, "little") if size == 4 else body

        client._lock.acquire.side_effect = acquire
        with patch.object(server.time, "monotonic", side_effect=lambda: now), \
             patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "connect", side_effect=connect), \
             patch.object(client, "_write", side_effect=write), \
             patch.object(client, "_read", side_effect=read), \
             patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)):
            self.assertEqual(client.send_command("status", timeout_ms=1000), {"success": True})
        self.assertEqual(stages, ["queue", "connect", "write", "header",
                                  "connect", "write", "header", "body"])
        self.assertEqual(now, 11.0)

    def test_connection_stops_when_remaining_request_budget_is_spent(self):
        client = server.CEBridgeClient()
        now = 0.0

        def wait_on_busy_pipe(_name, duration_ms):
            nonlocal now
            self.assertEqual(duration_ms, 25)
            now += duration_ms / 1000

        busy = server.pywintypes.error(server.ERROR_PIPE_BUSY, "CreateFile", "busy")
        with patch.object(server.time, "monotonic", side_effect=lambda: now), \
             patch.object(server.win32file, "CreateFile", side_effect=busy) as create, \
             patch.object(server.win32pipe, "WaitNamedPipe", side_effect=wait_on_busy_pipe) as wait:
            with self.assertRaisesRegex(ConnectionError, "another MCP client"):
                client.send_command("status", timeout_ms=25)
        self.assertEqual(now, 0.025)
        self.assertEqual(create.call_count, 1)
        self.assertEqual(wait.call_count, 1)

    def test_readonly_retry_stops_when_the_deadline_has_elapsed(self):
        client = server.CEBridgeClient()
        client.handle = object()
        now = 0.0

        def timeout_after_pipe_wait(_size, *, deadline):
            nonlocal now
            now = deadline
            raise TimeoutError("no response")

        with patch.object(server.time, "monotonic", side_effect=lambda: now), \
             patch.object(client, "_write") as write, \
             patch.object(client, "_read", side_effect=timeout_after_pipe_wait), \
             patch.object(client, "connect") as connect, \
             patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)):
            with self.assertRaisesRegex(ConnectionError, "no response"):
                client.send_command("status", timeout_ms=35)
        self.assertEqual(now, 0.035)
        write.assert_called_once()
        connect.assert_not_called()

    def test_ambiguous_write_failure_does_not_replay_side_effecting_request(self):
        for method, params in (("set_breakpoint", {"address": "0x401000"}),
                               ("get_process_info", {"refresh_symbols": True})):
            with self.subTest(method=method):
                client = server.CEBridgeClient()
                client.handle = object()
                with patch.object(client, "_write", side_effect=TimeoutError("write completion uncertain")) as write, \
                     patch.object(client, "_read") as read, \
                     patch.object(client, "connect") as connect, \
                     patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)):
                    with self.assertRaisesRegex(ConnectionError, "may have reached CE"):
                        client.send_command(method, params)
                write.assert_called_once()
                read.assert_not_called()
                connect.assert_not_called()

    def test_io_event_is_reused_across_multiple_pipe_roundtrips(self):
        name = rf"\\.\pipe\CE_MCP_reuse_{os.getpid()}_{time.monotonic_ns()}"
        pipe = server.win32pipe.CreateNamedPipe(
            name, server.win32pipe.PIPE_ACCESS_DUPLEX,
            server.win32pipe.PIPE_TYPE_BYTE | server.win32pipe.PIPE_WAIT,
            1, 4096, 4096, 0, None)
        client = server.CEBridgeClient()
        try:
            client.handle = server.win32file.CreateFile(
                name, server.win32file.GENERIC_READ | server.win32file.GENERIC_WRITE,
                0, None, server.win32file.OPEN_EXISTING,
                server.win32con.FILE_FLAG_OVERLAPPED, None)
            try:
                server.win32pipe.ConnectNamedPipe(pipe, None)
            except server.pywintypes.error as exc:
                if exc.winerror != 535:
                    raise

            with patch.object(server.win32event, "CreateEvent", wraps=server.win32event.CreateEvent) as create_ev:
                for payload in (b"ping", b"pong", b"done"):
                    client._write(payload, timeout_ms=1000)
                    _, got = server.win32file.ReadFile(pipe, len(payload))
                    self.assertEqual(got, payload)
                    server.win32file.WriteFile(pipe, payload)
                    self.assertEqual(client._read(len(payload), timeout_ms=1000), payload)
                self.assertEqual(create_ev.call_count, 1)
        finally:
            client.close()
            server.win32file.CloseHandle(pipe)

    def test_parallel_commands_serialize_without_failing_fast(self):
        client = server.CEBridgeClient()
        self.assertGreaterEqual(server.CE_LOCK_TIMEOUT_MS, 15000)
        entered_first = threading.Event()
        release_first = threading.Event()
        results = []

        def slow_first():
            with client.command_lock():
                entered_first.set()
                release_first.wait(1)
                results.append("first")

        def second():
            entered_first.wait(1)
            with client.command_lock():
                results.append("second")

        t1 = threading.Thread(target=slow_first)
        t2 = threading.Thread(target=second)
        t1.start()
        t2.start()
        time.sleep(0.15)
        release_first.set()
        t1.join(2)
        t2.join(2)
        self.assertEqual(results, ["first", "second"])


class IdleReleaseTests(unittest.TestCase):
    """CE serves one pipe client; an idle handle must not lock out other AI sessions."""

    def _make_single_instance_pipe(self):
        name = rf"\\.\pipe\CE_MCP_idle_{os.getpid()}_{time.monotonic_ns()}"
        return name, self._make_pipe_named(name)

    def test_idle_handle_is_released_so_second_client_can_connect(self):
        name, pipe = self._make_single_instance_pipe()
        first, second = server.CEBridgeClient(), server.CEBridgeClient()
        try:
            with patch.object(server, "PIPE_NAME", name), \
                 patch.object(server, "CE_IDLE_DISCONNECT_MS", 100), \
                 patch.object(server, "CE_CONNECT_WAIT_MS", 400), \
                 patch.object(server, "CE_CONNECT_RETRIES", 1):
                with first.command_lock():
                    self.assertTrue(first.connect())
                # The only instance is taken: a second AI session is locked out.
                self.assertFalse(second.connect())
                self.assertIn("another MCP client", second.last_connect_error)

                deadline = time.monotonic() + 2
                while first.handle and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertIsNone(first.handle, "idle handle was never released")

                # CE's worker destroys the instance and recreates it ~50 ms later;
                # the reconnect must ride out that window with no pipe at all.
                server.win32file.CloseHandle(pipe)
                recreated = []
                def recreate():
                    time.sleep(0.15)
                    recreated.append(self._make_pipe_named(name))
                t = threading.Thread(target=recreate)
                t.start()
                self.assertTrue(second.connect(), second.last_connect_error)
                t.join()
                pipe = recreated[0]
        finally:
            first.close()
            second.close()
            server.win32file.CloseHandle(pipe)

    def _make_pipe_named(self, name):
        return server.win32pipe.CreateNamedPipe(
            name, server.win32pipe.PIPE_ACCESS_DUPLEX,
            server.win32pipe.PIPE_TYPE_BYTE | server.win32pipe.PIPE_WAIT,
            1, 4096, 4096, 0, None)

    def test_running_command_is_never_released_mid_flight(self):
        client = server.CEBridgeClient()
        client.handle = object()
        with patch.object(server, "CE_IDLE_DISCONNECT_MS", 50), patch.object(client, "close") as close:
            with client.command_lock():
                client._last_used = time.monotonic() - 10
                client._release_if_idle()          # lock held -> must not close
                close.assert_not_called()
            self.assertIsNotNone(client._idle_deadline)  # re-armed by the finished command
            deadline = time.monotonic() + 1.0
            while close.call_count == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            close.assert_called_once()

    def test_zero_closes_after_each_command_and_negative_keeps_it(self):
        client = server.CEBridgeClient()
        with patch.object(client, "close") as close:
            client.handle = object()
            with patch.object(server, "CE_IDLE_DISCONNECT_MS", 0):
                with client.command_lock():
                    pass
            close.assert_called_once()
            with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1):
                with client.command_lock():
                    pass
            close.assert_called_once()
            self.assertIsNone(client._idle_deadline)

    def test_missing_pipe_fails_fast(self):
        client = server.CEBridgeClient()
        with patch.object(server, "PIPE_NAME", r"\\.\pipe\CE_MCP_does_not_exist_x"), \
             patch.object(server, "CE_PIPE_MISSING_GRACE_MS", 200):
            start = time.monotonic()
            self.assertFalse(client.connect())
            self.assertLess(time.monotonic() - start, 1.5)
            self.assertIn("does not exist", client.last_connect_error)


class HardeningAndValidationTests(unittest.TestCase):
    def test_set_binary_mode_handles_none_and_pseudofiles(self):
        self.assertFalse(server._set_binary_mode(None))
        self.assertFalse(server._set_binary_mode(object()))
        self.assertFalse(server._set_binary_mode(io.StringIO("captured")))

        class BrokenStream:
            def __init__(self, exc):
                self._exc = exc

            def fileno(self):
                raise self._exc

        for exc in (
            io.UnsupportedOperation("pseudofile"),
            OSError("bad fd"),
            ValueError("closed"),
            AttributeError("no fileno"),
        ):
            with self.subTest(exc=type(exc).__name__):
                self.assertFalse(server._set_binary_mode(BrokenStream(exc)))

        real_like = Mock()
        real_like.fileno.return_value = 7
        with patch.object(server.msvcrt, "setmode") as setmode:
            self.assertTrue(server._set_binary_mode(real_like))
            setmode.assert_called_once_with(7, os.O_BINARY)
        with patch.object(server.msvcrt, "setmode", side_effect=OSError("invalid fd")):
            self.assertFalse(server._set_binary_mode(real_like))

    def test_wait_failed_cancels_io_discards_event_and_raises_connection_error(self):
        client = server.CEBridgeClient()
        client.handle = object()
        for operation in (
            lambda: client._read(4, timeout_ms=1000),
            lambda: client._write(b"test", timeout_ms=1000),
        ):
            events = []

            def cancelled(*args):
                self.assertIs(args[2], True)
                events.append("completed")
                raise server.pywintypes.error(995, "GetOverlappedResult", "aborted")

            with patch.object(server.win32file, "ReadFile"), \
                 patch.object(server.win32file, "WriteFile"), \
                 patch.object(server.win32event, "WaitForSingleObject", return_value=server.win32con.WAIT_FAILED), \
                 patch.object(server.win32file, "CancelIo", side_effect=lambda *_: events.append("cancel")), \
                 patch.object(server.win32file, "GetOverlappedResult", side_effect=cancelled), \
                 patch.object(server.win32api, "CloseHandle", side_effect=lambda h: (events.append("closed"), h.Close())):
                with self.assertRaisesRegex(ConnectionError, "wait failed"):
                    operation()
            self.assertEqual(events, ["cancel", "completed", "closed"])
            self.assertIsNone(client._io_event)

    def test_write_zero_copy_and_read_fast_path(self):
        for payload in (b"hello", bytearray(b"world")):
            with self.subTest(kind=type(payload).__name__):
                client = server.CEBridgeClient()
                client.handle = object()
                written = []
                with patch.object(server.win32file, "WriteFile", side_effect=lambda _h, c, _ov: written.append(c)), \
                     patch.object(client, "_wait_for_io", return_value=len(payload)):
                    client._write(payload, timeout_ms=1000)
                self.assertIs(written[0], payload)

        client = server.CEBridgeClient()
        client.handle = object()
        buf = bytearray(8)
        with patch.object(server.win32file, "AllocateReadBuffer", return_value=buf), \
             patch.object(server.win32file, "ReadFile", side_effect=lambda _h, b, _ov: b.__setitem__(slice(0, 4), b"abcd")), \
             patch.object(client, "_wait_for_io", return_value=4):
            self.assertEqual(client._read(4, timeout_ms=1000), b"abcd")

    def test_empty_response_frame_raises_connection_error(self):
        client = server.CEBridgeClient()
        client.handle = object()
        with patch.object(client, "_write"), \
             patch.object(client, "_read", return_value=b"\x00\x00\x00\x00") as read, \
             patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)) as close:
            with self.assertRaisesRegex(ConnectionError, "Empty response frame"):
                client.send_command("status", max_retries=1)
        read.assert_called_once()
        close.assert_called()
        self.assertIsNone(client.handle)

    def test_non_dict_json_response_raises_connection_error(self):
        for payload in (b"[]", b'"text"', b"123", b"null"):
            with self.subTest(payload=payload):
                client = server.CEBridgeClient()
                client.handle = object()
                header = len(payload).to_bytes(4, "little")
                with patch.object(client, "_write"), \
                     patch.object(client, "_read", side_effect=[header, payload]), \
                     patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)) as close:
                    with self.assertRaisesRegex(ConnectionError, "expected object"):
                        client.send_command("status", max_retries=1)
                close.assert_called()
                self.assertIsNone(client.handle)

    def test_oversized_request_rejected_before_writing(self):
        client = server.CEBridgeClient()
        client.handle = object()
        with patch.object(server, "MAX_REQUEST_BYTES", 64), \
             patch.object(client, "_write") as write, \
             patch.object(client, "close") as close:
            with self.assertRaisesRegex(ValueError, "Request too large"):
                client.send_command("evaluate_lua", {"code": "x" * 100})
        write.assert_not_called()
        close.assert_not_called()

    def test_max_retries_zero_executes_single_attempt(self):
        client = server.CEBridgeClient()
        client.handle = object()
        body = b'{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'
        with patch.object(client, "_write") as write, \
             patch.object(client, "_read", side_effect=[len(body).to_bytes(4, "little"), body]):
            self.assertEqual(client.send_command("status", max_retries=0), {"ok": True})
        write.assert_called_once()

        failing = server.CEBridgeClient()
        failing.handle = object()
        with patch.object(failing, "_write") as write_fail, \
             patch.object(failing, "_read", side_effect=ConnectionError("pipe lost")), \
             patch.object(failing, "close", side_effect=lambda: setattr(failing, "handle", None)):
            with self.assertRaisesRegex(ConnectionError, "pipe lost"):
                failing.send_command("status", max_retries=0)
        write_fail.assert_called_once()

    def test_close_handles_handle_errors_cleanly(self):
        client = server.CEBridgeClient()
        client.handle = object()
        client._io_event = object()
        with patch.object(server.win32file, "CloseHandle", side_effect=OSError("bad handle")), \
             patch.object(server.win32api, "CloseHandle") as close_event:
            client.close()
        self.assertIsNone(client.handle)
        self.assertIsNone(client._io_event)
        close_event.assert_called_once()

    def test_region_tools_refresh_parameter(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            server.get_memory_regions()
            self.assertEqual(send.call_args.args, ("get_memory_regions", {"max": 100}))

            server.get_memory_regions(max=50, protection="+X", refresh=True)
            self.assertEqual(
                send.call_args.args,
                ("get_memory_regions", {"max": 50, "protection": "+X", "refresh": True}),
            )

            server.enum_memory_regions_full()
            self.assertEqual(send.call_args.args, ("enum_memory_regions_full", {"max": 500}))

            server.enum_memory_regions_full(max=250, refresh=True)
            self.assertEqual(
                send.call_args.args,
                ("enum_memory_regions_full", {"max": 250, "refresh": True}),
            )

    def test_analysis_and_dbvm_parameter_clamping(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            for bad_call in (
                lambda: server.get_scan_results(max=0),
                lambda: server.get_scan_results(max=999_999),
                lambda: server.find_function_boundaries("0x401000", max_search=-10),
                lambda: server.find_function_boundaries("0x401000", max_search=9_999_999),
                lambda: server.start_dbvm_watch("0x401000", max_entries=0),
                lambda: server.start_dbvm_watch("0x401000", max_entries=999_999),
                lambda: server.poll_dbvm_watch("0x401000", max_results=-5),
                lambda: server.poll_dbvm_watch("0x401000", max_results=50_000),
            ):
                with self.assertRaises(ValueError):
                    bad_call()
            send.assert_not_called()

            server.get_scan_results(max=1)
            self.assertEqual(send.call_args.args[1]["max"], 1)
            server.get_scan_results(max=10000)
            self.assertEqual(send.call_args.args[1]["max"], 10000)

            server.find_function_boundaries("0x401000", max_search=0)
            self.assertEqual(send.call_args.args[1]["max_search"], 0)
            server.find_function_boundaries("0x401000", max_search=1048576)
            self.assertEqual(send.call_args.args[1]["max_search"], 1048576)

            server.start_dbvm_watch("0x401000", max_entries=1)
            self.assertEqual(send.call_args.args[1]["max_entries"], 1)
            server.start_dbvm_watch("0x401000", max_entries=100000)
            self.assertEqual(send.call_args.args[1]["max_entries"], 100000)

            server.poll_dbvm_watch("0x401000", max_results=1)
            self.assertEqual(send.call_args.args[1]["max_results"], 1)
            server.poll_dbvm_watch("0x401000", max_results=10000)
            self.assertEqual(send.call_args.args[1]["max_results"], 10000)

    def test_write_memory_validation(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            server.write_memory("0x401000", [0, 0x90, 255])
            self.assertEqual(send.call_args.args, ("write_memory", {"address": "0x401000", "bytes": [0, 144, 255]}))

            server.write_memory("0x401000", (0x90, 0xC3))
            self.assertEqual(send.call_args.args, ("write_memory", {"address": "0x401000", "bytes": [144, 195]}))

            server.write_memory("0x401000", [0] * 65536)
            self.assertEqual(len(send.call_args.args[1]["bytes"]), 65536)

        invalid_inputs = [
            [],
            (),
            None,
            123,
            "90",
            b"\x90",
            bytearray(b"\x90"),
            {1, 2},
            {"a": 1},
            [-1],
            [256],
            [True],
            [False],
            [1.5],
            ["90"],
            [None],
            [0] * 65537,
        ]
        with patch.object(server.ce_client, "send_command") as send:
            for bad in invalid_inputs:
                with self.subTest(bad=repr(bad)[:40]):
                    with self.assertRaises(ValueError):
                        server.write_memory("0x401000", bad)
            send.assert_not_called()

    def test_read_text_file_robust_enforces_size_cap(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "script.lua"
            file_path.write_bytes(b"print('hello world!')")  # 21 bytes

            with patch.object(server, "MAX_LOCAL_FILE_BYTES", 10), \
                 patch.object(Path, "read_bytes") as read_bytes:
                with self.assertRaisesRegex(ValueError, "File too large"):
                    server._read_text_file_robust(str(file_path))
                read_bytes.assert_not_called()

            with patch.object(server, "MAX_LOCAL_FILE_BYTES", 21):
                content, enc, resolved = server._read_text_file_robust(str(file_path))
                self.assertEqual(content, "print('hello world!')")
                self.assertEqual(enc, "utf-8-sig")
                self.assertEqual(resolved, str(file_path.resolve()))

    def test_status_includes_timeouts_in_mcp_client_metadata(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}):
            payload = json.loads(server.status())
        self.assertEqual(payload["mcp_client"]["timeout_ms"], server.CE_READ_TIMEOUT_MS)
        self.assertEqual(payload["mcp_client"]["lock_timeout_ms"], server.CE_LOCK_TIMEOUT_MS)
        self.assertIn("auth_configured", payload["mcp_client"])

    def test_read_text_file_robust_enforces_limit_during_read_even_if_stat_lags(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "growing.lua"
            file_path.write_bytes(b"A" * 30)
            fake_stat = Mock(st_size=5)
            with patch.object(server, "MAX_LOCAL_FILE_BYTES", 10), \
                 patch.object(Path, "stat", return_value=fake_stat):
                with self.assertRaisesRegex(ValueError, "exceeded limit"):
                    server._read_text_file_robust(str(file_path))

    def test_send_command_requires_matching_id_for_results_and_allows_null_for_errors(self):
        client = server.CEBridgeClient()
        client.handle = object()

        null_result = b'{"jsonrpc":"2.0","id":null,"result":{"success":true}}'
        with patch.object(client, "_write"), \
             patch.object(client, "_read", side_effect=[len(null_result).to_bytes(4, "little"), null_result]), \
             patch.object(client, "close") as close:
            with self.assertRaisesRegex(ConnectionError, "Mismatched response id"):
                client.send_command("ping", max_retries=1)
        close.assert_called()

        null_error = b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}'
        client.handle = object()
        with patch.object(client, "_write"), \
             patch.object(client, "_read", side_effect=[len(null_error).to_bytes(4, "little"), null_error]):
            with self.assertRaises(server.CEBridgeError) as cm:
                client.send_command("ping", max_retries=1)
        self.assertEqual(cm.exception.error_code, -32700)
        self.assertIn("Parse error", str(cm.exception))

    def test_send_command_attaches_auth_token_when_configured(self):
        client = server.CEBridgeClient()
        client.handle = object()
        written = []
        resp = b'{"jsonrpc":"2.0","id":1,"result":{"success":true}}'
        with patch.object(server, "CE_AUTH_TOKEN", "shared-secret"), \
             patch.object(client, "_write", side_effect=lambda data, **_: written.append(data)), \
             patch.object(client, "_read", side_effect=[len(resp).to_bytes(4, "little"), resp]):
            self.assertEqual(client.send_command("ping", max_retries=1), {"success": True})
        sent_obj = json.loads(written[0][4:].decode("utf-8"))
        self.assertEqual(sent_obj.get("auth_token"), "shared-secret")

    def test_registered_write_memory_tool_rejects_coercible_non_ints_before_pipe(self):
        tool = server.mcp._tool_manager.get_tool("write_memory")
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            for bad in ([True], [False], ["90"], [1.0]):
                with self.subTest(bad=bad):
                    with self.assertRaises(Exception):
                        asyncio.run(tool.run({"address": "0x401000", "bytes": bad}))
            send.assert_not_called()
            ok = asyncio.run(tool.run({"address": "0x401000", "bytes": [0x90, 0xC3]}))
            self.assertTrue(json.loads(ok)["success"])
            send.assert_called_once()

    def test_v11_7_tools_registered_and_retry_safe_classification(self):
        tools = asyncio.run(server.mcp.list_tools())
        names = {t.name for t in tools}
        for required in ("start_mem_scan", "poll_mem_scan", "cancel_mem_scan", "scan_objects"):
            self.assertIn(required, names)
        self.assertEqual(len(names), 52)
        self.assertIn("poll_mem_scan", server.RETRY_SAFE_METHODS)
        self.assertIn("scan_objects", server.RETRY_SAFE_METHODS)
        self.assertNotIn("start_mem_scan", server.RETRY_SAFE_METHODS)
        self.assertNotIn("cancel_mem_scan", server.RETRY_SAFE_METHODS)

    def test_v11_7_parameter_clamping_and_validation(self):
        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            for bad_call in (
                lambda: server.start_mem_scan(value="1", wait_ms=999999),
                lambda: server.start_mem_scan(value="1", auto_init_limit=-5),
                lambda: server.start_mem_scan(value="1", timeout_ms=999999),
                lambda: server.poll_mem_scan(wait_ms=-10),
                lambda: server.poll_mem_scan(auto_init_limit=99_999_999),
                lambda: server.scan_objects(mode="chunked_table", chunks_address="0x32000000", count=20_000_000),
                lambda: server.scan_objects(mode="table", table_address="0x10000", limit=99999),
                lambda: server.scan_objects(mode="table", table_address="0x10000", time_budget_ms=50),
                lambda: server.scan_objects(mode="table", table_address="0x10000", max_windows=999),
                lambda: server.scan_objects(mode="table", table_address="0x10000", window_size=100),
                lambda: server.get_scan_results(offset=-5),
                lambda: server.get_scan_results(time_budget_ms=50),
                lambda: server.next_scan(value=10, wait_ms=99999),
                lambda: server.next_scan(value=10, timeout_ms=99999),
            ):
                with self.assertRaises(ValueError):
                    bad_call()
            send.assert_not_called()

            server.start_mem_scan(
                value="0x140010000", type="qword", alignment=8,
                only_one=True, mem_private=True, wait_ms=10000,
                auto_init_limit=0, timeout_ms=60000,
            )
            self.assertEqual(send.call_args.args[0], "start_mem_scan")
            p = send.call_args.args[1]
            self.assertEqual(p["alignment"], 8)
            self.assertEqual(p["wait_ms"], 10000)
            self.assertEqual(p["auto_init_limit"], 0)
            self.assertTrue(p["only_one"])
            self.assertTrue(p["mem_private"])
            self.assertEqual(send.call_args.kwargs["timeout_ms"], 60000)
            self.assertEqual(send.call_args.kwargs["max_retries"], 1)

            for bad_align in (0, 3, 5, 32, True, False):
                with self.subTest(bad_align=bad_align):
                    with self.assertRaises(ValueError):
                        server.start_mem_scan(value="1", alignment=bad_align)
                    with self.assertRaises(ValueError):
                        server.aob_scan("48 8B 05", alignment=bad_align)
                    with self.assertRaises(ValueError):
                        server.scan_objects(mode="memory", alignment=bad_align)

            server.poll_mem_scan(wait_ms=0, force_initialize=True, auto_init_limit=5000000)
            self.assertEqual(send.call_args.args[0], "poll_mem_scan")
            self.assertEqual(send.call_args.args[1], {
                "wait_ms": 0, "force_initialize": True, "auto_init_limit": 5000000,
            })

            server.cancel_mem_scan()
            self.assertEqual(send.call_args.args[0], "cancel_mem_scan")
            self.assertEqual(send.call_args.kwargs["max_retries"], 1)

            server.scan_objects(
                mode="chunked_table", chunks_address="0x32000000", count=10_000_000,
                limit=2000, max_entries=5_000_000, time_budget_ms=100,
                max_windows=256, window_size=4096,
            )
            self.assertEqual(send.call_args.args[0], "scan_objects")
            sp = send.call_args.args[1]
            self.assertEqual(sp["count"], 10000000)
            self.assertEqual(sp["limit"], 2000)
            self.assertEqual(sp["max_entries"], 5000000)
            self.assertEqual(sp["time_budget_ms"], 100)
            self.assertEqual(sp["max_windows"], 256)
            self.assertEqual(sp["window_size"], 4096)
            self.assertLess(sp["max_response_bytes"], server.MAX_RESPONSE_BYTES)
            self.assertNotIn("deref", sp)
            self.assertNotIn("stride", sp)
            self.assertNotIn("protection", sp)

            server.scan_objects(mode="memory", start_address="0x20000", size=4096, protection="+W")
            self.assertEqual(send.call_args.args[1]["protection"], "+W")

            with patch.object(server, "MAX_RESPONSE_BYTES", 1024 * 1024):
                server.scan_objects(mode="addresses", addresses=["0x20000"])
                self.assertEqual(send.call_args.args[1]["max_response_bytes"], 1024 * 1024 - 65536)

            with self.assertRaises(ValueError):
                server.scan_objects(mode="table", pointer_offset=True)

            server.get_scan_results(max=50, offset=0, force_initialize=True, auto_init_limit=100, time_budget_ms=100)
            gp = send.call_args.args[1]
            self.assertEqual(gp["offset"], 0)
            self.assertTrue(gp["force_initialize"])
            self.assertEqual(gp["auto_init_limit"], 100)
            self.assertEqual(gp["time_budget_ms"], 100)

            server.get_scan_results(max=50, offset=250_000_000)
            self.assertEqual(send.call_args.args[1]["offset"], 250_000_000)
            with self.assertRaises(ValueError):
                server.get_scan_results(offset=True)

            server.next_scan(scan_type="changed")
            self.assertNotIn("value", send.call_args.args[1])
            server.next_scan(value=10, value2=20, scan_type="between", hex=True, wait_ms=10000, timeout_ms=60000)
            np = send.call_args.args[1]
            self.assertEqual((np["value"], np["value2"], np["hex"], np["wait_ms"]), (10, 20, True, 10000))
            self.assertEqual(send.call_args.kwargs["timeout_ms"], 60000)
            self.assertEqual(send.call_args.kwargs["max_retries"], 1)

            server.aob_scan("DE AD BE EF", alignment=8)
            self.assertEqual(send.call_args.args[1]["alignment"], 8)

            server.evaluate_lua("return 1", time_budget_ms=250000)
            self.assertEqual(send.call_args.args[1]["time_budget_ms"], 250000)
            self.assertGreaterEqual(send.call_args.kwargs["timeout_ms"], 260000)

            server.evaluate_lua("return 1", time_budget_ms=0)
            self.assertEqual(send.call_args.args[1]["time_budget_ms"], 0)
            self.assertIsNone(send.call_args.kwargs["timeout_ms"])


class ComplianceAndTransportTests(unittest.TestCase):
    def test_all_52_tools_have_complete_schemas(self):
        tools = asyncio.run(server.mcp.list_tools())
        self.assertEqual(len(tools), 52)
        by_name = {t.name: t.inputSchema for t in tools}

        for t in tools:
            props = t.inputSchema.get("properties", {})
            for pname, pschema in props.items():
                self.assertTrue(
                    isinstance(pschema.get("description"), str) and pschema["description"].strip(),
                    f"{t.name}.{pname} is missing a description",
                )

        # Verify all 12 enum parameters expose enum constraints
        expected_enums = [
            ("read_integer", "type"),
            ("write_integer", "type"),
            ("start_dbvm_watch", "mode"),
            ("scan_all", "type"),
            ("next_scan", "scan_type"),
            ("start_mem_scan", "type"),
            ("start_mem_scan", "scan_option"),
            ("start_mem_scan", "alignment"),
            ("scan_objects", "mode"),
            ("scan_objects", "alignment"),
            ("aob_scan", "alignment"),
            ("set_data_breakpoint", "access_type"),
        ]
        for tname, pname in expected_enums:
            ps = by_name[tname]["properties"][pname]
            has_enum = "enum" in ps or any("enum" in c for c in ps.get("anyOf", []))
            self.assertTrue(has_enum, f"{tname}.{pname} missing enum in schema: {ps}")

        # Verify all 4 structured list[dict] parameters expose $ref item schemas and maxItems
        for tname, pname in (
            ("scan_objects", "filters"),
            ("scan_objects", "extract"),
            ("set_breakpoint", "conditions"),
            ("set_data_breakpoint", "conditions"),
        ):
            ps = by_name[tname]["properties"][pname]
            arr = ps if ps.get("type") == "array" else next(c for c in ps.get("anyOf", []) if c.get("type") == "array")
            self.assertIn("$ref", arr.get("items", {}), f"{tname}.{pname} missing $ref item schema")
            self.assertEqual(arr.get("maxItems"), 32, f"{tname}.{pname} missing maxItems=32")
            self.assertTrue(by_name[tname].get("$defs"), f"{tname} missing $defs")

    def test_mcp_error_propagation_and_bounds_rejection(self):
        # 1. Lua {success: false} payload raises CEBridgeError in format_result & tool calls
        with patch.object(server.ce_client, "send_command", return_value={"success": False, "error": "No process attached"}):
            with self.assertRaises(server.CEBridgeError) as cm:
                server.get_process_info()
            self.assertEqual(str(cm.exception), "No process attached")
            self.assertNotIn("{}", str(cm.exception))

        # 2. FastMCP call_tool surfaces CEBridgeError / ValueError as ToolError (isError=True over wire)
        with patch.object(server.ce_client, "send_command", return_value={"success": False, "error": "Invalid address"}):
            with self.assertRaises(Exception) as cm:
                asyncio.run(server.mcp.call_tool("read_memory", {"address": "0x0", "size": 16}))
            self.assertIn("Invalid address", str(cm.exception))
            self.assertNotIn("{}", str(cm.exception))

        # 2b. FastMCP call_tool preserves structured Lua recovery fields and JSON-RPC error codes
        ptr_err = {
            "success": False,
            "error": "Failed to read pointer",
            "failed_at_address": "0x1000",
            "partial_chain": ["0x400000", "0x1000"],
        }
        with patch.object(server.ce_client, "send_command", return_value=ptr_err):
            with self.assertRaises(Exception) as cm:
                asyncio.run(server.mcp.call_tool("read_pointer", {"address": "0x400000", "offsets": [0x10, 0x20]}))
            err_text = str(cm.exception)
            self.assertIn("Failed to read pointer", err_text)
            self.assertIn('"failed_at_address":"0x1000"', err_text)
            self.assertIn('"partial_chain":["0x400000","0x1000"]', err_text)

        rpc_exc = server.CEBridgeError("Unauthorized", error_code=-32001, error_data={"reason": "bad_token"})
        with patch.object(server.ce_client, "send_command", side_effect=rpc_exc):
            with self.assertRaises(Exception) as cm:
                asyncio.run(server.mcp.call_tool("ping", {}))
            err_text = str(cm.exception)
            self.assertIn("Unauthorized", err_text)
            self.assertIn("-32001", err_text)
            self.assertIn('"reason":"bad_token"', err_text)

        # 3. auto_assemble with empty script and disable=False raises ValueError without pipe call
        with patch.object(server.ce_client, "send_command") as send:
            with self.assertRaises(ValueError):
                server.auto_assemble(script="", disable=False)
            with self.assertRaises(Exception):
                asyncio.run(server.mcp.call_tool("read_memory", {"address": "0x401000", "size": -999}))
            send.assert_not_called()

    def test_ce_bridge_error_str_formats_codes_recovery_fields_truncation_and_fallback(self):
        # Simple error with only redundant keys must not append '{}'
        simple = server.CEBridgeError("No process attached", error_data={"success": False, "error": "No process attached"})
        self.assertEqual(str(simple), "No process attached")
        self.assertEqual(simple.error_data, {"success": False, "error": "No process attached"})

        # Error with message + error_code and no extra fields appends code only
        coded_only = server.CEBridgeError(
            "Method not found",
            error_code=-32601,
            error_data={"success": False, "message": "Method not found", "error_code": -32601},
        )
        self.assertEqual(str(coded_only), "Method not found (code -32601)")
        self.assertEqual(coded_only.error_code, -32601)

        # Zero error_code is preserved (falsy but not None)
        zero_code = server.CEBridgeError("Custom zero", error_code=0)
        self.assertEqual(str(zero_code), "Custom zero (code 0)")

        # Lua recovery fields via format_result (dict and raw JSON string) omit redundant keys in str()
        for payload in (
            {
                "success": False,
                "error": "Unknown script ID",
                "known_ids": ["aa_1", "aa_2"],
            },
            '{"success":false,"error":"Unknown script ID","known_ids":["aa_1","aa_2"]}',
        ):
            with self.assertRaises(server.CEBridgeError) as cm:
                server.format_result(payload)
            rendered = str(cm.exception)
            self.assertEqual(rendered, 'Unknown script ID | {"known_ids":["aa_1","aa_2"]}')
            self.assertEqual(cm.exception.error_data["known_ids"], ["aa_1", "aa_2"])
            self.assertIs(cm.exception.error_data["success"], False)

        # Non-dict error_data (e.g., JSON-RPC list/string data) is preserved
        list_err = server.CEBridgeError("Invalid params", error_code=-32602, error_data=["size", "address"])
        self.assertEqual(str(list_err), 'Invalid params (code -32602) | ["size","address"]')

        # Oversized error_data is truncated cleanly with suffix and bounded length
        big_chain = [f"0x{0x100000 + i:06X}" for i in range(1000)]
        big_err = server.CEBridgeError(
            "Failed to read pointer",
            error_data={"success": False, "error": "Failed to read pointer", "partial_chain": big_chain},
        )
        rendered_big = str(big_err)
        self.assertTrue(rendered_big.startswith("Failed to read pointer | "))
        self.assertTrue(rendered_big.endswith(server.CEBridgeError._TRUNCATION_SUFFIX))
        payload_part = rendered_big.split(" | ", 1)[1]
        self.assertLessEqual(len(payload_part), server.CEBridgeError.MAX_ERROR_DATA_CHARS)

        # Non-JSON-serializable error_data falls back to repr() without crashing
        class Unserializable:
            def __repr__(self):
                return "<UnserializableObj>"

        fallback_err = server.CEBridgeError("Bridge failure", error_data={"obj": Unserializable()})
        rendered_fallback = str(fallback_err)
        self.assertIn("Bridge failure | ", rendered_fallback)
        self.assertIn("<UnserializableObj>", rendered_fallback)

        # Circular reference also falls back cleanly to repr()
        circ: dict = {"label": "loop"}
        circ["self"] = circ
        circ_err = server.CEBridgeError("Circular error", error_data=circ)
        self.assertIn("Circular error | ", str(circ_err))
        self.assertIn("{...}", str(circ_err))

    def test_async_fifo_queue_serializes_without_blocking_worker_threads(self):
        order = []
        active = 0
        max_active = 0
        active_lock = threading.Lock()

        def fake_send(method, params=None, **kwargs):
            nonlocal active, max_active
            with active_lock:
                active += 1
                max_active = max(max_active, active)
            try:
                order.append(("start", params["address"]))
                time.sleep(0.03)
                order.append(("end", params["address"]))
                return {"success": True, "address": params["address"]}
            finally:
                with active_lock:
                    active -= 1

        async def run_concurrent():
            t1 = asyncio.create_task(server.mcp.call_tool("read_memory", {"address": "0x1", "size": 4}))
            await asyncio.sleep(0.005)
            t2 = asyncio.create_task(server.mcp.call_tool("read_memory", {"address": "0x2", "size": 4}))
            await asyncio.sleep(0.005)
            t3 = asyncio.create_task(server.mcp.call_tool("read_memory", {"address": "0x3", "size": 4}))
            return await asyncio.gather(t1, t2, t3)

        with patch.object(server.ce_client, "send_command", side_effect=fake_send):
            asyncio.run(run_concurrent())

        self.assertEqual(max_active, 1)
        self.assertEqual(
            order,
            [("start", "0x1"), ("end", "0x1"), ("start", "0x2"), ("end", "0x2"), ("start", "0x3"), ("end", "0x3")],
        )

    def test_async_fifo_queue_enforces_lock_timeout_while_waiting(self):
        gate = server._AsyncFifoGate()

        async def run_timeout():
            await gate.acquire(1.0)
            try:
                with self.assertRaisesRegex(ConnectionError, "busy"):
                    await gate.acquire(0.03)
            finally:
                gate.release()

        asyncio.run(run_timeout())

    def test_idle_disconnect_default_and_payload_cap_forwarding(self):
        self.assertEqual(server.CE_IDLE_DISCONNECT_MS, 30000)
        self.assertLess(server.CE_IDLE_DISCONNECT_MS, 60000)

        with patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
            st = json.loads(server.status())
            self.assertEqual(st["mcp_client"]["idle_disconnect_ms"], server.CE_IDLE_DISCONNECT_MS)

            server.read_memory("0x401000", 16)
            self.assertEqual(send.call_args.args, ("read_memory", {"address": "0x401000", "size": 16, "include_bytes": False}))

            server.read_memory("0x401000", 16, include_bytes=True)
            self.assertEqual(send.call_args.args, ("read_memory", {"address": "0x401000", "size": 16, "include_bytes": True}))

            server.enum_modules(max=25, offset=10)
            self.assertEqual(send.call_args.args, ("enum_modules", {"max": 25, "offset": 10}))

            server.get_thread_list(max=15, offset=5)
            self.assertEqual(send.call_args.args, ("get_thread_list", {"max": 15, "offset": 5}))

            server.dissect_structure("0x1000", size=256, max_elements=20, offset=2)
            self.assertEqual(send.call_args.args[1]["max_elements"], 20)
            self.assertEqual(send.call_args.args[1]["offset"], 2)

            server.get_breakpoint_hits(id="bp1", max_hits=10, offset=3)
            self.assertEqual(send.call_args.args[1]["max_hits"], 10)
            self.assertEqual(send.call_args.args[1]["offset"], 3)

            server.stop_dbvm_watch("0x401000", max_results=50)
            self.assertEqual(send.call_args.args[1]["max_results"], 50)

            server.evaluate_lua("return 'hi'", max_result_bytes=1024)
            self.assertEqual(send.call_args.args[1]["max_result_bytes"], 1024)

            server.generate_signature("0x401000", max_bytes=32, time_budget_ms=2000, use_native=True)
            self.assertEqual(
                send.call_args.args[1],
                {"address": "0x401000", "min_bytes": 8, "max_bytes": 32, "time_budget_ms": 2000, "use_native": True},
            )

    def test_send_command_raw_pass_through_and_lock_released_before_decode(self):
        client = server.CEBridgeClient()
        client.handle = object()
        lock_free_during_decode = []
        raw_frame = b'{"jsonrpc":"2.0","id":1,"result":{"success":true,"data":"AA BB"}}'

        # 1. raw=True skips _DECODE_JSON on canonical envelope and returns exact raw slice
        with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "_exchange_raw_frame", return_value=raw_frame), \
             patch.object(server._pipe, "_DECODE_JSON", side_effect=AssertionError("must not decode canonical raw")):
            res_raw = client.send_command("read_memory", {"address": "0x401000"}, max_retries=1, raw=True)
        self.assertEqual(res_raw, '{"success":true,"data":"AA BB"}')

        # 2. raw=False releases client._lock BEFORE _decode_response_frame runs
        client._next_request_id = 0
        orig_decode = client._decode_response_frame

        def spy_decode(raw_bytes, expected_id):
            acquired = client._lock.acquire(blocking=False)
            lock_free_during_decode.append(acquired)
            if acquired:
                client._lock.release()
            return orig_decode(raw_bytes, expected_id)

        with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "_exchange_raw_frame", return_value=raw_frame), \
             patch.object(client, "_decode_response_frame", side_effect=spy_decode):
            res_dict = client.send_command("status", max_retries=1, raw=False)
        self.assertEqual(res_dict, {"success": True, "data": "AA BB"})
        self.assertEqual(lock_free_during_decode, [True])

        # 3. raw=True still raises CEBridgeError on JSON-RPC error envelope and includes code/data in str()
        client._next_request_id = 0
        err_frame = b'{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found","data":{"method":"unknown"}}}'
        with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "_exchange_raw_frame", return_value=err_frame):
            with self.assertRaises(server.CEBridgeError) as cm:
                client.send_command("unknown", max_retries=1, raw=True)
        self.assertEqual(cm.exception.error_code, -32601)
        self.assertEqual(cm.exception.error_data, {"method": "unknown"})
        self.assertIn("-32601", str(cm.exception))
        self.assertIn('"method":"unknown"', str(cm.exception))

    def test_forwarding_tools_use_raw_true_and_metadata_tools_keep_raw_false(self):
        # Forwarding tools pass raw=True
        with patch.object(server.ce_client, "send_command", return_value='{"success":true}') as send:
            server.read_memory("0x401000", 16)
            self.assertTrue(send.call_args.kwargs.get("raw"))
            server.ping()
            self.assertTrue(send.call_args.kwargs.get("raw"))
            server.evaluate_lua("return 1")
            self.assertTrue(send.call_args.kwargs.get("raw"))
            server.auto_assemble("nop")
            self.assertTrue(send.call_args.kwargs.get("raw"))
            server.stop_dbvm_watch("0x401000")
            self.assertTrue(send.call_args.kwargs.get("raw"))
            server.scan_objects(mode="addresses", addresses=["0x401000"])
            self.assertTrue(send.call_args.kwargs.get("raw"))

        # status, evaluate_lua_file, auto_assemble_file keep raw=False
        with tempfile.TemporaryDirectory() as tmpdir:
            script = Path(tmpdir) / "s.lua"
            script.write_text("return 1", encoding="utf-8")
            with patch.dict(os.environ, {"CE_MCP_ALLOWED_FILE_ROOTS": tmpdir}, clear=False), \
                 patch.object(server.ce_client, "send_command", return_value={"success": True}) as send:
                st = json.loads(server.status())
                self.assertFalse(send.call_args.kwargs.get("raw", False))
                self.assertIn("mcp_client", st)

                ev = json.loads(server.evaluate_lua_file(str(script)))
                self.assertFalse(send.call_args.kwargs.get("raw", False))
                self.assertIn("source_file", ev)

                aa = json.loads(server.auto_assemble_file(str(script)))
                self.assertFalse(send.call_args.kwargs.get("raw", False))
                self.assertIn("source_file", aa)

        # format_result still raises CEBridgeError on raw Lua {"success":false} strings,
        # without false-positiving when '"success":false' appears inside a nested string value
        with self.assertRaises(server.CEBridgeError) as cm:
            server.format_result('{"success":false,"error":"Invalid address"}')
        self.assertEqual(str(cm.exception), "Invalid address")

        with self.assertRaises(server.CEBridgeError) as cm:
            server.format_result('{"success":false,"error":"Pattern too broad","hint":"Add more fixed bytes","fixed_bytes":1}')
        self.assertEqual(str(cm.exception), 'Pattern too broad | {"hint":"Add more fixed bytes","fixed_bytes":1}')

        benign_raw = '{"success":true,"value":"literal \\"success\\":false inside text"}'
        self.assertEqual(server.format_result(benign_raw), benign_raw)

    def test_send_command_retries_replay_safe_on_decode_error_and_fails_fast_on_non_replay_safe(self):
        client = server.CEBridgeClient()
        frames = iter([
            b'{"jsonrpc":"2.0","id":999,"result":{"stale":true}}',
            b'{"jsonrpc":"2.0","id":2,"result":{"success":true,"ok":1}}',
        ])
        reconnects = []

        def fake_connect(*, deadline=None, cancel_event=None):
            reconnects.append(deadline)
            client.handle = object()
            return True

        client.handle = object()
        with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client, "connect", side_effect=fake_connect), \
             patch.object(client, "close", side_effect=lambda: setattr(client, "handle", None)), \
             patch.object(client, "_exchange_raw_frame", side_effect=lambda *_a, **_kw: next(frames)):
            res = client.send_command("ping", max_retries=2, raw=True)
        self.assertEqual(res, '{"success":true,"ok":1}')
        self.assertEqual(len(reconnects), 1)

        # Non-replay-safe command must NOT retry after decode/id-mismatch ConnectionError
        client2 = server.CEBridgeClient()
        client2.handle = object()
        exchanges = []

        def bad_frame(*_a, **_kw):
            exchanges.append(1)
            return b'{"jsonrpc":"2.0","id":999,"result":{"stale":true}}'

        with patch.object(server, "CE_IDLE_DISCONNECT_MS", -1), \
             patch.object(client2, "close", side_effect=lambda: setattr(client2, "handle", None)), \
             patch.object(client2, "_exchange_raw_frame", side_effect=bad_frame):
            with self.assertRaisesRegex(ConnectionError, "may have reached CE"):
                client2.send_command("write_integer", {"address": "0x1000", "value": 1}, max_retries=2, raw=True)
        self.assertEqual(len(exchanges), 1)

    def test_scan_objects_filter_accepts_hex_string_range_bounds_via_fastmcp(self):
        with patch.object(server.ce_client, "send_command", return_value='{"success":true,"matches":[]}') as send:
            asyncio.run(
                server.mcp.call_tool(
                    "scan_objects",
                    {
                        "mode": "addresses",
                        "addresses": ["0x140001000"],
                        "filters": [
                            {"offset": 8, "type": "pointer", "op": "between", "value": "0x10000000", "value2": "0x7FFFFFFF0000"},
                            {"offset": 16, "type": "qword", "op": "between", "min": "0x100", "max": "0x200"},
                        ],
                    },
                )
            )
        send.assert_called_once()
        self.assertEqual(send.call_args.args[1]["filters"][0]["value2"], "0x7FFFFFFF0000")
        self.assertEqual(send.call_args.args[1]["filters"][1]["max"], "0x200")

    def test_all_52_tools_declare_explicit_tool_annotations(self):
        tools = asyncio.run(server.mcp.list_tools())
        self.assertEqual(len(tools), 52)
        by_name = {t.name: t for t in tools}

        for tool in tools:
            with self.subTest(tool=tool.name):
                self.assertIsNotNone(tool.annotations)
                for flag in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
                    val = getattr(tool.annotations, flag)
                    self.assertIsInstance(val, bool, f"{tool.name}.{flag} must be an explicit bool")
                self.assertFalse(
                    tool.annotations.readOnlyHint and tool.annotations.destructiveHint,
                    f"{tool.name} cannot be both readOnly and destructive",
                )

        read_only_expected = {
            "get_process_info", "enum_modules", "get_thread_list", "get_symbol_address",
            "get_address_info", "get_rtti_classname", "read_memory", "read_integer",
            "read_string", "read_pointer", "read_pointer_chain", "checksum_memory",
            "get_scan_results", "poll_mem_scan", "generate_signature", "get_memory_regions",
            "enum_memory_regions_full", "disassemble", "get_instruction_info",
            "find_function_boundaries", "analyze_function", "dissect_structure",
            "list_breakpoints", "get_physical_address", "ping", "status",
            "scan_objects", "aob_scan", "search_string", "find_references", "find_call_references",
        }
        for name in read_only_expected:
            ann = by_name[name].annotations
            self.assertTrue(ann.readOnlyHint, f"{name} should have readOnlyHint=True")
            self.assertFalse(ann.destructiveHint, f"{name} should have destructiveHint=False")

        destructive_expected = {
            "write_memory", "write_integer", "write_string",
            "evaluate_lua", "evaluate_lua_file", "auto_assemble", "auto_assemble_file",
        }
        for name in destructive_expected:
            ann = by_name[name].annotations
            self.assertFalse(ann.readOnlyHint, f"{name} should have readOnlyHint=False")
            self.assertTrue(ann.destructiveHint, f"{name} should have destructiveHint=True")

    def test_tool_annotations_fallback_for_mcp_lt_1_6_0(self):
        import importlib.util
        import types as pytypes

        # 1. ToolAnnotations missing (ImportError fallback -> ToolAnnotations is None)
        recorded_no_type = []

        def spy_add_tool(fn, annotations=None):
            recorded_no_type.append((fn.__name__, annotations))

        with patch.object(server, "ToolAnnotations", None), \
             patch.object(server.mcp, "add_tool", side_effect=spy_add_tool):
            @server.threaded_tool(annotations=server._ANN_READ_ONLY)
            def _fallback_no_type() -> str:
                return "{}"

        self.assertEqual(recorded_no_type, [("_fallback_no_type", None)])

        # 2. Legacy FastMCP.add_tool(fn) without annotations parameter
        recorded_legacy = []

        def legacy_add_tool(fn):
            recorded_legacy.append(fn.__name__)

        with patch.object(server.mcp, "add_tool", legacy_add_tool):
            @server.threaded_tool(annotations=server._ANN_WRITE_MEMORY)
            def _fallback_legacy_sig() -> str:
                return "{}"

        self.assertEqual(recorded_legacy, ["_fallback_legacy_sig"])

        # 3. Full module import under simulated mcp < 1.6.0 registers all 52 tools without error
        legacy_registered = []

        class _LegacyFastMCP:
            def __init__(self, name):
                self.name = name

            def add_tool(self, fn):
                legacy_registered.append(fn.__name__)

        fake_mcp_types = pytypes.ModuleType("mcp.types")
        fake_fastmcp_mod = pytypes.ModuleType("mcp.server.fastmcp")
        fake_fastmcp_mod.FastMCP = _LegacyFastMCP
        fake_fastmcp_server_mod = pytypes.ModuleType("mcp.server.fastmcp.server")

        spec = importlib.util.spec_from_file_location(
            "_mcp_cheatengine_legacy_test",
            Path(_MCP_SERVER_DIR) / "mcp_cheatengine.py",
        )
        legacy_mod = importlib.util.module_from_spec(spec)
        with patch.dict(
            sys.modules,
            {
                "mcp.types": fake_mcp_types,
                "mcp.server.fastmcp": fake_fastmcp_mod,
                "mcp.server.fastmcp.server": fake_fastmcp_server_mod,
            },
        ), patch.object(sys, "platform", "linux"):
            spec.loader.exec_module(legacy_mod)

        self.assertIsNone(legacy_mod.ToolAnnotations)
        self.assertEqual(len(legacy_registered), 52)

    def test_tightened_write_and_breakpoint_schemas_and_early_rejection(self):
        tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}

        # 1. Verify emitted JSON schemas
        wm_bytes = tools["write_memory"].inputSchema["properties"]["bytes"]
        self.assertEqual(wm_bytes["minItems"], 1)
        self.assertEqual(wm_bytes["maxItems"], server.MAX_WRITE_MEMORY_BYTES)
        self.assertEqual(wm_bytes["items"]["minimum"], 0)
        self.assertEqual(wm_bytes["items"]["maximum"], 255)

        ws_value = tools["write_string"].inputSchema["properties"]["value"]
        self.assertEqual(ws_value["maxLength"], server.MAX_WRITE_STRING_BYTES)

        bp_size = tools["set_data_breakpoint"].inputSchema["properties"]["size"]
        self.assertEqual(bp_size["enum"], [1, 2, 4, 8])

        # 2. Verify FastMCP rejects out-of-range inputs BEFORE the tool body or pipe runs
        invalid_calls = [
            ("write_memory", {"address": "0x401000", "bytes": [-1, 256]}),
            ("write_memory", {"address": "0x401000", "bytes": [True]}),
            ("write_string", {"address": "0x401000", "value": "A" * (server.MAX_WRITE_STRING_BYTES + 1)}),
            ("set_data_breakpoint", {"address": "0x401000", "size": 3}),
        ]
        with patch.object(server.ce_client, "send_command", side_effect=AssertionError("must not reach CE")) as send, \
             patch.object(server, "_validate_write_bytes", side_effect=AssertionError("must fail in schema")) as v_bytes, \
             patch.object(server, "_validate_write_string", side_effect=AssertionError("must fail in schema")) as v_str, \
             patch.object(server, "_validate_data_bp_size", side_effect=AssertionError("must fail in schema")) as v_bp:
            for tool_name, arguments in invalid_calls:
                with self.subTest(tool=tool_name, args=list(arguments.keys())):
                    with self.assertRaises(Exception):
                        asyncio.run(server.mcp.call_tool(tool_name, arguments))
            send.assert_not_called()
            v_bytes.assert_not_called()
            v_str.assert_not_called()
            v_bp.assert_not_called()

        # 3. Defense-in-depth runtime validators still reject direct calls and multi-byte UTF-8 overflow
        with self.assertRaises(ValueError):
            server._validate_write_bytes([-1, 256])
        with self.assertRaises(ValueError):
            server._validate_write_string("\u4e2d" * 22000)  # 22000 chars < 65536, but 66000 UTF-8 bytes > 65536
        with self.assertRaises(ValueError):
            server._validate_data_bp_size(3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
