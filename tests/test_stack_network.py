import contextlib
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import provision


class StackNetworkTests(unittest.TestCase):
    template = (Path(__file__).resolve().parents[1] / "compose.yaml").read_text(encoding="utf8")

    def test_watchdog_expires_even_if_buildkit_stops_writing(self):
        for first in ("", "#8 RUN go build -v ./...\n", "#8 sha256:", "#8 sha256:" + "a" * 64 + " 0B / 71.22MB 0.0s\n",
                      "#8 sha256:" + "a" * 64 + " 1.2MB / 71.22MB 0.1s\n"):
            with self.subTest(first=first), self.add_pipe(first, close=False) as stream, \
                    patch.object(provision, "BUILD_OUTPUT_TIMEOUT", 0.05), \
                    patch.object(provision.sys, "stderr", new_callable=io.StringIO):
                self.assertIsNotNone(provision.stalled_build_layer(stream, 0.05))

    @staticmethod
    @contextlib.contextmanager
    def add_pipe(text, *, close=True):
        reader, writer = socket.socketpair()
        with reader, writer, reader.makefile("r", encoding="utf-8") as stream:
            writer.sendall(text.encode())
            if close:
                writer.shutdown(socket.SHUT_WR)
                yield stream
            else:
                # Bound a broken watchdog test without closing the pipe at the timeout under test.
                timer = threading.Timer(0.5, writer.shutdown, args=(socket.SHUT_WR,))
                timer.start()
                try:
                    yield stream
                finally:
                    timer.cancel()
                    timer.join()

    def test_build_retries_only_a_layer_that_has_stopped_downloading(self):
        streams = contextlib.ExitStack()
        self.addCleanup(streams.close)

        def transfer(size, seconds):
            return f"#8 sha256:{'a' * 64} {size} / 71.22MB {seconds:.1f}s\n"

        stalled = transfer("6.29MB", 12) + transfer("6.29MB", 193)
        stalled_again = transfer("6.29MB", 3) + transfer("6.29MB", 605)
        # A queued zero-byte layer can wait behind another layer that really is downloading.
        other = transfer("8.10MB", 899).replace("a" * 64, "b" * 64)
        slow = (transfer("0B", 0) + other + transfer("0B", 900) + transfer("6.29MB", 901)
                + transfer("8.10MB", 1050) + transfer("9.13MB", 1200)
                + "#8 DONE 1400.2s\n#22 3500.0 compiling modules\n")
        zero = transfer("0B", 0) + transfer("0B", 181)
        cases = (([(slow, 0)], True, 0), ([(stalled, -15), (slow, 0)], True, 1),
                 ([(zero, -15), (slow, 0)], True, 1),
                 ([(slow, 1)], False, 0), ([(stalled, -15), (stalled_again, -15)], False, 2))
        for attempts, success, stopped in cases:
            processes = []
            for output, code in attempts:
                process = MagicMock()
                process.__enter__.return_value = process
                process.stdout = streams.enter_context(self.add_pipe(output))
                process.wait.return_value = code
                processes.append(process)
            with self.subTest(success=success, stopped=stopped), patch.object(provision, "event"), \
                    patch.object(provision.sys, "stderr", new_callable=io.StringIO), \
                    patch.object(provision, "COMPOSE_CLI", ("docker", "compose")), \
                    patch.object(provision.os, "killpg", create=True) as kill, \
                    patch.object(signal, "SIGKILL", 9, create=True), \
                    patch.object(provision.subprocess, "Popen", side_effect=processes) as start:
                if success:
                    provision.build_panel_image(no_cache=True)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Docker"):
                        provision.build_panel_image(no_cache=True)
                self.assertEqual(sum(call.args[1] == signal.SIGTERM for call in kill.call_args_list), stopped)
                self.assertEqual(start.call_count, len(attempts))
                self.assertEqual(start.call_args.args[0][-3:], ("build", "--no-cache", "3xui"))

    def test_compose_that_closes_output_without_exiting_gets_only_one_retry(self):
        with self.add_pipe("") as first, self.add_pipe("") as second:
            processes = [MagicMock(stdout=stream) for stream in (first, second)]
            for proc in processes:
                proc.__enter__.return_value = proc
                proc.wait.side_effect = subprocess.TimeoutExpired("compose", 1)
            with patch.object(provision.subprocess, "Popen", side_effect=processes), \
                    patch.object(provision, "stop_image_build") as stop, patch.object(provision, "event"), \
                    self.assertRaisesRegex(RuntimeError, "закрыл поток вывода"):
                provision.build_panel_image(no_cache=False)
            self.assertEqual([call.args[0] for call in stop.call_args_list], processes)

    @unittest.skipUnless(os.name == "posix", "Process groups require POSIX")
    def test_stopping_compose_also_terminates_a_plugin_that_ignores_sigterm(self):
        plugin = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(20)"
        parent = f"import subprocess,sys; subprocess.run([sys.executable, '-c', {plugin!r}])"
        with subprocess.Popen([sys.executable, "-c", parent], stdout=subprocess.PIPE, start_new_session=True) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                self.assertEqual(proc.stdout.readline(), b"ready\n")
                provision.stop_image_build(proc)
                self.assertTrue(select.select([proc.stdout], [], [], 1)[0], "plugin kept the build pipe open")
                self.assertEqual(proc.stdout.read(), b"")
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)

    def test_database_start_retries_a_timed_out_pull_but_reports_other_errors(self):
        for statuses, recreate, success in (([0], False, True), ([124, 0], True, True),
                                           ([137, 124], False, False), ([1], True, False)):
            with self.subTest(statuses=statuses), patch.object(provision, "event"), \
                    patch.object(provision, "wait_database") as health, \
                    patch.object(provision, "compose", side_effect=statuses) as compose:
                if success:
                    provision.start_database(recreate=recreate)
                    health.assert_called_once_with()
                else:
                    with self.assertRaisesRegex(RuntimeError, "PostgreSQL"):
                        provision.start_database(recreate=recreate)
                    health.assert_not_called()
                self.assertEqual(compose.call_count, len(statuses))
                for attempt, call in enumerate(compose.call_args_list):
                    expected = ("up", "-d", "--force-recreate", "postgres") if recreate else ("up", "-d", "postgres")
                    self.assertEqual(call.args, expected)
                    self.assertEqual(call.kwargs["timeout"], (600, 3600)[attempt])
                    self.assertEqual(call.kwargs["kill_after"], 15)

    def build(self, original):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "src").mkdir()
        (root / "src/Dockerfile").write_text("FROM node:26-alpine\nRUN npm ci\nRUN go build ./...\n")
        (root / "built").write_text(provision.COMMIT)
        path = root / "compose.yaml"
        path.write_text(original)
        def command(*args, **_):
            return provision.COMMIT if "rev-parse" in args else 0

        def compose(*args, **_):
            if "--format" in args:
                config = {}
                if "networks:\n" in path.read_text():
                    interface = "svps3xui0" if "svps3xui0" in path.read_text() else "custom-admin"
                    config = {"driver": "bridge", "driver_opts": {"com.docker.network.bridge.name": interface}}
                config["name"] = "3x-ui_ingress" if "name: 3x-ui_ingress" in path.read_text() else "3x-ui_default"
                config["ipam"] = {}
                service = {"networks": {"default": None}}
                return json.dumps({"networks": {"default": config},
                                   "services": {"3xui": service, "postgres": service}})
            return ""

        with patch.object(provision, "PROJECT", root), \
                patch.object(provision, "DATA", root), \
                patch.object(provision, "command", side_effect=command), \
                patch.object(provision, "compose", side_effect=compose), \
                patch.object(provision, "event"), \
                patch.object(provision, "start_panel"):
            provision.build_stack(self.template, {"db": "fixture"}, {"panel": 21001, "inbound": 21002})
        return path.read_text()

    def test_resumed_legacy_compose_gets_fixed_bridge_and_keeps_added_ports(self):
        legacy = self.template.partition("\nnetworks:\n")[0]
        legacy = legacy.replace("      # END", '      - "24443:24443/tcp"\n      # END')
        migrated = self.build(legacy)
        self.assertIn("com.docker.network.bridge.name: svps3xui0", migrated)
        self.assertIn('      - "24443:24443/tcp"', migrated)
        self.assertEqual(self.build(migrated), migrated)

    def test_custom_conflicting_bridge_is_reported(self):
        with self.assertRaisesRegex(RuntimeError, "svps3xui0"):
            self.build(self.template.replace("svps3xui0", "custom-admin"))

    def test_port_publications_cannot_confirm_an_unrelated_bridge(self):
        roles = {"ssh": 21000, "panel": 21001, "inbound": 21002}
        ports = {"21001/tcp": [{"HostIp": "127.0.0.1","HostPort": "21001"}],
                 "21002/tcp": [{"HostIp": "0.0.0.0","HostPort": "21002"}]}
        def command(*args, **_):
            if ".NetworkSettings.Ports" in str(args):
                return json.dumps(ports if args[-1] == "app" else {})
            if ".NetworkSettings.Networks" in str(args):
                return '{"3x-ui_default":{"NetworkID":"legacy"}}'
            return '{"Driver":"bridge","Options":{}}'
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(provision, "PROJECT", Path(tmp)), \
                patch.object(provision, "compose", side_effect=["app", "db"]), \
                patch.object(provision, "command", side_effect=command):
            with self.assertRaisesRegex(RuntimeError, "svps3xui0"):
                provision.check_publications(roles)
