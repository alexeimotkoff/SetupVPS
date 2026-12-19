import io
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import setup_vps
from tests.profile_store import use_test_keyring
from setupvps import installer, openssh, profiles, server


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        use_test_keyring(self)
        language = patch.dict(os.environ, SETUPVPS_LANGUAGE="ru")
        language.start()
        self.addCleanup(language.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        home_patch = patch.object(Path, "home", return_value=home)
        home_patch.start()
        self.addCleanup(home_patch.stop)
        self.state_path = home / ".ssh" / "vps-setup" / "my-vps.state"
        self.state_path.parent.mkdir(parents=True)
        self.state = {
            "host": "203.0.113.10",
            "username": "vpsuser",
            "root": "example-root-password",
            "user_password": "example-panel-password",
            "db": "example-database-password",
            "installation": "12345678-1234-4abc-8def-123456789abc",
            "layout": 4,
            "panel_path": "/team/desk/",
        }
        self.ports = {"ssh": 27481, "panel": 23170, "inbound": 24443, "local": 18240}

    def run_wizard(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru", *args]), \
                redirect_stdout(out), \
                redirect_stderr(err):
            code = setup_vps.main()
        self.assertEqual(code, 0, err.getvalue())
        return out.getvalue()

    def assert_framed_report(self, report, status):
        lines = report.strip().splitlines()
        self.assertRegex(lines[0], r"^=+ ДАННЫЕ ДЛЯ ВХОДА =+$")
        self.assertEqual(lines[2], f"SetupVPS · {status}")
        self.assertEqual(lines[-1], "=" * len(lines[0]))
        self.assertNotIn("отчёт", report.casefold())

    def test_speedtest_warning_is_outside_the_copyable_credentials(self):
        self.state.update(ports=self.ports, verified=True, speedtest=True, speedtest_status="failed")
        profiles.save_state(self.state_path, self.state)
        credentials = installer.saved_receipt("my-vps", self.state)
        output = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assertNotIn("Speedtest", credentials)
        self.assertIn("Установка завершена", credentials)
        self.assertIn(credentials, output)
        self.assertEqual(output.partition(credentials)[2].strip(), installer.SPEEDTEST_WARNING)

    def test_linux_source_receipt_uses_its_own_python_for_offline_recovery(self):
        executable = "/home/test user/SetupVPS/.venv/bin/python"
        with patch.object(sys, "platform", "linux"), patch.object(sys, "executable", executable):
            report = installer.saved_receipt("my-vps", self.state)
        command, = (line for line in report.splitlines() if "--credentials-by-alias" in line)
        self.assertEqual(shlex.split(command), [executable, "setup_vps.py", "--credentials-by-alias", "my-vps"])

    def test_enabling_optional_package_preserves_an_already_verified_os_update(self):
        self.state.update(ports=self.ports, cutover=True, verified=True, os_update_boot="confirmed-boot")
        profiles.save_state(self.state_path, self.state)
        with patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", side_effect=ValueError("fixture stop")), \
                patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru", "203.0.113.10", "--alias", "my-vps", "--speedtest"]), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(setup_vps.main(), 1)
        saved = profiles.read_state(self.state_path)
        self.assertTrue(saved["speedtest"])
        self.assertEqual(saved["speedtest_status"], "pending")
        self.assertEqual(saved["os_update_boot"], "confirmed-boot")

    def test_completed_install_and_lookup_print_the_same_copyable_report(self):
        self.state.update(ports=self.ports, cutover=True, os_update_boot="updated-boot")
        profiles.save_state(self.state_path, self.state)
        effective = {
            "hostname": ["203.0.113.10"],
            "user": ["vpsuser"],
            "port": ["27481"],
            "localforward": ["18240 127.0.0.1:23170"],
        }
        with patch.object(openssh, "ssh_config", return_value=effective), \
                patch.object(openssh, "public_key", return_value="ssh-ed25519 AAAA"), \
                patch.object(openssh, "check_key", return_value=True), \
                patch.object(installer, "check_private_panel", return_value=None), \
                patch.object(installer, "verify_tunnel"):
            installed = self.run_wizard("203.0.113.10", "--alias", "my-vps")

        report = self.run_wizard("--credentials-by-alias", "MY-VPS")
        self.assertEqual(installed, report)
        self.assert_framed_report(report, "Установка завершена")
        lines = [line.strip() for line in report.splitlines()]
        self.assertIn("ssh my-vps", lines)
        self.assertIn("http://127.0.0.1:18240/team/desk/", lines)
        command, = (line for line in lines if "--credentials-by-alias" in line)
        if sys.platform == "win32":
            self.assertEqual(command, r".\setup.cmd --credentials-by-alias my-vps")
        else:
            self.assertEqual(shlex.split(command), [sys.executable, "setup_vps.py", "--credentials-by-alias", "my-vps"])
        self.assertRegex(report, r"Первое VPN-подключение\s+24443/tcp")
        self.assertRegex(report, r"Пароль ОС +example-panel-password")
        self.assertRegex(report, r"Пароль 3x-ui +example-panel-password")
        self.assertRegex(report, r"Пароль root для su - +example-root-password")
        (direct,) = [line for line in lines if line.startswith("ssh ") and line != "ssh my-vps"]
        folder = "~/.ssh/vps-setup/instances/12345678-1234-4abc-8def-123456789abc"
        for part in (
            "-p 27481",
            f"-i {folder}/ssh_my-vps",
            f"UserKnownHostsFile={folder}/known_hosts",
            "-L 127.0.0.1:18240:127.0.0.1:23170",
            "vpsuser@203.0.113.10",
        ):
            self.assertIn(part, direct)
        for omitted in ("authorized_keys", "vps-port ", self.state["db"]):
            self.assertNotIn(omitted, report)
        (log_path,) = (self.state_path.parent / "logs").glob("*.log")
        log = log_path.read_text(encoding="utf8")
        for value in ("ДАННЫЕ ДЛЯ ВХОДА", self.state["user_password"], self.state["root"]):
            self.assertNotIn(value, log)

    def test_interrupted_report_with_ports_keeps_saved_connection_details(self):
        self.state.update(ports=self.ports, cutover=True)
        profiles.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assert_framed_report(report, "Установка прервана · данные для восстановления")
        self.assertIn("http://127.0.0.1:18240/team/desk/", report)
        self.assertIn("vpsuser@203.0.113.10", report)
        self.assertNotIn("1. Подключитесь", report)

    def test_install_accepts_mixed_case_and_internal_lock_names(self):
        self.state.update(ports=self.ports, cutover=True, os_update_boot="updated-boot")
        effective = {"hostname": [self.state["host"]], "user": ["vpsuser"], "port": ["27481"],
                     "localforward": ["18240 127.0.0.1:23170"]}
        for alias in ("Test-VPS", "ssh-config", "known-hosts"):
            statepath = self.state_path.with_name(alias + ".state")
            profiles.save_state(statepath, self.state)
            def key(*_args, **_kwargs):
                with profiles.lock_file(statepath.parent / "known-hosts.lock"):
                    return "ssh-ed25519 AAAA"
            with self.subTest(alias=alias), \
                    patch.object(openssh, "ssh_config", side_effect=[{"hostname": [alias.lower()]}, effective]), \
                    patch.object(openssh, "public_key", side_effect=key), \
                    patch.object(openssh, "check_key", return_value=True), \
                    patch.object(installer, "check_private_panel", return_value=None), \
                    patch.object(installer, "verify_tunnel"):
                self.run_wizard(self.state["host"], "--alias", alias)
                self.assertTrue(profiles.read_state(statepath)["verified"])
                self.run_wizard("--rollback-local", "--alias", alias)
                self.assertFalse(statepath.exists())

    def test_tunnel_requires_a_token_directly_at_the_saved_path(self):
        paths = []
        responses = {}
        class Panel(BaseHTTPRequestHandler):
            def do_GET(self):
                paths.append(self.path)
                status, body = responses[self.path]
                self.send_response(status)
                if status == 302:
                    self.send_header("Location", "/other")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        with HTTPServer(("127.0.0.1", 0), Panel) as server:
            worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            worker.start()
            try:
                valid = b'{"success":true,"obj":"fixture-token"}'
                responses["/other"] = (200, valid)
                for status, body, accepted in ((302, b"", False), (200, b'{"success":"false"}', False),
                        (200, b'{"success":true}', False), (200, b'{"success":true,"obj":false}', False),
                        (200, valid + b" " * 8192, False), (200, valid, True)):
                    route = "/team/csrf-token"
                    responses[route] = (status, body)
                    paths.clear()
                    process = MagicMock(stdin=io.BytesIO(), stdout=io.BytesIO(b"SETUPVPS_TUNNEL_READY\n"))
                    process.__enter__.return_value = process
                    with self.subTest(status=status, size=len(body)), patch.object(installer.subprocess, "Popen", return_value=process):
                        if accepted:
                            installer.verify_tunnel("sample", {"local": server.server_port}, "/team/")
                        else:
                            with self.assertRaises(ValueError):
                                installer.verify_tunnel("sample", {"local": server.server_port}, "/team/")
                        self.assertEqual(paths, [route])
            finally:
                server.shutdown()
                worker.join()

    def test_tunnel_deadline_covers_both_greetings_and_the_panel_request(self):
        timer = threading.Timer
        script = ("import sys,time; print('started',flush=True); "
                  "sys.stdout.write(sys.argv[1]); sys.stdout.flush(); time.sleep(1)")
        for output in ("", "SETUPVPS_BIND_OK\n", "SETUPVPS_BIND_OK\nSETUPVPS_TUNNEL_READY\n"):
            with self.subTest(output=output), subprocess.Popen(
                [sys.executable, "-u", "-c", script, output], stdin=subprocess.PIPE, stdout=subprocess.PIPE
            ) as process:
                self.assertEqual(process.stdout.readline().strip(), b"started")

                def wait_for_panel(*_):
                    self.assertIsNone(process.poll(), "The tunnel closed before the HTTP request")
                    process.wait(timeout=3)

                with patch.object(installer.subprocess, "Popen", return_value=process), \
                        patch.object(threading, "Timer", side_effect=lambda _, cb: timer(0.1, cb)), \
                        patch.object(installer, "check_panel_token", side_effect=wait_for_panel), \
                        self.assertRaises((TimeoutError, ValueError)) as caught:
                    installer.verify_tunnel("sample", self.ports, "/team/", check_binding=True)
                self.assertIsInstance(caught.exception, TimeoutError)
                self.assertIsNotNone(process.poll())

    def test_interrupted_before_ports_can_show_passwords_without_a_registered_key(self):
        self.state["layout"] = 3
        profiles.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials", "--alias", "my-vps")
        self.assert_framed_report(report, "Установка прервана · данные для восстановления")
        for value in ("203.0.113.10", "vpsuser", self.state["root"], self.state["user_password"]):
            self.assertIn(value, report)
        self.assertNotIn("http://", report)
        self.assertNotIn("ssh -", report)

    def test_offline_details_survive_a_missing_legacy_shared_key(self):
        self.state.update(layout=3, ports=self.ports, key="ssh-ed25519 Zml4dHVyZQ==")
        profiles.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assertIn(self.state["root"], report)
        self.assertIn(self.state["user_password"], report)
        self.assertIn("http://127.0.0.1:18240/team/desk/", report)
        self.assertIn("IdentityFile", report)
        self.assertNotIn(" -i ", report)

    def test_old_state_without_a_saved_panel_path_does_not_invent_a_url(self):
        del self.state["panel_path"], self.state["layout"]
        self.state.update(ports=self.ports, verified=True)
        profiles.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assertIn("URL 3x-ui не сохранён.", report)
        self.assertNotIn("http://", report)
        self.assertIn("-i ~/.ssh/ssh_my-vps", report)
        self.assertIn("--panel-path", report)

    def start_legacy_wizard(self, *, supplied=None, owner=None, remote_path="/team/desk/",
                            panel_status=200, panel_token="example-token", tunnel_error=None,
                            login_banner="", response_padding=0, previously_updated=False):
        del self.state["layout"], self.state["panel_path"]
        self.panel_requests = []
        requests = self.panel_requests
        body = json.dumps({"success": True, "obj": panel_token}).encode() + b" " * response_padding

        class Panel(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(panel_status)
                if panel_status == 302:
                    self.send_header("Location", "/redirected/")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = HTTPServer(("127.0.0.1", 0), Panel)
        serving = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        serving.start()
        self.addCleanup(server.server_close)
        self.addCleanup(serving.join)
        self.addCleanup(server.shutdown)
        self.ports["panel"] = server.server_port
        self.state.update(ports=self.ports, key="ssh-ed25519 AAAA", verified=True)
        if previously_updated:
            self.state["os_update_boot"] = "previously-updated"
        profiles.save_state(self.state_path, self.state)
        self.original = self.state_path.read_bytes()
        identity = self.state_path.parent.parent / "ssh_my-vps"
        identity.write_bytes(b"fixture-key")
        session = MagicMock()
        session.__enter__.return_value = session
        session.stdin = io.BytesIO()
        self.password_input = session.stdin
        session.stdout = io.BytesIO((
            f"SSH login banner\nSETUPVPS-SU {owner or self.state['installation']}\n"
            f"{login_banner}\nSETUPVPS-PANEL-READY\n"
        ).encode())
        session.returncode = 0

        # Exercise the Python command actually sent to su with the stored database row
        # and a real loopback HTTP response. No other VPS executable is available.
        def run_probe(expected):
            self.assertEqual(session.stdin.getvalue(), (self.state["root"] + "\n").encode())
            command = ssh.call_args.args[0]
            # CreateProcessW counts UTF-16 code units, including the terminating NUL.
            self.assertLessEqual(len(subprocess.list2cmdline(command).encode("utf-16-le")) // 2 + 1, 32767)
            root_command = shlex.split(command[-1])[-1]
            source, action, port = shlex.split(root_command)[-3:]
            self.assertEqual(action, "--legacy-path")
            self.assertEqual(int(port), self.ports["panel"])
            output = io.StringIO()

            def lookup(command, **_):
                if command[:4] != ["docker", "exec", "3xui_postgres", "psql"]:
                    raise FileNotFoundError(command[0])
                return (remote_path + "\n").encode()

            with patch.object(sys, "argv", ["-c", action, port]), \
                    patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(expected))), \
                    patch.object(subprocess, "check_output", side_effect=lookup), \
                    patch.object(signal, "alarm", create=True), \
                    patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "no_proxy": ""}), \
                    redirect_stdout(output):
                try:
                    exec(source, {"__name__": "__main__"})
                except SystemExit as exc:
                    session.returncode = exc.code
            self.probe_output = output.getvalue()
            return self.probe_output.encode(), b""

        session.communicate.side_effect = run_probe
        effective = {
            "hostname": ["203.0.113.10"], "user": ["vpsuser"], "port": ["27481"],
            "localforward": [f"127.0.0.1:18240 127.0.0.1:{server.server_port}"],
        }
        argv = ["setup_vps.py", "--lang", "ru", "203.0.113.10", "--alias", "my-vps"]
        if supplied is not None:
            argv.extend(["--panel-path", supplied])
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", argv), \
                patch.object(openssh, "ssh_config", return_value=effective), \
                patch.object(openssh, "public_key", return_value="ssh-ed25519 AAAA"), \
                patch.object(installer.subprocess, "Popen", return_value=session) as ssh, \
                patch.object(openssh, "check_key", return_value=True), \
                patch.object(installer, "provision") as provision, \
                patch.object(installer, "update_configured_system",
                             side_effect=lambda h, i, t, s, p, log, **kwargs: s.update(os_update_boot="boot")) as update, \
                patch.object(installer, "check_private_panel", return_value=None), \
                patch.object(installer, "verify_tunnel", side_effect=tunnel_error), \
                redirect_stdout(out), \
                redirect_stderr(err):
            self.code = setup_vps.main()
        self.sent = session.communicate
        self.ssh = ssh
        self.updated = update
        self.stdout, self.stderr = out.getvalue(), err.getvalue()
        provision.assert_not_called()

    def test_old_path_can_be_recovered_without_replacing_credentials(self):
        self.start_legacy_wizard(supplied="team/desk")
        self.assertEqual(self.code, 0, self.stderr)
        self.assertIn("http://127.0.0.1:18240/team/desk/", self.stdout)
        saved = profiles.read_state(self.state_path)
        self.assertEqual(saved["panel_path"], "/team/desk/")
        for key in ("root", "user_password", "db", "installation", "key", "ports"):
            self.assertEqual(saved[key], self.state[key])
        command = self.ssh.call_args.args[0]
        for value in ("vpsuser@203.0.113.10", "StrictHostKeyChecking=yes", "27481"):
            self.assertIn(value, command)
        (log_path,) = (self.state_path.parent / "logs").glob("*.log")
        diagnostics = self.stderr + log_path.read_text(encoding="utf8") + self.probe_output
        for secret in (self.state["root"], "example-token", "/team/desk/"):
            self.assertNotIn(secret, str(command))
            self.assertNotIn(secret, diagnostics)

    def test_old_path_needs_the_original_url_when_missing(self):
        self.start_legacy_wizard()
        self.assertEqual(self.code, 1)
        self.assertIn("--panel-path", self.stderr)
        self.assertIn("URL", self.stderr)
        self.ssh.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)

    def test_path_without_trailing_slash_in_old_database_is_normalized(self):
        self.start_legacy_wizard(supplied="/team/desk/", remote_path="/team/desk")
        self.assertEqual(self.code, 0, self.stderr)
        self.assertEqual(profiles.read_state(self.state_path)["panel_path"], "/team/desk/")

    def test_control_character_in_database_path_cannot_certify_a_different_path(self):
        self.start_legacy_wizard(supplied="/team/desk/", remote_path="/team/desk/\r")
        self.assertEqual(self.code, 1)
        self.assertEqual(self.panel_requests, [])

    def test_root_login_banner_does_not_replace_the_database_path(self):
        self.start_legacy_wizard(supplied="/team/desk/", login_banner="Welcome to the server!\n")
        self.assertEqual(self.code, 0, self.stderr)
        self.assertEqual(self.panel_requests, ["/team/desk/csrf-token"])

    def test_legacy_probe_contacts_the_panel_without_curl(self):
        self.start_legacy_wizard(supplied="/", remote_path="/")
        self.assertEqual(self.code, 0, self.stderr)
        self.assertEqual(self.panel_requests, ["/csrf-token"])

    def test_wrong_installation_never_receives_the_root_password(self):
        self.start_legacy_wizard(supplied="/team/desk/", owner="00000000-0000-4000-8000-000000000000")
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.sent.assert_not_called()
        self.assertEqual(self.password_input.getvalue(), b"")
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)

    def test_other_panel_path_cannot_be_adopted_or_applied(self):
        self.start_legacy_wizard(supplied="/different/")
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)
        self.assertNotIn("/team/desk/", self.stderr)
        self.assertEqual(self.panel_requests, [])

    def test_redirect_from_the_panel_cannot_confirm_legacy_path(self):
        self.start_legacy_wizard(supplied="/team/desk/", panel_status=302)
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)
        self.assertEqual(self.panel_requests, ["/team/desk/csrf-token"])

    def test_oversized_response_cannot_confirm_a_legacy_path(self):
        self.start_legacy_wizard(supplied="/team/desk/", response_padding=8192)
        self.assertEqual(self.code, 1)
        self.assertEqual(self.state_path.read_bytes(), self.original)

    def test_non_token_json_is_not_proof_of_a_live_panel(self):
        self.start_legacy_wizard(supplied="/team/desk/", panel_token=True)
        self.assertEqual(self.code, 1)
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)

    def test_stalled_ssh_identity_handshake_times_out(self):
        self.state["ports"] = self.ports
        popen, timer = subprocess.Popen, threading.Timer

        def silent_ssh(*_args, **kwargs):
            return popen([sys.executable, "-c", "import time; time.sleep(1)"], **kwargs)

        with patch.object(installer.subprocess, "Popen", side_effect=silent_ssh), \
                patch.object(threading, "Timer", side_effect=lambda _, callback: timer(0.1, callback)), \
                self.assertRaises((TimeoutError, ValueError)) as caught:
            installer.verify_legacy_panel("203.0.113.10", "fixture-key", None, self.state,
                                          "/team/desk/", subprocess.DEVNULL)
        self.assertIsInstance(caught.exception, TimeoutError)

    def test_panel_path_is_saved_only_after_verifying_the_workstation_tunnel(self):
        self.start_legacy_wizard(supplied="/team/desk/", tunnel_error=ValueError("bad tunnel"), previously_updated=True)
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.assertNotIn("panel_path", profiles.read_state(self.state_path))

    def test_tunnel_retries_after_update_share_one_deadline(self):
        elapsed = 0
        attempts = []

        def advance(seconds):
            nonlocal elapsed
            elapsed += seconds

        def slow_tunnel(*_args, timeout=60, **_kwargs):
            attempts.append(timeout)
            advance(timeout)
            raise TimeoutError("silent tunnel")

        with patch.object(installer, "time") as clock:
            clock.monotonic.side_effect = lambda: elapsed
            clock.sleep.side_effect = advance
            self.start_legacy_wizard(supplied="/team/desk/", tunnel_error=slow_tunnel)
        self.assertEqual(self.code, 1)
        self.assertGreater(len(attempts), 1)
        self.assertLessEqual(elapsed, 150)
        self.assertNotIn("panel_path", profiles.read_state(self.state_path))

    def test_first_install_retries_tunnel_timeouts_within_one_deadline(self):
        host = self.state["host"]
        argv = ["setup_vps.py", "--lang", "ru", host, "--alias", "my-vps", "--username", "vpsuser"]
        effective = {"hostname": [host], "user": ["vpsuser"], "port": ["27481"],
                     "localforward": ["18240 127.0.0.1:23170"]}

        def deploy(_args, _host, _identity, _pub, state, *args, **kwargs):
            state.update(ports=self.ports, cutover=True, os_update_boot="new-boot")

        cases = (
            ("recovered", [TimeoutError(), None], [60, 60], True),
            ("expired", [TimeoutError()] * 3, [60, 60, 22], False),
            ("bad-token", [ValueError("invalid panel token")], [60], False),
        )
        for name, outcomes, expected_timeouts, success in cases:
            home = self.state_path.parent / name
            elapsed = 0
            timeouts = []

            def advance(seconds):
                nonlocal elapsed
                elapsed += seconds

            def probe(*args, timeout, **kwargs):
                timeouts.append(timeout)
                error = outcomes.pop(0)
                if isinstance(error, TimeoutError):
                    advance(timeout)
                if error is not None:
                    raise error

            with self.subTest(name=name), patch.object(Path, "home", return_value=home), \
                    patch.object(sys, "argv", argv), patch.object(installer, "time") as clock, \
                    patch.object(openssh, "ssh_config", side_effect=[{"hostname": ["my-vps"]}, effective]), \
                    patch.object(openssh, "public_key", return_value="ssh-ed25519 AAAA"), \
                    patch.object(installer, "provision", side_effect=deploy), \
                    patch.object(installer, "check_private_panel", return_value=None), \
                    patch.object(installer, "verify_tunnel", side_effect=probe), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                clock.monotonic.side_effect = lambda: elapsed
                clock.sleep.side_effect = advance
                status = setup_vps.main()
                self.assertEqual(timeouts, expected_timeouts)
                self.assertEqual(status, 0 if success else 1)
                saved = profiles.read_state(home / ".ssh" / "vps-setup" / "my-vps.state")
                self.assertEqual(bool(saved.get("verified")), success)
