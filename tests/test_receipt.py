import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

import setup_vps


class ReceiptTests(unittest.TestCase):
    def setUp(self):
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
        with (
            patch.object(sys, "argv", ["setup_vps.py", *args]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            code = setup_vps.main()
        self.assertEqual(code, 0, err.getvalue())
        return out.getvalue()

    def assert_framed_report(self, report, status):
        lines = report.strip().splitlines()
        self.assertRegex(lines[0], r"^=+ ДАННЫЕ ДЛЯ ВХОДА =+$")
        self.assertEqual(lines[2], f"SetupVPS · {status}")
        self.assertEqual(lines[-1], "=" * len(lines[0]))
        self.assertNotIn("отчёт", report.casefold())

    def test_completed_install_and_lookup_print_the_same_copyable_report(self):
        self.state.update(ports=self.ports, cutover=True, os_update_boot="updated-boot")
        setup_vps.save_state(self.state_path, self.state)
        effective = {
            "hostname": ["203.0.113.10"],
            "user": ["vpsuser"],
            "port": ["27481"],
            "localforward": ["18240 127.0.0.1:23170"],
        }
        with (
            patch.object(setup_vps, "ssh_config", return_value=effective),
            patch.object(setup_vps, "public_key", return_value="ssh-ed25519 AAAA"),
            patch.object(setup_vps, "check_key", return_value=True),
            patch.object(setup_vps, "check_private_panel", return_value=None),
            patch.object(setup_vps, "verify_tunnel"),
        ):
            installed = self.run_wizard("203.0.113.10", "--alias", "my-vps")

        report = self.run_wizard("--credentials-by-alias", "MY-VPS")
        self.assertEqual(installed, report)
        self.assert_framed_report(report, "Установка завершена")
        lines = [line.strip() for line in report.splitlines()]
        self.assertIn("ssh my-vps", lines)
        self.assertIn("http://127.0.0.1:18240/team/desk/", lines)
        self.assertIn(r".\setup.cmd --credentials-by-alias my-vps", lines)
        self.assertRegex(report, r"Первое VPN-подключение\s+24443/tcp")
        self.assertRegex(report, r"Пароль пользователя и 3x-ui +example-panel-password")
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
        setup_vps.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assert_framed_report(report, "Установка прервана · данные для восстановления")
        self.assertIn("http://127.0.0.1:18240/team/desk/", report)
        self.assertIn("vpsuser@203.0.113.10", report)
        self.assertNotIn("1. Подключитесь", report)

    def test_interrupted_before_ports_can_show_passwords_without_a_registered_key(self):
        self.state["layout"] = 3
        setup_vps.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials", "--alias", "my-vps")
        self.assert_framed_report(report, "Установка прервана · данные для восстановления")
        for value in ("203.0.113.10", "vpsuser", self.state["root"], self.state["user_password"]):
            self.assertIn(value, report)
        self.assertNotIn("http://", report)
        self.assertNotIn("ssh -", report)

    def test_old_state_without_a_saved_panel_path_does_not_invent_a_url(self):
        del self.state["panel_path"], self.state["layout"]
        self.state.update(ports=self.ports, verified=True)
        setup_vps.save_state(self.state_path, self.state)
        report = self.run_wizard("--credentials-by-alias", "my-vps")
        self.assertIn("URL 3x-ui не сохранён.", report)
        self.assertNotIn("http://", report)
        self.assertIn("-i ~/.ssh/ssh_my-vps", report)
        self.assertIn("--panel-path", report)

    def start_legacy_wizard(self, *, supplied=None, owner=None, remote_path="/team/desk/",
                            panel_status=200, panel_token="example-token", tunnel_error=None):
        del self.state["layout"], self.state["panel_path"]
        self.state.update(ports=self.ports, key="ssh-ed25519 AAAA", verified=True)
        if tunnel_error:
            self.state["os_update_boot"] = "previously-updated"
        setup_vps.save_state(self.state_path, self.state)
        self.original = self.state_path.read_bytes()
        identity = self.state_path.parent.parent / "ssh_my-vps"
        identity.write_bytes(b"fixture-key")
        session = MagicMock()
        session.__enter__.return_value = session
        session.stdout = io.BytesIO(
            ("vpsuser\n" + (owner or self.state["installation"]) + "\n").encode()
        )
        body = json.dumps({"success": True, "obj": panel_token})
        session.communicate.return_value = (
            f"{remote_path}\n{body}\n{panel_status}".encode(), b"",
        )
        session.returncode = 0
        effective = {
            "hostname": ["203.0.113.10"], "user": ["vpsuser"], "port": ["27481"],
            "localforward": ["127.0.0.1:18240 127.0.0.1:23170"],
        }
        argv = ["setup_vps.py", "203.0.113.10", "--alias", "my-vps"]
        if supplied is not None:
            argv.extend(["--panel-path", supplied])
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(sys, "argv", argv),
            patch.object(setup_vps, "ssh_config", return_value=effective),
            patch.object(setup_vps, "public_key", return_value="ssh-ed25519 AAAA"),
            patch.object(setup_vps.subprocess, "Popen", return_value=session) as ssh,
            patch.object(setup_vps, "check_key", return_value=True),
            patch.object(setup_vps, "provision") as provision,
            patch.object(setup_vps, "update_configured_system",
                         side_effect=lambda h, i, t, s, p, log: s.update(os_update_boot="boot")) as update,
            patch.object(setup_vps, "check_private_panel", return_value=None),
            patch.object(setup_vps, "verify_tunnel", side_effect=tunnel_error),
            redirect_stdout(out), redirect_stderr(err),
        ):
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
        saved = setup_vps.read_state(self.state_path)
        self.assertEqual(saved["panel_path"], "/team/desk/")
        for key in ("root", "user_password", "db", "installation", "key", "ports"):
            self.assertEqual(saved[key], self.state[key])
        command = self.ssh.call_args.args[0]
        for value in ("vpsuser@203.0.113.10", "StrictHostKeyChecking=yes", "27481"):
            self.assertIn(value, command)
        self.assertNotIn(self.state["root"], str(command))
        self.assertNotIn("/team/desk/", str(command))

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
        self.assertEqual(setup_vps.read_state(self.state_path)["panel_path"], "/team/desk/")

    def test_wrong_installation_never_receives_the_root_password(self):
        self.start_legacy_wizard(supplied="/team/desk/", owner="00000000-0000-4000-8000-000000000000")
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.sent.assert_not_called()
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)

    def test_other_panel_path_cannot_be_adopted_or_applied(self):
        self.start_legacy_wizard(supplied="/different/")
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.updated.assert_not_called()
        self.assertEqual(self.state_path.read_bytes(), self.original)
        self.assertNotIn("/team/desk/", self.stderr)

    def test_redirect_from_the_panel_cannot_confirm_legacy_path(self):
        self.start_legacy_wizard(supplied="/team/desk/", panel_status=302)
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.updated.assert_not_called()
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

        with (
            patch.object(setup_vps.subprocess, "Popen", side_effect=silent_ssh),
            patch.object(threading, "Timer", side_effect=lambda _, callback: timer(0.1, callback)),
            self.assertRaises((TimeoutError, ValueError)) as caught,
        ):
            setup_vps.verify_legacy_panel("203.0.113.10", "fixture-key", None, self.state,
                                          "/team/desk/", subprocess.DEVNULL)
        self.assertIsInstance(caught.exception, TimeoutError)

    def test_panel_path_is_saved_only_after_verifying_the_workstation_tunnel(self):
        self.start_legacy_wizard(supplied="/team/desk/", tunnel_error=ValueError("bad tunnel"))
        self.assertEqual(self.code, 1)
        self.ssh.assert_called_once()
        self.assertNotIn("panel_path", setup_vps.read_state(self.state_path))
