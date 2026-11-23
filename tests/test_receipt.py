import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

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
