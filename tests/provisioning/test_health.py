"""Only disposable files and a strict allowlist of passive observations."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps.server.standalone import health


class HealthTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "var/lib/setup-vps"
        self.data.mkdir(parents=True)
        for directory in ("etc", "proc", "usr/bin"):
            (self.root / directory).mkdir(parents=True)
        (self.root / "etc/os-release").write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
        (self.root / "proc/uptime").write_text("9876.5 0")
        (self.root / "proc/meminfo").write_text(
            "MemTotal: 1024 kB\nMemAvailable: 600 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n")
        (self.root / "usr/bin/speedtest").touch()
        (self.data / "ports.json").write_text('{"panel":2053}')
        self.calls = []
        self.engine = "active"
        self.app = "running"
        self.database = "healthy"
        self.failures = {}
        self.stats = SimpleNamespace(f_blocks=100, f_bfree=40, f_bavail=33, f_frsize=1024)
        self.system = SimpleNamespace(machine="x86_64", release="6.12.0-1-amd64")

    def run_command(self, args, *, stdin, capture_output, timeout, env):
        self.assertEqual(stdin, subprocess.DEVNULL)
        self.assertTrue(capture_output)
        self.assertEqual(timeout, 2)
        self.calls.append(args)
        if args[0] in self.failures:
            raise self.failures[args[0]]
        if args[0] == "systemctl":
            self.assertEqual(args[1:-1], ("show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState"))
            self.assertIn(args[-1], ("docker.service", "fail2ban.service"))
            active = self.engine if args[-1] == "docker.service" else "active"
            out = "LoadState=loaded\nSubState=running\nActiveState=" + active
        elif args == ("ufw", "status"):
            out = "Status: active\nPrivate firewall details"
        elif args == ("dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "speedtest"):
            out = "installed 1.2.0.84-1.ea6b6773cf"
        else:
            self.assertEqual(args[:2], ("docker", "--host=unix:///var/run/docker.sock"))
            self.assertEqual(self.engine, "active")
            if args[2:] == ("version", "--format", "{{.Server.Version}}"):
                out = "29.0.1"
            elif args[2:] == ("top", "3xui_app", "-eo", "pid,comm"):
                out = "PID   COMMAND\n11    x-ui\n12    xray-linux-amd64"
            else:
                self.assertEqual(args[2:5], ("inspect", "--type=container", "-f"))
                self.assertNotIn(".Env", args[5])
                if args[-1] == "3xui_postgres":
                    out = f"running {self.database} postgres:16-alpine " + "{}"
                else:
                    self.assertEqual(args[-1], "3xui_app")
                    out = self.app + ' none local/panel:3.12.0 {"2053/tcp":[{"HostIp":"127.0.0.1","HostPort":"2053"}]}'
        return subprocess.CompletedProcess(args, 0, out.encode(), b"")

    def read(self, *names):
        self.calls.clear()
        with patch.object(subprocess, "run", self.run_command), \
                patch.object(health.os, "uname", create=True, return_value=self.system), \
                patch.object(health.os, "statvfs", create=True, return_value=self.stats), \
                patch.object(health.time, "sleep"):
            return {k: health.checked(k, v) for k, v in health.collect(dict.fromkeys(names, "verified"), self.root)}

    def test_shared_ingress_is_not_ufw_and_pending_operations_are_visible(self):
        (self.data / "ingress-mode").write_text("shared")
        command = health.command
        def status(*args):
            if args == ("ufw", "status"):
                return "Status: inactive"
            if args == ("systemctl", "is-active", "setup-vps-ingress.service"):
                return "active"
            return command(*args)
        with patch.object(health, "command", side_effect=status):
            for journal in ("server-restore.json", "trojan-routes-transaction.json"):
                (self.data / journal).touch()
                result = self.read()
                self.assertEqual(result["firewall"], "stopped")
                self.assertEqual(result["ingress"], "running")
                self.assertEqual(result["management"], "pending")
                (self.data / journal).unlink()
            self.assertEqual(self.read()["management"], "clear")

    def test_cpu_uses_two_samples_a_second_apart(self):
        stat = self.root / "proc/stat"
        stat.write_text("cpu  100 0 0 300 0 0 0 0 30 0\n")
        with patch.object(health.time, "sleep", side_effect=lambda seconds: stat.write_text(
                "cpu  125 0 0 370 5 0 0 0 35 0\n")) as sleep:
            self.assertEqual(health.cpu(self.root), 25)
            sleep.assert_called_once_with(1)
        with patch.object(health.time, "sleep"):
            self.assertEqual(health.probe(health.cpu, self.root), "unknown")

    def test_plans_and_legacy_no_application_record(self):
        for names in ((), ("speedtest",), ("3x-ui",), ("3x-ui", "speedtest")):
            with self.subTest(names=names):
                result = self.read(*names)
                self.assertEqual(result["os"], "Ubuntu 24.04")
                self.assertEqual(result["uptime"], 9876)
                self.assertEqual(result["ram"], [424 * 1024, 1024 * 1024])
                self.assertEqual(result["swap"], [0, 0])
                self.assertEqual(result["disk"], [60 * 1024, 33 * 1024])
                self.assertEqual(result["firewall"], "running")
                self.assertEqual("docker" in repr(self.calls), "3x-ui" in names)
                self.assertEqual("speedtest" in repr(self.calls), "speedtest" in names)
                if "3x-ui" in names:
                    for key in ("docker", "panel", "postgres", "xray"):
                        self.assertEqual(result[key], "running")
                    self.assertEqual(result["isolation"], "private")
                    self.assertEqual(result["panel_image"], "3.12.0")
                if "speedtest" in names:
                    self.assertEqual(result["speedtest"], "installed")
                    self.assertEqual(result["speedtest_version"], "1.2.0.84-1.ea6b6773cf")

    def test_repeated_checks_do_not_change_files_or_resume_operations(self):
        (self.data / "access-rollback").mkdir()
        for path in ("vps-port-transaction.json", "setup-vps-delete-1.json", "access-rollback/pending.json"):
            (self.data / path).write_text("private journal")
        record = {"apps": ["3x-ui", "speedtest"], "app_status": {"3x-ui": "installed", "speedtest": "failed"}}
        (self.data / "applications.json").write_text(json.dumps(record))
        (self.root / "run").mkdir()
        (self.root / "run/reboot-required").touch()

        def files():
            return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                    for p in self.root.rglob("*")}

        before = files()
        for _ in range(3):
            values = self.read("3x-ui", "speedtest")
            self.assertEqual(values["applications"], "failed")
            self.assertEqual(values["speedtest"], "failed")
            self.assertEqual(values["panel"], "pending")
            self.assertEqual(values["reboot"], "required")
            self.assertEqual(values["access"], values["management"])
            self.assertEqual(values["management"], "pending")
            self.assertNotIn("private", repr(values))
            self.assertNotIn("docker", repr(self.calls))
            self.assertNotIn("speedtest", repr(self.calls))
            self.assertEqual(files(), before)

    def test_completed_cli_can_verify_speedtest_outside_the_server_plan(self):
        path = self.data / "applications.json"
        for status in ({"speedtest": "failed"}, {}):
            path.write_text(json.dumps(dict(base_verified=True, apps=list(status), app_status=status)))
            before = path.read_bytes()
            values = self.read("speedtest")
            self.assertEqual(values["speedtest"], "installed")
            self.assertEqual(values["applications"], "clear")
            self.assertEqual(path.read_bytes(), before)
        (self.root / "usr/bin/speedtest").unlink()
        self.assertEqual(self.read("speedtest")["speedtest"], "missing")

    def test_stopped_docker_never_touches_its_activating_socket(self):
        self.engine = "inactive"
        result = self.read("3x-ui")
        self.assertEqual(result["docker"], "stopped")
        self.assertEqual(result["panel"], "unavailable")
        self.assertNotIn("docker", [args[0] for args in self.calls])

    def test_partial_failures_stopped_panel_unhealthy_database_and_deadline(self):
        self.app, self.database = "exited", "unhealthy"
        self.failures = {"ufw": PermissionError("private"), "dpkg-query": subprocess.TimeoutExpired("private", 2)}
        result = self.read("3x-ui", "speedtest")
        self.assertEqual(result["firewall"], "denied")
        self.assertEqual(result["speedtest_version"], "timeout")
        self.assertEqual(result["panel"], "stopped")
        self.assertEqual(result["postgres"], "unavailable")
        self.assertEqual(result["fail2ban"], "running")
        self.assertNotIn("private", repr(result))
        self.assertNotIn("top", repr(self.calls))

    def test_missing_commands_unexpected_responses_and_conflicting_plan(self):
        self.failures = {"docker": FileNotFoundError(), "ufw": FileNotFoundError()}
        result = self.read("3x-ui")
        self.assertEqual(result["panel"], "unavailable")
        self.assertEqual(result["firewall"], "unavailable")
        (self.data / "applications.json").write_text('{"apps":[],"app_status":{"3x-ui":"verified"}}')
        (self.root / "proc/meminfo").write_text("unexpected content")
        (self.root / "usr/bin/speedtest").unlink()
        result = self.read("3x-ui", "speedtest")
        self.assertEqual(result["panel"], "unknown")
        self.assertEqual(result["ram"], "unknown")
        self.assertNotIn("docker", repr(self.calls))
        self.assertEqual(result["uptime"], 9876)
        for key, value in (("ram", [5, 1]), ("cpu", -1), ("disk", [0, 0]), ("panel_image", "latest"),
                           ("kernel", "untrusted text"), ("os", "private"), ("xray", {})):
            self.assertEqual(health.checked(key, value), "unknown")
        with self.assertRaises(ValueError):
            health.checked("private", "private")
