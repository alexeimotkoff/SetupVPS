import configparser
import contextlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import provision


class SshBootPolicyTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.folder = self.root / "access-rollback"
        self.folder.mkdir()
        self.journal = self.folder / "pending.json"
        self.main = self.root / "sshd_config"
        self.auth = self.root / "auth.conf"
        self.binds = self.root / "socket.conf"
        self.ssh_runtime = self.root / "sshd"
        self.ssh_runtime.mkdir()
        self.main.write_bytes(b"Port 22512\nBanner /etc/issue.net\n")
        self.binds.write_bytes(b"[Socket]\nListenStream=\nListenStream=22\n")
        self.request = {"state": {"installation": "fixture", "username": "operator"},
                        "server_assets": {"ingress.py": "# fixture"}}
        self.ports = {"ssh": 22512, "panel": 22513, "inbound": 22514}
        self.record = {"id": "original", "installation": "fixture", "socket": False,
                       "cloud_shells": {}, "files": {}}
        self.journal.write_text(json.dumps(self.record))
        (self.folder / "firewall.json").write_text("{}")
        self.properties = {
            "ssh.socket": {"ActiveState": "inactive", "UnitFileState": "enabled", "Accept": "yes"},
            "ssh.service": {"ActiveState": "active", "UnitFileState": "disabled"},
        }
        self.boot = {"ssh.socket"}
        self.forced_listen = None
        self.commands = []
        self.daemon_ports = "port 22512"

        def local_path(value):
            return {
                "/etc/ssh/sshd_config": self.main,
                "/etc/ssh/sshd_config.d/40-cloud-init.conf": self.auth,
                "/run/sshd": self.ssh_runtime,
                "/proc/net/if_inet6": self.root / "ipv6-disabled",
            }.get(str(value), Path(value))

        for name, value in (("DATA", self.root), ("SSH_SOCKET_DROPIN", self.binds),
                            ("ACCESS_BOOT_UNIT", self.root / "rollback.service"),
                            ("NFT_BOOT_ORDER", self.root / "firewall-order.conf")):
            stack.enter_context(patch.object(provision, name, value))
        stack.enter_context(patch.object(provision, "Path", side_effect=local_path))
        stack.enter_context(patch.object(provision, "transaction_lock",
                                        side_effect=lambda *a, **kw: contextlib.nullcontext()))
        stack.enter_context(patch.object(provision, "command", side_effect=self.command))
        stack.enter_context(patch.object(provision, "validate_sshd"))
        stack.enter_context(patch.object(provision, "auth_rules", return_value=provision.AUTH_RULES))
        stack.enter_context(patch.object(provision, "install_server_assets"))
        stack.enter_context(patch.object(provision, "event"))

    def command(self, *args, **kwargs):
        self.commands.append(args)
        if args[:2] == ("install", "-d"):
            Path(args[-1]).mkdir(exist_ok=True)
            return 0
        if args[:2] == ("/usr/sbin/sshd", "-T"):
            if not self.ssh_runtime.is_dir():
                raise RuntimeError("Missing privilege separation directory: /run/sshd")
            return self.daemon_ports
        if args[0] == "systemd-run" and "--change-access" in args:
            provision.change_access(args[-2], args[-1], json.loads(kwargs["data"]))
            return "OK"
        if args[:2] == ("systemctl", "list-dependencies"):
            return "\n".join(["default.target", "sockets.target", *self.boot])
        if args[:2] == ("systemctl", "is-active"):
            return 0 if self.properties[args[-1]]["ActiveState"] == "active" else 3
        if args[:2] == ("systemctl", "show"):
            unit = args[-1]
            props = self.properties[unit]
            prop = args[args.index("-p") + 1]
            if prop == "Listen":
                if self.forced_listen is not None:
                    return self.forced_listen
                port = self.binds.read_text().split("ListenStream=")[-1].strip()
                return (port if ":" in port else "0.0.0.0:" + port) + " (Stream)"
            return props[prop]
        return "" if kwargs.get("capture") else 0

    def switch(self):
        provision.change_access("original", "switch-ssh", {"port": 22512, "username": "operator"})

    def test_focal_restarts_standalone_now_and_sets_the_inactive_boot_socket_port(self):
        self.switch()
        self.assertIn("ListenStream=0.0.0.0:22512", self.binds.read_text().splitlines())
        self.assertIn(("systemctl", "restart", "ssh.service"), self.commands)
        self.assertNotIn(("systemctl", "restart", "ssh.socket"), self.commands)
        self.assertIn("LogLevel VERBOSE", self.main.read_text().splitlines())

    def test_effective_boot_socket_with_an_extra_provider_port_cannot_be_confirmed(self):
        self.forced_listen = "0.0.0.0:22512 (Stream)\n[::]:22 (Stream)"
        with self.assertRaisesRegex(RuntimeError, "ssh.socket"):
            self.switch()

    def test_runtime_only_or_unreferenced_units_cannot_be_confirmed_for_boot(self):
        for state, dependencies in (("enabled-runtime", {"ssh.socket"}), ("disabled", set()),
                                    ("static", set()), ("generated", set())):
            with self.subTest(state=state):
                self.properties["ssh.socket"]["UnitFileState"] = state
                self.boot = dependencies
                with self.assertRaises(RuntimeError):
                    self.switch()

    def test_static_and_generated_sockets_in_the_boot_graph_get_the_new_port(self):
        for state in ("static", "generated"):
            with self.subTest(state=state):
                self.properties["ssh.socket"]["UnitFileState"] = state
                self.switch()
                self.assertIn("ListenStream=0.0.0.0:22512", self.binds.read_text().splitlines())

    def test_boot_rollback_reloads_the_socket_that_started_after_reboot(self):
        self.properties["ssh.socket"]["ActiveState"] = "active"
        self.properties["ssh.service"]["ActiveState"] = "inactive"
        provision.reload_ssh(False, boot=True)
        self.assertIn(("systemctl", "--job-mode=ignore-dependencies", "restart", "ssh.socket"), self.commands)

    def test_reboot_rechecks_package_changes_to_daemon_and_boot_socket(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        for daemon, socket in (("port 22512", "0.0.0.0:22 (Stream)"),
                               ("port 22", "0.0.0.0:22512 (Stream)")):
            with self.subTest(daemon=daemon, socket=socket):
                self.daemon_ports, self.forced_listen = daemon, socket
                with self.assertRaises(RuntimeError):
                    provision.reboot_system("before", confirm=False)
                provision.event.assert_called_with(progress="Проверка SSH перед перезагрузкой VPS")
                self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)

    def test_reboot_checks_sshd_when_only_the_ssh_socket_is_running_after_upgrade(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        self.properties["ssh.socket"].update(ActiveState="active", Accept="no")
        self.properties["ssh.service"]["ActiveState"] = "inactive"
        self.forced_listen = "0.0.0.0:22512 (Stream)"
        self.ssh_runtime.rmdir()

        provision.reboot_system("before", confirm=False)

        self.assertIn(("/usr/sbin/sshd", "-T"), self.commands)
        self.assertIn(("systemctl", "--no-block", "reboot"), self.commands)
        for cmd in self.commands:
            self.assertFalse(cmd[0] == "systemctl" and {"start", "stop", "restart"}.intersection(cmd), cmd)

    def test_reboot_keeps_a_service_only_installation_with_an_unused_vendor_socket(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        self.properties["ssh.service"]["UnitFileState"] = "enabled"
        self.properties["ssh.socket"]["UnitFileState"] = "disabled"
        self.boot = {"ssh.service"}
        provision.reboot_system("before", confirm=False)
        self.assertIn(("systemctl", "--no-block", "reboot"), self.commands)

    def test_resumed_old_journal_snapshots_policy_files_before_repair_and_restores_on_lost_ack(self):
        before_main, before_binds = self.main.read_bytes(), self.binds.read_bytes()
        self.record["socket"] = None  # An older firewall-only journal.
        self.journal.write_text(json.dumps(self.record))

        def lost_ack(*args, **kwargs):
            self.assertIn("LogLevel VERBOSE", self.main.read_text().splitlines())
            self.assertIn("Banner /etc/issue.net", self.main.read_text().splitlines())
            self.assertIn("ListenStream=0.0.0.0:22512", self.binds.read_text().splitlines())
            raise RuntimeError("lost ACK")

        with patch.object(provision, "wait_key", side_effect=lost_ack):
            with self.assertRaisesRegex(RuntimeError, "lost ACK"):
                provision.secure_ingress(self.request, self.ports, "hostkey", install_assets=True)
        self.assertEqual(before_main, self.main.read_bytes())
        self.assertEqual(before_binds, self.binds.read_bytes())
        self.assertFalse(self.journal.exists())


class SshFail2banTests(unittest.TestCase):
    def test_managed_jail_counts_one_rejected_key_or_invalid_login_and_ignores_success(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "jail.local"
            def local_path(name):
                return config_path if str(name).startswith("/etc/fail2ban/") else Path(name)

            with patch.object(provision, "Path", side_effect=local_path), patch.object(provision, "command"):
                provision.configure_fail2ban({"ssh": 22512})
            jail = configparser.ConfigParser()
            # Debian 13 sets this in jail.d/defaults-debian.conf, overriding filter defaults.
            jail.read_string("[sshd]\njournalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd\n")
            jail.read(config_path)
        filter_name = jail["sshd"].get("filter", "sshd")
        installed = {Path(dst).stem: src for src, dst in provision.SERVER_ASSETS.items()
                     if dst.startswith("/etc/fail2ban/filter.d/")}
        self.assertIn(filter_name, installed)
        conf = configparser.RawConfigParser()
        conf.read(Path(__file__).resolve().parents[1] / installed[filter_name], encoding="utf-8")
        patterns = [re.compile(line.replace("%(__prefix_line)s", "").replace("<ADDR>", r"(?P<ip>[\da-fA-F.:]+)"))
                    for line in conf["Definition"]["failregex"].splitlines() if line]
        sources = {"sshd", "sshd-session", "sshd-auth"}
        for source in sources:
            self.assertIn("_UID=0 _COMM=" + source, jail["sshd"]["journalmatch"])
        for lines, rejected in (
            (["Failed publickey for operator from 192.0.2.10 port 1050 ssh2: ED25519 SHA256:sample",
              "Connection closed by authenticating user operator 192.0.2.10 port 1050 [preauth]"], ["192.0.2.10"]),
            (["Invalid user missing from 2001:db8::1 port 1050",
              "Failed publickey for invalid user missing from 2001:db8::1 port 1050 ssh2: ED25519 SHA256:sample"],
             ["2001:db8::1"]),
            (["User root from 192.0.2.11 not allowed because not listed in AllowUsers",
              "Failed publickey for invalid user root from 192.0.2.11 port 1050 ssh2"], ["192.0.2.11"]),
            (["Failed none for operator from 192.0.2.5 port 1050 ssh2",
              "Accepted publickey for operator from 192.0.2.5 port 1050 ssh2: ED25519 SHA256:sample"], []),
            (["Invalid user name from 192.0.2.99 port 1234 from 192.0.2.12 port 1050"], ["192.0.2.12"]),
        ):
            matches = [result.group("ip") for line in lines for pattern in patterns
                       for result in [pattern.match(line)] if result]
            self.assertEqual(matches, rejected, lines)


if __name__ == "__main__":
    unittest.main()
