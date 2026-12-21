import configparser
import contextlib
import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from setupvps import installer, profiles
from setupvps.server import provision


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
        self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)
        for cmd in self.commands:
            self.assertFalse(cmd[0] == "systemctl" and {"start", "stop", "restart"}.intersection(cmd), cmd)

    def test_failed_fresh_login_after_upgrade_stops_before_consent(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        self.properties["ssh.service"]["UnitFileState"] = "enabled"
        self.properties["ssh.socket"]["UnitFileState"] = "disabled"
        self.boot = {"ssh.service"}
        with patch.object(provision, "wait_key", side_effect=RuntimeError("new login")) as login, \
                patch.object(provision, "reboot_consent") as consent:
            with self.assertRaisesRegex(RuntimeError, "new login"):
                provision.reboot_system("before", hostkey="pinned")
            login.assert_called_once_with(22512, "pinned", final=True)
            consent.assert_not_called()
        self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)

    def test_unhealthy_container_during_prompt_stops_reboot(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        guard.baseline = {"service": dict(status="running", health="healthy")}
        after = {"service": dict(status="running", health="unhealthy")}
        token = provision.ACTIVE_GUARD.set(guard)
        self.addCleanup(provision.ACTIVE_GUARD.reset, token)
        with patch.object(provision, "validate_ssh_boot"), patch.object(provision, "boot_id", return_value="before"), \
                patch.object(provision, "reboot_consent", return_value=True) as consent, \
                patch.object(provision, "workload_snapshot", side_effect=[guard.baseline, after]):
            with self.assertRaisesRegex(RuntimeError, "health"):
                provision.reboot_system("before")
        consent.assert_called_once()
        self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)

    def test_reboot_checks_new_containers_and_saves_the_last_observation(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        token = provision.ACTIVE_GUARD.set(guard)
        self.addCleanup(provision.ACTIVE_GUARD.reset, token)
        snapshot = self.root / "workloads-before-reboot.json"
        for health in ("unhealthy", "healthy"):
            guard.baseline = {}
            added = {"late": dict(status="running", health=health, policy="always")}
            with self.subTest(health=health), patch.object(provision, "validate_ssh_boot"), \
                    patch.object(provision, "boot_id", return_value="before"), \
                    patch.object(provision, "reboot_consent", return_value=True), \
                    patch.object(provision, "workload_snapshot", side_effect=[{}, added]):
                if health == "unhealthy":
                    with self.assertRaises(RuntimeError):
                        provision.reboot_system("before")
                    self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)
                else:
                    provision.reboot_system("before")
                    self.assertEqual(json.loads(snapshot.read_bytes())["containers"], added)

    def test_deferred_reboot_allows_a_new_session_after_operator_restart(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        guard.baseline = {"service": dict(status="running", health="healthy", started="first")}
        token = provision.ACTIVE_GUARD.set(guard)
        self.addCleanup(provision.ACTIVE_GUARD.reset, token)
        with patch.object(provision, "validate_ssh_boot"), patch.object(provision, "boot_id", return_value="same"), \
                patch.object(provision, "workload_snapshot", return_value=guard.baseline):
            provision.reboot_system("same", confirm=False)
            self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)
            resumed = provision.WorkloadGuard({"state": {"apps": []}})
            resumed.baseline = {"service": dict(guard.baseline["service"], started="second")}
            resumed.verify_previous_boot()
            with self.assertRaisesRegex(RuntimeError, "started"):
                resumed.check()

    def test_lost_reboot_prompt_reply_is_not_an_explicit_deferral(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        guard.baseline = {"service": dict(status="running", health="healthy")}
        token = provision.ACTIVE_GUARD.set(guard)
        self.addCleanup(provision.ACTIVE_GUARD.reset, token)
        with patch.object(provision, "validate_ssh_boot"), patch.object(provision, "boot_id", return_value="same"), \
                patch.object(provision.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"STATE SAVED\n"))), \
                patch.object(provision, "workload_snapshot", return_value=guard.baseline):
            provision.reboot_system("same")
            self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)
            resumed = provision.WorkloadGuard({"state": {"apps": []}})
            resumed.baseline = {}
            with self.assertRaisesRegex(RuntimeError, "service"):
                resumed.verify_previous_boot()

    def test_new_unhealthy_container_just_before_consent_blocks_reboot(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        guard.baseline = {}
        token = provision.ACTIVE_GUARD.set(guard)
        self.addCleanup(provision.ACTIVE_GUARD.reset, token)
        added = {"late": dict(status="running", health="unhealthy")}
        with patch.object(provision, "validate_ssh_boot"), patch.object(provision, "boot_id", return_value="same"), \
                patch.object(provision, "reboot_consent", return_value=True), \
                patch.object(provision, "workload_snapshot", return_value=added), self.assertRaises(RuntimeError):
            provision.reboot_system("same")
        self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)

    def test_unconfirmed_boot_still_detects_a_lost_service(self):
        snapshot = self.root / "workloads-before-reboot.json"
        row = dict(status="running", health="healthy", policy="always")
        guard = provision.WorkloadGuard({"state": {"apps": []}})
        guard.baseline = {}
        with patch.object(provision, "boot_id", return_value="same"):
            for record in ({}, {"deferred": False}):
                snapshot.write_text(json.dumps(dict(record, boot="same", containers={"service": row})))
                with self.assertRaisesRegex(RuntimeError, "service"):
                    guard.verify_previous_boot()
                guard.baseline = {"service": row}
                guard.verify_previous_boot()
                self.assertTrue(snapshot.exists())
                guard.baseline = {}
            snapshot.write_text(json.dumps(dict(boot="before", deferred=True, containers={"service": row})))
            with patch.object(provision.time, "monotonic", side_effect=[0, 121]), self.assertRaises(RuntimeError):
                guard.verify_previous_boot()
            guard.baseline = {"service": row}
            guard.verify_previous_boot()
            self.assertFalse(snapshot.exists())

    def test_reboot_keeps_a_service_only_installation_with_an_unused_vendor_socket(self):
        (self.root / "ports.json").write_text(json.dumps(self.ports))
        self.properties["ssh.service"]["UnitFileState"] = "enabled"
        self.properties["ssh.socket"]["UnitFileState"] = "disabled"
        self.boot = {"ssh.service"}
        provision.reboot_system("before", confirm=False)
        self.assertNotIn(("systemctl", "--no-block", "reboot"), self.commands)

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
        conf.read(Path(provision.__file__).parent / installed[filter_name], encoding="utf-8")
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


class SshSocketTests(unittest.TestCase):
    def test_standalone_service_does_not_require_a_socket_unit(self):
        with patch.object(provision, "command") as command:
            provision.reload_ssh(False)
        self.assertEqual(command.call_args_list, [
            call("systemctl", "daemon-reload"),
            call("systemctl", "restart", "ssh.service"),
        ])

    def test_per_connection_socket_never_starts_conflicting_service(self):
        with patch.object(provision, "command", side_effect=[0, "yes", 0]) as command:
            provision.reload_ssh(True)
        self.assertEqual(command.call_args_list, [
            call("systemctl", "daemon-reload"),
            call("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True),
            call("systemctl", "restart", "ssh.socket"),
        ])

    def test_shared_socket_quiesces_activation_and_preserves_service_state(self):
        for status in (0, 3):
            with self.subTest(status=status):
                with patch.object(provision, "command", side_effect=[0, "no", status, 0, 0, 0]) as command:
                    provision.reload_ssh(True)
                expected = [
                    call("systemctl", "daemon-reload"),
                    call("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True),
                    call("systemctl", "is-active", "--quiet", "ssh.service", quiet=True, check=False),
                    call("systemctl", "stop", "ssh.socket", "ssh.service"),
                    call("systemctl", "start", "ssh.socket"),
                ]
                if status == 0:
                    expected.append(call("systemctl", "start", "ssh.service"))
                self.assertEqual(command.call_args_list, expected)

    def test_unreadable_socket_mode_stops_before_touching_listeners(self):
        for result in ("", RuntimeError("systemd unavailable")):
            with self.subTest(result=result):
                with patch.object(provision, "command", side_effect=[0, result]) as command:
                    with self.assertRaises(RuntimeError):
                        provision.reload_ssh(True)
                self.assertEqual(command.call_args_list[-1].args,
                                 ("systemctl", "show", "-p", "Accept", "--value", "ssh.socket"))

    def test_managed_socket_addresses_override_generator_and_legacy_dropin(self):
        self.assertTrue(hasattr(provision, "SSH_SOCKET_DROPIN"), "Missing managed socket drop-in path")
        path = provision.SSH_SOCKET_DROPIN
        self.assertEqual(path.parent.as_posix(), "/etc/systemd/system/ssh.socket.d")
        self.assertEqual(path.suffix, ".conf")
        self.assertGreater(path.name, max("addresses.conf", "99-setup-vps.conf"))


INSTALLATION = "00000000-0000-4000-8000-000000000001"
OLD_BOOT = "00000000-0000-4000-8000-000000000002"
NEW_BOOT = "00000000-0000-4000-8000-000000000003"


def server_output(ready, events):
    lines = [ready] + ["SETUPVPS " + json.dumps(event) for event in events]
    return io.BytesIO(("\n".join(lines) + "\n").encode())


class SshRebootTests(unittest.TestCase):
    def setUp(self):
        self.state = {
            "installation": INSTALLATION, "root": "fixture", "username": "operator",
            "user_password": "fixture", "db": "fixture", "panel_path": "/example/",
            "ports": {"ssh": 22001},
        }
        self.log = MagicMock()
        self.args = SimpleNamespace(initial_port=22, bootstrap_user="root", bootstrap_key=None)
        self.session = MagicMock()
        self.session.__enter__.return_value = self.session
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(subprocess, "Popen", return_value=self.session))
        stack.enter_context(patch("setupvps.reboot.sys.stdin", io.StringIO()))
        stack.enter_context(patch.object(profiles, "save_state"))

    def provision(self, events, code, expect_new_boot=None):
        self.session.stdout = server_output("SETUPVPS-READY", events)
        self.session.wait.return_value = code
        return installer.provision(
            self.args, "192.0.2.1", Path("identity"), "fixture-key", self.state, Path("state"),
            Path("config"), "key", None, self.log, None, expect_new_boot=expect_new_boot, resume=True,
        )

    def test_initial_setup_and_pending_retry_reboot_without_reading_the_terminal(self):
        self.args.reboot = None
        for interactive in (True, False):
            with self.subTest(interactive=interactive), patch("setupvps.reboot.sys.stdin") as terminal, \
                    patch("setupvps.reboot.prompt_reboot", side_effect=AssertionError("unexpected prompt")):
                terminal.isatty.return_value = interactive
                self.session.stdin.reset_mock()
                self.assertEqual(self.provision([{"reboot": OLD_BOOT}], 255), OLD_BOOT)
                self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
                self.session.stdin.write.assert_has_calls([call(b"STATE SAVED\n"), call(b"REBOOT NOW\n")])
                terminal.isatty.assert_not_called()

    def test_explicit_deferral_and_dismissed_callback_still_defer(self):
        for choice in ("defer", lambda _: None):
            self.args.reboot = choice
            self.session.stdin.reset_mock()
            self.assertIsNone(self.provision([{"reboot": OLD_BOOT}, {"deferred": True}], 0))
            self.session.stdin.write.assert_any_call(b"STATE SAVED\n")
            self.session.stdin.write.assert_any_call(b"DEFER\n")
            self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
            self.assertNotIn("os_update_boot", self.state)

    def test_announced_reboot_is_pending_until_a_different_boot_is_confirmed(self):
        self.args.reboot = "now"
        for code in (0, 255, 4294967295):
            with self.subTest(code=code):
                self.session.stdin.reset_mock()
                self.assertEqual(self.provision([{"reboot": OLD_BOOT}], code), OLD_BOOT)
                self.session.stdin.write.assert_any_call(b"REBOOT NOW\n")
                self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
                self.assertNotIn("os_update_boot", self.state)

        with self.assertRaisesRegex(ValueError, "прежним идентификатором загрузки"):
            self.provision([{"system_ready": OLD_BOOT}], 0, expect_new_boot=OLD_BOOT)
        self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
        self.provision([{"system_ready": NEW_BOOT}, {"applied": True}], 0, expect_new_boot=OLD_BOOT)
        self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
        self.assertNotIn("os_reboot_from", self.state)

    def test_lost_reboot_ack_and_ready_event_resume_with_one_os_upgrade(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
            record = Path(folder) / "update"
            stack.enter_context(patch.dict("os.environ"))
            stack.enter_context(patch.object(provision, "SYSTEM_UPDATE_RECORD", record))
            boot = stack.enter_context(patch.object(provision, "boot_id", return_value=OLD_BOOT))
            for name in ("apt_daily_session", "protect_package_firewall"):
                stack.enter_context(patch.object(provision, name, side_effect=contextlib.nullcontext))
            for name in ("update_apt_indexes", "check_boot_space", "order_firewall_boot"):
                stack.enter_context(patch.object(provision, name))
            upgrade = stack.enter_context(patch.object(provision, "change_packages"))
            events = []
            stack.enter_context(patch.object(provision, "event", side_effect=lambda **e: events.append(e)))

            def prepare(installation=INSTALLATION):
                return provision.prepare_system(installation, "amd64", speedtest=False)

            before = self.state.copy()
            saved = []
            profiles.save_state.side_effect = lambda path, state: saved.append(json.loads(json.dumps(state)))

            def lose_ack(data):
                if data == b"STATE SAVED\n":
                    self.assertEqual(saved[-1]["os_reboot_from"], OLD_BOOT)
                    raise BrokenPipeError

            self.assertEqual(prepare(), OLD_BOOT)
            self.session.stdin.write.side_effect = lose_ack
            with self.assertRaises(ValueError):
                self.provision([{"reboot": OLD_BOOT}], 255)
            self.state = saved[-1].copy()
            self.assertEqual(record.read_text().splitlines(), [INSTALLATION, OLD_BOOT])
            self.assertEqual(prepare(), OLD_BOOT)
            boot.return_value = NEW_BOOT
            with self.assertRaises(ValueError):
                prepare("another-installation")
            self.assertIsNone(prepare())
            self.assertEqual(events.pop(), {"system_ready": NEW_BOOT})  # lost before delivery
            self.assertNotIn("os_update_boot", self.state)
            self.assertIsNone(prepare())
            self.provision([events.pop(), {"applied": True}], 0, expect_new_boot=OLD_BOOT)
            self.assertEqual(saved[-1], dict(before, os_update_boot=NEW_BOOT))
            self.assertEqual(upgrade.call_count, 1)

    def test_unannounced_disconnect_and_remote_command_failure_are_errors(self):
        for events, code in (([], 255), ([], 4294967295), ([{"reboot": OLD_BOOT}], 1)):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"SSH завершился с кодом {code}"):
                self.provision(events, code)

    def test_optional_failure_survives_reboot_without_downloading_again(self):
        self.args.reboot = "now"
        self.state["speedtest"] = True
        self.provision([{"speedtest": {"error": "read timed out"}}, {"reboot": OLD_BOOT}], 255)
        self.assertEqual(self.state.get("speedtest_status"), "failed")
        self.assertIn("read timed out", self.log.write.call_args.args[1])
        self.session.stdin.reset_mock()
        self.provision([{"system_ready": NEW_BOOT}, {"applied": True}], 0, expect_new_boot=OLD_BOOT)
        sent = io.BytesIO(self.session.stdin.write.call_args.args[0])
        sent.read(int(sent.readline()))
        self.assertIs(json.loads(sent.readline())["speedtest"], False)
        self.assertEqual(self.state["speedtest_status"], "failed")
        self.assertTrue(self.state["speedtest"])
        self.assertEqual(self.state["os_update_boot"], NEW_BOOT)

    def test_successful_speedtest_retry_clears_the_saved_warning(self):
        self.state.update(speedtest=True, speedtest_status="failed")
        self.provision([{"speedtest": {"version": "Speedtest by Ookla 1.2"}}, {"applied": True}], 0)
        self.assertNotIn("speedtest_status", self.state)
        self.log.note.assert_any_call("Speedtest by Ookla 1.2")

    def configured_update(self, events, code, probes, *, choice="now"):
        self.session.stdout = server_output("SETUPVPS-SU " + INSTALLATION + "\nSETUPVPS-ROOT-READY", events)
        if any("reboot" in event for event in events):
            probes.insert(1, (0, f"{INSTALLATION}\n{OLD_BOOT}\n{INSTALLATION}\n{OLD_BOOT}\n"))
        self.session.wait.return_value = code
        replies = [subprocess.CompletedProcess("ssh", rc, out.encode()) for rc, out in probes]
        with patch.object(installer, "staged_system_update", return_value=contextlib.nullcontext("update")), \
                patch.object(subprocess, "run", side_effect=replies), patch.object(installer.time, "sleep"):
            installer.update_configured_system("192.0.2.1", "identity", None, self.state, Path("state"), self.log, reboot=choice)

    def test_configured_update_retries_disconnected_probes_and_waits_for_a_new_boot(self):
        initial = f"{INSTALLATION}\n{OLD_BOOT}\n"
        marker = f"{INSTALLATION}\n{OLD_BOOT}\nSpeedtest by Ookla\n"
        for session_code, probe_code in ((4294967295, 255), (255, 4294967295)):
            with self.subTest(session_code=session_code, probe_code=probe_code):
                probes = [(0, initial), (probe_code, ""), (0, initial + marker),
                          (0, f"{INSTALLATION}\n{NEW_BOOT}\n" + marker)]
                self.configured_update([{"reboot": OLD_BOOT}], session_code, probes)
                self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
                self.assertNotIn("os_reboot_from", self.state)

    def test_configured_defer_again_then_manual_reboot(self):
        self.state.update(verified=True, speedtest=False)
        marker = f"{INSTALLATION}\n{OLD_BOOT}\n"
        for choice in (None, "defer", lambda _: None):
            self.session.stdin.reset_mock()
            self.configured_update([{"reboot": OLD_BOOT}, {"deferred": True}], 0,
                                   [(0, marker + marker)], choice=choice)
            self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
            self.assertNotIn("os_update_boot", self.state)
            self.session.stdin.write.assert_any_call(b"STATE SAVED\n")
            self.session.stdin.write.assert_called_with(b"DEFER\n")
        self.session.stdin.reset_mock()
        with patch.object(installer, "verify_configured_boot") as verify:
            self.configured_update([], 0, [(0, f"{INSTALLATION}\n{NEW_BOOT}\n" + marker)])
        verify.assert_called_once()
        self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
        self.assertNotIn("os_reboot_from", self.state)
        self.session.stdin.write.assert_not_called()

    def test_configured_update_rejects_a_disconnect_before_the_reboot_event(self):
        with self.assertRaisesRegex(ValueError, "кодом 4294967295"):
            self.configured_update([], 4294967295, [(0, f"{INSTALLATION}\n{OLD_BOOT}\n")])

    def test_configured_update_accepts_new_boot_even_if_speedtest_fails(self):
        self.state["speedtest"] = True
        marker = f"{INSTALLATION}\n{OLD_BOOT}\n"
        probes = [(0, marker), (0, f"{INSTALLATION}\n{NEW_BOOT}\n{marker}")]
        for events in ([{"speedtest": {"error": "package failed"}}], []):
            with self.subTest(events=events):
                self.state.pop("speedtest_status", None)
                self.configured_update([*events, {"reboot": OLD_BOOT}], 255, probes)
                self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
                self.assertEqual(self.state.get("speedtest_status"), "failed")


if __name__ == "__main__":
    unittest.main()
