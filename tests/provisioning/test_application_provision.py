import contextlib
import hashlib
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from setupvps.server import ingress
from setupvps.server import provision
from setupvps.server import provision_3xui


@contextlib.contextmanager
def occupied_tcp_port():
    with socket.socket() as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("0.0.0.0", 0))
        listener.listen()
        yield listener.getsockname()[1]


class ApplicationProvisionTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.data = self.root / "var/lib/setup-vps"
        self.project = self.root / "root/3x-ui"
        self.p(provision, "DATA", new=self.data)
        self.p(provision, "PROJECT", new=self.project)
        self.stack.enter_context(patch.dict(os.environ, SETUPVPS_LANGUAGE="en"))

    def p(self, target, name, **kwargs):
        return self.stack.enter_context(patch.object(target, name, **kwargs))

    def test_configured_cli_retry_reconciles_verified_speedtest_with_health(self):
        from setupvps.server.standalone import health

        self.data.mkdir(parents=True)
        path = self.data / "applications.json"
        plan = {"apps": ["speedtest"], "app_status": {"speedtest": "failed"}, "base_verified": True}
        path.write_text(json.dumps(plan))
        record = self.data / "update"
        record.write_text("fixture\n00000000-0000-0000-0000-000000000001\n")
        self.p(provision, "SYSTEM_UPDATE_RECORD", new=record)
        self.p(provision, "boot_id", return_value="new")
        self.p(provision, "event")
        self.p(provision.Speedtest, "install", side_effect=["failed", "verified"])
        provision.prepare_system("fixture", "amd64")
        self.assertEqual(json.loads(path.read_bytes()), plan)
        provision.prepare_system("fixture", "amd64")
        plan["app_status"]["speedtest"] = "verified"
        self.assertEqual(health.plan(self.data, plan["app_status"]), plan["app_status"])
        self.assertEqual(json.loads(path.read_bytes()), plan)

    def test_base_stages_only_host_assets_without_creating_panel_project(self):
        source = Path(provision.__file__).parent
        assets = {name: (source / name).read_text(encoding="utf8") for name in provision.SERVER_ASSETS}
        provision.install_server_assets(assets, {"ssh": 21001}, system_root=self.root)
        self.assertFalse(self.project.exists())
        self.assertTrue((self.root / "etc/fail2ban/filter.d/setup-vps-sshd.conf").is_file())
        self.assertTrue((self.root / "usr/local/libexec/setup-vps/ingress.py").is_file())
        self.assertFalse((self.root / "usr/local/sbin/vps-desktop").exists())
        self.assertFalse((self.root / "etc/setup-vps/xray-logrotate.conf").exists())

    def test_base_firewall_first_install_and_resume_persist_rules_without_panel_assets(self):
        ports = {"ssh": 21001}
        source = Path(provision.__file__).parent
        assets = {name: (source / name).read_text(encoding="utf8") for name in provision.BASE_ASSETS}
        provision.install_server_assets(assets, ports, system_root=self.root)
        roles = self.root / "ports.json"
        roles.write_text(json.dumps(ports))
        rules = self.root / "etc/setup-vps/ingress.nft"
        snapshot = rules.with_suffix(".active")
        defaults = self.root / "etc/default/ufw"
        defaults.parent.mkdir(exist_ok=True)
        defaults.write_text("IPV6=yes\n")
        loaded = []

        def run(*args, data=None):
            if args == ("nft", "-f", "-"):
                loaded.append(data)
            if args == ("nft", "-n", "-s", "list", "table", "inet", "setup_vps"):
                return "active nft rules\n"
            if args == ("ufw", "status", "verbose"):
                return "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n"
            return ""

        self.p(ingress, "PORTS", new=roles)
        self.p(ingress, "CONFIG", new=rules)
        self.p(ingress, "SNAPSHOT", new=snapshot)
        self.p(ingress, "Path", side_effect=lambda name: defaults if name == "/etc/default/ufw" else Path(name))
        self.p(ingress, "run", side_effect=run)
        self.p(ingress, "ufw_settings")
        self.p(ingress, "ufw_files", return_value=[])
        ingress.main("--install")
        ingress.main("--install")
        self.assertEqual(loaded, [ingress.nft_rules(ports["ssh"], set(), containers=False)])
        self.assertEqual(rules.read_text(), loaded[0])
        self.assertEqual(snapshot.read_text(), "active nft rules\n")
        # A later standalone Docker addition replaces the old helper and drop policy.
        roles.with_name("ingress-mode").write_text("managed")
        self.p(provision, "DATA", new=roles.parent)
        helper = self.root / "usr/local/libexec/setup-vps/ingress.py"
        helper.write_text("legacy")
        self.p(provision, "INGRESS", new=str(helper))
        self.p(provision, "command", side_effect=lambda *args: ingress.main(args[-1]))
        docker = provision.Docker(("debian", "bookworm", "amd64"))
        with patch.object(provision, "shared_policy", return_value=True):
            docker.prepare_firewall(assets)
        self.assertEqual(helper.read_text(), "legacy")
        defaults.write_text("IPV6=no\n")
        with self.assertRaisesRegex(RuntimeError, "IPv6"):
            docker.prepare_firewall(assets)
        self.assertEqual(loaded, [ingress.nft_rules(ports["ssh"], set(), containers=False)])
        defaults.write_text("IPV6=yes\n")
        docker.prepare_firewall(assets)
        self.assertEqual(helper.read_text(), assets["ingress.py"])
        self.assertEqual(rules.read_text(), ingress.scoped_rules(ports["ssh"], set()))
        self.assertEqual(loaded[-1], rules.read_text())
        ingress.main("--verify")

    def test_base_firewall_verification_requires_no_publication_file(self):
        roles = self.root / "ports.json"
        roles.write_text('{"ssh": 21001}')
        self.p(ingress, "PORTS", new=roles)
        self.p(ingress, "PUBLISHED", new=self.root / "missing")
        check = self.p(ingress, "verify")
        ingress.main("--verify")
        self.assertEqual(check.call_args.args[:2], (21001, set()))
        self.assertNotIn("svps3xui0", ingress.nft_rules(21001, set(), containers=False))

    def test_extend_base_and_retry_reuses_ssh_and_allocated_ports(self):
        self.p(provision, "event")
        self.p(provision, "docker_reserved_ports", return_value=set())
        path = self.root / "ports.json"
        base = provision.assigned_ports(path, 22, apps=[])
        self.assertEqual(set(base), {"ssh"})
        with occupied_tcp_port() as port:
            with self.assertRaisesRegex(ValueError, "VPN"):
                provision.assigned_ports(path, None, port, extend=True)
        self.assertEqual(json.loads(path.read_text()), base)
        expanded = provision.assigned_ports(path, None, extend=True)
        self.assertEqual(expanded["ssh"], base["ssh"])
        self.assertEqual(set(expanded), {"ssh", "inbound", "panel"})
        self.assertEqual(provision.assigned_ports(path, None, extend=True), expanded)

    def test_base_package_plan_excludes_docker_git_and_panel(self):
        self.p(provision, "update_apt_indexes")
        self.p(provision, "select_docker_packages", side_effect=AssertionError("Docker in base install"))
        run = self.p(provision, "command", return_value="")
        provision.preflight_os_packages("debian", "trixie", "amd64", base_only=True)
        installed = next(c.args for c in run.call_args_list if "--download-only" in c.args and "install" in c.args)
        self.assertIn("fail2ban", installed)
        self.assertNotIn("git", installed)
        self.assertNotIn("qrencode", installed)
        self.assertTrue(any("upgrade" in c.args for c in run.call_args_list))

    def test_retry_reports_previously_reserved_inbound_and_rejects_only_the_new_request(self):
        path = self.root / "ports.json"
        ports = {"ssh": 22001, "panel": 26200, "inbound": 29956}
        path.write_text(json.dumps(ports))
        report = self.p(provision, "event")
        with self.assertRaisesRegex(ValueError, "29956"):
            provision.assigned_ports(path, None, 443, extend=True)
        report.assert_called_once_with(port_rejected={"app": "3x-ui", "role": "inbound", "port": 443})
        self.assertEqual(json.loads(path.read_text()), ports)
        for choice in (None, 29956):
            self.assertEqual(provision.assigned_ports(path, None, choice, extend=True), ports)

    def test_panel_digest_retains_legacy_value_and_rejects_unapproved_drift(self):
        state = dict(username="operator", user_password="legacy", db="x" * 36, panel_path="/fixture/",
                     apps=["3x-ui"])
        req = {"state": state}
        platform = ("debian", "bookworm", "amd64")
        record, _, _ = provision.application_plan(req, platform)
        expected = hashlib.sha256(json.dumps([state["db"], "/fixture/", "legacy"]).encode()).hexdigest()
        self.assertEqual(record["settings_digests"]["3x-ui"], expected)
        self.data.mkdir(parents=True)
        (self.data / "applications.json").write_text(json.dumps(record))
        state["panel_password"] = "separate"
        with self.assertRaisesRegex(ValueError, "settings differ"):
            provision.application_plan(req, platform)
        state.update(user_password="changed", panel_password="legacy")
        self.assertEqual(provision.application_plan(req, platform)[0], record)

    def test_configured_stack_starts_only_stopped_containers_before_checks(self):
        host = Mock(DATA=self.data)
        host.tr = provision.tr
        app = provision_3xui.Application(host, {"state": {"username": "operator", "user_password": "example"}},
                                        "debian", "trixie", "amd64")
        ports = {"panel": 26200, "inbound": 443}
        for stopped in ({"postgres"}, {"3xui"}, {"postgres", "3xui"}, set()):
            with self.subTest(stopped=sorted(stopped)):
                remaining = set(stopped)
                started = []

                def compose(verb, *args, **kwargs):
                    if verb == "ps":
                        self.assertEqual(args, ("--all", "--status", "exited", "--services", "postgres", "3xui"))
                        host.check_stack_credentials.assert_called_with(app.state, ports)
                        return "\n".join(sorted(remaining))
                    self.assertEqual(verb, "start")
                    for service in args:
                        remaining.remove(service)
                        started.append(service)

                host.compose.side_effect = compose
                host.wait_database.side_effect = lambda: self.assertNotIn("postgres", remaining)
                host.wait_panel.side_effect = lambda *args: self.assertFalse(remaining)
                app.verify(ports)
                self.assertEqual(started, [s for s in ("postgres", "3xui") if s in stopped])

    def test_reused_docker_must_be_persistently_enabled(self):
        host = Mock(APP_PACKAGES=("git",))
        host.major_version.return_value = 28
        app = provision_3xui.Application(host, {"state": {}}, "debian", "trixie", "amd64")
        for initial in ("disabled", "enabled-runtime", "enabled"):
            with self.subTest(initial=initial):
                enabled = initial
                changes = []

                def command(*args, **kwargs):
                    nonlocal enabled
                    if args in (("docker", "buildx", "version"), ("systemctl", "is-active", "--quiet", "docker.service")):
                        return 0
                    if args == ("systemctl", "is-enabled", "docker.service"):
                        return enabled
                    self.assertEqual(args, ("systemctl", "enable", "docker.service"))
                    changes.append(args)
                    enabled = "enabled"

                host.command.side_effect = command
                self.assertTrue(app.dependency_ready("docker"))
                self.assertEqual(enabled, "enabled")
                self.assertEqual(len(changes), int(initial != "enabled"))

        host.tr = provision.tr
        host.command.side_effect = lambda *args, **kwargs: "static" if "is-enabled" in args else 0
        with self.assertRaisesRegex(RuntimeError, "enable Docker"):
            app.dependency_ready("docker")

    def fixture_host(self):
        self.data.mkdir(parents=True)
        (self.root / "run/systemd/system").mkdir(parents=True)
        (self.root / "etc/ssh").mkdir(parents=True)
        (self.root / "etc/os-release").write_text("ID=debian\nVERSION_CODENAME=trixie\n")
        (self.root / "etc/ssh/ssh_host_ed25519_key.pub").write_text("fixture")
        (self.data / "installation").write_text("example")
        (self.data / "username").write_text("operator")
        (self.data / "ports.json").write_text('{"ssh":22001}')
        (self.data / "install.lock").touch()
        self.p(provision, "Path", side_effect=lambda path: self.root / str(path).lstrip("/"))
        # Atomic replaces real temporary files inside the fixture.
        native_atomic = provision.atomic
        def write(path, *args):
            with patch.object(provision, "Path", Path):
                native_atomic(path, *args)
        self.p(provision, "atomic", side_effect=write)
        self.p(provision.shutil, "which", side_effect=lambda tool: tool != "docker")
        self.p(provision.os, "geteuid", return_value=0, create=True)
        self.p(provision.os, "umask")
        self.p(provision.sys, "stdin", new=SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n")))
        self.commands = []
        self.ssh_jail_status = Mock(return_value=0)
        def run(*args, **options):
            self.commands.append(args)
            if args[:2] == ("dpkg", "--print-architecture"):
                return "amd64"
            if args == ("fail2ban-client", "status", "sshd"):
                return self.ssh_jail_status()
            return "" if options.get("capture") else 0
        self.p(provision, "command", side_effect=run)
        self.p(provision, "apt_daily_session", side_effect=contextlib.nullcontext)
        self.p(provision, "protect_package_firewall", side_effect=contextlib.nullcontext)
        self.events = []
        self.p(provision, "event", side_effect=lambda **ev: self.events.append(ev))
        self.stack.enter_context(patch.dict(sys.modules, {
            "pwd": SimpleNamespace(getpwall=list), "grp": SimpleNamespace(getgrall=list),
            "fcntl": SimpleNamespace(flock=lambda *_: None, LOCK_EX=2, LOCK_NB=4)}))
        return {"state": {"installation": "example", "username": "operator", "apps": [],
                          "root": "r" * 36, "user_password": "u" * 36, "ports": {"ssh": 22001}},
                "bootstrap_user": "root", "initial_port": 22, "pub": "ssh-ed25519 AAAA",
                "public_ip": "203.0.113.10", "speedtest": False, "resume": True}

    def base_resume_request(self):
        req = self.fixture_host()
        for name in ("ensure_resolved", "secure_ingress", "validate_sshd"):
            self.p(provision, name)
        self.p(provision, "prepare_ssh", return_value=True)
        self.p(provision, "prepare_system", return_value=None)
        return req

    def test_resume_scopes_the_security_mirror_to_the_selected_ubuntu_run(self):
        req = self.fixture_host()
        (self.root / "etc/os-release").write_text("ID=ubuntu\nVERSION_CODENAME=noble\n")
        self.p(provision.sys, "stdin", new=SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\nPORTS OK\n")))
        suites = []

        def stop_before_cutover(*args):
            suites.append(provision.APT_SECURITY_SUITE.get())
            return False

        self.p(provision, "prepare_ssh", side_effect=stop_before_cutover)
        for enabled in (True, False):
            req["apt_security_mirror"] = enabled
            provision.deploy(req)
            self.assertIsNone(provision.APT_SECURITY_SUITE.get())
        self.assertEqual(suites, ["noble", None])

    def test_resuming_base_waits_for_ssh_jail_and_completes_without_app_work(self):
        req = self.base_resume_request()
        self.ssh_jail_status.side_effect = [RuntimeError("Failed to access socket"),
                                            RuntimeError("Jail 'sshd' does not exist"), 0]
        self.p(provision.time, "sleep")
        for name in ("select_docker_packages", "build_stack", "install_desktop_access", "panel_source"):
            self.p(provision, name, side_effect=AssertionError("app work in base"))
        provision.deploy(req)
        self.assertEqual(self.ssh_jail_status.call_count, 3)
        self.assertEqual(self.commands.count(("systemctl", "restart", "fail2ban")), 1)
        self.assertEqual((self.root / "etc/setup-vps-install-id").read_text().strip(), "example")
        self.assertEqual(json.loads((self.data / "applications.json").read_text())["apps"], [])
        self.assertIn({"ports": {"ssh": 22001}}, self.events)
        self.assertIn({"applied": True}, self.events)
        self.assertFalse(any("docker" in cmd for cmd in self.commands))

    def speedtest_host(self, *, adding=True, panel=False):
        req = self.fixture_host() if adding else self.base_resume_request()
        if adding:
            (self.root / "etc/setup-vps-install-id").write_text("example")
            req.update(operation="add_apps", app_ids=["speedtest", "speedtest"])
        apps = ["3x-ui"] if panel else []
        if panel:
            ports = {"ssh": 22001, "panel": 22002, "inbound": 443}
            (self.data / "ports.json").write_text(json.dumps(ports))
            req["state"].update(ports=ports, db="a" * 52, panel_path="/fixture/")
        (self.data / "applications.json").write_text(json.dumps({
            "apps": apps, "app_status": dict.fromkeys(apps, "verified"), "base_verified": adding}))
        req["state"]["apps"] = [*apps, "speedtest"]
        req["speedtest"] = True
        self.p(provision.sys, "stdin", new=SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n" * 5)))
        self.package = b"synthetic authenticated package"
        self.stack.enter_context(patch.dict(provision.SPEEDTEST_HASH, amd64=hashlib.sha256(self.package).hexdigest()))
        self.download = self.p(provision, "urlopen", side_effect=lambda *a, **k: io.BytesIO(self.package))
        self.versions = []
        self.version = "Speedtest by Ookla 1.2.0.84 (ea6b6773cf) Linux/x86_64-linux-musl"
        self.debs = []
        self.apt_error = None
        self.deb_status = ""
        self.deb_arch = "amd64"
        self.ca_status = "installed"
        self.p(provision, "Path", side_effect=lambda path: Path(path) if str(path).startswith(tempfile.gettempdir())
               else self.root / str(path).lstrip("/"))
        self.binary = self.root / "usr/bin/speedtest"
        self.binary.parent.mkdir(parents=True)
        self.p(provision.time, "sleep")

        def command(*args, **kw):
            self.commands.append(args)
            if args[:2] == ("dpkg", "--print-architecture"):
                return self.deb_arch
            if args[0] == "dpkg-query":
                return {"speedtest": self.deb_status, "ca-certificates": self.ca_status}.get(args[-1], "installed")
            if str(args[0]).endswith("/speedtest"):
                self.versions.append(args)
                if not self.binary.exists():
                    raise FileNotFoundError("missing command")
                return self.version
            if args[0] == "apt-get" and str(args[-1]).endswith(".deb") and "--download-only" not in args:
                self.debs.append(Path(args[-1]).read_bytes())
                if self.apt_error:
                    self.deb_status = "half-configured"
                    raise RuntimeError(self.apt_error)
                self.deb_status = "installed"
                if self.version is not None:
                    self.binary.touch()
            if args == ("dpkg", "--configure", "speedtest"):
                self.deb_status = "installed"
            if args == ("dpkg", "--remove", "speedtest"):
                self.deb_status = ""
            return "" if kw.get("capture") else 0
        self.p(provision, "command", side_effect=command)
        return req

    def app_status(self):
        return json.loads((self.data / "applications.json").read_text())["app_status"]

    def test_initial_speedtest_after_reboot_migrates_empty_plan_without_panel(self):
        req = self.speedtest_host(adding=False)
        with patch.object(hashlib, "sha256", wraps=hashlib.sha256) as digest:
            provision.Speedtest("amd64").preflight_sources()
            provision.deploy(req)
        self.assertEqual(sum(call.args == (self.package,) for call in digest.call_args_list), 2)
        self.assertEqual(self.app_status(), {"speedtest": "verified"})
        self.assertEqual(self.download.call_count, 1)
        self.assertEqual(self.debs, [self.package])
        self.assertEqual(self.versions, [("/usr/bin/speedtest", "--version")])
        self.assertFalse(any("docker" in command for command in self.commands))
        self.assertFalse(self.project.exists())
        self.assertIn({"ports": {"ssh": 22001}}, self.events)

    def test_minimal_host_waits_for_required_ca_bundle_before_fetching_ookla(self):
        req = self.speedtest_host(adding=False)
        self.ca_status = ""
        provision.Speedtest("amd64").preflight_sources()
        self.download.assert_not_called()
        self.ca_status = "installed"
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "verified"})
        self.assertEqual(self.download.call_count, 1)
        self.assertEqual(self.debs, [self.package])

    def test_failed_preflight_is_not_repeated_after_handoff_or_reboot(self):
        req = self.speedtest_host(adding=False)
        req["speedtest"] = False
        provision.deploy(req)
        self.download.assert_not_called()
        self.assertEqual(self.debs, [])
        self.assertEqual(self.versions, [])
        self.assertEqual(self.app_status(), {"speedtest": "failed"})
        self.assertIn({"applied": True}, self.events)

    def test_optional_failure_and_retry_after_lost_reply_preserve_configured_panel(self):
        req = self.speedtest_host(panel=True)
        self.download.side_effect = OSError("source unavailable")
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"3x-ui": "verified", "speedtest": "failed"})
        self.assertIn({"applied": True}, self.events)
        self.assertFalse(self.debs)
        self.download.side_effect = lambda *a, **k: io.BytesIO(self.package)
        provision.deploy(req)
        provision.deploy(req)  # The successful reply never reached the workstation.
        self.assertEqual(self.app_status(), {"3x-ui": "verified", "speedtest": "verified"})
        self.assertEqual(self.debs, [self.package])
        self.assertEqual(len(self.versions), 2)
        self.assertEqual(self.download.call_count, 2)
        self.assertEqual(json.loads((self.data / "ports.json").read_text()), req["state"]["ports"])
        self.assertFalse(any(c[0] in ("docker", "ufw", "nft", "systemctl") and c not in (
            ("nft", "-j", "list", "ruleset"), ("nft", "list", "tables"))
                             for c in self.commands))

    def test_joint_request_installs_once_and_rejects_corrupted_cache(self):
        req = self.speedtest_host(panel=True)
        req["app_ids"] = ["speedtest", "3x-ui", "speedtest"]
        (self.data / "panel-configured").write_text("fixture")
        self.configured_panel()
        provision.Speedtest("amd64").preflight_sources()
        cache, = self.data.glob("*.deb")
        cache.write_bytes(b"corrupted")
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"3x-ui": "verified", "speedtest": "verified"})
        self.assertEqual(self.debs, [self.package])
        self.assertEqual(len(self.versions), 1)
        self.assertEqual(self.download.call_count, 2)
        self.assertFalse(cache.exists())

    def test_unfinished_package_with_existing_binary_is_repaired_before_verification(self):
        req = self.speedtest_host()
        self.binary.touch()
        self.deb_status = "unpacked"
        provision.deploy(req)
        self.assertEqual(self.deb_status, "installed")
        self.assertEqual(self.app_status(), {"speedtest": "verified"})
        self.assertEqual((self.download.call_count, self.debs), (0, []))

    def test_manual_install_is_verified_even_without_package_metadata(self):
        req = self.speedtest_host()
        self.binary.touch()
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "verified"})
        self.assertEqual(self.versions, [("/usr/bin/speedtest", "--version")])
        self.assertEqual((self.download.call_count, self.debs), (0, []))
        self.binary.unlink()  # A saved success must not hide a missing binary.
        provision.deploy(req)
        self.assertEqual(self.debs, [self.package])
        self.assertEqual(self.app_status(), {"speedtest": "verified"})

    def test_invalid_or_missing_ookla_version_never_marks_installed(self):
        req = self.speedtest_host()
        for version in (None, "speedtest-cli 2.1.3", "Not Speedtest by Ookla 1.2", "Speedtest by Ookla"):
            with self.subTest(version=version):
                self.version = version
                self.binary.unlink(missing_ok=True)
                self.deb_status = ""
                provision.deploy(req)
                self.assertEqual(self.app_status(), {"speedtest": "failed"})
                self.assertEqual(self.events[-1], {"applied": True})
        self.assertEqual(len(self.debs), 4)
        self.assertEqual(len(self.versions), 4)

    def test_optional_apt_interruption_repairs_only_the_package_and_allows_retry(self):
        req = self.speedtest_host()
        self.apt_error = "dpkg interrupted"
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "failed"})
        self.assertNotEqual(self.deb_status, "half-configured")
        self.assertNotIn(("dpkg", "--configure", "-a"), self.commands)
        self.assertEqual(self.events[-1], {"applied": True})
        self.apt_error = None
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "verified"})
        self.assertEqual(self.download.call_count, 1)

    def test_unsupported_speedtest_architecture_and_package_lock_are_optional(self):
        req = self.speedtest_host()
        self.deb_arch = "riscv64"
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "failed"})
        self.assertEqual(self.download.call_count, 0)
        self.deb_arch = "amd64"
        self.ca_status = "installed"
        self.p(provision, "apt_daily_session", side_effect=BlockingIOError("locked"))
        provision.deploy(req)
        self.assertEqual(self.app_status(), {"speedtest": "failed"})
        self.assertEqual(self.events[-1], {"applied": True})
        self.assertFalse(self.debs)

    def test_unavailable_ssh_jail_stops_base_verification_with_the_client_error(self):
        req = self.base_resume_request()
        self.ssh_jail_status.side_effect = RuntimeError("Jail 'sshd' does not exist")
        elapsed = 0

        def sleep(seconds):
            nonlocal elapsed
            elapsed += seconds
            self.assertLessEqual(elapsed, 30)

        self.p(provision.time, "monotonic", side_effect=lambda: elapsed)
        self.p(provision.time, "sleep", side_effect=sleep)
        with self.assertRaisesRegex(RuntimeError, "Jail 'sshd' does not exist"):
            provision.deploy(req)
        self.assertGreater(elapsed, 0)
        self.assertFalse(json.loads((self.data / "applications.json").read_text()).get("base_verified"))
        self.assertFalse((self.root / "etc/setup-vps-install-id").exists())
        self.assertNotIn({"applied": True}, self.events)

    def test_add_docker_after_disabling_failed_speedtest(self):
        self.data.mkdir(parents=True)
        req = {"state": {"apps": ["docker"]}, "app_ids": ["docker"]}
        platform = ("debian", "bookworm", "amd64")
        for status in ("verified", "pending", "failed"):
            (self.data / "applications.json").write_text(json.dumps({
                "apps": ["speedtest"], "app_status": {"speedtest": status}}))
            if status != "failed":
                with self.assertRaisesRegex(ValueError, "plan"):
                    provision.application_plan(req, platform, adding=True)
                continue
            record, handlers, roles = provision.application_plan(req, platform, adding=True)
            self.assertEqual(record["apps"], ["docker"])
            self.assertEqual(record["app_status"], {"docker": "pending"})
            self.assertEqual(list(handlers), ["docker"])

    def test_addition_requires_both_completed_installation_and_saved_username(self):
        req = self.fixture_host()
        req.update(operation="add_apps", app_ids=["3x-ui"])
        req["state"].update(apps=["3x-ui"], db="a" * 52, panel_path="/panel/")
        for marker, username in (("other", "operator"), ("example", "someone")):
            with self.subTest(marker=marker, username=username):
                (self.root / "etc/setup-vps-install-id").write_text(marker)
                (self.data / "username").write_text(username)
                with self.assertRaisesRegex(ValueError, "installation"):
                    provision.deploy(req)
                self.assertFalse((self.data / "applications.json").exists())
                self.assertEqual(json.loads((self.data / "ports.json").read_text()), {"ssh": 22001})

    def test_addition_rechecks_verified_app_without_package_or_ssh_changes(self):
        req = self.fixture_host()
        (self.root / "etc/setup-vps-install-id").write_text("example")
        ports = {"ssh": 22001, "panel": 22002, "inbound": 443}
        (self.data / "ports.json").write_text(json.dumps(ports))
        (self.data / "panel-configured").write_text("fixture")
        (self.data / "applications.json").write_text(json.dumps({
            "apps": ["3x-ui"], "app_status": {"3x-ui": "verified"}}))
        req.update(operation="add_apps", app_ids=["3x-ui"])
        req["state"].update(apps=["3x-ui"], db="a" * 52, panel_path="/panel/")
        for name in ("prepare_system", "prepare_ssh", "secure_ingress", "packages", "build_stack"):
            self.p(provision, name, side_effect=AssertionError("unexpected reinstall"))
        verify = self.configured_panel()
        provision.deploy(req)
        self.assertTrue(verify.called)
        self.assertIn({"applied": True}, self.events)

    def configured_panel(self):
        self.project.mkdir(parents=True)
        (self.project / ".env").write_text("POSTGRES_PASSWORD=" + "a" * 52 + "\nPANEL_PORT=22002\nXRAY_PORT=443\n")
        self.p(provision, "find_compose", return_value=("docker", "compose"))
        self.p(provision, "wait_database")
        self.p(provision, "wait_panel")
        self.p(provision, "check_database")
        self.p(provision, "check_publications")
        self.p(provision, "verify_security")
        return self.p(provision, "report_ingress")

    def test_busy_explicit_port_releases_uncommitted_addition(self):
        req = self.fixture_host()
        (self.root / "etc/setup-vps-install-id").write_text("example")
        (self.data / "applications.json").write_text('{"apps":[],"app_status":{},"base_verified":true}')
        req.update(operation="add_apps", app_ids=["3x-ui"])
        req["state"].update(apps=["3x-ui"], db="a" * 52, panel_path="/panel/")
        with occupied_tcp_port() as port:
            req["vpn_port"] = port
            with self.assertRaisesRegex(ValueError, "VPN"):
                provision.deploy(req)
        self.assertEqual(json.loads((self.data / "applications.json").read_text())["apps"], [])
        self.assertEqual(json.loads((self.data / "ports.json").read_text()), {"ssh": 22001})
        self.assertIn({"port_rejected": {"app": "3x-ui", "role": "inbound", "port": req["vpn_port"]}}, self.events)

    def test_shared_dependency_and_independent_modules_survive_an_uncertain_reply(self):
        req = self.fixture_host()
        (self.root / "etc/setup-vps-install-id").write_text("example")
        (self.data / "applications.json").write_text('{"apps":[],"app_status":{},"base_verified":true}')
        source = Path(provision.__file__).parents[1].joinpath("applications.py").read_text(encoding="utf8")
        source += '''
for name in ("alpha", "beta"):
    APPLICATIONS[name] = Application(name, (name,name), dependencies=("fixture",),
                                     ports=(name,), server_module=name)
'''
        module = """
class Application:
    def __init__(self, host, request, *platform):
        self.host = host
    def settings_digest(self): return 'fixture'
    def configured(self): return (self.host.DATA / NAME).exists()
    def check_destination(self): pass
    def prepare_firewall(self, ports): pass
    def preflight_dependency(self, dependency, adding): pass
    def dependency_ready(self, dependency): return (self.host.DATA / 'dependency').exists()
    def install_dependency(self, dependency):
        with (self.host.DATA / 'dependency').open('a') as f: f.write(dependency + '\\n')
    def preflight_sources(self): pass
    def install(self, ports, *, adding):
        self.host.atomic(self.host.DATA / NAME, str(ports[NAME]))
        if NAME == 'alpha': raise OSError('transport lost')
    def verify(self, ports):
        assert int((self.host.DATA / NAME).read_text()) == ports[NAME]
    def enable_management(self): pass
"""
        req.update(operation="add_apps", application_source=source, app_ids=["alpha", "beta"],
                   app_modules={name: f"NAME={name!r}\n" + module for name in ("alpha", "beta")})
        req["state"]["apps"] = ["alpha", "beta"]
        with self.assertRaisesRegex(OSError, "transport lost"):
            provision.deploy(req)
        first_ports = json.loads((self.data / "ports.json").read_text())
        self.assertEqual(first_ports["ssh"], 22001)
        self.assertEqual(set(first_ports), {"ssh", "alpha", "beta"})
        self.p(provision.sys, "stdin", new=SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n")))
        provision.deploy(req)
        self.assertEqual(json.loads((self.data / "ports.json").read_text()), first_ports)
        self.assertEqual(json.loads((self.data / "applications.json").read_text())["app_status"],
                         {"alpha":"verified", "beta":"verified"})
        self.assertEqual((self.data / "dependency").read_text(), "fixture\n")

    def test_docker_nat_conflict_replaces_only_the_new_publication(self):
        self.p(provision.shutil, "which", return_value="/usr/bin/docker")
        self.p(provision, "command", side_effect=[0, "other-container",
              '{"80/tcp":[{"HostPort":"20443","HostIp":"0.0.0.0"}]}'])
        self.p(provision, "event")
        path = self.root / "ports.json"
        path.write_text('{"ssh":21001}')
        ports = provision.assigned_ports(path, None, 20443, extend=True)
        self.assertEqual(ports["ssh"], 21001)
        self.assertNotIn(20443, ports.values())
        self.assertEqual(json.loads(path.read_text()), ports)

    def test_explicit_docker_conflict_retries_are_bounded(self):
        self.p(provision, "docker_reserved_ports", return_value={20443, 10001})
        random = self.p(provision.secrets, "randbelow", return_value=0)
        path = self.root / "ports.json"
        with self.assertRaises(RuntimeError):
            provision.assigned_ports(path, 22, 20443)
        self.assertFalse(path.exists())
        self.assertLessEqual(random.call_count, 256)

    def test_udp_only_publication_does_not_consume_a_tcp_port(self):
        self.p(provision.shutil, "which", return_value="/usr/bin/docker")
        self.p(provision, "command", side_effect=[0, "other",
              '{"80/udp":[{"HostPort":"23456","HostIp":"::"}]}'])
        self.p(provision, "probe_port")
        ports = provision.assigned_ports(self.root / "ports.json", 22, 23456)
        self.assertEqual(ports["inbound"], 23456)

    def test_database_using_host_network_fails_isolation_check_even_without_published_ports(self):
        ports = {"ssh": 22001, "panel": 22002, "inbound": 443}
        self.p(provision, "compose", side_effect=["panel", "db"])
        bindings = {"22002/tcp": [{"HostIp":"127.0.0.1","HostPort":"22002"}],
                    "443/tcp": [{"HostIp":"0.0.0.0","HostPort":"443"}]}
        self.p(provision, "command", side_effect=[json.dumps(bindings), '{}'])
        self.p(provision, "uses_ingress_bridge", side_effect=lambda container: container == "panel")
        with self.assertRaisesRegex(RuntimeError, "bridge"):
            provision.check_publications(ports)
