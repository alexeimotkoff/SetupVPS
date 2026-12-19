import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import setup_vps
from tests.profile_store import use_test_keyring
from setupvps import applications, installer, openssh, profiles
from setupvps.log import RunLog
from setupvps.server import provision


class ApplicationsTests(unittest.TestCase):
    def setUp(self):
        use_test_keyring(self)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = patch.object(Path, "home", return_value=Path(directory.name))
        home.start()
        self.addCleanup(home.stop)

    def command(self, *arguments, answers=()):
        argv = ["setup.cmd", "--lang", "en", *arguments]
        with patch.object(setup_vps.sys, "argv", argv), \
                patch("builtins.input", side_effect=answers) as prompts, \
                patch.object(setup_vps, "install") as install, \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            code = setup_vps.main()
        return code, install, prompts, errors.getvalue()

    def test_omitting_apps_in_argument_mode_leaves_legacy_default(self):
        code, install, _, error = self.command("203.0.113.10", "--alias", "demo")
        self.assertEqual(code, 0, error)
        self.assertIsNone(install.call_args.args[0].apps)

    def test_explicit_base_rejects_panel_options_before_installing(self):
        code, install, _, error = self.command(
            "203.0.113.10", "--alias", "demo", "--apps", "none", "--vpn-port", "443"
        )
        self.assertEqual(code, 1)
        self.assertIn("3x-ui", error)
        install.assert_not_called()

    def test_empty_interactive_catalog_skips_panel_questions(self):
        code, install, prompts, error = self.command(
            answers=["203.0.113.10", "demo", "", "", ""]
        )
        self.assertEqual(code, 0, error)
        self.assertEqual(install.call_args.args[0].apps, [])
        self.assertEqual(prompts.call_count, 5)

    def test_console_catalog_supports_independent_and_combined_selection(self):
        extra = applications.Application("diagnostics", ("Диагностика", "Diagnostics"))
        with patch.dict(applications.APPLICATIONS, {"diagnostics": extra}), contextlib.redirect_stdout(io.StringIO()):
            for selection, settings, expected in (
                ("2", [], ["speedtest"]),
                ("2,1,2", ["443", "/fixture/"], ["3x-ui", "speedtest"]),
                ("3", [], ["docker"]),
                ("4", [], ["diagnostics"]),
                ("4,1", ["443", "/fixture/"], ["3x-ui", "diagnostics"]),
            ):
                with self.subTest(selection=selection):
                    code, install, _, error = self.command(
                        answers=["203.0.113.10", "demo", "", "", selection, *settings]
                    )
                    self.assertEqual(code, 0, error)
                    self.assertEqual(install.call_args.args[0].apps, expected)

    def test_all_eight_plans_preserve_catalog_order_and_implicit_dependency(self):
        for mask in range(8):
            apps = [name for n, name in enumerate(("3x-ui", "speedtest", "docker")) if mask & 1 << n]
            with self.subTest(apps=apps):
                code, install, _, error = self.command(
                    "203.0.113.10", "--alias", "demo", "--apps", ",".join(reversed(apps * 2)) or "none",
                    "--reboot", "defer")
                self.assertEqual(code, 0, error)
                self.assertEqual(install.call_args.args[0].apps, apps)
                self.assertEqual(provision.port_roles(apps),
                                 ["ssh", "panel", "inbound"] if mask & 1 else ["ssh"])
                state = {"apps": apps}
                for app in apps:
                    installer.prepare_app_credentials(state, app, {})
                self.assertEqual("db" in state, bool(mask & 1))

    def test_explicit_choices_are_normalized_before_install(self):
        for flags, expected in (
            (["--apps", "none"], []),
            (["--apps", "3x-ui"], ["3x-ui"]),
            (["--apps", "speedtest,speedtest", "--speedtest"], ["speedtest"]),
            (["--apps", "speedtest,3x-ui"], ["3x-ui", "speedtest"]),
            (["--apps", "3x-ui,speedtest"], ["3x-ui", "speedtest"]),
            (["--apps", "3x-ui", "--speedtest"], ["3x-ui", "speedtest"]),
            (["--apps", "speedtest", "--apps", "3x-ui"], ["3x-ui", "speedtest"]),
        ):
            with self.subTest(flags=flags):
                code, start, _, error = self.command("203.0.113.10", "--alias", "demo", *flags)
                self.assertEqual(code, 0, error)
                self.assertEqual(start.call_args.args[0].apps, expected)

    def test_contradictions_and_invalid_ids_fail_before_access(self):
        for flags in (["--apps", "none", "--speedtest"], ["--apps", "speedtest", "--no-speedtest"],
                      ["--no-speedtest", "--speedtest"], ["--speedtest", "--no-speedtest"],
                      ["--apps", "none", "--apps", "3x-ui"], ["--apps", "unknown", "--apps", "none"],
                      ["--apps", "speedtest", "--panel-path", "/test/"], ["--apps", "speedtest,"],
                      ["--apps", "none,speedtest"], ["--apps", "3x-ui,unknown"]):
            with self.subTest(flags=flags):
                code, start, _, error = self.command("203.0.113.10", "--alias", "demo", *flags)
                self.assertEqual(code, 1, error)
                start.assert_not_called()
                self.assertFalse((Path.home() / ".ssh").exists())

    def test_base_login_details_have_no_panel_or_vpn_forward(self):
        state = {
            "apps": [], "verified": True, "host": "203.0.113.10", "username": "operator",
            "user_password": "example-password", "root": "example-root",
            "ports": {"ssh": 24521}, "layout": 4, "installation": "12345678-1234-4abc-8def-123456789abc",
        }
        report = installer.receipt("demo", state["host"], "ssh_demo", state)
        self.assertIn("24521/tcp", report)
        self.assertIn("ssh demo", report)
        self.assertNotIn("3x-ui", report)
        self.assertNotIn(" -L ", report)
        self.assertNotIn("LocalForward", profiles.alias_block("demo", state["host"], "ssh_demo", state["ports"], state))

    def test_new_base_profile_does_not_generate_panel_settings_or_credentials(self):
        private = Path.home() / ".ssh/vps-setup"
        args = SimpleNamespace(host="203.0.113.10", alias="demo", username="operator",
                               bootstrap_user="root", initial_port=22, apps=[])
        with RunLog(private, "demo") as log, \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", side_effect=ValueError("stop before remote connection")), \
                self.assertRaisesRegex(ValueError, "stop before remote connection"):
            installer.install(args, log)
        state = profiles.read_state(private / "demo.state")
        self.assertEqual(state["apps"], [])
        self.assertEqual(state["app_status"], {})
        self.assertNotIn("panel_path", state)
        self.assertNotIn("db", state)
        self.assertNotIn("vpn_port", state)
        self.assertNotIn("panel_password", state)

    def test_cli_interrupted_on_nonstandard_provider_port_keeps_backup_pin(self):
        private = Path.home() / ".ssh/vps-setup"
        args = SimpleNamespace(host="203.0.113.10", alias="demo", username="operator",
                               bootstrap_user="root", initial_port=2222, apps=[])
        with RunLog(private, "demo", lambda _: None) as log, \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", return_value="ssh-ed25519 AAAA"), \
                patch.object(installer, "provision", side_effect=ConnectionError), self.assertRaises(ConnectionError):
            installer.install(args, log)
        state = profiles.read_state(private / "demo.state")
        self.assertEqual(state.get("desktop", {}).get("initial_port", 22), 2222)
        key = private.parent / profiles.identity_relative("demo", state)
        key.write_bytes(b"fixture")
        key.with_name("known_hosts").write_text("[203.0.113.10]:2222 ssh-ed25519 AAAA\n")
        args.initial_port = 2223
        with RunLog(private, "demo", lambda _: None) as log, \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", return_value=state["key"]), \
                patch.object(installer, "provision", side_effect=ConnectionError), self.assertRaises(ConnectionError):
            installer.install(args, log)
        self.assertEqual(profiles.read_state(private / "demo.state")["desktop"]["initial_port"], 2222)

    def test_only_new_panel_plans_get_separate_credentials_before_ssh(self):
        private = Path.home() / ".ssh/vps-setup"
        for index, apps in enumerate((["speedtest"], ["3x-ui"], ["3x-ui", "speedtest"])):
            alias = f"demo{index}"
            args = SimpleNamespace(host="203.0.113.10", alias=alias, username="operator",
                                   bootstrap_user="root", initial_port=22, apps=apps)
            with RunLog(private, alias, lambda _: None) as log, \
                    patch.object(openssh, "ssh_config", return_value={}), \
                    patch.object(openssh, "public_key", side_effect=ValueError("before SSH")), \
                    self.assertRaisesRegex(ValueError, "before SSH"):
                installer.install(args, log)
            state = profiles.read_state(private / (alias + ".state"))
            self.assertEqual("panel_password" in state, "3x-ui" in apps)
            if "3x-ui" in apps:
                password = state["panel_password"]
                self.assertNotIn(password, (state["user_password"], state["root"], state["db"]))
                self.assertNotIn(password, log.clean("failure " + password))
                self.assertNotIn(password, log.path.read_text(encoding="utf8"))

    def test_interactive_resume_uses_saved_plan_without_new_selection(self):
        private = Path.home() / ".ssh/vps-setup"
        private.mkdir(parents=True)
        profiles.save_state(private / "demo.state", {"apps": []})
        code, install, prompts, error = self.command(answers=["203.0.113.10", "demo", "", ""])
        self.assertEqual(code, 0, error)
        self.assertIsNone(install.call_args.args[0].apps)
        self.assertEqual(prompts.call_count, 4)

    def base_profile(self):
        sshdir = Path.home() / ".ssh"
        private = sshdir / "vps-setup"
        state = {
            "host": "203.0.113.10", "username": "operator", "user_password": "example-password",
            "root": "example-root", "installation": "12345678-1234-4abc-8def-123456789abc",
            "layout": 4, "key": "ssh-ed25519 AAAA", "strict_ssh": True, "ports": {"ssh": 24521},
            "apps": [], "app_status": {}, "base_verified": True, "verified": True,
        }
        key = profiles.identity_relative("demo", state)
        identity = sshdir / key
        identity.parent.mkdir(parents=True)
        identity.write_bytes(b"fixture key")
        pin = identity.with_name("known_hosts")
        pin.write_bytes(b"fixture host key")
        profile = private / "demo.state"
        profiles.save_state(profile, state)
        config = sshdir / "config"
        original = profiles.alias_block("demo", state["host"], key, state["ports"], state)
        original = original.replace("Host *\n", "    LocalForward 31700 127.0.0.1:8000\nHost *\n")
        config.write_text(original + "Host other\n    HostName example.com\n", encoding="utf8")
        return profile, config, identity, pin

    def test_server_recovery_cannot_expand_the_saved_plan_before_import(self):
        profile, config, _, _ = self.base_profile()
        state = profiles.read_state(profile)
        state["server_recovery"] = {"phase": "setup", "archive": "a" * 64, "digest": "b" * 64}
        profiles.save_state(profile, state)
        before = profile.read_bytes(), config.read_bytes()
        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=state["key"].encode()), \
                patch.object(installer, "verify_alias_config"), patch.object(installer, "verify_alias_login"), \
                patch.object(installer, "provision", side_effect=ConnectionError) as deploy, \
                self.assertRaises(ValueError):
            installer.add_applications("demo", ["docker"], log)
        deploy.assert_not_called()
        self.assertEqual((profile.read_bytes(), config.read_bytes()), before)

    def test_server_recovery_preserves_a_failed_optional_app_until_import(self):
        profile, _, _, _ = self.base_profile()
        state = profiles.read_state(profile)
        state.update(apps=["speedtest"], speedtest=True, app_status={"speedtest": "failed"},
                     speedtest_status="failed", server_recovery={"phase": "setup", "speedtest": "failed"})
        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=state["key"].encode()), \
                patch.object(installer, "verify_alias_config"), patch.object(installer, "verify_alias_login"), \
                patch.object(installer, "provision", side_effect=ConnectionError) as deploy:
            profiles.save_state(profile, state)
            before = profile.read_bytes()
            with self.assertRaises(ValueError):
                installer.add_applications("demo", ["speedtest"], log)
            deploy.assert_not_called()
            self.assertEqual(profile.read_bytes(), before)
            state["server_recovery"]["speedtest"] = "verified"
            profiles.save_state(profile, state)
            with self.assertRaises(ConnectionError):
                installer.add_applications("demo", ["speedtest"], log)
            deploy.assert_called_once()

    def test_resume_distinguishes_legacy_empty_and_unverified_plans(self):
        for state, planned, installed in (
            ({"verified": True}, ("3x-ui",), ("3x-ui",)),
            ({"verified": True, "apps": []}, (), ()),
            ({"verified": True, "apps": ["3x-ui"], "app_status": {"3x-ui": "installed"}}, ("3x-ui",), ()),
            ({"verified": True, "apps": ["3x-ui"], "app_status": {"3x-ui": "verified"}}, ("3x-ui",), ("3x-ui",)),
            ({"verified": True, "speedtest": True}, ("3x-ui", "speedtest"), ("3x-ui",)),
            ({"verified": True, "speedtest": False}, ("3x-ui",), ("3x-ui",)),
            ({"apps": [], "speedtest": True, "speedtest_status": "pending"}, ("speedtest",), ()),
            ({"apps": [], "speedtest": True, "speedtest_status": "failed"}, ("speedtest",), ()),
            ({"apps": ["speedtest"], "app_status": {"speedtest": "verified"}}, ("speedtest",), ("speedtest",)),
            ({"apps": ["speedtest"], "app_status": {"speedtest": "verified"}, "speedtest_status": "failed"},
             ("speedtest",), ()),
        ):
            with self.subTest(state=state):
                self.assertEqual(applications.planned_apps(state), planned)
                self.assertEqual(applications.installed_apps(state), installed)

    def test_add_speedtest_lost_reply_failure_and_retry_keep_access_and_panel(self):
        profile, config, identity, pin = self.base_profile()
        original = profiles.read_state(profile)
        original.update(ports=dict(original["ports"], inbound=1443, panel=24222, local=24223),
                        db="d" * 36, panel_path="/fixture/", speedtest=True)
        # A pre-catalog profile must retain its verified panel when migrated.
        del original["apps"], original["app_status"]
        profiles.save_state(profile, original)
        original_files = [path.read_bytes() for path in (config, identity, pin)]
        requests = []

        class Pipe(io.BytesIO):
            def close(self):
                pass

        def ssh(*args, **kwargs):
            pipe = Pipe()
            requests.append(pipe)
            reply = [None, {"error": "download failed"}, {"version": "Speedtest by Ookla 1.2.0"}][len(requests)-1]
            events = [{"ports": {"ssh": 24521, "inbound": 1443, "panel": 24222}, "apps": ["3x-ui", "speedtest"]}]
            if reply:
                events.extend([{"speedtest": reply}, {"applied": True}])
            output = f"SETUPVPS-SU {original['installation']}\nSETUPVPS-READY\n".encode()
            output += b"".join(b"SETUPVPS " + json.dumps(item).encode() + b"\n" for item in events)
            return SimpleNamespace(stdin=pipe, stdout=io.BytesIO(output), wait=lambda timeout=None: 0 if reply else 255)

        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=original["key"].encode()), \
                patch.object(installer, "verify_alias_login"), patch.object(installer, "verify_alias_config"), \
                patch.object(installer.subprocess, "Popen", side_effect=ssh):
            with self.assertRaisesRegex(ValueError, "255"):
                installer.add_applications("demo", ["speedtest"], log)
            self.assertEqual(applications.installed_apps(profiles.read_state(profile)), ("3x-ui",))
            failed = installer.add_applications("demo", ["speedtest", "speedtest"], log)
            self.assertTrue(failed["verified"])
            self.assertEqual(failed["speedtest_status"], "failed")
            self.assertEqual(applications.installed_apps(failed), ("3x-ui",))
            installer.add_applications("demo", ["speedtest"], log)
        saved = profiles.read_state(profile)
        self.assertEqual(applications.installed_apps(saved), ("3x-ui", "speedtest"))
        self.assertNotIn("speedtest_status", saved)
        for field in ("root", "db", "username", "installation", "ports", "user_password", "panel_path"):
            self.assertEqual(saved[field], original[field])
        self.assertEqual([path.read_bytes() for path in (config, identity, pin)], original_files)
        self.assertEqual(len(requests), 3)
        for pipe in requests:
            pipe.seek(0)
            pipe.readline()  # su password
            pipe.read(int(pipe.readline()))
            request = json.loads(pipe.readline())
            self.assertEqual(request["app_ids"], ["speedtest"])
            self.assertFalse({"db", "panel_path", "panel_password", "app_settings"} & request["state"].keys())
            self.assertNotIn("3x-ui", request["app_modules"])
            self.assertNotIn("compose_yaml", request)

    def test_cutover_without_ack_probes_both_markers_before_provider_fallback(self):
        profile, config, identity, pin = self.base_profile()
        original = dict(profiles.read_state(profile), base_verified=False, verified=False)
        profiles.save_state(profile, original)
        config.write_bytes(b"Host other\n    HostName example.com\n")
        args = SimpleNamespace(host=original["host"], alias="demo", username=None, initial_port=22,
                               bootstrap_user="root", bootstrap_key=None)
        probe = {"check_port": 24521, "final": True, "host_key": "ssh-ed25519 AAAA"}
        sessions, markers = [], []

        def ssh(resume, *events, code=0):
            output = b"SETUPVPS-READY\n" + b"".join(b"SETUPVPS " + json.dumps(e).encode() + b"\n" for e in events)
            process = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(output), wait=lambda timeout=None: code)
            sessions.append((resume, process))

        ssh(False, probe, code=255)  # PC saved cutover, server rolled back
        ssh(False, probe, {"handoff": True})
        ssh(True, probe, code=255)  # firewall proof reached the server, secured reply was lost
        ssh(True, probe, {"secured": True}, {"system_ready": "00000000-0000-4000-8000-000000000003"},
            {"applied": True})

        def start(command, **kwargs):
            resume, process = sessions.pop(0)
            self.assertIn(("operator" if resume else "root") + "@" + original["host"], command)
            return process

        def check(host, port, path, installation=None, *args, **kwargs):
            self.assertEqual((host, port, path), (original["host"], 24521, identity))
            if installation is None:
                return True
            self.assertEqual(installation, original["installation"])
            markers.append(kwargs.get("secured", False))
            return len(markers) == 4

        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", return_value=original["key"]), \
                patch.object(openssh, "check_key", side_effect=check), patch.object(openssh, "remember_host"), \
                patch.object(installer.subprocess, "Popen", side_effect=start), \
                patch.object(installer, "verify_alias_config"), patch.object(installer, "verify_alias_login") as login, \
                contextlib.redirect_stdout(io.StringIO()):
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "255"):
                    installer.install(args, log)
                state = profiles.read_state(profile)
                self.assertTrue(state["cutover"])
                self.assertFalse(state.get("ssh_secured"))
                self.assertFalse(state["verified"])
                self.assertEqual(installer.saved_install_checkpoint(state, True), "ssh")
            installer.install(args, log)
            self.assertEqual(login.call_count, 1)
        self.assertEqual(markers, [False, True, False, True])
        self.assertFalse(sessions)
        state = profiles.read_state(profile)
        self.assertTrue(state["verified"] and state["ssh_secured"])
        for key in ("installation", "username", "root", "user_password", "ports", "key"):
            self.assertEqual(state[key], original[key])
        self.assertEqual(identity.read_bytes(), b"fixture key")
        self.assertEqual(pin.read_bytes(), b"fixture host key")
        self.assertNotIn(b"LocalForward", config.read_bytes())

    def test_addition_lost_verification_reply_rechecks_without_reinstalling(self):
        profile, config, identity, pin = self.base_profile()
        base = profiles.read_state(profile)
        original = config.read_bytes()
        remote = profile.parent / "applications.json"
        remote.write_text(json.dumps({"base_verified": True, "apps": ["3x-ui"], "app_status": {"3x-ui": "pending"}}))
        ports = {"ssh": 24521, "inbound": 443, "panel": 26200}
        handler = Mock(dependencies=())
        configured = profile.parent / "panel-configured"
        handler.configured.side_effect = configured.exists
        handler.install.side_effect = lambda *a, **k: configured.touch()
        handler.verify.side_effect = [ConnectionError("verify interrupted"), None, None, None]
        attempts = []

        def deploy(_args, host, key, pub, state, path, *args, **kwargs):
            self.assertEqual((host, key, pub), (base["host"], identity, base["key"]))
            self.assertEqual(profiles.read_state(path)["panel_password"], state["panel_password"])
            self.assertNotEqual(state["panel_password"], state["user_password"])
            attempts.append((state["db"], state["panel_path"], state["panel_password"]))
            state["ports"].update(ports, local=26700)
            profiles.save_state(path, state)
            provision.apply_applications({"3x-ui": handler}, json.loads(remote.read_text()), ports, adding=True)
            if len(attempts) == 2:
                raise ConnectionError("reply lost")

        with RunLog(profile.parent, "demo", lambda _: None) as log, patch.object(provision, "DATA", remote.parent), \
                patch.object(openssh, "usable_public_key", return_value=base["key"].encode()), \
                patch.object(installer, "verify_alias_config"), patch.object(installer, "verify_alias_login"), \
                patch.object(installer, "provision", side_effect=deploy), \
                patch.object(installer, "verify_panel_access", side_effect=[ConnectionError("probe failed"), None]):
            for error, server, local in (("verify interrupted", "installed", "pending"),
                                         ("reply lost", "verified", "pending"), ("probe failed", "verified", "installed")):
                with self.assertRaisesRegex(ConnectionError, error):
                    installer.add_applications("demo", ["3x-ui"], log)
                record = json.loads(remote.read_text())
                self.assertTrue(record["base_verified"])
                self.assertEqual(record["app_status"]["3x-ui"], server)
                state = profiles.read_state(profile)
                self.assertEqual(state["app_status"]["3x-ui"], local)
                self.assertEqual(applications.installed_apps(state), ())
                self.assertTrue(state["verified"] and state["base_verified"])
                self.assertEqual(state["ports"], dict(ports, local=26700))
                self.assertEqual(config.read_bytes(), original)
            final = installer.add_applications("demo", ["3x-ui"], log)
            self.assertEqual(installer.add_applications("demo", ["3x-ui"], log), final)
        self.assertEqual((handler.install.call_count, handler.enable_management.call_count), (1, 1))
        self.assertEqual(handler.verify.call_count, 4)
        self.assertEqual(len(set(attempts)), 1)
        self.assertEqual(applications.installed_apps(final), ("3x-ui",))
        for field in ("installation", "username", "root", "user_password", "key"):
            self.assertEqual(final[field], base[field])
        self.assertEqual(identity.read_bytes(), b"fixture key")
        self.assertEqual(pin.read_bytes(), b"fixture host key")
        for forward in (b"LocalForward 31700 127.0.0.1:8000", b"LocalForward 26700 127.0.0.1:26200"):
            self.assertEqual(config.read_bytes().count(forward), 1)

    def test_only_initial_guest_os_read_reconnects_once_within_boot_budget(self):
        from tests.integration import vm_controller as vm

        reset = ConnectionResetError()
        for replies in ([reset, "ubuntu 24.04"], [reset, reset], [TimeoutError()]):
            with self.subTest(attempts=len(replies)), patch.object(vm, "console", side_effect=replies) as probe, \
                    patch.object(vm, "report"), patch.object(vm.time, "monotonic", side_effect=[10, 23]):
                if isinstance(replies[-1], Exception):
                    with self.assertRaises(type(replies[-1])):
                        vm.guest_release()
                else:
                    self.assertEqual(vm.guest_release(), "ubuntu 24.04")
                self.assertEqual(probe.call_count, len(replies))
                for call, timeout in zip(probe.call_args_list, (480, 467)):
                    self.assertIn("/etc/os-release", call.args[0])
                    self.assertEqual(call.kwargs, dict(booting=True, timeout=timeout))

    def test_guest_reboot_allows_only_a_reassigned_loopback_containerd_port(self):
        from tests.integration.vm_controller import containerd_port_changed

        before = {("0.0.0.0:22001", False), ("127.0.0.1:45000", True)}
        after = {("0.0.0.0:22001", False), ("127.0.0.1:46000", True)}
        self.assertTrue(containerd_port_changed(before, after, 32768, 60999))
        for invalid in (
            after | {("0.0.0.0:8080", False)},
            after - {("0.0.0.0:22001", False)},
            {("0.0.0.0:22001", False), ("127.0.0.1:46000", False)},
            {("0.0.0.0:22001", False), ("0.0.0.0:46000", True)},
            {("0.0.0.0:22001", False), ("127.0.0.1:9000", True)},
        ):
            self.assertFalse(containerd_port_changed(before, invalid, 32768, 60999))

    def test_interactive_add_empty_selection_has_no_side_effects(self):
        profile, config, _, _ = self.base_profile()
        saved = (profile.read_bytes(), config.read_bytes())
        argv = ["setup.cmd", "--lang", "en", "--alias", "demo", "--add-apps"]
        with patch.object(setup_vps.sys, "argv", argv), patch("builtins.input", return_value=""), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(setup_vps.main(), 0)
        self.assertEqual((profile.read_bytes(), config.read_bytes()), saved)

    def test_addition_retains_credentials_and_forwards_across_interruption(self):
        profile, config, identity, pin = self.base_profile()
        original = config.read_bytes()
        attempts = []

        def deploy(_args, _host, _identity, _pub, state, path, *_tail, add_apps, resume):
            self.assertEqual(add_apps, ("3x-ui",))
            self.assertTrue(resume)
            self.assertEqual((_identity, _pub), (identity, "ssh-ed25519 AAAA"))
            self.assertEqual(profiles.read_state(path)["panel_password"], state["panel_password"])
            self.assertNotEqual(state["panel_password"], state["user_password"])
            attempts.append((state["db"], state["panel_path"], state["panel_password"]))
            state["ports"].update(panel=26200, inbound=443, local=26700)
            profiles.save_state(path, state)
            if len(attempts) == 1:
                raise ValueError("connection interrupted")

        def verify_tunnel(*_args, **_kwargs):
            self.assertEqual(config.read_bytes(), original)
            connection = _kwargs["connection"]
            self.assertIn("StrictHostKeyChecking=yes", connection)
            self.assertNotIn("-L", connection)
            if len(attempts) == 2:
                raise ValueError("tunnel interrupted")

        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=b"ssh-ed25519 AAAA"), \
                patch.object(installer, "verify_alias_login"), \
                patch.object(installer, "verify_alias_config"), \
                patch.object(installer, "provision", side_effect=deploy), \
                patch.object(installer, "verify_panel_access", side_effect=verify_tunnel):
            for failure in ("connection interrupted", "tunnel interrupted"):
                with self.assertRaisesRegex(ValueError, failure):
                    installer.add_applications("demo", ["3x-ui"], log)
                self.assertEqual(config.read_bytes(), original)
            final = installer.add_applications("demo", ["3x-ui"], log)
            self.assertEqual(installer.add_applications("demo", ["3x-ui"], log), final)
        self.assertEqual(len(attempts), 3)
        self.assertEqual(len(set(attempts)), 1)
        self.assertEqual(final["ports"]["ssh"], 24521)
        self.assertEqual(final["app_status"], {"3x-ui": "verified"})
        self.assertIn(b"LocalForward 31700 127.0.0.1:8000", config.read_bytes())
        self.assertIn(b"LocalForward 26700 127.0.0.1:26200", config.read_bytes())
        self.assertIn(b"Host other", config.read_bytes())
        self.assertEqual(identity.read_bytes(), b"fixture key")
        self.assertEqual(pin.read_bytes(), b"fixture host key")

    def test_port_rejection_keeps_credentials_and_allows_a_replacement(self):
        profile, config, identity, _ = self.base_profile()
        original = config.read_bytes()
        state = profiles.read_state(profile)
        state["apps"] = ["3x-ui"]
        state["app_status"] = {"3x-ui": "pending"}
        installer.prepare_app_credentials(state, "3x-ui", {"vpn_port": 443})
        profiles.save_state(profile, state)
        stream = io.BytesIO(
            f"SETUPVPS-SU {state['installation']}\nSETUPVPS-READY\n".encode()
            + b'SETUPVPS {"port_rejected":{"app":"3x-ui","role":"inbound","port":443}}\n'
            + b'SETUPVPS {"error":"port already occupied"}\n'
        )
        remote = SimpleNamespace(stdin=io.BytesIO(), stdout=stream, wait=lambda timeout=None: 1)
        args = SimpleNamespace(alias="demo", initial_port=22, bootstrap_user="root", bootstrap_key=None)
        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(installer.subprocess, "Popen", return_value=remote), \
                self.assertRaisesRegex(ValueError, "port already occupied"):
            installer.provision(
                args, state["host"], identity, state["key"], state, profile, config,
                profiles.identity_relative("demo", state), profiles.trust_option("", state), log, None,
                resume=True, add_apps=("3x-ui",),
            )
        pending = profiles.read_state(profile)
        self.assertEqual(pending["db"], state["db"])
        self.assertEqual(pending["panel_path"], state["panel_path"])
        self.assertEqual(pending["ports"], {"ssh": 24521})
        self.assertNotIn("vpn_port", pending)
        installer.check_saved_app_settings(pending, "3x-ui", {"vpn_port": 10443})
        self.assertEqual(config.read_bytes(), original)

    def test_retry_port_without_acknowledgement_does_not_replace_automatic_choice(self):
        profile, _, _, _ = self.base_profile()
        state = profiles.read_state(profile)
        state.update(apps=["3x-ui"], app_status={"3x-ui": "pending"})
        installer.prepare_app_credentials(state, "3x-ui", {})
        profiles.save_state(profile, state)
        sent = []

        class RequestStream(io.BytesIO):
            def write(self, data):
                if data.endswith(b"}\n"):
                    request = json.loads(data.splitlines()[-1])
                    sent.append((request["vpn_port"], request["apt_security_mirror"]))
                return super().write(data)

        def session(events, code):
            ready = f"SETUPVPS-SU {state['installation']}\nSETUPVPS-READY\n".encode()
            return SimpleNamespace(stdin=RequestStream(), stdout=io.BytesIO(ready + events),
                                   wait=lambda timeout=None: code)

        ports = b'SETUPVPS {"ports":{"ssh":24521,"panel":26200,"inbound":29956},"apps":["3x-ui"]}\n'
        replies = [session(b"", 255), session(ports + b'SETUPVPS {"applied":true}\n', 0)]
        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=b"ssh-ed25519 AAAA"), \
                patch.object(installer, "verify_alias_login"), patch.object(installer, "verify_alias_config"), \
                patch.object(installer, "verify_panel_access"), \
                patch.object(installer.subprocess, "Popen", side_effect=replies):
            with self.assertRaisesRegex(ValueError, "255"):
                installer.add_applications("demo", ["3x-ui"], log, app_settings={"3x-ui": {"vpn_port": 443}},
                                           apt_security_mirror=True)
            pending = profiles.read_state(profile)
            self.assertNotIn("vpn_port", pending)
            self.assertNotIn("vpn_port", pending["app_settings"]["3x-ui"])
            final = installer.add_applications("demo", ["3x-ui"], log)
        self.assertEqual(sent, [(443, True), (None, True)])
        self.assertNotIn("add_apps_apt_security_mirror", final)
        self.assertEqual(final["ports"]["inbound"], 29956)
        self.assertEqual((final["db"], final["panel_path"]), (state["db"], state["panel_path"]))

    @unittest.skipUnless(shutil.which("ssh"), "requires OpenSSH ssh -G")
    def test_forward_added_during_probe_keeps_its_target_and_panel_gets_a_new_port(self):
        profile, config, _, _ = self.base_profile()
        ssh_config = openssh.ssh_config
        probed = []

        def deploy(_args, _host, _identity, _pub, state, path, *_tail, **_options):
            state["ports"].update(panel=26200, inbound=443, local=26700)
            profiles.save_state(path, state)

        def probe(_alias, _host, ports, *_tail, **_options):
            probed.append(ports["local"])
            if len(probed) == 1:
                config.write_bytes(config.read_bytes().replace(
                    b"    LocalForward 31700", b"    LocalForward 127.0.0.1:26700 127.0.0.1:8001\n    LocalForward 31700",
                ))

        with RunLog(profile.parent, "demo", lambda _: None) as log, \
                patch.object(openssh, "usable_public_key", return_value=b"ssh-ed25519 AAAA"), \
                patch.object(installer, "verify_alias_login"), patch.object(installer, "provision", side_effect=deploy), \
                patch.object(openssh, "ssh_config", side_effect=lambda alias, path=None: ssh_config(alias, path or config)), \
                patch.object(installer, "local_port", return_value=27111), \
                patch.object(installer, "verify_panel_access", side_effect=probe):
            final = installer.add_applications("demo", ["3x-ui"], log)
        self.assertEqual(probed, [26700, 27111])
        self.assertEqual(final["ports"]["local"], 27111)
        self.assertEqual(profiles.read_state(profile)["ports"]["local"], 27111)
        self.assertEqual(final["app_status"]["3x-ui"], "verified")
        self.assertIn(b"LocalForward 127.0.0.1:26700 127.0.0.1:8001", config.read_bytes())
        self.assertIn(b"LocalForward 27111 127.0.0.1:26200", config.read_bytes())
        self.assertNotIn(b"LocalForward 26700 127.0.0.1:26200", config.read_bytes())

    def test_forward_conflict_depends_on_listener_address_and_forward_type(self):
        profile, _, _, _ = self.base_profile()
        state = profiles.read_state(profile)
        state["ports"].update(panel=26200, inbound=443, local=26700)
        effective = {"hostname": [state["host"]], "port": ["24521"], "user": ["operator"]}
        for layout in (2, 4):
            state["layout"] = layout
            expected = profiles.forward_directive(state, 26700, 26200)
            effective["localforward"] = [expected, "[192.0.2.10]:26700 [127.0.0.1]:8000"]
            with patch.object(openssh, "ssh_config", return_value=effective):
                effective["dynamicforward"] = ["[127.0.0.1]:26701"]
                installer.verify_alias_config("demo", state, ("3x-ui",))
                effective["dynamicforward"] = ["[127.0.0.1]:26700"]
                with self.assertRaisesRegex(ValueError, "26700"):
                    installer.verify_alias_config("demo", state, ("3x-ui",))

    def test_staged_config_keeps_inherited_listeners_in_the_conflict_check(self):
        profile, config, _, _ = self.base_profile()
        state = profiles.read_state(profile)
        state["ports"].update(panel=26200, inbound=443, local=26700)
        candidate = config.with_suffix(".candidate")
        common = {"hostname": [state["host"]], "user": ["operator"], "port": ["24521"]}
        staged = dict(common, localforward=["26700 [127.0.0.1]:26200"])
        live = dict(common, localforward=["[loopback.test]:26700 [127.0.0.1]:8000"])
        lookup = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        with patch.object(openssh, "ssh_config", side_effect=lambda alias, path=None: staged if path else live), \
                patch.object(socket, "getaddrinfo", return_value=lookup), \
                self.assertRaisesRegex(ValueError, "26700"):
            installer.verify_alias_config("demo", state, ("3x-ui",), candidate=candidate)

    def test_alias_accepts_a_subsequent_reboot_during_initial_resume(self):
        installation = "12345678-1234-4abc-8def-123456789abc"
        before = "82a0e3f5-95fd-47a4-a4e6-12157d33150a"
        current = "bf398b2c-71ff-4a2b-9acf-d6ab1d43d2d0"
        state = {"username": "operator", "installation": installation, "os_update_boot": before}

        def reply(boot_id):
            return subprocess.CompletedProcess([], 0, f"operator\n{installation}\n{boot_id}\n{installation}\n{before}\n".encode())

        with patch.object(installer.subprocess, "run", return_value=reply(current)):
            installer.verify_alias_login("demo", state, None, require_updated_boot=True)
        with patch.object(installer.subprocess, "run", return_value=reply(before)), self.assertRaises(ValueError):
            installer.verify_alias_login("demo", state, None, require_updated_boot=True)
