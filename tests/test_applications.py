import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import setup_vps
from setupvps import applications, installer, profiles
from setupvps.log import RunLog


class ApplicationsTests(unittest.TestCase):
    def setUp(self):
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
                ("2", [], ["diagnostics"]),
                ("2,1", ["443", "/fixture/"], ["3x-ui", "diagnostics"]),
            ):
                with self.subTest(selection=selection):
                    code, install, _, error = self.command(
                        answers=["203.0.113.10", "demo", "", "", selection, *settings]
                    )
                    self.assertEqual(code, 0, error)
                    self.assertEqual(install.call_args.args[0].apps, expected)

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
                patch.object(installer, "ssh_config", return_value={}), \
                patch.object(installer, "public_key", side_effect=ValueError("stop before remote connection")), \
                self.assertRaisesRegex(ValueError, "stop before remote connection"):
            installer.install(args, log)
        state = profiles.read_state(private / "demo.state")
        self.assertEqual(state["apps"], [])
        self.assertEqual(state["app_status"], {})
        self.assertNotIn("panel_path", state)
        self.assertNotIn("db", state)
        self.assertNotIn("vpn_port", state)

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
            attempts.append((state["db"], state["panel_path"]))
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
                patch.object(installer, "usable_public_key", return_value=b"ssh-ed25519 AAAA"), \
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
