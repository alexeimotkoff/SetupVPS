import contextlib
import io
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import setup_vps
from tests.profile_store import use_test_keyring
from setupvps import installer, openssh, profiles
from setupvps.log import RunLog, latest_install_log
from setupvps.server import provision


class ConsoleLanguageTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)

    def wizard(self, arguments, answers, system):
        with patch.object(sys, "argv", ["setup_vps.py", *arguments]), \
                patch.object(setup_vps, "system_language", return_value=system), \
                patch("builtins.input", side_effect=answers) as prompts, \
                patch.object(Path, "home", return_value=self.home), \
                patch.object(setup_vps, "install") as install, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(setup_vps.main(), 0)
        self.assertTrue(install.call_args.args[0].interactive)
        return [call.args[0] for call in prompts.call_args_list]

    def test_interactive_selection_precedes_host_and_repeats_on_the_next_run(self):
        for choice, expected, system in (("en", "IP", "ru"), ("ru", "IP нового VPS", "en"), ("", "IP", "en")):
            prompts = self.wizard([], [choice, "192.0.2.9", "demo", "", "", "", ""], system)
            self.assertIn("English", prompts[0])
            self.assertIn("Русский", prompts[0])
            self.assertIn(expected, prompts[1])
            if choice != "ru":
                self.assertNotRegex(" ".join(prompts[1:]), r"[А-Яа-яЁё]")

    def test_language_flag_alone_starts_the_english_wizard_without_language_prompt(self):
        prompts = self.wizard(["--lang", "en"], ["192.0.2.9", "demo", "", "", "", ""], "ru")
        self.assertEqual(len(prompts), 5)
        self.assertNotRegex(" ".join(prompts), r"[А-Яа-яЁё]")
        self.assertIn("IP", prompts[0])

    def test_command_in_a_terminal_asks_but_redirected_output_and_help_do_not(self):
        class Terminal(io.StringIO):
            def isatty(self):
                return True

        for redirected in (True, False):
            output = io.StringIO() if redirected else Terminal()
            with patch.object(sys, "argv", ["setup_vps.py", "--list-aliases"]), \
                    patch.object(sys, "stdin", Terminal()), patch.object(sys, "stdout", output), \
                    patch.object(sys, "stderr", Terminal()), patch.object(Path, "home", return_value=self.home), \
                    patch.object(setup_vps, "system_language", return_value="en"), \
                    patch("builtins.input", return_value="1") as choose:
                self.assertEqual(setup_vps.main(), 0)
                self.assertEqual(installer.get_language(), "en" if redirected else "ru")
                self.assertEqual(choose.call_count, 0 if redirected else 1)
        with patch.object(sys, "argv", ["setup_vps.py", "--help"]), \
                patch.object(sys, "stdin", Terminal()), patch.object(sys, "stdout", Terminal()), \
                patch.object(sys, "stderr", Terminal()), patch("builtins.input", side_effect=AssertionError), \
                self.assertRaises(SystemExit) as done:
            setup_vps.main()
        self.assertEqual(done.exception.code, 0)

    def test_english_catalog_numbers_retry_and_skip_without_a_separate_question(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        for answers, expected in ((["invalid", "2"], ["speedtest"]), ([""], []), (["2,1"], ["3x-ui", "speedtest"])):
            with patch("builtins.input", side_effect=answers) as prompts, \
                    contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(setup_vps.prompt_applications(tuple(setup_vps.APPLICATIONS)), expected)
            self.assertIn("1. 3x-ui", output.getvalue())
            self.assertEqual(output.getvalue().count("2. Ookla Speedtest CLI"), 1)
            self.assertEqual(prompts.call_count, len(answers))
            self.assertNotRegex(prompts.call_args.args[0] + errors.getvalue(), r"[А-Яа-яЁё]")

    def test_help_and_noninteractive_credentials_use_explicit_language_in_any_position(self):
        with patch("builtins.input", side_effect=AssertionError("unexpected input")):
            with patch.object(sys, "argv", ["setup_vps.py", "--help", "--lang=en"]), \
                    contextlib.redirect_stdout(io.StringIO()) as help_text, self.assertRaises(SystemExit) as done:
                setup_vps.main()
            self.assertEqual(done.exception.code, 0)
            self.assertIn("--credentials-by-alias", help_text.getvalue())
            self.assertNotRegex(help_text.getvalue(), r"[А-Яа-яЁё]")
            for language, marker in (("ru", "ДАННЫЕ ДЛЯ ВХОДА"), ("en", "LOGIN DETAILS")):
                statepath = self.home / ".ssh" / "vps-setup" / "Demo.state"
                statepath.parent.mkdir(parents=True, exist_ok=True)
                statepath.touch()
                state = {"host": "192.0.2.9", "username": "operator", "root": "пароль-теста",
                         "user_password": "example-password", "description": "Мой VPS"}
                args = ["setup_vps.py", "--credentials-by-alias", "demo", "--lang", language]
                with patch.object(sys, "argv", args), patch.object(Path, "home", return_value=self.home), \
                        patch.object(profiles, "read_state", return_value=state), \
                        contextlib.redirect_stdout(io.StringIO()) as result:
                    self.assertEqual(setup_vps.main(), 0)
                receipt = result.getvalue()
                self.assertIn(marker, receipt)
                self.assertIn("пароль-теста", receipt)
                self.assertIn("--credentials-by-alias Demo", receipt)

    def test_english_log_redacts_secrets_and_recognizes_both_apt_languages(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        secret = "Секрет"
        with patch("setupvps.log.time.monotonic", return_value=1), \
                RunLog(self.home, "demo", progress=lambda text: None, installation=True) as log:
            log.hide(secret)
            for wait, ready in (("Ожидание фонового обновления APT", "Блокировка фонового обновления APT освобождена."),
                                ("Waiting for the background APT update", "The background APT update lock was released.")):
                log.note(wait)
                log.note(ready)
            log.step("Phase 2")
            log.failed(ValueError("password=" + secret))
        text = log.path.read_text("utf-8")
        self.assertIn("[STAGE] Phase 2", text)
        self.assertIn("[ERROR]", text)
        self.assertNotIn(secret, text)
        self.assertIn("[redacted]", text)
        self.assertEqual(text.count("00:00."), 2)
        self.assertNotRegex(text, r"[А-Яа-яЁё]")

    def test_staged_update_upload_and_root_command_both_receive_the_selected_language(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        result = subprocess.CompletedProcess([], 0, b"/tmp/setup-vps-update-example123\n")
        with patch.object(subprocess, "run", return_value=result) as upload, \
                installer.staged_system_update(["ssh", "operator@example"], "operator", "fixture", None) as command:
            upload_command = upload.call_args.args[0][-1].split(" && exec ", 1)[1]
            self.assertEqual(shlex.split(upload_command)[:3], ["/usr/bin/env", "SETUPVPS_LANGUAGE=en", "/usr/bin/python3"])
            root_command = shlex.split(command.split("su - -c ", 1)[1])[0]
            self.assertEqual(shlex.split(root_command)[:3], ["/usr/bin/env", "SETUPVPS_LANGUAGE=en", "/usr/bin/python3"])
            self.assertNotIn("--apt-security-mirror", shlex.split(root_command))

    def test_bootstrap_and_resume_set_language_after_privilege_change(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        state = {"installation": "00000000-0000-4000-8000-000000000001", "root": "example-root",
                 "username": "operator", "user_password": "example-user", "db": "example-db",
                 "panel_path": "/example/", "ports": {"ssh": 22001}}
        args = SimpleNamespace(initial_port=22, bootstrap_user="ubuntu", bootstrap_key=None)
        for resume in (False, True):
            event = b'{"applied":true}' if resume else b'{"handoff":true}'
            session = SimpleNamespace(stdin=io.BytesIO(), wait=lambda timeout=None: 0,
                                      stdout=io.BytesIO(b"SETUPVPS-READY\nSETUPVPS " + event + b"\n"))
            with patch.object(subprocess, "Popen", return_value=session) as launch:
                installer.provision(args, "192.0.2.1", self.home / "key", "test-key", state, self.home / "state",
                                    self.home / "config", "key", None, None, None, resume=resume)
            command = launch.call_args.args[0]
            self.assertLess(len(subprocess.list2cmdline(command).encode("utf-16-le")) // 2 + 1, 32767)
            remote = shlex.split(command[-1])
            if resume:
                self.assertIn("StrictHostKeyChecking=yes", command)
                self.assertIn("su", remote)
                remote = shlex.split(remote[-1])
            else:
                self.assertIn("StrictHostKeyChecking=accept-new", command)
                self.assertEqual(remote[0], "sudo")
            i = remote.index("SETUPVPS_LANGUAGE=en")
            self.assertEqual(remote[i - 1:i + 3], ["/usr/bin/env", "SETUPVPS_LANGUAGE=en", "sh", "-c"])

    def test_legacy_russian_installation_log_is_found_with_english_selected(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        directory = self.home / "logs"
        directory.mkdir()
        path = directory / "demo-20261128-010101-1234beef.log"
        path.write_text("2026-11-28 [ЭТАП] ПК · Проверка адреса, алиаса и локального состояния\n", "utf-8")
        (directory / "demo-20261128-020202-1234beef.operation.log").touch()
        self.assertEqual(latest_install_log(self.home, "demo"), path)


class ProfileDescriptionTests(unittest.TestCase):
    def setUp(self):
        use_test_keyring(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.profile = self.home / ".ssh/vps-setup/demo.state"

    def run_wizard(self, *flags, answer=None):
        argv = [] if answer else ["192.0.2.24", "--alias", "demo", "--username", "operator", *flags]
        errors = io.StringIO()
        with patch.dict(os.environ), patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru", *argv]), \
                patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", side_effect=ValueError("local test stop")), \
                patch("builtins.input", side_effect=answer or AssertionError("unexpected input")), \
                redirect_stdout(io.StringIO()), redirect_stderr(errors):
            self.assertEqual(setup_vps.main(), 1)
        return errors.getvalue()

    def test_cli_sets_legacy_profiles_description_and_keeps_it_when_omitted(self):
        self.run_wizard()
        original = profiles.read_state(self.profile)
        original.pop("description", None)
        legacy = dict(original)
        legacy[legacy.pop("username")] = legacy.pop("user_password")
        profiles.save_state(self.profile, legacy)
        description = "я" * 19 + "🗼"
        self.run_wizard("--description", description)
        self.run_wizard()
        self.assertEqual(profiles.read_state(self.profile), dict(original, description=description))
        self.run_wizard("--description", "")
        self.assertEqual(profiles.read_state(self.profile), dict(original, description=""))

    def test_ubuntu_security_mirror_is_optional_and_can_be_changed_on_resume(self):
        self.run_wizard()
        self.assertIsNone(installer.saved_apt_mirror(profiles.read_state(self.profile)))
        for flags, expected in ((("--apt-security-mirror",), True), ((), True), (("--no-apt-security-mirror",), False)):
            with self.subTest(flags=flags):
                self.run_wizard(*flags)
                self.assertIs(installer.saved_apt_mirror(profiles.read_state(self.profile)), expected)

        prompts = []

        def answer(prompt):
            if "security.ubuntu.com" in prompt:
                prompts.append(prompt)
                return "да"
            if prompt.startswith("IP"):
                return "192.0.2.24"
            if "алиас" in prompt:
                return "demo"
            return ""

        self.run_wizard(answer=answer)
        self.assertEqual(prompts, [])
        self.assertIs(installer.saved_apt_mirror(profiles.read_state(self.profile)), False)

    def test_invalid_cli_description_leaves_the_saved_profile_intact(self):
        self.run_wizard()
        initial = self.profile.read_bytes()
        for value in ("я" * 21, "Уфа\nОмск", "Омск\r", "Омск\u2028", "\x1b[2J", "a\x00b"):
            with self.subTest(value=value):
                self.assertIn("Описание", self.run_wizard("--description", value))
                self.assertEqual(self.profile.read_bytes(), initial)

    def test_interactive_wizard_reprompts_then_keeps_description_on_enter(self):
        descriptions = iter(["я" * 21, "  Омск и Уфа  ", ""])

        def answer(prompt):
            if prompt.startswith("IP"):
                return "192.0.2.24"
            if prompt.startswith("Описание"):
                return next(descriptions)
            if "алиас" in prompt:
                return "demo"
            if "пользователя ОС" in prompt:
                return "operator"
            return ""

        self.assertIn("20 символов", self.run_wizard(answer=answer))
        self.assertEqual(profiles.read_state(self.profile).get("description"), "Омск и Уфа")
        self.run_wizard(answer=answer)
        self.assertEqual(profiles.read_state(self.profile).get("description"), "Омск и Уфа")


class OptionalSpeedtestTests(unittest.TestCase):
    def test_console_wizard_saves_choice_and_can_disable_it_after_interruption(self):
        use_test_keyring(self)
        with patch.dict(os.environ), tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key", side_effect=ValueError("fixture stop")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            profile = Path(tmp) / ".ssh/vps-setup/example.state"
            with patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru"]), \
                    patch("builtins.input", side_effect=["192.0.2.24", "example", "", "", "ошибка", "2",
                                                        "operator", ""]) as prompts:
                self.assertEqual(setup_vps.main(), 1)
                self.assertFalse(any("Speedtest" in call.args[0] for call in prompts.call_args_list))
            state = profiles.read_state(profile)
            self.assertEqual(state["apps"], ["speedtest"])
            self.assertEqual(state["speedtest_status"], "pending")
            self.assertNotIn("panel_path", state)
            self.assertNotIn("db", state)
            self.assertNotIn("vpn_port", state)

            for flags, expected in ((["--speedtest"], True), ([], True), (["--no-speedtest"], False)):
                args = ["setup_vps.py", "--lang", "ru", "192.0.2.24", "--alias", "example", *flags]
                with self.subTest(flags=flags), patch.object(sys, "argv", args), \
                        patch("builtins.input", side_effect=AssertionError("unexpected console prompt")):
                    self.assertEqual(setup_vps.main(), 1)
                    saved = profiles.read_state(profile)
                    self.assertIs(saved["speedtest"], expected)
                    self.assertEqual(saved["apps"], ["speedtest"] if expected else [])
                    if not expected:
                        self.assertNotIn("speedtest", saved.get("app_settings", {}))

    def test_disabled_preflight_still_checks_panel_and_xray(self):
        with patch.object(provision, "installed", side_effect=lambda pkg: pkg != "speedtest"), \
                patch.object(provision, "event"), patch.object(provision, "panel_source") as panel, \
                patch.object(provision, "speedtest_package") as package, \
                patch.object(provision, "urlopen", return_value=io.BytesIO(b"PK")) as fetch:
            provision.preflight_external_sources("amd64")
            package.assert_not_called()
            panel.assert_called_once()
            self.assertIn("XTLS/Xray-core", fetch.call_args.args[0].full_url)

    def test_disabled_system_update_and_reboot_do_not_use_speedtest(self):
        old = "00000000-0000-4000-8000-000000000001"
        new = "00000000-0000-4000-8000-000000000002"
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(provision, "SYSTEM_UPDATE_RECORD", Path(tmp) / "updated"), \
                patch.object(provision, "boot_id", side_effect=[old, new]), \
                patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                patch.object(provision, "check_boot_space"), patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "change_packages") as upgrade, patch.object(provision, "event") as events, \
                patch.object(provision, "install_speedtest") as install, patch.object(provision, "speedtest_version") as version:
            self.assertEqual(provision.prepare_system("fixture", "amd64", speedtest=False), old)
            self.assertIsNone(provision.prepare_system("fixture", "amd64", speedtest=False))
            upgrade.assert_called_once()
            events.assert_any_call(system_ready=new)
            install.assert_not_called()
            version.assert_not_called()

    def test_optional_deb_failure_after_required_host_packages_keeps_docker_ready(self):
        with patch.object(provision, "COMPOSE_CLI"), patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "change_packages") as required, patch.object(provision, "command"), \
                patch.object(provision, "select_docker_packages", return_value=(["docker.io"], "28.0", None)), \
                patch.object(provision, "install_docker_packages") as docker, \
                patch.object(provision, "verify_engine", return_value="28.0.0"), \
                patch.object(provision, "find_compose", return_value=("docker", "compose")), \
                patch.object(provision, "event") as events, \
                patch.object(provision, "install_speedtest", side_effect=RuntimeError("apt failed")):
            provision.packages("debian", "trixie", "amd64", "services: {}")
            provision.Speedtest("amd64").install(locked=True)
            required.assert_called_once()
            docker.assert_called_once()
            self.assertIn("Docker Engine 28.0.0", events.call_args_list[0].kwargs["info"])
            events.assert_called_with(speedtest={"error": "apt failed"})

    def test_configured_system_accepts_verified_boot_without_speedtest_when_disabled(self):
        installation = "00000000-0000-4000-8000-000000000001"
        old = "00000000-0000-4000-8000-000000000002"
        new = "00000000-0000-4000-8000-000000000003"
        state = dict(installation=installation, username="operator", ports={"ssh": 22001}, speedtest=False)
        output = f"{installation}\n{new}\n{installation}\n{old}\n".encode()
        with patch.object(installer.subprocess, "run", return_value=MagicMock(returncode=0, stdout=output)) as ssh, \
                patch.object(profiles, "save_state"):
            installer.update_configured_system("192.0.2.24", "key", None, state, Path("state"), MagicMock())
        self.assertNotIn("/usr/bin/speedtest", ssh.call_args.args[0][-1])
        self.assertEqual(state["os_update_boot"], new)

    def test_resume_can_enable_speedtest_after_upgrade_before_pending_reboot(self):
        boot = "00000000-0000-4000-8000-000000000001"
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "updated"
            record.write_text(f"fixture\n{boot}\n")
            with patch.object(provision, "SYSTEM_UPDATE_RECORD", record), patch.object(provision, "boot_id", return_value=boot), \
                    patch.object(provision, "DATA", Path(tmp)), \
                    patch.object(provision, "installed", return_value=False), patch.object(provision, "event"), \
                    patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "order_firewall_boot"), patch.object(provision, "change_packages") as upgrade, \
                    patch.object(provision, "install_speedtest") as install, patch.object(provision, "speedtest_version"):
                self.assertEqual(provision.prepare_system("fixture", "amd64", speedtest=True), boot)
                install.assert_called_once_with("amd64")
                upgrade.assert_not_called()

    def test_failed_optional_lock_or_version_check_preserves_confirmed_reboot(self):
        old = "00000000-0000-4000-8000-000000000001"
        new = "00000000-0000-4000-8000-000000000002"
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "updated"
            record.write_text(f"fixture\n{old}\n")
            for installed, reason in ((False, "package lock unavailable"), (True, "version timed out")):
                with self.subTest(reason=reason), patch.object(provision, "SYSTEM_UPDATE_RECORD", record), \
                        patch.object(provision, "boot_id", return_value=new), patch.object(provision, "event") as events, \
                        patch.object(provision, "package_status", return_value="installed" if installed else ""), \
                        patch.object(provision, "speedtest_binary", return_value="/usr/bin/speedtest" if installed else None), \
                        patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                        patch.object(provision, "apt_daily_session", side_effect=OSError(reason)), \
                        patch.object(provision, "speedtest_version", side_effect=RuntimeError(reason)), \
                        patch.object(provision, "install_speedtest") as install:
                    self.assertIsNone(provision.prepare_system("fixture", "amd64", speedtest=True))
                    events.assert_any_call(speedtest={"error": reason})
                    events.assert_any_call(system_ready=new)
                    install.assert_not_called()
