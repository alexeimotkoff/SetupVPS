import contextlib
import io
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import setup_vps
from setup_log import RunLog, latest_install_log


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
        self.assertEqual(len(prompts), 6)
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
                self.assertEqual(setup_vps.get_language(), "en" if redirected else "ru")
                self.assertEqual(choose.call_count, 0 if redirected else 1)
        with patch.object(sys, "argv", ["setup_vps.py", "--help"]), \
                patch.object(sys, "stdin", Terminal()), patch.object(sys, "stdout", Terminal()), \
                patch.object(sys, "stderr", Terminal()), patch("builtins.input", side_effect=AssertionError), \
                self.assertRaises(SystemExit) as done:
            setup_vps.main()
        self.assertEqual(done.exception.code, 0)

    def test_speedtest_accepts_english_answers_and_keeps_the_displayed_default(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        for answers, expected in ((["invalid", "YES"], True), (["n"], False), ([""], True)):
            with patch("builtins.input", side_effect=answers) as prompts, \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(setup_vps.ask_speedtest(True), expected)
            self.assertIn("yes", prompts.call_args.args[0])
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
                        patch.object(setup_vps, "read_state", return_value=state), \
                        contextlib.redirect_stdout(io.StringIO()) as result:
                    self.assertEqual(setup_vps.main(), 0)
                receipt = result.getvalue()
                self.assertIn(marker, receipt)
                self.assertIn("пароль-теста", receipt)
                self.assertIn("--credentials-by-alias Demo", receipt)

    def test_english_log_redacts_secrets_and_recognizes_both_apt_languages(self):
        os.environ["SETUPVPS_LANGUAGE"] = "en"
        secret = "Секрет"
        with patch("setup_log.time.monotonic", return_value=1), \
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
                setup_vps.staged_system_update(["ssh", "operator@example"], "operator", "fixture", None) as command:
            upload_command = upload.call_args.args[0][-1].split(" && exec ", 1)[1]
            self.assertEqual(shlex.split(upload_command)[:3], ["/usr/bin/env", "SETUPVPS_LANGUAGE=en", "/usr/bin/python3"])
            root_command = shlex.split(command.split("su - -c ", 1)[1])[0]
            self.assertEqual(shlex.split(root_command)[:3], ["/usr/bin/env", "SETUPVPS_LANGUAGE=en", "/usr/bin/python3"])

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
                setup_vps.provision(args, "192.0.2.1", self.home / "key", "test-key", state, self.home / "state",
                                    self.home / "config", "key", None, None, None, resume=resume)
            command = launch.call_args.args[0]
            self.assertLess(len(subprocess.list2cmdline(command).encode("utf-16-le")) // 2 + 1, 32767)
            remote = shlex.split(command[-1])
            if resume:
                self.assertIn("su", remote)
                remote = shlex.split(remote[-1])
            else:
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
