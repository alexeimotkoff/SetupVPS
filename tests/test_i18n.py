import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from string import Formatter
from unittest.mock import patch

from setupvps.server import provision, setup_i18n, vps_client, vps_desktop
from tests.provisioning.test_downloads import unix_tool


class LanguageTests(unittest.TestCase):
    def test_windows_uses_display_language_even_when_the_region_differs(self):
        with patch.object(setup_i18n.sys, "platform", "win32"), patch.dict(os.environ, LANG="ru_RU.UTF-8"):
            with patch.object(setup_i18n, "_windows_ui_language_id", return_value=0x0419):
                self.assertEqual(setup_i18n.system_language(), "ru")
            with patch.object(setup_i18n, "_windows_ui_language_id", return_value=0x0407):
                self.assertEqual(setup_i18n.system_language(), "en")

    def test_posix_language_and_english_fallback(self):
        for settings, expected in (({"LANG": "ru_RU.UTF-8"}, "ru"),
                                   ({"LANG": "ru_RU.UTF-8", "LC_ALL": "fr_FR"}, "en"),
                                   ({"LANGUAGE": "ru-UA:en", "LANG": "uk_UA.UTF-8"}, "ru"),
                                   ({"LANG": "C"}, "en"), ({}, "en")):
            with self.subTest(settings=settings), patch.dict(os.environ, settings, clear=True), \
                    patch.object(setup_i18n.sys, "platform", "linux"):
                self.assertEqual(setup_i18n.system_language(), expected)

    def test_russian_default_and_unknown_environment(self):
        with patch.dict(os.environ):
            os.environ.pop("SETUPVPS_LANGUAGE", None)
            self.assertEqual(setup_i18n.get_language(), "ru")
            self.assertEqual(setup_i18n.tr("Порт", "Port"), "Порт")
            os.environ["SETUPVPS_LANGUAGE"] = "unexpected"
            self.assertEqual(setup_i18n.get_language(), "ru")

    def test_selected_language_reaches_workers_and_child_processes(self):
        with patch.dict(os.environ):
            setup_i18n.set_language("en")
            self.assertEqual(setup_i18n.tr("Порт", "Port"), "Port")
            child = subprocess.check_output(
                [sys.executable, "-B", "-c", "from setupvps.server import setup_i18n; print(setup_i18n.get_language())"], text=True,
            )
            self.assertEqual(child.strip(), "en")
            with self.assertRaises(ValueError):
                setup_i18n.set_language("fr")
            self.assertEqual(setup_i18n.get_language(), "en")
            setup_i18n.set_language("ru")
            self.assertEqual(setup_i18n.tr("Порт", "Port"), "Порт")

    def test_management_subcommands_display_one_localized_usage_prefix(self):
        for code, prefix in (("en", "usage: "), ("ru", "Использование: ")):
            with self.subTest(code=code), patch.dict(os.environ, SETUPVPS_LANGUAGE=code):
                parser = setup_i18n.ArgumentParser(prog="vps-delete")
                client = parser.add_subparsers().add_parser("client")
                self.assertTrue(client.format_usage().startswith(prefix + "vps-delete client"))

    def test_argument_errors_use_the_selected_language_and_keep_the_supplied_value(self):
        for code, args, reason in (
            ("ru", ["--port", "invalid choice: 80x"], "некорректное целое число"),
            ("ru", ["--lang", "язык"], "допустимые значения"),
            ("en", ["--lang", "язык"], "choose from"),
            ("ru", ["--unknown", "значение"], "неизвестные аргументы"),
        ):
            with self.subTest(args=args, code=code), patch.dict(os.environ, SETUPVPS_LANGUAGE=code):
                parser = setup_i18n.ArgumentParser(prog="wizard")
                parser.add_argument("--lang", choices=("ru", "en"))
                parser.add_argument("--port", type=int)
                output = io.StringIO()
                with redirect_stderr(output), self.assertRaises(SystemExit) as error:
                    parser.parse_args(args)
                self.assertEqual(error.exception.code, 2)
                self.assertIn(reason, output.getvalue())
                self.assertIn(args[-1], output.getvalue())

    def test_formatted_translation_pairs_preserve_placeholders(self):
        # Many templates only run during a remote failure or recovery.
        root = Path(__file__).resolve().parents[1]
        formatter = Formatter()
        for source in (*root.glob("*.py"), *(root / "setupvps").rglob("*.py")):
            for node in ast.walk(ast.parse(source.read_bytes())):
                if not isinstance(node, ast.Attribute) or node.attr != "format":
                    continue
                pair = node.value
                if not isinstance(pair, ast.Call) or getattr(pair.func, "id", None) != "tr":
                    continue
                if not all(isinstance(arg, ast.Constant) for arg in pair.args):
                    continue
                russian, english = pair.args
                with self.subTest(file=source.name, line=node.lineno):
                    original = [part[1:] for part in formatter.parse(russian.value) if part[1] is not None]
                    translated = [part[1:] for part in formatter.parse(english.value) if part[1] is not None]
                    self.assertCountEqual(original, translated)


SERVER_DIR = Path(provision.__file__).parent


class ServerLanguageTests(unittest.TestCase):
    @unittest.skipUnless(unix_tool("sh"), "A POSIX shell is required")
    def test_bootstrap_scripts_localize_first_boot_and_retry_before_python_exists(self):
        script = """set -eu
systemctl() { if [ ! -e ready ]; then : > ready; echo cloud-final.service; fi; }
sleep() { :; }
""" + provision.FIRSTBOOT_WAIT_SH + "\n" + provision.APT_FETCH_SH + "\napt_fetch update"
        for language, waiting, retry in (
            ("en", "Waiting for VPS first-boot setup", "Retrying in 60 s"),
            (None, "Ожидание первичной настройки", "Повтор через 60 с"),
        ):
            with self.subTest(language=language), tempfile.TemporaryDirectory() as temp:
                shell = unix_tool("sh")
                apt = Path(temp) / "apt-get"
                apt.write_bytes(b"#!/bin/sh\nif [ ! -e retry ]; then : > retry; echo 'Connection reset by peer'; exit 100; fi\n")
                apt.chmod(0o755)
                env = dict(os.environ, PATH=os.pathsep.join((temp, str(Path(shell).parent), os.environ["PATH"])))
                if language is None:
                    env.pop("SETUPVPS_LANGUAGE", None)
                else:
                    env["SETUPVPS_LANGUAGE"] = language
                run = subprocess.run([shell, "-s"], cwd=temp, env=env, input=script.encode("utf8"),
                                     capture_output=True)
                output = run.stderr.decode("utf8", errors="replace")
                self.assertEqual(run.returncode, 0, output)
                self.assertIn(waiting, output)
                self.assertIn(retry, output)

    def test_standalone_probe_and_bootstrap_use_language_with_isolated_python(self):
        for filename, call, english in (
            ("panel_api.py", "check_server_port(0)", "panel port"),
            ("provision.py", "validate_desktop_key('bad')", "management key"),
            ("ingress.py", "main('--snapshot')", "firewall rollback"),
        ):
            with self.subTest(module=filename):
                source = (SERVER_DIR / filename).read_text(encoding="utf8")
                run = subprocess.run(
                    [sys.executable, "-X", "utf8", "-IB", "-c",
                     "import sys; g={'__name__':'standalone'}; "
                     "exec(compile(sys.stdin.buffer.read(), 'upload.py', 'exec'), g); exec(sys.argv[1], g)", call],
                    input=source.encode("utf8"), capture_output=True,
                    env=dict(os.environ, SETUPVPS_LANGUAGE="en"),
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(english, run.stderr.decode("utf8", errors="replace").splitlines()[-1])

    def test_server_command_help_and_client_labels_support_both_languages(self):
        for language, expected, port_word in (("en", "clients", "port"), ("ru", "клиент", "порт")):
            with self.subTest(language=language), patch.dict(os.environ, SETUPVPS_LANGUAGE=language):
                run = subprocess.run(
                    [sys.executable, "-X", "utf8", "-EsB", str(SERVER_DIR / "vps_client.py"), "--help"],
                    capture_output=True,
                )
                self.assertEqual(run.returncode, 0)
                self.assertIn(expected, run.stdout.decode("utf8").lower())
                label = vps_client.inbound_label(
                    {"remark": "Тест", "enable": True, "protocol": "vless", "port": 24443}
                )
                self.assertIn("Тест", label)
                self.assertIn(port_word + " 24443", label)

    def test_only_authenticated_desktop_requests_choose_the_validation_language(self):
        key = b"k" * 32
        nonce = "12" * 32
        with patch.dict(os.environ, SETUPVPS_LANGUAGE="ru"), patch.object(
            vps_desktop, "read_access_key", return_value=key
        ), patch.object(vps_desktop.secrets, "token_hex", return_value=nonce):
            for language, signed, expected in (
                ("en", False, "подпись"),
                ("en", True, "Unknown SetupVPS command"),
                (None, True, "Неизвестная команда"),
            ):
                with self.subTest(language=language, signed=signed):
                    request = {"action": "missing"}
                    if language is not None:
                        request["language"] = language
                    proof = vps_desktop.desktop_proof(key, nonce, request) if signed else "0" * 64
                    stream = io.BytesIO(json.dumps({"request": request, "proof": proof}).encode())
                    output = io.StringIO()
                    with redirect_stdout(output):
                        status = vps_desktop.main(stream, socket_mode=True)
                    self.assertEqual(status, 1)
                    reply = json.loads(output.getvalue().splitlines()[-1])
                    self.assertIn(expected, reply["error"])
