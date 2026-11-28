import ast
from contextlib import redirect_stderr
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from string import Formatter
from unittest.mock import patch

import setup_i18n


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
                [sys.executable, "-B", "-c", "import setup_i18n; print(setup_i18n.get_language())"], text=True,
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
        for source in (*root.glob("*.py"), *(root / "vpn_security").glob("*.py")):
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
