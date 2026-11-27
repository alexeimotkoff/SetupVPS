import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import setup_vps


class ProfileDescriptionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.profile = self.home / ".ssh/vps-setup/demo.state"

    def run_wizard(self, *flags, answer=None):
        argv = [] if answer else ["192.0.2.24", "--alias", "demo", "--username", "operator", *flags]
        errors = io.StringIO()
        with patch.dict(os.environ), patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru", *argv]), \
                patch.object(Path, "home", return_value=self.home), \
                patch.object(setup_vps, "ssh_config", return_value={}), \
                patch.object(setup_vps, "public_key", side_effect=ValueError("local test stop")), \
                patch("builtins.input", side_effect=answer or AssertionError("unexpected input")), \
                redirect_stdout(io.StringIO()), redirect_stderr(errors):
            self.assertEqual(setup_vps.main(), 1)
        return errors.getvalue()

    def test_cli_sets_legacy_profiles_description_and_keeps_it_when_omitted(self):
        self.run_wizard()
        original = setup_vps.read_state(self.profile)
        original.pop("description", None)
        legacy = dict(original)
        legacy[legacy.pop("username")] = legacy.pop("user_password")
        setup_vps.save_state(self.profile, legacy)
        description = "я" * 19 + "🗼"
        self.run_wizard("--description", description)
        self.run_wizard()
        self.assertEqual(setup_vps.read_state(self.profile), dict(original, description=description))
        self.run_wizard("--description", "")
        self.assertEqual(setup_vps.read_state(self.profile), dict(original, description=""))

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
        self.assertEqual(setup_vps.read_state(self.profile).get("description"), "Омск и Уфа")
        self.run_wizard(answer=answer)
        self.assertEqual(setup_vps.read_state(self.profile).get("description"), "Омск и Уфа")
