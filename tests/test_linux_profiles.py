import concurrent.futures
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from setupvps import installer, profiles, rollback
from tests.profile_store import use_test_keyring


@unittest.skipUnless(sys.platform == "linux", "Linux Secret Service profiles")
class LinuxProfileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "demo.state"
        self.state = {"root": "secret-fixture", "username": "operator", "desktop": {"remember": True}}
        language = patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
        language.start()
        self.addCleanup(language.stop)

    def test_old_json_reader_stops_on_split_credentials_and_legacy_login_still_works(self):
        use_test_keyring(self)
        legacy = dict(root="example", installation="example", panel_password="p" * 36)
        self.path.write_text(json.dumps(legacy))
        state = profiles.read_state(self.path)
        self.assertEqual(state["username"], "panel_password")
        self.assertEqual(installer.panel_password(state), "p" * 36)
        state["panel_password"] = "new-fixture"
        profiles.save_state(self.path, state)
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            profiles._profile_json(profiles._open_linux_profile(before)[2])
        self.assertEqual(profiles.read_state(self.path), state)
        self.assertEqual(self.path.read_bytes(), before)

    def test_legacy_read_encrypt_on_save_archive_and_update(self):
        keys = use_test_keyring(self)
        original = json.dumps(self.state).encode()
        self.path.write_bytes(original)
        self.assertEqual(profiles.read_state(self.path), self.state)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(keys, {})
        profiles.save_state(self.path, self.state)
        contents = self.path.read_bytes()
        self.assertTrue(contents.startswith(b"SETUPVPS-FERNET-1\n"))
        self.assertNotIn(b"secret-fixture", contents)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        archive = self.path.with_suffix(".archive")
        shutil.copyfile(self.path, archive)
        profiles.save_state(self.path, {"step": 2})
        self.assertEqual(profiles.read_state(archive), self.state)
        self.assertEqual(profiles.read_state(self.path), {"step": 2})
        self.assertEqual(len(keys), 1)

    def test_rollback_archives_a_readable_encrypted_legacy_profile(self):
        use_test_keyring(self)
        sshdir = self.path.parent
        private = sshdir / "vps-setup"
        private.mkdir()
        active = private / "demo.state"
        state = dict(self.state, installation="00000000-0000-4000-8000-000000000024", host="192.0.2.24")
        active.write_text(json.dumps(state))
        archived = rollback.rollback_local("demo", None, Mock(), sshdir=sshdir) / active.name
        profiles.save_state(active, {"next": True})
        self.assertNotIn(b"secret-fixture", archived.read_bytes())
        self.assertEqual(profiles.read_state(archived), state)

    def test_stale_desktop_actions_leave_replacement_legacy_profile_and_keyring_untouched(self):
        keys = use_test_keyring(self)
        home = self.path.parent
        store = home / ".ssh" / "vps-setup"
        store.mkdir(parents=True)
        profile = store / "demo.state"
        replacement = dict(self.state, installation="00000000-0000-4000-8000-000000000022", verified=True)
        original = json.dumps(replacement).encode()
        previous = "00000000-0000-4000-8000-000000000011"
        actions = {
            "remove": lambda: rollback.rollback_local("demo", None, Mock(), expected_installation=previous),
            "add": lambda: installer.add_applications("demo", ["3x-ui"], Mock(), expected_installation=previous),
        }
        with patch.object(Path, "home", return_value=home):
            for name, action in actions.items():
                with self.subTest(action=name):
                    profile.write_bytes(original)
                    with self.assertRaisesRegex(ValueError, "Another installation"):
                        action()
                    self.assertEqual(profile.read_bytes(), original)
                    self.assertFalse(keys)

    def test_wrong_host_does_not_migrate_the_alias_profile(self):
        keys = use_test_keyring(self)
        home = self.path.parent
        store = home / ".ssh" / "vps-setup"
        store.mkdir(parents=True)
        path = store / "demo.state"
        state = dict(self.state, host="192.0.2.24", installation="00000000-0000-4000-8000-000000000024",
                     user_password="fixture-password", apps=[])
        wrong_host = "192.0.2.25"
        args = SimpleNamespace(alias="demo", host=wrong_host, initial_port=22, username=None)
        actions = {
            "install": lambda: installer.install(args, Mock()),
            "update": lambda: installer.update_tools("demo", wrong_host, Mock()),
            "rollback": lambda: rollback.rollback_local("demo", wrong_host, Mock()),
        }
        with patch.object(Path, "home", return_value=home), \
                patch.object(installer.openssh, "ssh_config", return_value={}):
            for name, action in actions.items():
                with self.subTest(action=name):
                    original = json.dumps(dict(state, verified=name == "update")).encode()
                    path.write_bytes(original)
                    with self.assertRaisesRegex(ValueError, "another VPS|IP address differs"):
                        action()
                    self.assertEqual(path.read_bytes(), original)
                    self.assertFalse(keys)

    def test_locked_install_read_protects_legacy_before_resuming(self):
        use_test_keyring(self)
        self.path.write_text(json.dumps(self.state))
        with profiles.alias_lock(self.path.parent, "demo"):
            self.assertEqual(profiles.read_state(self.path, protect_legacy=True), self.state)
        self.assertNotIn(b"secret-fixture", self.path.read_bytes())
        self.assertEqual(profiles.read_state(self.path), self.state)

    def test_unavailable_store_keeps_legacy_file_and_secrets_off_command_line(self):
        original = json.dumps(self.state).encode()
        self.path.write_bytes(original)
        with patch.object(subprocess, "run", side_effect=FileNotFoundError) as run:
            with self.assertRaisesRegex(ValueError, "Secret Service"):
                profiles.save_state(self.path, self.state)
        self.assertEqual(self.path.read_bytes(), original)
        command = run.call_args.args[0]
        self.assertIn("secret-tool", command)
        key = run.call_args.kwargs["input"].strip().decode()
        self.assertNotIn(key, repr(command))
        self.assertNotIn(self.state["root"], repr(run.call_args))

    def test_missing_key_and_tampered_files_survive_failed_updates(self):
        keys = use_test_keyring(self)
        profiles.save_state(self.path, self.state)
        contents = self.path.read_bytes()
        original_keys = dict(keys)
        keys.clear()
        for failure, saved in (("Secret Service", contents), ("damaged", contents[:-8]),
                               ("damaged", contents + b"$")):
            if saved != contents:
                keys.update(original_keys)
                self.path.write_bytes(saved)
            with self.subTest(failure=failure), self.assertRaisesRegex(ValueError, failure):
                profiles.save_state(self.path, {"step": 2})
            self.assertEqual(self.path.read_bytes(), saved)
            with self.assertRaisesRegex(ValueError, failure):
                profiles.read_state(self.path)

    def test_simultaneous_first_saves_keep_both_versions_readable(self):
        use_test_keyring(self)
        barrier = threading.Barrier(2)
        atomic = profiles.atomic

        def publish(path, data):
            archive = path.with_suffix("." + threading.current_thread().name)
            archive.write_bytes(data)
            barrier.wait(timeout=5)
            atomic(path, data)

        with patch.object(profiles, "atomic", side_effect=publish), concurrent.futures.ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda value: profiles.save_state(self.path, {"step": value}), (1, 2)))
        self.assertIn(profiles.read_state(self.path)["step"], (1, 2))
        archives = [p for p in self.path.parent.iterdir() if p != self.path]
        self.assertEqual(sorted(profiles.read_state(path)["step"] for path in archives), [1, 2])
