"""Password changes use temporary encrypted profiles and a stand-in for pinned SSH."""

import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch

from setupvps import profiles
from setupvps.desktop import passwords
from setupvps.server import panel_api, provision
from setupvps.server.standalone import os_password
from tests.desktop.test_desktop_backend import DesktopBackendFixture
from tests.desktop.test_desktop_ui import DesktopUiCase, QT_AVAILABLE

if QT_AVAILABLE:
    from PySide6.QtWidgets import QLineEdit, QPushButton


PEER = r"""
import json, sys
target, mode, installation, command = sys.argv[1:]
assert 'setup-vps-install-id' in command and 'id -un' in command and '/var/lib/setup-vps/username' in command
assert '--change-password' in command
stream = sys.stdin.buffer
print('SETUPVPS-SU', installation, flush=True)
root = stream.readline().decode().strip()
assert root not in command
if mode == 'wrong' or (mode == 'old' and len(root) > 10):
    sys.exit(1)
print('SETUPVPS-READY', installation, flush=True)
script = stream.read(int(stream.readline()))
request = json.loads(stream.readline())
if target == 'panel_password':
    assert b'def change_admin_password' in script and request[:2] == [13881, '/desk/']
    assert request[2] != request[3]
    print('password', flush=True)
    old, pending = json.loads(stream.readline())
    assert old not in command
else:
    assert b'chpasswd' in script and request[0] == target
    assert len(request[2]) == (2 if target == 'root' else 0)
    assert all(key not in command for key in request[2])
if mode == 'conflict':
    print('conflict')
    sys.exit(0)
print('ready', flush=True)
replacement = json.loads(stream.readline())
assert replacement not in command
if mode == 'new':
    assert root == replacement
if mode == 'lost':
    sys.exit(255)
print('declined' if mode == 'declined' else 'saved')
"""


class PasswordTests(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)
        self.file = self.store / "demo.state"

    def change(self, target, password, mode="ok", selected=None):
        selected = selected or self.backend.profile("demo")
        peer = [sys.executable, "-c", PEER, target, mode, selected["installation"]]
        with patch.object(self.backend, "_connection", return_value=peer):
            self.backend.change_password(selected, target, password)

    def test_change_each_password_preserves_the_other_accounts_and_legacy_panel(self):
        expected = dict(self.state, panel_password=self.state["user_password"])
        for target in ("user_password", "root", "panel_password"):
            password = profiles.password()
            self.change(target, password)
            expected[target] = password
            self.assertEqual(profiles.read_state(self.file), expected)
            self.assertNotIn(password.encode(), self.file.read_bytes())
        self.assertIn(expected["panel_password"], self.backend.credential_text(self.backend.profile("demo")))

    def test_ssh_only_never_adds_panel_credentials_and_prepare_uses_current_management_key(self):
        profiles.save_state(self.file, dict(self.state, apps=[]))
        replacement = profiles.password()
        self.change("user_password", replacement)
        self.assertEqual(profiles.read_state(self.file), dict(self.state, apps=[], user_password=replacement))
        with self.assertRaises(ValueError):
            self.change("panel_password", profiles.password())
        profile = self.backend.profile("demo")
        new = profiles.password()
        _, _, request = passwords.prepare(profile, "root", new)
        self.assertEqual(request[2], [provision.desktop_access_key(p, profile["installation"])
                                      for p in (profile["root"], new)])

    def test_invalid_inputs_and_changed_profile_never_start_ssh(self):
        state = self.backend.profile("demo")
        with patch.object(self.backend, "_connection", side_effect=AssertionError):
            for target, password in (("db", profiles.password()), ("root", "bad:extra-account"),
                                     ("user_password", "first-line\nanother"), ("user_password", "x" * 65),
                                     ("panel_password", "x" * 11), ("root", "has spaces inside")):
                with self.assertRaises(ValueError):
                    self.backend.change_password(state, target, password)
            profiles.save_state(self.file, dict(self.state, user_password=profiles.password()))
            with self.assertRaises(ValueError):
                self.backend.change_password(state, "root", profiles.password())
            state = self.backend.profile("demo")
            with self.assertRaises(ValueError):
                self.backend.change_password(state, "root", state["user_password"])

    def test_failed_identity_preflight_or_rejection_preserves_original_ciphertext(self):
        before = self.file.read_bytes()
        new = profiles.password()
        for mode in ("wrong", "conflict", "declined"):
            with self.assertRaises(ValueError) as error:
                self.change("root", new, mode)
            self.assertNotIn(new, str(error.exception))
            self.assertEqual(self.file.read_bytes(), before)

    def test_unavailable_protection_stops_before_password_dispatch(self):
        before = self.file.read_bytes()
        with patch.object(profiles, "protected_state", side_effect=ValueError("locked")), \
                patch.object(passwords, "send", wraps=passwords.send) as send, self.assertRaises(ValueError):
            self.change("user_password", profiles.password())
        self.assertEqual(send.call_count, 1)
        self.assertEqual(self.file.read_bytes(), before)

    def test_explicit_resume_after_lost_reply_handles_both_root_states(self):
        for mode in ("new", "old"):
            profiles.save_state(self.file, self.state)
            new = profiles.password()
            with self.assertRaises(ValueError) as error:
                self.change("root", new, "lost")
            self.assertNotIn(new, str(error.exception))
            self.assertNotIn(new.encode(), self.file.read_bytes())
            with self.assertRaises(ValueError):
                profiles.read_state(self.file)
            with self.assertRaises(ValueError):
                self.backend.connect("demo", lambda _: None)
            state = self.backend.profile("demo")
            self.assertEqual(state["root"], self.state["root"])
            self.assertEqual(state["password_change"], {"target": "root", "password": new})
            self.assertTrue(any(secret and value == new for _, value, secret in self.backend.credentials(state)))
            with self.assertRaises(ValueError):
                self.change("root", profiles.password())
            self.change("root", new, mode)
            self.assertEqual(profiles.read_state(self.file), dict(self.state, root=new))

    def test_confirmed_decline_on_retry_allows_another_password(self):
        for target in ("panel_password", "user_password", "root"):
            profiles.save_state(self.file, self.state)
            new = profiles.password()
            for mode in ("lost", "declined"):
                with self.assertRaises(ValueError):
                    self.change(target, new, mode)
            self.assertEqual(profiles.read_state(self.file), self.state)
            self.change(target, profiles.password())

    def test_final_save_failure_leaves_encrypted_recovery_record(self):
        atomic = profiles.atomic
        before = self.file.read_bytes()

        def fail_final(path, data):
            if path.read_bytes() != before:
                raise OSError
            atomic(path, data)

        new = profiles.password()
        with patch.object(profiles, "atomic", side_effect=fail_final), self.assertRaises(ValueError):
            self.change("panel_password", new)
        self.assertNotIn(new.encode(), self.file.read_bytes())
        self.assertEqual(self.backend.profile("demo")["password_change"]["password"], new)
        self.change("panel_password", new)
        self.assertEqual(profiles.read_state(self.file), dict(self.state, panel_password=new))


class RemotePasswordTests(unittest.TestCase):
    def test_panel_decline_on_retry_requires_a_fresh_old_login(self):
        for accepted in (True, False):
            replies = [panel_api.PanelRejected(), object(), object() if accepted else panel_api.PanelRejected()]
            with patch.object(panel_api, "verify_login", side_effect=replies) as login, \
                    patch.object(panel_api, "change_admin_password", side_effect=panel_api.PanelRejected()):
                stream = io.BytesIO(b'["old","replacement"]\n"replacement"\n')
                args = (2053, "/desk/", "operator", stream, lambda _: None)
                if accepted:
                    self.assertEqual(panel_api.rotate_admin(*args), "declined")
                else:
                    with self.assertRaises(panel_api.PanelRejected):
                        panel_api.rotate_admin(*args)
                self.assertEqual([call.args[-1] for call in login.call_args_list], ["replacement", "old", "old"])

    def test_verified_panel_resume_does_not_repeat_the_write(self):
        for already_changed in (True, False):
            with patch.object(panel_api, "verify_login") as login, patch.object(panel_api, "change_admin_password") as write:
                if not already_changed:
                    login.side_effect = [panel_api.PanelRejected(), object(), object()]
                stream = io.BytesIO(b'["old","replacement"]\n"replacement"\n')
                self.assertIsNone(panel_api.rotate_admin(2053, "/desk/", "operator", stream, lambda _: None))
                self.assertEqual(write.call_count, int(not already_changed))
                self.assertEqual(login.call_args.args[-1], "replacement")

    @unittest.skipUnless(sys.platform == "linux", "The server uses flock and Unix accounts")
    def test_os_uses_stdin_only_validates_account_and_checks_login_before_ack(self):
        import pwd
        import tempfile
        from pathlib import Path
        from types import SimpleNamespace

        with tempfile.TemporaryDirectory() as folder, patch.object(pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1000)), \
                patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            data = Path(folder)
            (data / "install.lock").touch()
            (data / "username").write_text("operator")

            def rotate(target, value, resume=False, *previous):
                request = [target, resume, [], *previous]
                stream = io.BytesIO((json.dumps(request) + "\n" + json.dumps(value) + "\n").encode())
                return os_password.rotate(data, "operator", stream, lambda _: None)

            new = profiles.password()
            self.assertEqual(rotate("other", new), "conflict")
            self.assertEqual(rotate("root", "bad\nsecond:record"), "declined")
            run.assert_not_called()
            self.assertEqual(rotate("user_password", new), "saved")
            change, login = run.call_args_list
            self.assertEqual(change.args[0], ["/usr/sbin/chpasswd"])
            self.assertEqual(change.kwargs["input"], ("operator:" + new + "\n").encode())
            self.assertNotIn(new, str(login.args))
            self.assertEqual(login.kwargs["input"], (new + "\n").encode())
            run.reset_mock()
            self.assertEqual(rotate("root", new, True), "saved")
            self.assertEqual(run.call_count, 1)
            self.assertEqual(run.call_args.args[0][-1], "root")
            run.side_effect = [SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]
            self.assertEqual(rotate("root", new), "unconfirmed")
            old = profiles.password()
            for result, expected in ((0, "declined"), (1, "unconfirmed")):
                run.side_effect = [SimpleNamespace(returncode=code) for code in (1, 1, result)]
                self.assertEqual(rotate("user_password", new, True, old), expected)
                self.assertEqual(run.call_args.kwargs["input"], (old + "\n").encode())
                self.assertNotIn(old, str(run.call_args.args))


class PasswordUiTests(DesktopUiCase):
    def open_form(self):
        self.window.page.tabs.setCurrentWidget(self.window.page.credentials_page)
        self.button(self.window.page, "changePassword")
        return self.app.activeModalWidget()

    def test_separate_accounts_masking_confirmation_cancel_and_success(self):
        changes = []

        def change(state, target, password):
            changes.append((target, password))
            self.backend.states["demo"][target] = password

        self.backend.change_password = change
        self.window.resize(730, 480)
        form = self.open_form()
        self.assertEqual([form.account.itemData(i) for i in range(3)], ["user_password", "root", "panel_password"])
        self.assertEqual(form.password.echoMode(), QLineEdit.EchoMode.Password)
        self.button(form, "generatePassword")
        self.assertEqual(form.password.text(), form.repeat.text())
        form.account.setCurrentIndex(1)
        self.assertFalse(form.password.text())
        form.password.setText(profiles.password())
        form.repeat.setText(profiles.password())
        self.button(form, "submit")
        self.assertTrue(form.error.isVisible())
        self.button(form, "cancel")
        self.assertFalse(changes)
        form = self.open_form()
        form.account.setCurrentIndex(2)
        self.button(form, "generatePassword")
        new = form.password.text()
        self.button(form, "submit")
        self.until(lambda: not self.window.busy)
        self.assertEqual(changes, [("panel_password", new)])
        self.assertIs(self.window.page.tabs.currentWidget(), self.window.page.credentials_page)
        self.assertEqual(self.window.page.state["panel_password"], new)

    def test_base_profile_and_finish_interrupted_change(self):
        self.backend.states["demo"].update(apps=[])
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        form = self.open_form()
        self.assertEqual(form.account.count(), 2)
        self.button(form, "cancel")
        new = profiles.password()
        self.backend.states["demo"]["password_change"] = {"target": "root", "password": new}
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.assertIsNone(self.window.page.findChild(QPushButton, "updatePanelAccess"))
        form = self.open_form()
        self.assertFalse(form.account.isEnabled())
        self.assertEqual(form.account.currentData(), "root")
        with patch.object(self.backend, "change_password", create=True, return_value=None) as change:
            self.button(form, "submit")
            self.until(lambda: not self.window.busy)
            self.assertEqual(change.call_args.args[1:], ("root", new))
