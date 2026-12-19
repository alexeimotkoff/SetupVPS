"""Synthetic, local-only Ed25519 profiles under a disposable SSH root."""

import errno
import importlib.util
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from setupvps import profiles
from tests.profile_store import use_test_keyring

AVAILABLE = importlib.util.find_spec("cryptography") and importlib.util.find_spec("bcrypt")
if AVAILABLE:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from setupvps.desktop import archive as backup


class AtomicWriteTests(unittest.TestCase):
    def test_denied_creation_fails_once_and_allows_retry(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "profile.setupvps"
            path.write_bytes(b"previous")
            # Keep this test bounded even with the old Windows mkstemp retry loop.
            with patch.object(tempfile, "TMP_MAX", 3), patch(
                "os.open", side_effect=PermissionError(errno.EACCES, "denied")
            ) as create:
                with self.assertRaises(PermissionError):
                    profiles.atomic(path, b"replacement")
                create.assert_called_once()
            self.assertEqual(list(path.parent.iterdir()), [path])
            self.assertEqual(path.read_bytes(), b"previous")
            profiles.atomic(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"replacement")

    def test_staging_collision_keeps_the_other_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "ключ"
            other = path.with_name(".ключ-occupied")
            other.write_bytes(b"other")
            with patch("secrets.token_urlsafe", return_value="occupied"):
                with self.assertRaises(FileExistsError):
                    profiles.atomic(path, b"blocked")
            self.assertFalse(path.exists())
            with patch("secrets.token_urlsafe", side_effect=["occupied", "available"]) as suffix:
                profiles.atomic(path, b"new\r\n\x1a\x00")
            self.assertEqual(suffix.call_count, 2)
            self.assertEqual(other.read_bytes(), b"other")
            self.assertEqual(path.read_bytes(), b"new\r\n\x1a\x00")
            self.assertEqual(set(path.parent.iterdir()), {path, other})


class ProfileCase(unittest.TestCase):
    def setUp(self, *, system_store=False):
        if not system_store:
            self.keys = use_test_keyring(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.ssh = self.root / "source"
        self.store = self.ssh / "vps-setup"
        self.statefile = self.store / "demo.state"
        self.archive = self.root / "demo.setupvps"
        self.password = profiles.password()
        self.phrase = profiles.password()
        self.pair = Ed25519PrivateKey.generate()
        self.pin = backup._encoded(Ed25519PrivateKey.generate().public_key())
        self.state = dict(host="203.0.113.10", username="operator", installation=str(uuid.uuid4()),
                          key=backup._encoded(self.pair.public_key()), layout=4, strict_ssh=True, description="Тест",
                          ports={"ssh": 22001}, root=profiles.password(), user_password=profiles.password(),
                          apps=[], app_status={}, base_verified=True, verified=True, cutover=True, ssh_secured=True)
        self.key = self.ssh / profiles.identity_relative("demo", self.state)
        self.key.parent.mkdir(parents=True)
        self.write_pair()
        self.hosts = self.key.with_name("known_hosts")
        self.hosts.write_text(f"[203.0.113.10]:22001 {self.pin}\n192.0.2.42 {self.state['key']}\n")

    def write_pair(self, protected=False):
        cipher = (serialization.BestAvailableEncryption(self.phrase.encode()) if protected
                  else serialization.NoEncryption())
        profiles.atomic(self.key, self.pair.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.OpenSSH, cipher))
        self.pub = Path(str(self.key) + ".pub")
        self.pub.write_text(self.state["key"] + " workstation comment\n")

    def panel(self):
        self.state.update(db=profiles.password(), panel_password=profiles.password(), panel_path="/changed/",
                          app_settings={"3x-ui": {"panel_path": "/changed/"}})
        self.state["apps"].insert(0, "3x-ui")
        self.state["app_status"]["3x-ui"] = "verified"
        self.state["ports"].update(panel=31234, inbound=10443, local=28443)

    def save(self):
        profiles.save_state(self.statefile, self.state)
        self.selected = dict(self.state, alias="demo")

    def export(self, **options):
        return backup.export_profile(self.ssh, self.selected, self.archive, self.password, **options)

    def opened(self):
        return backup._open(self.archive.read_bytes(), self.password)


@unittest.skipUnless(AVAILABLE, "Desktop encryption dependencies required")
class ExportTests(ProfileCase):
    def test_legacy_speedtest_plan_is_normalized_only_in_the_archive(self):
        self.panel()
        self.state["speedtest"] = True
        for expected in ("verified", "failed"):
            if expected == "failed":
                self.state["speedtest_status"] = expected
            self.save()
            before = self.statefile.read_bytes()
            self.export()
            saved = self.opened()["profile"]
            self.assertEqual(saved["apps"], ["3x-ui", "speedtest"])
            self.assertEqual(saved["app_status"]["speedtest"], expected)
            self.assertEqual(before, self.statefile.read_bytes())

    @unittest.skipUnless(os.name == "nt", "Windows OpenSSH permissions")
    def test_restored_key_is_readable_by_windows_openssh(self):
        from setupvps import openssh
        from setupvps.desktop import restore
        self.save()
        self.export()
        target = self.root / "clean"
        preview = restore.preview(target, self.archive, self.password)
        restore.restore_profile(target, self.archive, self.password, preview.digest)
        key = target / profiles.identity_relative("demo", self.state)
        check = openssh.key_tool("ssh-keygen", "-y", "-P", "", "-f", str(key))
        self.assertEqual(check.returncode, 0)
        self.assertEqual(check.stdout.split()[:2], self.state["key"].encode().split())

    def test_application_plans_changes_and_pending_checkpoints_offline(self):
        with patch("socket.create_connection", side_effect=AssertionError), patch("subprocess.Popen", side_effect=AssertionError):
            for step in ("ssh", "speedtest", "both", "panel", "adding", "installing", "legacy", "changing"):
                with self.subTest(step=step):
                    if step == "speedtest":
                        self.state.update(apps=["speedtest"], app_status={"speedtest": "verified"})
                    if step == "both":
                        self.panel()
                    if step == "panel":
                        self.state["apps"].remove("speedtest")
                        self.state["app_status"].pop("speedtest")
                        self.state["root"] = profiles.password()
                    if step == "adding":
                        self.state["app_status"]["3x-ui"] = "installed"
                    if step == "installing":
                        self.state.update(verified=False, base_verified=False, os_reboot_from=str(uuid.uuid4()))
                    if step == "legacy":
                        for name in ("panel_password", "apps", "base_verified", "app_status", "os_reboot_from"):
                            self.state.pop(name)
                        self.state.update(verified=True, layout=2)
                    if step == "changing":
                        self.state["password_change"] = dict(target="user_password", password=profiles.password())
                    self.save()
                    original = self.statefile.read_bytes()
                    self.export()
                    self.assertEqual(self.opened()["profile"], self.state)
                    self.assertEqual(self.statefile.read_bytes(), original)
                    self.assertEqual(profiles.read_state(self.statefile, allow_pending=True), self.state)

    def test_fresh_authenticated_archives_only_include_selected_material(self):
        self.write_pair(True)
        self.state["desktop"] = dict(remember=True, auth="key", bootstrap_key="C:/provider-file",
                                     bootstrap_key_passphrase=profiles.password(), key_passphrase=self.phrase)
        self.save()
        self.assertEqual(self.export(), (False, True))
        first = self.archive.read_bytes()
        for value in (self.password, self.state["root"], self.phrase, self.pin, self.state["host"],
                      self.state["username"], "PRIVATE KEY", "demo"):
            self.assertNotIn(value.encode(), first)
        saved = self.opened()
        self.assertEqual(saved["profile"]["desktop"], {"remember": False, "auth": "key"})
        self.assertEqual(saved["pins"], {"[203.0.113.10]:22001": self.pin})
        self.assertEqual(saved["private"].encode(), self.key.read_bytes())
        self.export()
        second = self.archive.read_bytes()
        for offset in (-1, -2):
            self.assertNotEqual(backup.HEADER.unpack_from(first)[offset], backup.HEADER.unpack_from(second)[offset])
        self.assertEqual(self.export(include=backup.OPTIONAL), (False, False))
        self.assertEqual(self.opened()["profile"]["desktop"],
                         {k: v for k, v in self.state["desktop"].items() if k != "bootstrap_key"})
        self.state["desktop"] = dict(remember=True, bootstrap_password=profiles.password())
        self.save()
        with self.assertRaises(backup.PassphraseRequired):
            self.export()
        self.export(include=["bootstrap_password"], phrase=self.phrase)
        self.assertEqual(self.opened()["profile"]["desktop"], self.state["desktop"])

    def test_never_copy_shared_private_key_or_global_trust(self):
        self.key = self.key.rename(self.ssh / "ssh_demo")
        self.pub.rename(self.ssh / "ssh_demo.pub")
        self.state["layout"] = 3
        self.save()
        self.assertEqual(self.export(), (True, False))
        self.assertIsNone(self.opened()["private"])
        self.hosts.rename(self.ssh / "known_hosts")
        self.state.pop("layout")
        self.save()
        self.export()
        self.assertIsNone(self.opened()["private"])
        self.assertEqual(len(self.opened()["pins"]), 1)

    def test_require_portable_openssh_framing_and_matching_public_key(self):
        raw = self.key.read_bytes()
        self.save()
        for contents in (raw.rstrip(), raw.replace(b"\n", b"\r\n")):
            profiles.atomic(self.key, contents)
            with self.assertRaises(backup.BackupError):
                self.export()
        self.assertFalse(self.archive.exists())

    def test_refuse_public_identity_reused_in_another_instance(self):
        self.save()
        other = self.key.parent.parent / str(uuid.uuid4())
        other.mkdir()
        (other / "ssh_second.pub").write_text(self.state["key"] + " different comment\n")
        with self.assertRaises(backup.BackupError):
            self.export()
        self.assertFalse(self.archive.exists())

    def test_multiple_host_labels_and_revocations_do_not_expand_trust(self):
        self.save()
        record = f"192.0.2.1,[203.0.113.10]:22001 {self.pin}\n"
        self.hosts.write_text(record)
        self.export()
        self.assertEqual(self.opened()["pins"], {"[203.0.113.10]:22001": self.pin})
        previous = self.archive.read_bytes()
        for extra in (f"@revoked [203.0.113.10]:22001 {self.pin}\n",
                      f"@revoked * {self.pin}\n", f"other,[203.0.113.10]:22001 {self.state['key']}\n"):
            self.hosts.write_text(f"[203.0.113.10]:22001 {self.pin}\n" + extra)
            with self.assertRaises(backup.BackupError):
                self.export()
            self.assertEqual(self.archive.read_bytes(), previous)

    def test_pending_ports_before_managed_host_key_is_recorded(self):
        self.state.update(verified=False, base_verified=False, ssh_secured=False, cutover=False,
                          desktop={"initial_port": 2222})
        self.hosts.write_text(f"[203.0.113.10]:2222 {self.pin}\n")
        self.save()
        self.export()
        self.assertEqual(self.opened()["pins"], {"[203.0.113.10]:2222": self.pin})
        self.state["cutover"] = True
        self.save()
        with self.assertRaises(backup.BackupError):
            self.export()

    def test_installed_panel_requires_all_assigned_ports(self):
        self.panel()
        self.state["app_status"]["3x-ui"] = "installed"
        self.state["ports"] = {"ssh": 22001}
        self.save()
        with self.assertRaises(backup.BackupError):
            self.export()

    @unittest.skipIf(os.name == "nt", "POSIX symbolic links")
    def test_export_rejects_redirected_locks(self):
        self.save()
        target = self.root / "other"
        target.write_bytes(b"keep")
        (self.store / "ssh-config.lock").symlink_to(target)
        with self.assertRaises(backup.BackupError):
            self.export()
        self.assertFalse(self.archive.exists())
        self.assertEqual(target.read_bytes(), b"keep")

    def test_refuse_damaged_mismatched_and_referenced_keys(self):
        self.save()
        (self.ssh / "config").write_text(f"Host other\n IdentityFile {self.key.as_posix()}\n")
        with self.assertRaises(backup.BackupError):
            self.export()
        (self.ssh / "config").unlink()
        for file in (self.key, self.pub, self.hosts):
            original = file.read_bytes()
            for corrupt in (None, b"wrong", self.pin.encode()):
                file.unlink(missing_ok=True)
                if corrupt:
                    file.write_bytes(corrupt)
                with self.assertRaises(backup.BackupError):
                    self.export()
                file.write_bytes(original)
        self.assertFalse(self.archive.exists())

    def test_errors_cancel_locks_and_stale_selection_preserve_previous_backup(self):
        self.save()
        self.archive.write_bytes(b"previous")
        with profiles.alias_lock(self.store, "demo"), self.assertRaises(backup.BackupError):
            self.export()
        for target in ("os.fsync", "os.replace", "setupvps.desktop.archive._open", "setupvps.profiles.read_state"):
            with patch(target, side_effect=OSError(errno.ENOSPC, self.password)):
                with self.assertRaises(backup.BackupError) as problem:
                    self.export()
                self.assertNotIn(self.password, str(problem.exception))
                self.assertEqual(self.archive.read_bytes(), b"previous")
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(backup.BackupError):
            self.export(cancel=cancel)
        profiles.save_state(self.statefile, dict(self.state, root=profiles.password()))
        with self.assertRaises(backup.BackupError):
            self.export()
        self.assertEqual(self.archive.read_bytes(), b"previous")
        self.assertEqual(set(self.root.iterdir()), {self.archive, self.ssh})


@unittest.skipUnless(AVAILABLE and importlib.util.find_spec("PySide6"), "Desktop dependencies required")
class BackupUiTests(ProfileCase):
    def setUp(self):
        super().setUp()
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from setupvps.desktop.backend import DesktopBackend
        from setupvps.desktop.ui import MainWindow

        self.app = QApplication.instance() or QApplication([])
        env = patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.state["desktop"] = dict(remember=True, bootstrap_password=profiles.password(), key_passphrase=self.phrase)
        self.save()
        self.window = MainWindow(DesktopBackend(self.ssh))
        self.window.show()
        self.wait(lambda: not self.window.busy)

    def tearDown(self):
        from tests.desktop import delete_widget

        self.window.close()
        self.wait(lambda: self.window.closed and not self.window.busy)
        delete_widget(self.window)

    def wait(self, condition):
        import time
        from PySide6.QtTest import QTest

        end = time.monotonic() + 10
        while not condition() and time.monotonic() < end:
            QTest.qWait(10)
        self.assertTrue(condition())

    def click(self, name):
        from PySide6.QtWidgets import QPushButton

        self.window.findChild(QPushButton, name).click()
        self.app.processEvents()
        return self.window.active_file_dialog

    def test_rotation_failure_retry_and_success_survive_profile_refresh(self):
        from setupvps.desktop.maintenance import rotation

        dialog = self.click("rotateKey")
        dialog.new.setText(self.phrase)
        dialog.repeat.setText(self.phrase)
        review = rotation.Review("before", "after", False, False, {})
        started, release = threading.Event(), threading.Event()

        def run(*args):
            if args[-2] is None:
                return review
            if release.is_set():
                return "retired"
            started.set()
            args[-1]("working")
            release.wait(5)
            raise backup.BackupError("retry")

        with patch.object(rotation, "rotate", side_effect=run) as job:
            dialog.submit.click()
            self.wait(lambda: not self.window.busy)
            dialog.submit.click()
            try:
                self.wait(lambda: started.is_set() and dialog.status.text() == "working")
                dialog.submit.click()
                dialog.reject()
                self.assertEqual(job.call_count, 2)
                self.assertTrue(dialog.isVisible())
            finally:
                release.set()
            self.wait(lambda: not self.window.busy)
            self.assertIs(self.window.active_file_dialog, dialog)
            self.assertTrue(dialog.submit.isEnabled() and dialog.message.isVisible())
            for _ in range(2):
                dialog.submit.click()
                self.wait(lambda: not self.window.busy)
            self.assertIs(self.window.active_file_dialog, dialog)
            self.assertIn(".setupvps", dialog.details.text())
            self.assertFalse(dialog.submit.isVisible())
            dialog.reject()
            self.wait(lambda: not self.window.busy and self.window.active_file_dialog is None)

    def test_upgrade_explicit_decisions_and_retry_after_failed_confirmation(self):
        from setupvps.desktop.maintenance import upgrade
        from setupvps.desktop.maintenance.dialogs import UpgradeDialog

        dialog = UpgradeDialog(self.window, self.selected)
        self.window.file_dialog(dialog)
        ready = dict(phase="ready", token="1" * 64, panel="3.11.0", xray="26.10.21")
        retained = dict(phase="retained", token="2" * 64, panel="3.12.0", xray="26.11.9")
        replies = [ready, backup.BackupError("retry"), retained, {"phase": "restored"}]
        with patch.object(upgrade, "operate", side_effect=replies) as job:
            for expected in ("check", "apply", "check"):
                self.assertTrue(dialog.submit.isEnabled())
                dialog.submit.click()
                self.wait(lambda: not self.window.busy)
                self.assertEqual(job.call_args.args[2], expected)
                if expected == "apply":
                    self.assertTrue(dialog.message.isVisible())
                    self.assertEqual(job.call_args.args[-1], ready["token"])
            dialog.submit.click()
            self.assertEqual(job.call_count, 3)
            dialog.confirm.click()
            dialog.undo.click()
            self.assertFalse(dialog.confirm.isChecked())
            dialog.submit.click()
            self.assertEqual(job.call_count, 3)
            dialog.confirm.click()
            dialog.submit.click()
            self.wait(lambda: not self.window.busy)
            self.assertEqual(job.call_args.args[2], "undo")
            self.assertEqual(job.call_args.args[-1], retained["token"])
            self.assertFalse(dialog.submit.isVisible())
            dialog.reject()

    def test_password_mismatch_cancel_and_worker(self):
        from PySide6.QtWidgets import QLineEdit

        dialog = self.click("createBackup")
        self.assertEqual(len(dialog.options), 2)
        self.assertFalse(any(c.isChecked() for c in dialog.options.values()))
        dialog.file.setText(str(self.archive))
        dialog.password.setText(self.password)
        self.assertEqual(dialog.password.echoMode(), QLineEdit.EchoMode.Password)
        dialog.submit.click()
        self.assertTrue(dialog.message.isVisible())
        self.assertFalse(self.archive.exists())
        dialog.reject()
        self.assertFalse(self.archive.exists())
        dialog = self.click("createBackup")
        dialog.file.setText(str(self.archive))
        dialog.password.setText(self.password)
        dialog.repeat.setText(self.password)
        dialog.submit.click()
        self.assertTrue(self.window.busy)
        self.assertFalse(dialog.submit.isEnabled())
        self.wait(lambda: not self.window.busy)
        self.assertTrue(self.archive.is_file())
        self.assertIsNone(self.window.active_file_dialog)

    def test_changed_backup_returns_to_file_selection(self):
        self.export()
        self.window.backend.sshdir = self.root / "clean"
        dialog = self.click("restoreBackup")
        dialog.file.setText(str(self.archive))
        dialog.password.setText(self.password)
        dialog.submit.click()
        self.wait(lambda: not self.window.busy)
        self.assertIsNotNone(dialog.preview)
        self.export()
        dialog.submit.click()
        self.wait(lambda: not self.window.busy)
        self.assertTrue(dialog.message.isVisible())
        self.assertIsNone(dialog.preview)
        self.assertTrue(dialog.inputs.isVisible())
        self.assertFalse(dialog.password.text())
        self.assertFalse(self.window.backend.sshdir.exists())
        dialog.reject()

    def test_restore_empty_sidebar_confirmation_and_no_connection(self):
        self.export()
        clean = self.root / "workstation"
        self.window.backend.sshdir = clean
        self.window.backend.store = clean / "vps-setup"
        self.window.reload_profiles()
        self.wait(lambda: not self.window.busy)
        self.assertEqual(self.window.profiles.count(), 0)
        with patch.object(self.window.backend, "connect", side_effect=AssertionError), \
                patch.object(self.window, "refresh", side_effect=AssertionError):
            for confirm in (False, True):
                dialog = self.click("restoreBackup")
                dialog.file.setText(str(self.archive))
                dialog.password.setText(self.password)
                dialog.submit.click()
                self.wait(lambda: not self.window.busy)
                self.assertIsNotNone(dialog.preview)
                self.assertNotIn(self.state["root"], dialog.info.text())
                self.assertFalse(clean.exists())
                if confirm:
                    dialog.submit.click()
                    self.wait(lambda: not self.window.busy)
                else:
                    dialog.reject()
                    self.app.processEvents()
        self.assertEqual(self.window.profiles.count(), 1)
        self.assertEqual(self.window.page.state["installation"], self.state["installation"])
        self.assertFalse(self.window.page.connected)

    def test_verify_conflict_does_not_offer_overwrite(self):
        self.export()
        dialog = self.click("restoreBackup")
        dialog.file.setText(str(self.archive))
        dialog.password.setText(self.password)
        dialog.submit.click()
        self.wait(lambda: not self.window.busy)
        self.assertTrue(dialog.message.isVisible())
        self.assertIsNone(dialog.preview)
        self.assertNotIn(self.password, dialog.message.text())
        dialog.reject()

    def test_close_during_restore_waits_for_cleanup_and_allows_retry(self):
        from setupvps.desktop import restore

        self.export()
        self.window.backend.delete_profile(self.selected, lambda _: None)
        self.window.reload_profiles()
        self.wait(lambda: not self.window.busy)
        dialog = self.click("restoreBackup")
        dialog.file.setText(str(self.archive))
        dialog.password.setText(self.password)
        dialog.submit.click()
        self.wait(lambda: not self.window.busy)
        checked = dialog.preview
        self.assertIsNotNone(checked)
        written = threading.Event()
        cancel = dialog.cancel
        write_new = restore._write_new

        def wait_for_close(*args):
            write_new(*args)
            written.set()
            cancel.wait(5)

        with patch.object(restore, "_write_new", wait_for_close):
            dialog.submit.click()
            dialog.submit.click()
            self.wait(written.is_set)
            self.window.close()
            self.wait(lambda: self.window.closed and not self.window.busy)
        self.assertTrue(cancel.is_set())
        self.assertFalse(self.statefile.exists())
        self.assertFalse(self.key.parent.exists())
        self.assertFalse((self.store / ".demo.restore").exists())
        restore.restore_profile(self.ssh, self.archive, self.password, checked.digest)
        self.assertEqual(profiles.read_state(self.statefile)["installation"], self.state["installation"])

    def test_verify_connection_duplicate_cancel_switch_and_close(self):
        def blocked(state, cancel, phrase):
            if not cancel.wait(5):
                raise AssertionError("Cancellation missing")
            return "ssh"

        with patch.object(self.window.backend, "verify_connection", side_effect=blocked) as verify:
            dialog = self.click("verifyConnection")
            self.assertFalse(self.window.profiles.isEnabled())
            dialog.submit.click()
            self.window.verify_connection(self.window.page.state)
            self.assertIs(dialog, self.window.active_file_dialog)
            dialog.reject()
            self.wait(lambda: not self.window.busy)
            self.assertEqual(verify.call_count, 1)
            self.assertTrue(verify.call_args.args[1].is_set())
            self.assertIsNone(self.window.active_file_dialog)
            self.click("verifyConnection")
            self.window.close()
            self.wait(lambda: self.window.closed)
            self.assertTrue(verify.call_args.args[1].is_set())

    def test_unrecognized_diagnostic_result_cannot_confirm_ssh(self):
        with patch.object(self.window.backend, "verify_connection", return_value=None):
            dialog = self.click("verifyConnection")
            self.wait(lambda: not self.window.busy)
            self.assertTrue(dialog.message.isVisible())
            self.assertTrue(dialog.submit.isEnabled())
            self.assertEqual(dialog.info.text(), self.selected["alias"])
            dialog.reject()

    def test_verify_passphrase_retry_and_profile_switch(self):
        from setupvps.desktop import archive
        from setupvps.desktop.forms import panel_access_title

        with patch.object(self.window.backend, "verify_connection",
                          side_effect=[archive.PassphraseRequired("phrase"), "rejected"]):
            dialog = self.click("verifyConnection")
            self.wait(lambda: not self.window.busy)
            self.assertTrue(dialog.phrase.isVisible())
            dialog.phrase.setText(self.phrase)
            dialog.submit.click()
            self.wait(lambda: not self.window.busy)
            self.assertFalse(dialog.phrase.text())
            self.assertIn(panel_access_title(), dialog.info.text())
            self.assertNotIn(self.phrase, dialog.info.text())
            self.window.new_wizard()
            self.assertIsNone(self.window.active_file_dialog)

    def test_backup_in_header_and_verify_in_credentials_at_narrow_width(self):
        from PySide6.QtWidgets import QPushButton

        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        self.window.resize(730, 540)
        self.app.processEvents()
        export = page.findChild(QPushButton, "createBackup")
        verify = page.findChild(QPushButton, "verifyConnection")
        self.assertTrue(page.credentials_page.isAncestorOf(verify))
        self.assertFalse(page.tabs.isAncestorOf(export))
        viewport = self.window.scroll.viewport()
        export.setFixedWidth(viewport.width() * 3 // 5)
        self.app.processEvents()
        self.assertLess(export.mapTo(page, export.rect().bottomLeft()).y(),
                        page.tabs.mapTo(page, page.tabs.rect().topLeft()).y())
        for action in (export, verify, page.findChild(QPushButton, "copyReceipt"),
                       page.findChild(QPushButton, "serverHealth")):
            self.assertTrue(viewport.rect().contains(action.mapTo(viewport, action.rect().topRight())))

    def test_scaled_backup_dialogs(self):
        # Qt reads the scale factor before creating QApplication.
        for factor in ("1", "1.25", "1.5", "2"):
            with self.subTest(scale=factor):
                subprocess.run([sys.executable, "-B", "-m", "unittest", "-q",
                                "tests.test_backup.BackupUiTests.test_dynamic_dialog_rows_do_not_collapse_on_error_and_retry"],
                               env=dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_SCALE_FACTOR=factor),
                               check=True, timeout=60)

    def test_dynamic_dialog_rows_do_not_collapse_on_error_and_retry(self):
        from setupvps.desktop.ui import apply_language

        for language in ("ru", "en"):
            apply_language(language)
            for theme in ("light", "dark"):
                self.window.set_theme(theme)
                with self.subTest(language=language, theme=theme):
                    self.check_dialog_geometry()
        apply_language("ru")
        font = self.app.font()
        self.addCleanup(self.app.setFont, self.app.font())
        font.setPointSize(15)
        self.app.setFont(font)
        self.check_dialog_geometry()

    def check_dialog_geometry(self):
        from PySide6.QtCore import Qt
        from PySide6.QtTest import QTest
        from PySide6.QtWidgets import QLineEdit, QPushButton, QScrollArea

        from setupvps.desktop.maintenance.rotation import Review

        rotation = self.click("rotateKey")
        rotation.new.setText(self.phrase)
        rotation.repeat.setText("mismatch")
        rotation.submit.click()
        self.assertTrue(rotation.message.isVisible())
        rotation.error("Long error " * 120)
        rotation.result(Review("SHA256:" + "a" * 43, "SHA256:" + "b" * 43, True, True, {}))
        QTest.qWait(20)
        self.assertTrue(rotation.submit.isEnabled())
        self.assertEqual(rotation.scroll.horizontalScrollBar().maximum(), 0)
        self.assertTrue(rotation.rect().contains(rotation.submit.geometry()))
        self.assertTrue(rotation.screen().availableGeometry().contains(rotation.frameGeometry()))
        rotation.reject()
        from setupvps.desktop.maintenance.dialogs import UpgradeDialog

        upgrade = UpgradeDialog(self.window, self.selected)
        self.window.file_dialog(upgrade)
        for phase in ("ready", "retained", "interrupted"):
            upgrade.error("Long error " * 120)
            upgrade.result(dict(phase=phase, token="0" * 64, panel="3.11.0", xray="26.10.21"))
            QTest.qWait(20)
            self.assertTrue(upgrade.submit.isEnabled())
            self.assertEqual(upgrade.scroll.horizontalScrollBar().maximum(), 0)
            self.assertTrue(upgrade.rect().contains(upgrade.submit.geometry()))
            self.assertTrue(upgrade.screen().availableGeometry().contains(upgrade.frameGeometry()))
        upgrade.reject()
        for name in ("restoreBackup", "createBackup", "serverData", "verifyServer"):
            dialog = self.click(name)
            path = "/very-long-directory" * 20 + "/file.setupvps"
            dialog.file.setText(path)
            fields = dialog.file, dialog.password, dialog.phrase
            browse = dialog.findChild(QPushButton, "browse")
            for count in (2, 60, 1):
                dialog.rows.setRowVisible(dialog.phrase, True)
                dialog.error("An error occurred while checking the profile. " * count + "x" * 100)
                QTest.qWait(20)
                for field in fields:
                    self.assertGreaterEqual(field.height(), field.sizeHint().height())
                self.assertLess(browse.geometry().bottom(), dialog.password.y())
                self.assertLess(dialog.password.geometry().bottom(), dialog.phrase.y())
                self.assertTrue(dialog.message.textInteractionFlags() & Qt.TextInteractionFlag.TextSelectableByMouse)
                self.assertGreaterEqual(dialog.message.height(), dialog.message.heightForWidth(dialog.message.width()))
                self.assertEqual(dialog.file.toolTip(), path)
                self.assertEqual(dialog.phrase.echoMode(), QLineEdit.EchoMode.Password)
                for button in (dialog.submit, dialog.findChild(QPushButton, "cancel"), browse,
                               *getattr(dialog, "options", {}).values()):
                    self.assertGreaterEqual(button.width(), button.sizeHint().width(), button.text())
                    self.assertGreaterEqual(button.height(), button.sizeHint().height(), button.text())
                    if button.parentWidget() is dialog:
                        self.assertTrue(dialog.rect().contains(button.geometry()), button.text())
                self.assertEqual(dialog.scroll.horizontalScrollBar().maximum(), 0,
                                 (name, dialog.scroll.viewport().size(), dialog.content.minimumSize(),
                                  dialog.rows.minimumSize(), dialog.message.minimumSizeHint()))
                if count == 60:
                    self.assertGreater(dialog.findChild(QScrollArea).verticalScrollBar().maximum(), 0)
                self.assertTrue(dialog.screen().availableGeometry().contains(dialog.frameGeometry()))
                dialog.message.hide()
                dialog.rows.setRowVisible(dialog.phrase, False)
                self.app.processEvents()
            dialog.reject()
