"""Backup validation, destination conflicts and activation fault injection."""

import copy
import os
import socket
import stat
import sys
import threading
import unittest
import uuid
from unittest.mock import patch

from setupvps import openssh, profiles
from tests.test_backup import AVAILABLE, ProfileCase

if AVAILABLE:
    from setupvps.desktop import archive, restore
    from setupvps.desktop.backend import DesktopBackend


@unittest.skipUnless(AVAILABLE, "Desktop encryption dependencies required")
class RestoreTests(ProfileCase):
    def setUp(self):
        super().setUp()
        self.target = self.root / "clean"
        self.store2 = self.target / "vps-setup"
        self.active = self.store2 / "demo.state"
        self.config = self.target / "config"

    def prepare(self):
        self.save()
        self.export()

    def preview(self, **kwargs):
        return restore.preview(self.target, self.archive, self.password, **kwargs)

    def apply(self, checked, **kwargs):
        return restore.restore_profile(self.target, self.archive, self.password, checked.digest, **kwargs)

    def remove_here(self):
        self.target = self.ssh
        backend = DesktopBackend(self.ssh)
        try:
            return backend.delete_profile(backend.profile("demo"), lambda _: None)
        finally:
            backend.close()

    def test_completed_removal_preserves_each_archive_and_newer_credentials(self):
        self.state["config_existed"] = True
        config = self.ssh / "config"
        original = b"Host other\r\n    HostName 192.0.2.3\r\n"
        config.write_bytes(original)
        profiles.add_alias(config, "demo", self.state["host"], profiles.identity_relative("demo", self.state),
                           self.state["ports"], self.state)
        other = self.store / "other.state"
        profiles.save_state(other, dict(self.state, host="192.0.2.3", installation=str(uuid.uuid4()), key=self.pin))
        untouched = other.read_bytes()
        history = {}
        self.prepare()
        for cycle in range(2):
            newer = dict(self.state, root=profiles.password())
            profiles.save_state(self.statefile, newer)
            path = self.remove_here()
            self.assertEqual(config.read_bytes(), original)
            saved = path / "demo.state"
            history[saved.read_bytes()] = {p.relative_to(path): p.read_bytes() for p in path.rglob("*") if p.is_file()}
            result = self.preview()
            self.assertFalse(result.conflict)
            self.assertEqual(profiles.read_state(saved), newer)
            self.assertFalse(self.statefile.exists())
            self.apply(result)
            self.assertFalse(path.exists())
            self.assertEqual(other.read_bytes(), untouched)
            self.assertTrue(config.read_bytes().endswith(original))
            found = list(path.parent.rglob("demo.state"))
            self.assertEqual(len(found), cycle + 1)
            for record in found:
                for relative, contents in history[record.read_bytes()].items():
                    self.assertEqual((record.parent / relative).read_bytes(), contents)
            backend = DesktopBackend(self.ssh)
            try:
                self.assertEqual(backend._configured("demo"), self.selected)
                self.assertTrue(self.preview().conflict)
                self.export()
            finally:
                backend.close()

    def test_rollback_completion_must_be_proven_again_before_activation(self):
        self.prepare()
        path = self.remove_here()
        saved = path / "demo.state"
        original = saved.read_bytes()
        checked = self.preview()
        self.assertFalse(checked.conflict)
        saved.unlink()
        for reason in ("partial", "damaged", "uuid", "host", "key", "redirected"):
            with self.subTest(reason=reason):
                if reason == "damaged":
                    saved.write_bytes(b"invalid")
                elif reason in ("uuid", "host", "key"):
                    profiles.save_state(saved, dict(self.state, **{
                        "uuid": dict(installation=str(uuid.uuid4())), "host": dict(host="192.0.2.3"),
                        "key": dict(key=self.pin),
                    }[reason]))
                elif reason == "redirected":
                    if os.name == "nt":
                        continue
                    saved.symlink_to(self.archive)
                self.assertTrue(self.preview().conflict)
                with self.assertRaises(archive.BackupError):
                    self.apply(checked)
                self.assertTrue(path.exists())
                self.assertFalse(self.statefile.exists())
                saved.unlink(missing_ok=True)
        saved.write_bytes(original)
        archived_hosts = path / "ssh/known_hosts"
        pins = archived_hosts.read_bytes()
        archived_hosts.write_text(f"[203.0.113.10]:22001 {self.state['key']}\n")
        self.assertTrue(self.preview().conflict)
        archived_hosts.write_text("invalid\n")
        self.assertTrue(self.preview().conflict)
        archived_hosts.write_bytes(pins)
        if sys.platform == "linux":
            key = path / "ssh" / self.key.name
            key.chmod(0)
            try:
                if not os.access(key, os.R_OK):
                    self.assertTrue(self.preview().conflict)
            finally:
                key.chmod(0o600)
            with patch.object(profiles, "_secret_tool", side_effect=ValueError("locked")):
                self.assertTrue(self.preview().conflict)
        with patch.object(restore.tempfile, "mkdtemp", side_effect=PermissionError), self.assertRaises(archive.BackupError):
            self.apply(checked)
        self.assertEqual(saved.read_bytes(), original)
        self.assertFalse(self.statefile.exists())
        self.apply(checked)

    def test_cancel_or_publish_failure_after_removal_then_retry(self):
        self.prepare()
        path = self.remove_here()
        original = (path / "demo.state").read_bytes()
        checked = self.preview()
        self.assertFalse(checked.conflict)
        publish = openssh.publish_new_key_file
        cancel = threading.Event()

        def interrupt(staged, dest):
            if dest == self.statefile:
                raise PermissionError
            publish(staged, dest)
            if dest.name == "config":
                cancel.set()

        with patch.object(openssh, "publish_new_key_file", interrupt):
            for event in (cancel, None):
                with self.assertRaises(archive.BackupError):
                    self.apply(checked, cancel=event)
                self.assertFalse(self.statefile.exists())
                self.assertFalse(self.key.exists())
                self.assertFalse((self.ssh / "config").exists())
                self.assertEqual([p.read_bytes() for p in path.parent.rglob("demo.state")], [original])
                if event is not None:
                    self.assertFalse((self.store / ".demo.restore").exists())
                    self.assertFalse(self.key.parent.exists())
        self.assertTrue(cancel.is_set())
        self.apply(self.preview())
        self.assertTrue(self.statefile.exists())

    def test_reserved_tunnel_port_in_another_pending_profile_blocks_restore(self):
        self.panel()
        self.prepare()
        self.store2.mkdir(parents=True)
        other = self.store2 / "other.state"
        profiles.save_state(other, dict(self.state, installation=str(uuid.uuid4()), host="192.0.2.3",
                                        verified=False, key=self.pin))
        original = other.read_bytes()
        self.assertIn(str(self.state["ports"]["local"]), self.preview().conflict)
        self.assertEqual(other.read_bytes(), original)
        self.assertFalse(self.active.exists())

    def test_round_trip_restart_and_unchanged_source(self):
        for step in ("ssh", "speedtest", "both", "panel", "pending", "adding", "password", "legacy"):
            with self.subTest(step=step):
                self.target = self.root / step
                if step == "speedtest":
                    self.state.update(apps=["speedtest"], app_status={"speedtest": "verified"})
                if step == "both":
                    self.panel()
                if step == "panel":
                    self.state["apps"].remove("speedtest")
                    self.state["app_status"].pop("speedtest")
                    self.state["root"] = profiles.password()
                if step == "pending":
                    self.state.update(verified=False, base_verified=False, app_status={"3x-ui": "pending"})
                if step == "adding":
                    self.state.update(verified=True, base_verified=True, app_status={"3x-ui": "installed"})
                if step == "password":
                    self.state.update(app_status={"3x-ui": "verified"},
                                      password_change=dict(target="root", password=profiles.password()))
                if step == "legacy":
                    for k in ("panel_password", "apps", "base_verified", "app_status", "password_change"):
                        self.state.pop(k)
                    self.state["layout"] = 2
                self.prepare()
                source = self.statefile.read_bytes()
                with patch("socket.create_connection", side_effect=AssertionError):
                    result = self.preview()
                    self.assertFalse(result.conflict)
                    self.assertFalse(self.target.exists())
                    self.assertEqual(self.apply(result), "demo")
                expected = self.selected.copy()
                config = self.target / "config"
                if step != "pending":
                    expected["config_existed"] = False
                    text = config.read_text()
                    self.assertIn("StrictHostKeyChecking yes", text)
                    self.assertIn("GlobalKnownHostsFile none", text)
                    self.assertIn("HostKeyAlgorithms ssh-ed25519", text)
                    self.assertEqual("LocalForward" in text, step in ("both", "panel", "password", "legacy"))
                else:
                    self.assertFalse(config.exists())
                backend = DesktopBackend(self.target)
                self.assertEqual(backend.profile_snapshot()[1]["demo"], expected)
                if step == "password":
                    with self.assertRaises(ValueError):
                        profiles.read_state(backend.store / "demo.state")
                restored = self.target / self.key.relative_to(self.ssh)
                self.assertEqual(restored.read_bytes(), self.key.read_bytes())
                if os.name != "nt":
                    for path in (restored, restored.with_name("known_hosts"), backend.store / "demo.state"):
                        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(self.statefile.read_bytes(), source)
                self.assertNotEqual(source, (backend.store / "demo.state").read_bytes())

    def test_shared_requires_the_matching_pair_and_keeps_it(self):
        self.state["layout"] = 3
        self.key.rename(self.ssh / "existing")
        self.pub.rename(self.ssh / "existing.pub")
        self.prepare()
        self.assertTrue(self.preview().conflict)
        self.target.mkdir()
        (self.target / "shared.pub").write_bytes((self.ssh / "existing.pub").read_bytes())
        key = self.target / "shared"
        profiles.atomic(key, (self.ssh / "existing").read_bytes())
        result = self.preview()
        self.assertFalse(result.conflict)
        if os.name != "nt":
            key.chmod(0o644)
            self.assertTrue(self.preview().conflict)
            with self.assertRaises(archive.BackupError):
                self.apply(result)
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o644)
            self.assertFalse(self.active.exists())
            key.chmod(0o600)
        self.apply(result)
        self.assertIn("IdentityFile ~/.ssh/shared", self.config.read_text())
        self.assertEqual(key.read_bytes(), (self.ssh / "existing").read_bytes())

    def test_protected_key_requires_real_passphrase_and_preserves_encryption(self):
        self.write_pair(True)
        self.save()
        self.export(phrase=self.phrase)
        for phrase in ("", "wrong"):
            with self.assertRaises(archive.PassphraseRequired):
                self.preview(phrase=phrase)
        result = self.preview(phrase=self.phrase)
        self.apply(result, phrase=self.phrase)
        self.assertEqual((self.target / self.key.relative_to(self.ssh)).read_bytes(), self.key.read_bytes())
        self.assertNotIn(self.phrase, repr(result))

    def test_wrong_password_tamper_truncate_size_version_kdf_and_file_swap(self):
        self.prepare()
        result = self.preview()
        raw = self.archive.read_bytes()
        with self.assertRaises(archive.BackupError):
            restore.preview(self.target, self.archive, "an incorrect password")
        for bad in (raw[:-1], raw[:8], raw[:-1] + bytes([raw[-1] ^ 1]), raw + b"\0",
                    b"X" * (archive.LIMIT + 1), b"X" + raw[1:]):
            self.archive.write_bytes(bad)
            with self.assertRaises(archive.BackupError):
                self.preview()
        with patch.object(archive, "_cipher", side_effect=AssertionError):
            for i in range(len(archive.MAGIC), len(archive.MAGIC) + 4):
                self.archive.write_bytes(raw[:i] + b"\xff" + raw[i + 1:])
                with self.assertRaises(archive.BackupError):
                    self.preview()
        self.export()
        with self.assertRaises(archive.BackupError):
            self.apply(result)
        self.assertFalse(self.target.exists())

    def test_untrusted_payloads_do_not_reach_destination(self):
        self.panel()
        self.prepare()
        original = self.opened()
        for field, value in (("alias", "../demo"), ("alias", "CON.txt"), ("config", "Include /other"),
                             ("profile.installation", "not-a-uuid"), ("profile.ports.ssh", True),
                             ("profile.ports.local", 65536), ("profile.ports.inbound", 22001),
                             ("profile.host", "fe80::1%bad"), ("profile.username", "root"),
                             ("profile.app_settings", {"3x-ui": {"shell": "bad"}}),
                             ("profile.desktop", {"bootstrap_key": "C:/file"}),
                             ("profile.verified", "yes"), ("profile.base_verified", False),
                             ("profile.apps", ["other"]), ("profile.panel_path", "/../"),
                             ("profile.key", self.pin), ("private", None), ("pins", {}),
                             ("pins", {"[203.0.113.10]:22001": self.pin + "\nHost evil"})):
            with self.subTest(field=field):
                data = copy.deepcopy(original)
                item = data
                *names, key = field.split(".")
                for name in names:
                    item = item[name]
                item[key] = value
                with patch.object(archive, "_open", return_value=data), self.assertRaises(archive.BackupError):
                    self.preview()
        self.assertFalse(self.target.exists())

    def test_alias_profile_uuid_ip_ssh_and_lock_conflicts(self):
        self.prepare()
        self.store2.mkdir(parents=True)
        other = self.store2 / "other.state"
        for state in (dict(self.state, host="192.0.2.1"), dict(self.state, installation=str(uuid.uuid4()))):
            profiles.save_state(other, state)
            self.assertTrue(self.preview().conflict)
            self.assertEqual(profiles.read_state(other), state)
        other.unlink()
        with profiles.alias_lock(self.store2, "demo"):
            self.assertTrue(self.preview().conflict)
        for path, content in ((self.active, b"newer"), (self.target / "ssh_demo", b"private"),
                              (self.config, b"Host demo\n"), (self.config, b"Host another\n HostName 203.0.113.10\n")):
            path.write_bytes(content)
            result = self.preview()
            self.assertTrue(result.conflict)
            with self.assertRaises(archive.BackupError):
                self.apply(result)
            self.assertEqual(path.read_bytes(), content)
            path.unlink()
        self.config.write_text("Include other.conf\n")
        (self.target / "other.conf").write_text("Host DEMO\n")
        self.assertTrue(self.preview().conflict)

    def test_live_and_configured_listener_and_recheck_after_preview(self):
        self.panel()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            self.state["ports"]["local"] = port = listener.getsockname()[1]
            self.prepare()
            self.assertTrue(self.preview().conflict)
        result = self.preview()
        self.assertFalse(result.conflict)
        self.target.mkdir()
        self.config.write_text(f"Host another\n DynamicForward 127.0.0.1:{port}\n")
        with self.assertRaises(archive.BackupError):
            self.apply(result)
        self.assertFalse(self.active.exists())

    def test_listener_taken_during_keyring_access_prevents_activation(self):
        self.panel()
        with socket.socket() as available:
            available.bind(("127.0.0.1", 0))
            self.state["ports"]["local"] = available.getsockname()[1]
        self.prepare()
        checked = self.preview()
        self.assertFalse(checked.conflict)
        protect = profiles.protected_state

        def claim_port(path, data):
            if "installation" in data:
                listener.bind(("127.0.0.1", self.state["ports"]["local"]))
                listener.listen()
            return protect(path, data)

        with socket.socket() as listener, patch.object(profiles, "protected_state", claim_port), \
                self.assertRaises(archive.BackupError):
            self.apply(checked)
        self.assertFalse(self.active.exists())
        self.assertFalse(self.config.exists())
        self.apply(checked)
        self.assertTrue(self.active.exists())

    def test_rollback_at_each_write_and_safe_retry(self):
        self.prepare()
        self.store2.mkdir(parents=True)
        original = b"# keep me\r\nHost other\r\n    HostName 192.0.2.3\r\n"
        self.config.write_bytes(original)
        other = self.store2 / "other.state"
        profiles.save_state(other, dict(self.state, host="192.0.2.3", installation=str(uuid.uuid4())))
        intact = other.read_bytes()
        result = self.preview()
        self.assertFalse(result.conflict)
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(archive.BackupError):
            self.apply(result, cancel=cancel)
        publish = openssh.publish_new_key_file
        write = restore._write_new
        atomic = profiles.atomic
        for fail in ("store", "journal", "known_hosts", "ssh_demo.pub", "ssh_demo", "config", "demo.state"):
            def inject(fn, path, *args, **kwargs):
                if path.name == fail:
                    raise OSError("write failed")
                return fn(path, *args, **kwargs)

            def activate(src, dest):
                if fail == "journal" and dest.suffix == ".restore" or dest.name == fail:
                    raise OSError("publication failed")
                publish(src, dest)

            with self.subTest(stage=fail), patch.object(openssh, "publish_new_key_file", activate), \
                    patch.object(restore, "_write_new", lambda *args: inject(write, *args)), \
                    patch.object(profiles, "atomic", lambda *args, **kw: inject(atomic, *args, **kw)), \
                    patch.object(profiles, "protected_state", side_effect=ValueError if fail == "store"
                                 else profiles.protected_state), self.assertRaises(archive.BackupError):
                self.apply(result)
            self.assertEqual(self.config.read_bytes(), original)
            self.assertEqual(other.read_bytes(), intact)
            self.assertFalse(self.active.exists())
            self.assertFalse((self.target / self.key.relative_to(self.ssh)).exists())
        self.apply(self.preview())
        self.assertTrue(self.config.read_bytes().endswith(original))
        self.assertEqual(other.read_bytes(), intact)
        self.assertTrue(self.active.is_file())
        self.assertTrue(self.preview().conflict)

    @unittest.skipIf(sys.platform == "win32", "POSIX symbolic links")
    def test_redirected_parent_cannot_escape(self):
        self.prepare()
        self.store2.mkdir(parents=True)
        outside = self.root / "unrelated"
        outside.mkdir()
        (self.store2 / "instances").symlink_to(outside, target_is_directory=True)
        result = self.preview()
        self.assertTrue(result.conflict)
        with self.assertRaises(archive.BackupError):
            self.apply(result)
        self.assertFalse(list(outside.iterdir()))

    def test_crash_after_config_is_resumable_only_with_original_backup(self):
        self.prepare()
        result = self.preview()
        publish = openssh.publish_new_key_file

        def crash(staged, target):
            if target == self.active:
                raise InterruptedError
            publish(staged, target)

        # A hard stop cannot run Python cleanup callbacks.
        with patch.object(openssh, "publish_new_key_file", crash), patch.object(restore, "_undo"), \
                self.assertRaises(archive.BackupError):
            self.apply(result)
        self.assertFalse(self.active.exists())
        self.assertTrue(self.config.is_file())
        original = self.archive.read_bytes()
        self.export()
        self.assertTrue(self.preview().conflict)
        self.archive.write_bytes(original)
        self.apply(self.preview())
        self.assertEqual(self.config.read_bytes().count(b"# SetupVPS demo"), 1)
        self.assertEqual(profiles.read_state(self.active)["installation"], self.state["installation"])

    def test_retry_after_a_partial_key_only_completes_the_original_file(self):
        self.prepare()
        checked = self.preview()
        key = self.target / self.key.relative_to(self.ssh)
        write = restore._write_new

        def interrupt(path, contents, *args):
            if path == key:
                write(path, contents[:80], *args)
                raise InterruptedError
            write(path, contents, *args)

        with patch.object(restore, "_write_new", interrupt), patch.object(restore, "_undo"), \
                self.assertRaises(archive.BackupError):
            self.apply(checked)
        self.assertFalse(self.active.exists())
        partial = self.key.read_bytes()[:80]
        self.assertEqual(key.read_bytes(), partial)
        saved = self.root / "interrupted"
        key.rename(saved)
        profiles.atomic(key, partial)
        self.assertTrue(self.preview().conflict)
        with self.assertRaises(archive.BackupError):
            self.apply(checked)
        self.assertEqual(key.read_bytes(), partial)
        saved.replace(key)
        key.write_bytes(b"changed")
        self.assertTrue(self.preview().conflict)
        key.write_bytes(partial)
        if os.name != "nt":
            key.chmod(0o644)
            self.assertTrue(self.preview().conflict)
            key.chmod(0o600)
        self.assertFalse(self.preview().conflict)
        self.apply(checked)
        self.assertEqual(key.read_bytes(), self.key.read_bytes())
        self.assertTrue(self.active.is_file())

    def test_revoked_destination_host_key_blocks_restore_without_modifying_trust(self):
        self.prepare()
        checked = self.preview()
        self.target.mkdir()
        known = self.target / "known_hosts"
        known.write_text(f"@revoked * {self.pin}\n")
        original = known.read_bytes()
        self.assertTrue(self.preview().conflict)
        with self.assertRaises(archive.BackupError):
            self.apply(checked)
        self.assertEqual(known.read_bytes(), original)
        self.assertFalse(self.active.exists())

    def test_provider_pin_checkpoint_remains_pending(self):
        self.state.update(verified=False, base_verified=False, ssh_secured=False, cutover=False,
                          desktop={"initial_port": 2222})
        self.hosts.write_text(f"[203.0.113.10]:2222 {self.pin}\n")
        self.prepare()
        result = self.preview()
        self.assertTrue(result.pending)
        self.apply(result)
        self.assertFalse(self.config.exists())
        self.assertEqual(profiles.read_state(self.active), self.state)
        self.assertEqual((self.target / self.hosts.relative_to(self.ssh)).read_text(), self.hosts.read_text())

    def test_do_not_create_a_second_copy_of_an_existing_identity(self):
        self.prepare()
        self.target.mkdir()
        other = self.target / "other.pub"
        other.write_text(self.state["key"] + " workstation key\n")
        original = other.read_bytes()
        self.assertTrue(self.preview().conflict)
        self.assertEqual(other.read_bytes(), original)
        self.assertFalse(self.store2.exists())

    def test_same_ipv6_address_in_another_spelling_conflicts(self):
        self.state["host"] = "2001:db8::1"
        self.hosts.write_text(f"[2001:db8::1]:22001 {self.pin}\n")
        self.prepare()
        self.target.mkdir()
        self.config.write_text("Host different\n HostName 2001:0db8:0:0:0:0:0:1\n")
        self.assertTrue(self.preview().conflict)

    def test_ipv6_listener_conflicts_with_dual_stack_tunnel(self):
        self.panel()
        try:
            listener = socket.socket(socket.AF_INET6)
            self.addCleanup(listener.close)
            listener.bind(("::1", 0))
            listener.listen()
        except OSError:
            self.skipTest("IPv6 loopback is unavailable")
        self.state["ports"]["local"] = listener.getsockname()[1]
        self.prepare()
        self.assertTrue(self.preview().conflict)

    def test_existing_different_pin_and_wrong_destination_keyring(self):
        self.prepare()
        self.target.mkdir()
        known = self.target / "known_hosts"
        known.write_text(f"[203.0.113.10]:22001 {self.state['key']}\n")
        self.assertTrue(self.preview().conflict)
        known.unlink()
        if sys.platform == "linux":
            checked = self.preview()
            with patch.object(profiles, "_secret_tool", side_effect=ValueError("locked")), \
                    self.assertRaises(archive.BackupError):
                self.apply(checked)
            self.assertFalse(self.active.exists())
            self.assertFalse(self.config.exists())
