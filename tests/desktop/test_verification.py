"""Verify local backups and exercise the diagnostic SSH protocol without a network."""

import hashlib
import http.client
import os
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from setupvps import openssh, profiles
from tests.test_backup import AVAILABLE, ProfileCase

if AVAILABLE:
    from setupvps.desktop import archive, restore
    from setupvps.desktop.backend import DesktopBackend


PEER = r"""
import hashlib, json, sys, time
mode, instance, expected = sys.argv[1:]
if mode == 'slow':
    time.sleep(15)
if mode in ('host', 'wrong', 'offline'):
    print({'host':'Host key verification failed.', 'wrong':'Permission denied (publickey).',
           'offline':'private transport detail'}[mode], file=sys.stderr)
    sys.exit(255)
print('other' if mode == 'user' else 'operator')
print('wrong' if mode == 'uuid' else instance, flush=True)
if mode in ('user', 'uuid', 'ssh'):
    sys.exit(0)
reader = sys.stdin.buffer
source = reader.read(int(reader.readline()))
if b'verify_login(*json.loads' not in source:
    if mode == 'lost':
        sys.exit(255)
    if mode == 'silent':
        sys.exit(0)
    assert source == b"print('alive')"
    print('alive')
    sys.exit(0)
assert b'verify_login(*json.loads' in source
port, path, user, password = json.loads(reader.readline())
assert (port, path, user) == (31234, '/changed/', 'operator')
assert hashlib.sha256(password.encode()).hexdigest() == expected
if mode == 'lost':
    sys.exit(255)
print(mode)
"""


@unittest.skipUnless(AVAILABLE, "Desktop encryption dependencies required")
class VerificationTests(ProfileCase):
    def setUp(self):
        super().setUp()
        self.backend = DesktopBackend(self.ssh)
        self.addCleanup(self.backend.close)
        self.cancel = threading.Event()
        language = patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
        language.start()
        self.addCleanup(language.stop)

    def verify(self, mode, token=None, *, short=False):
        command = [sys.executable, "-c", PEER, mode, self.state["installation"],
                   hashlib.sha256(self.state.get("panel_password", "").encode()).hexdigest()]
        original, deadline = subprocess.Popen, openssh.ssh_deadline

        def launch(args, **options):
            self.assertEqual(args[0], "ssh")
            self.assertEqual(args[args.index("-F") + 1], "none")
            self.assertEqual(args[args.index("-i") + 1], str(self.key))
            for flag in ("IdentityAgent=none", "IdentitiesOnly=yes", "ControlPath=none", "StrictHostKeyChecking=yes",
                         "GlobalKnownHostsFile=none", "UpdateHostKeys=no", "PreferredAuthentications=publickey",
                         "UserKnownHostsFile=" + profiles.ssh_file_value(self.hosts)):
                self.assertIn(flag, args)
            self.assertIn("/etc/setup-vps-install-id", args[-1])
            self.assertEqual("-L" in args, "3x-ui" in self.state["apps"])
            for value in ("snapshot", "provision", "/bin/su", self.state["root"], self.state["user_password"],
                          self.state.get("panel_password", "missing-password")):
                self.assertNotIn(value, " ".join(args))
            return original(command, **options)

        def limit(proc, timeout, **options):
            return deadline(proc, 0.25 if short else timeout, **options)

        before = self.statefile.read_bytes(), self.key.read_bytes(), self.hosts.read_bytes()
        with patch("subprocess.Popen", side_effect=launch) as start, patch.object(openssh, "ssh_deadline", limit), \
                patch("setupvps.desktop.backend.check_panel_token", side_effect=token) as tunnel, \
                patch.object(self.backend, "connect", side_effect=AssertionError):
            try:
                return self.backend.verify_connection(self.selected, self.cancel)
            finally:
                self.assertEqual(start.call_count, 1)
                self.assertEqual(before, (self.statefile.read_bytes(), self.key.read_bytes(), self.hosts.read_bytes()))
                if mode in ("uuid", "user", "wrong", "host", "offline"):
                    tunnel.assert_not_called()

    def test_offline_preview_never_activates_or_writes_secrets(self):
        self.save()
        self.export()
        target = self.root / "new"
        keys = dict(self.keys)
        with patch("socket.create_connection", side_effect=AssertionError), \
                patch("subprocess.Popen", side_effect=AssertionError), \
                patch.object(profiles, "protected_state", side_effect=AssertionError):
            self.assertFalse(restore.preview(target, self.archive, self.password).conflict)
            self.assertTrue(restore.preview(self.ssh, self.archive, self.password).conflict)
            self.archive.write_bytes(self.archive.read_bytes()[:-1])
            with self.assertRaisesRegex(archive.BackupError, "damaged"):
                restore.preview(target, self.archive, self.password)
        self.assertFalse(target.exists())
        self.assertEqual(self.keys, keys)

    def test_fresh_ssh_identity_failures_and_network_errors(self):
        self.save()
        self.assertEqual(self.verify("ssh"), "ssh")
        for mode, message in (("uuid", "UUID"), ("user", "user"), ("host", "host key"), ("wrong", "rejected"),
                              ("offline", "unavailable"), ("slow", "timed out")):
            with self.subTest(mode=mode), self.assertRaisesRegex(archive.BackupError, message) as caught:
                self.verify(mode, short=mode == "slow")
            self.assertNotIn("private transport detail", str(caught.exception))

    def test_panel_results_including_changed_path_and_interrupted_login(self):
        self.panel()
        self.save()
        for mode in ("panel", "rejected", "unavailable"):
            self.assertEqual(self.verify(mode), mode)
        self.assertEqual(self.verify("panel", ValueError), "path")
        self.assertEqual(self.verify("panel", ConnectionRefusedError), "unavailable")
        with self.assertRaisesRegex(archive.BackupError, "interrupted"):
            self.verify("lost")
        with self.assertRaisesRegex(archive.BackupError, "UUID"):
            self.verify("uuid")

    def test_tunnel_error_must_not_hide_lost_ssh_or_send_a_password(self):
        self.panel()
        self.save()
        with patch("setupvps.desktop.passwords.send", side_effect=AssertionError):
            for mode in ("silent", "lost"):
                for error in (ValueError, ConnectionRefusedError):
                    with self.subTest(mode=mode, cause=error), self.assertRaisesRegex(archive.BackupError, "interrupted"):
                        self.verify(mode, error)

    def test_disconnected_http_peer_is_not_a_changed_path(self):
        self.panel()
        self.save()

        def disconnected(*args):
            raise ValueError from http.client.RemoteDisconnected()

        with patch("setupvps.desktop.passwords.send", side_effect=AssertionError):
            self.assertEqual(self.verify("panel", disconnected), "unavailable")

    @unittest.skipIf(os.name == "nt", "POSIX symbolic links")
    def test_redirected_lock_blocks_verification(self):
        self.save()
        other = self.root / "unrelated"
        other.write_bytes(b"untouched")
        profiles.alias_lock_path(self.store, "demo").symlink_to(other)
        with patch("setupvps.desktop.backend._probe_access", return_value="ssh") as probe, \
                self.assertRaises(archive.BackupError):
            self.backend.verify_connection(self.selected, self.cancel)
        probe.assert_not_called()
        self.assertEqual(other.read_bytes(), b"untouched")

    def test_cancel_during_ssh_kills_peer_and_keeps_profile(self):
        self.save()
        timer = threading.Timer(0.3, self.cancel.set)
        timer.start()
        self.addCleanup(timer.join)
        with self.assertRaises(archive.BackupError):
            self.verify("slow")
        self.assertTrue(self.cancel.is_set())
        self.assertEqual(self.backend.profile("demo"), self.selected)

    def test_changed_selection_pin_and_unrecoverable_key_stop_before_ssh(self):
        self.save()
        with patch("subprocess.Popen", side_effect=AssertionError):
            with self.assertRaises(archive.BackupError):
                self.backend.verify_connection(dict(self.selected, host="192.0.2.2"), self.cancel)
            self.write_pair(True)
            with self.assertRaises(archive.PassphraseRequired):
                self.backend.verify_connection(self.selected, self.cancel)
            self.key.write_bytes(b"broken")
            with self.assertRaises(archive.BackupError):
                self.backend.verify_connection(self.selected, self.cancel)
            self.hosts.write_bytes(b"")
            with self.assertRaises(archive.BackupError):
                self.backend.verify_connection(self.selected, self.cancel)
