"""Fresh authentication, exact ownership and durable SSH rotation boundaries."""

import contextlib
import importlib.util
import io
import os
import socket
import subprocess
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps import profiles
from setupvps.server.standalone.ssh_rotation import change
from tests.test_backup import AVAILABLE, ProfileCase

if AVAILABLE:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from setupvps.desktop import archive, install, restore
    from setupvps.desktop.backend import DesktopBackend
    from setupvps.desktop.maintenance import rotation


@unittest.skipUnless(AVAILABLE, "Desktop encryption dependencies required")
class RotationTests(ProfileCase):
    def setUp(self):
        super().setUp()
        self.state["config_existed"] = True
        self.save()
        self.config = self.ssh / "config"
        self.other = b'Include extras\r\nHost second\r\n    Compression yes\r\n'
        self.config.write_bytes(self.other)
        profiles.add_alias(self.config, "demo", self.state["host"], profiles.identity_relative("demo", self.state),
                           self.state["ports"], self.state)
        self.backend = DesktopBackend(self.ssh)
        self.addCleanup(self.backend.close)
        self.independent = b'from="127.0.0.1",no-pty ' + self.pin.encode() + b' external key\r\n'
        self.authorized = self.independent + self.state["key"].encode() + b"\n"

    def test_only_exact_managed_line_can_be_retired(self):
        old = self.state["key"]
        new = archive._encoded(Ed25519PrivateKey.generate().public_key())
        for extra in (b"", old.encode() + b"\n", b'no-pty ' + old.encode() + b"\n"):
            before = self.authorized + extra
            after, status = change(before, old, new, "add")
            self.assertEqual(after, before + new.encode() + b"\n")
            self.assertEqual(change(after, old, new, "add"), (after, status))
            result = change(after, old, new, "finish")
            self.assertEqual(result, (after, "kept") if extra else (self.independent + new.encode() + b"\n", "retired"))
            self.assertEqual(change(result[0], old, new, "finish"), result)
        with self.assertRaises(ValueError):
            change(self.authorized, old, new, "finish")
        with self.assertRaises(ValueError):
            change(self.independent, old, new, "add")

    def exchange(self, backend, state, phrase, record, action):
        self.assertIn(state["key"].encode(), self.authorized)
        self.authorized, answer = change(self.authorized, record["old"], record["new"], action)
        return answer

    @contextlib.contextmanager
    def fixture(self):
        with patch.object(rotation, "remote", side_effect=self.exchange), \
                patch.object(rotation, "prove") as proof, patch.object(install, "unlock_profile"):
            yield proof

    def apply(self, *, retry=False):
        selected = self.backend.profile("demo")
        plan = rotation.rotate(self.backend, selected, self.phrase, remember=True)
        self.assertEqual(plan.resume, retry)
        return rotation.rotate(self.backend, selected, self.phrase, review=plan)

    def test_global_identity_cannot_supply_the_managed_login(self):
        self.config.write_bytes(self.config.read_bytes().replace(
            self.other, b"Host *\n    IdentityFile ~/.ssh/independent\n"))
        config = rotation.openssh.ssh_config
        prove = rotation.prove

        def verify(backend, state, phrase, *, alias=False):
            if alias:
                prove(backend, state, phrase, alias=True)

        def probe(ssh, *_args, **_kwargs):
            isolated = Path(ssh[ssh.index("-F") + 1])
            identities = config("demo", isolated)["identityfile"]
            self.assertEqual(len(identities), 1)
            self.assertNotIn("independent", identities[0])
            return "ssh"

        with self.fixture() as proof, patch.object(rotation, "_probe_access", side_effect=probe) as checked, \
                patch.object(rotation.openssh, "ssh_config", side_effect=lambda name, path=None: config(
                    name, path or self.config)):
            proof.side_effect = verify
            self.assertEqual(self.apply(), "retired")
            checked.assert_called_once()
        self.assertIn(b"~/.ssh/independent", self.config.read_bytes())

    def test_hash_in_referenced_path_keeps_both_authorizations(self):
        link = self.root / "other#instance"
        link.mkdir()
        path = f"~/{link.name}/../{self.key.relative_to(self.root).as_posix()}"
        self.config.write_bytes(self.config.read_bytes().replace(
            self.other, f"Host second\n    IdentityFile {path} # don't delete\n".encode()))
        with patch.object(Path, "home", return_value=self.root):
            with self.assertRaises(archive.BackupError):
                self.export()
            with self.fixture():
                self.assertEqual(self.apply(), "kept")
        self.assertTrue(self.key.exists())

    def test_remove_keeps_an_instance_key_referenced_by_an_included_alias(self):
        other = self.ssh / "extras"
        other.write_text(f'Host other\n    IdentityFile "{self.key.as_posix()}"\n'
                         f'    UserKnownHostsFile "{self.hosts.as_posix()}"\n', encoding="utf8")
        original = self.key.read_bytes(), self.pub.read_bytes()
        pins = self.hosts.read_bytes()
        with patch.object(rotation.openssh, "forget_agent_key") as unload:
            self.backend.delete_profile(self.selected, lambda _: None)
        self.assertFalse(self.statefile.exists())
        self.assertEqual(self.config.read_bytes(), self.other)
        self.assertEqual((self.key.read_bytes(), self.pub.read_bytes()), original)
        self.assertEqual(self.hosts.read_bytes(), pins)
        unload.assert_not_called()

    def test_remove_keeps_a_key_referenced_with_an_openssh_token(self):
        pattern = self.key.with_name("ssh_%r")
        (self.ssh / "extras").write_text(f'Host other\n    User demo\n    IdentityFile "{pattern.as_posix()}"\n')
        original = self.key.read_bytes()
        self.backend.delete_profile(self.selected, lambda _: None)
        self.assertEqual(self.key.read_bytes(), original)

    def test_unrelated_openssh_tokens_do_not_leave_instance_files_behind(self):
        (self.ssh / "extras").write_text(f'Host other\n    User demo\n    IdentityFile "{self.ssh.as_posix()}/%r"\n'
                                         f'    UserKnownHostsFile "{self.ssh.as_posix()}/%h"\n', encoding="utf8")
        with patch.object(rotation.openssh, "forget_agent_key"):
            self.backend.delete_profile(self.selected, lambda _: None)
        self.assertFalse(self.key.parent.exists())

    def test_replay_each_checkpoint_and_verify_portable_profile(self):
        journal = profiles.rotation_path(self.store, "demo")
        atomic = profiles.atomic
        for phase in ("staged", "added", "proved", "profile", "alias", "verified", "retired"):
            with self.subTest(phase=phase), self.fixture() as proof:
                old = self.backend.profile("demo")

                def interrupt(path, data, *args, **kwargs):
                    atomic(path, data, *args, **kwargs)
                    if path == journal and profiles.read_state(path)["phase"] == phase:
                        raise ConnectionError

                with patch.object(profiles, "atomic", side_effect=interrupt), self.assertRaises(archive.BackupError):
                    self.apply()
                self.assertNotIn(self.phrase.encode(), journal.read_bytes())
                self.assertIn(self.backend.profile("demo")["key"].encode(), self.authorized)
                if phase != "retired":
                    self.assertIn(old["key"].encode(), self.authorized)
                with self.assertRaises(ValueError), profiles.alias_lock(self.store, "demo"):
                    self.fail("competing mutation")
                self.assertEqual(self.apply(retry=True), "retired")
                self.assertTrue(proof.call_args.kwargs["alias"])
                self.assertFalse(journal.exists())
                self.assertNotIn(old["key"].encode(), self.authorized)
                self.assertIn(self.other, self.config.read_bytes())
        self.selected = self.backend.profile("demo")
        self.assertEqual(self.authorized, self.independent + self.selected["key"].encode() + b"\n")
        self.export(include=["key_passphrase"])
        self.assertNotIn("key_slot", self.opened()["profile"])
        target = self.root / "clean"
        preview = restore.preview(target, self.archive, self.password)
        restore.restore_profile(target, self.archive, self.password, preview.digest)
        self.assertEqual(profiles.read_state(target / "vps-setup/demo.state")["key"], self.selected["key"])

    def test_restore_after_rotation_with_a_retained_key_on_the_same_pc(self):
        # The previous login is also authorized separately. It must remain usable.
        if os.name != "nt":
            self.key.parent.chmod(0o700)
        self.authorized += self.state["key"].encode() + b" another authorization\n"
        old = self.key.read_bytes(), self.pub.read_bytes()
        with self.fixture():
            self.assertEqual(self.apply(), "kept")
        self.selected = self.backend.profile("demo")
        self.export(include=["key_passphrase"])
        self.assertNotIn("key_slot", self.opened()["profile"])
        current, _ = self.backend._identity(self.selected)

        def preview():
            return restore.preview(self.ssh, self.archive, self.password)

        for cycle in range(2):
            removed = self.backend.delete_profile(self.selected, lambda _: None)
            self.assertFalse(current.exists())
            checked = preview()
            self.assertFalse(checked.conflict)
            unexpected = self.key.parent / "unrelated"
            unexpected.write_bytes(b"untouched")
            self.assertTrue(preview().conflict)
            with self.assertRaises(archive.BackupError):
                restore.restore_profile(self.ssh, self.archive, self.password, checked.digest)
            self.assertEqual(unexpected.read_bytes(), b"untouched")
            unexpected.unlink()
            archived = removed / "ssh" / (current.name + ".pub")
            saved = archived.read_bytes()
            archived.write_bytes(old[1])
            self.assertTrue(preview().conflict)
            archived.write_bytes(saved)
            if cycle == 0:
                # The completed rollback can already have moved when final publication fails.
                publish = rotation.openssh.publish_new_key_file

                def interrupt(staged, destination):
                    if destination == self.statefile:
                        raise PermissionError
                    publish(staged, destination)

                with patch.object(rotation.openssh, "publish_new_key_file", interrupt), \
                        self.assertRaises(archive.BackupError):
                    restore.restore_profile(self.ssh, self.archive, self.password, checked.digest)
                self.assertFalse(self.statefile.exists())
                self.assertFalse(current.exists())
                self.pub.write_bytes(old[1].rstrip() + b" changed\n")
                self.assertTrue(preview().conflict)
                self.pub.write_bytes(old[1])
                self.assertFalse(preview().conflict)
            restore.restore_profile(self.ssh, self.archive, self.password, checked.digest)
            self.assertEqual(self.backend.profile("demo"), self.selected)
            self.assertEqual((self.key.read_bytes(), self.pub.read_bytes()), old)
            self.assertIn(current.name.encode(), self.config.read_bytes())
            self.assertIn(self.other, self.config.read_bytes())
            self.export(include=["key_passphrase"])

    def test_wrong_phrase_and_failed_proof_or_save_keep_original(self):
        before = self.statefile.read_bytes()
        with self.fixture() as proof:
            proof.side_effect = ConnectionError
            with self.assertRaises(archive.BackupError):
                self.apply()
            proof.side_effect = None
            self.assertEqual(self.statefile.read_bytes(), before)
            with self.assertRaises(archive.PassphraseRequired):
                rotation.rotate(self.backend, self.selected, profiles.password())
            atomic = profiles.atomic

            def full(path, *args, **kwargs):
                if path == self.statefile:
                    raise OSError("disk full")
                return atomic(path, *args, **kwargs)

            with patch.object(profiles, "atomic", side_effect=full), self.assertRaises(archive.BackupError):
                self.apply(retry=True)
            self.assertEqual(self.statefile.read_bytes(), before)
            self.assertIn(self.state["key"].encode(), self.authorized)
            self.assertEqual(self.apply(retry=True), "retired")

    def test_shared_layout_keeps_both_files_authorizations_and_include(self):
        self.state["layout"] = 3
        self.save()
        shared = self.ssh / "shared"
        self.key.rename(shared)
        self.pub.rename(self.ssh / "shared.pub")
        self.config.write_bytes(self.other)
        profiles.add_alias(self.config, "demo", self.state["host"], "shared", self.state["ports"], self.state)
        extra = self.ssh / "extras"
        extra.write_text("Host operator\n    IdentityFile ~/.ssh/shared\n")
        old = self.authorized, shared.read_bytes(), extra.read_bytes()
        with self.fixture():
            self.assertEqual(self.apply(), "kept")
        self.assertTrue(self.authorized.startswith(old[0]))
        self.assertEqual((shared.read_bytes(), extra.read_bytes()), old[1:])
        self.assertEqual(self.backend.profile("demo")["layout"], 4)

    @unittest.skipUnless(importlib.util.find_spec("paramiko"), "Loopback SSH server required")
    def test_real_openssh_protected_login_uses_only_replacement(self):
        import paramiko

        offered = []
        authenticated = threading.Event()
        host = Ed25519PrivateKey.generate()
        raw = host.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                 serialization.NoEncryption())
        host_key = paramiko.Ed25519Key.from_private_key(io.StringIO(raw.decode()))
        # Use the actual encrypted file published by rotation, including its Windows ACL.
        with self.fixture():
            self.assertEqual(self.apply(), "retired")
        self.state = profiles.read_state(self.statefile)
        self.state["host"] = "127.0.0.1"

        class Peer(paramiko.ServerInterface):
            def get_allowed_auths(self, username):
                return "publickey"

            def check_channel_request(self, kind, chanid):
                authenticated.set()  # OpenSSH completed a signed exchange.
                return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

            def check_auth_publickey(self, username, key):
                offered.append((username, key.get_base64()))
                return paramiko.AUTH_SUCCESSFUL

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(15)
            port = self.state["ports"]["ssh"] = listener.getsockname()[1]
            self.hosts.write_text(f"[127.0.0.1]:{port} ssh-ed25519 {host_key.get_base64()}\n")
            self.save()

            def serve():
                client, _ = listener.accept()
                with paramiko.Transport(client) as transport:
                    transport.add_server_key(host_key)
                    transport.start_server(server=Peer())
                    transport.accept(5)

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                with self.backend.fresh_login(self.selected, self.phrase) as (args, env):
                    self.assertEqual(args.count("-i"), 1)
                    self.assertIn("IdentityAgent=none", args)
                    self.assertIn("ControlPath=none", args)
                    self.assertEqual(args[args.index("-F") + 1], "none")
                    subprocess.run([*args, "true"], env=env, capture_output=True, timeout=15)
            finally:
                thread.join(16)
            self.assertFalse(thread.is_alive())
            self.assertTrue(authenticated.is_set())
            self.assertEqual(set(offered), {("operator", self.state["key"].split()[1])})
