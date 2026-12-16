"""Frozen package smoke check. Only disposable test accounts use the system keyring."""

import os
import uuid
from pathlib import Path

from ... import profiles
from .. import archive as backup


def exercise(temp):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    password = profiles.password()
    from .. import server_archive
    from ...server.standalone import generation
    server_file = temp / "demo.svbackup"
    payload = generation.manifest(str(uuid.uuid4()), "example", {}, {}, {"ssh": 22001}, {})
    server_archive.save(server_file, password, payload)
    if server_archive.read(server_file, password)[0] != payload:
        raise RuntimeError("Server data self-test failed")
    pair = Ed25519PrivateKey.generate()
    raw = pair.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.BestAvailableEncryption(password.encode()))
    public = backup._encoded(pair.public_key())
    backup.check_key(raw, public, password)
    if os.name != "nt" and os.environ.get("SETUPVPS_TEST_KEYRING") != "1":
        if backup._open(backup._seal({"key": public}, password), password) != {"key": public}:
            raise RuntimeError("Backup codec self-test failed")
        return server_file, password
    sshdir = temp / "source"
    state = dict(installation=str(uuid.uuid4()), key_slot=uuid.uuid4().hex, layout=4, host="192.0.2.1", key=public,
                 root=profiles.password(), username="example", user_password=profiles.password(),
                 apps=[], base_verified=True, verified=True, ports={"ssh": 22001})
    path = sshdir / profiles.identity_relative("demo", state)
    path.parent.mkdir(parents=True, mode=0o700)
    profiles.atomic(path, raw)
    profiles.atomic(Path(str(path) + ".pub"), public.encode())
    pin = backup._encoded(Ed25519PrivateKey.generate().public_key())
    profiles.atomic(path.with_name("known_hosts"), f"[192.0.2.1]:22001 {pin}\n".encode())
    profiles.save_state(sshdir / "vps-setup/demo.state", state)
    archive = temp / "demo.setupvps"
    backup.export_profile(sshdir, dict(state, alias="demo"), archive, password, phrase=password)
    from .. import restore
    destination = temp / "target"
    preview = restore.preview(destination, archive, password, phrase=password)
    if preview.conflict or destination.exists():
        raise RuntimeError("Backup preview failed")
    restore.restore_profile(destination, archive, password, preview.digest, phrase=password)
    actual = profiles.read_state(destination / "vps-setup/demo.state")
    state.pop("key_slot")
    restored_key = destination / profiles.identity_relative("demo", actual)
    if actual != dict(state, strict_ssh=True, config_existed=False) or restored_key.read_bytes() != raw:
        raise RuntimeError("Backup restore failed")
    from ..backend import DesktopBackend
    backend = DesktopBackend(destination)
    try:
        backend.delete_profile(backend.profile("demo"), lambda _: None)
        preview = restore.preview(destination, archive, password, phrase=password)
        if preview.conflict:
            raise RuntimeError("Backup blocked after local removal")
        restore.restore_profile(destination, archive, password, preview.digest, phrase=password)
        if backend._configured("demo") != dict(actual, alias="demo"):
            raise RuntimeError("Restored profile unavailable")
    finally:
        backend.close()

    # A rotated workstation can retain a separate, still authorized identity.
    # Restore the new pair in its own slot without claiming the older files.
    previous = Ed25519PrivateKey.generate()
    old_key = path.with_name("ssh_demo")
    old_bytes = previous.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                       serialization.NoEncryption())
    profiles.atomic(old_key, old_bytes)
    profiles.atomic(old_key.with_suffix(".pub"), backup._encoded(previous.public_key()).encode())
    backend = DesktopBackend(sshdir)
    try:
        backend.delete_profile(backend.profile("demo"), lambda _: None)
        preview = restore.preview(sshdir, archive, password, phrase=password)
        if preview.conflict:
            raise RuntimeError("Retained key blocked same-PC recovery")
        restore.restore_profile(sshdir, archive, password, preview.digest, phrase=password)
        profiles.save_state(backend.store / "invalid.state", dict(state, desktop=None))
        rows, states = backend.profile_snapshot()
        if (set(states) != {"demo"} or not rows[1].get("error") or old_key.read_bytes() != old_bytes
                or path.read_bytes() != raw or backend._identity(states["demo"])[0] != path):
            raise RuntimeError("Rotated identity or profile isolation check failed")
    finally:
        backend.close()
    return server_file, password
