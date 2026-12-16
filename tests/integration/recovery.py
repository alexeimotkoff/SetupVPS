"""Workstation half of the disposable VM test. Never run against real profiles."""

import os
import pwd
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

from setupvps import installer, profiles
from setupvps.desktop import archive, restore
from setupvps.desktop.backend import DesktopBackend
from tests.integration.vm import environment


def wait_for_tunnel(port):
    # Both simulated PCs share one kernel. A prior source login can leave the
    # tunnel in TIME_WAIT for a minute even after its SSH process has exited.
    deadline = time.monotonic() + 90
    with socket.socket() as probe:
        while True:
            try:
                probe.bind(("127.0.0.1", port))
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(1)


def fresh_workstation(path, password, expected):
    # A new passwd home, D-Bus session, keyring and empty config. Only the
    # ciphertext and its password cross via stdin. Restart before first login.
    script = """
head -c 32 /dev/urandom | base64 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
"$1" -B -m tests.integration.recovery restore
case "$2" in
    rotated-*) exec ssh-agent env "LD_PRELOAD=$LD_PRELOAD" "$1" -B -m tests.integration.recovery "$2" ;;
    *) exec "$1" -B -m tests.integration.recovery "$2" ;;
esac
"""
    with tempfile.TemporaryDirectory(prefix="pc-", dir=path.parent) as folder:
        result = subprocess.run(
            ["dbus-run-session", "--", "sh", "-ec", script, "sh", sys.executable, expected],
            env=environment(Path(folder)), input=password.encode() + b"\n" + path.read_bytes(),
            timeout=120, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if result.returncode != 0:
            for line in result.stderr.splitlines():
                if re.fullmatch(rb"Recovery failed [a-zA-Z]+( [a-zA-Z_]+\.py:[0-9]+)+", line):
                    print(line.decode(), file=sys.__stdout__, flush=True)
            raise RuntimeError("Recovery workstation failed")


def exercise(mode):
    home = Path.home()
    sshdir = home / ".ssh"
    if not home.name.startswith("pc-") or pwd.getpwuid(os.getuid()).pw_dir != str(home) or (("SSH_AUTH_SOCK" in os.environ) != mode.startswith("rotated-")):
        raise RuntimeError("Expected isolated workstation")
    if mode == "restore":
        password = sys.stdin.buffer.readline().decode().rstrip("\n")
        path = home / "guest.setupvps"
        path.write_bytes(sys.stdin.buffer.read())
        result = restore.preview(sshdir, path, password)
        if (result.conflict or result.pending or result.additional or result.alias != "guest"
                or list(sshdir.iterdir()) != [sshdir / "config"] or (sshdir / "config").read_bytes()):
            raise AssertionError("Expected clean preview")
        restore.restore_profile(sshdir, path, password, result.digest)
        saved = archive._open(path.read_bytes(), password)
        restored = profiles.read_state(sshdir / "vps-setup/guest.state")
        identity = sshdir / profiles.identity_relative("guest", restored)
        if (restored != dict(saved["profile"], config_existed=True, strict_ssh=True)
                or saved["private"].encode() != identity.read_bytes()
                or archive._pins(identity.with_name("known_hosts"), restored) != saved["pins"]):
            raise AssertionError("Restored identity or settings differ")
        return
    backend = DesktopBackend()
    try:
        state = backend.profile_snapshot()[1]["guest"]
        if state["host"] != "127.0.0.1" or state["username"] != "vpsuser":
            raise AssertionError("Expected disposable VM")
        if mode == "revoked":
            try:
                backend.verify_connection(state, threading.Event())
            except archive.BackupError as error:
                if "rejected the SSH key" in str(error) or "отклонил SSH-ключ" in str(error):
                    return
                raise
            raise AssertionError("Retired SSH key still accepted")
        if mode.startswith("rotated-"):
            mode = mode[len("rotated-"):]
            backend.unlock("guest", state["desktop"]["key_passphrase"])
        installer.verify_alias_config("guest", state, state["apps"])
        installer.verify_alias_login("guest", state, subprocess.DEVNULL)
        if backend.verify_connection(state, threading.Event()) != mode:
            raise AssertionError("Unexpected access result")
    finally:
        backend.close()


if __name__ == "__main__":
    try:
        exercise(sys.argv[1])
    except Exception as error:
        # Only locations and the error type. Never echo the supplied values.
        frames = traceback.extract_tb(error.__traceback__)
        locations = " ".join(f"{Path(f.filename).name}:{f.lineno}" for f in frames)
        print("Recovery failed", type(error).__name__, locations, file=sys.stderr, flush=True)
        sys.exit(1)
