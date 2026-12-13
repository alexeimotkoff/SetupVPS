"""Cross-platform fixtures. All keys are generated here and never authorized on a host."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from setupvps import profiles
from setupvps.desktop import archive, restore
from tests.integration.desktop_recovery import run_desktop
from tests.test_backup import ProfileCase

# Public test vector input. Only the four synthetic ciphertexts cross the CI job boundary.
VECTOR = "SetupVPS public sample Профиль"
CASES = ("ssh", "panel", "pending", "legacy")


def export(name, path):
    case = ProfileCase()
    try:
        case.setUp(system_store=True)
        if name != "ssh":
            case.panel()
        if name == "legacy":
            for key in ("apps", "base_verified", "panel_password", "app_status"):
                case.state.pop(key)
            case.state["layout"] = 2
        if name == "pending":
            case.state.update(verified=False, base_verified=False, app_status={"3x-ui": "pending"})
        if name == "panel":
            case.write_pair(protected=True)
            case.state["desktop"] = dict(remember=True, key_passphrase=case.phrase)
        case.save()
        archive.export_profile(case.ssh, case.selected, path, VECTOR, include=["key_passphrase"])
        assert profiles.read_state(case.statefile) == case.state
        data = archive._open(path.read_bytes(), VECTOR)
        assert data["profile"] == case.state
        assert data["private"].encode() == case.key.read_bytes()
        assert data["pins"] == {"[203.0.113.10]:22001": case.pin}
    finally:
        case.doCleanups()


def check(name, path):
    with tempfile.TemporaryDirectory(prefix="setupvps-pc-") as root:
        ssh = Path(root) / ".ssh"
        preview = restore.preview(ssh, path, VECTOR)
        assert not ssh.exists() and not preview.conflict
        assert preview.pending == (name == "pending")
        restore.restore_profile(ssh, path, VECTOR, preview.digest)
        data = archive._open(path.read_bytes(), VECTOR)
        state = data["profile"]
        if state["verified"]:
            state["config_existed"] = False
        active = ssh / "vps-setup/demo.state"
        assert active.read_bytes().startswith(b"DPAPI\n" if os.name == "nt" else profiles.LINUX_PROFILE_HEADER)
        assert profiles.read_state(active) == state
        key = ssh / profiles.identity_relative("demo", state)
        assert key.read_bytes() == data["private"].encode()
        assert key.with_name("known_hosts").read_text().split()[1:] == next(iter(data["pins"].values())).split()
        if name == "ssh":
            # Use OpenSSH itself to exercise the destination file permissions.
            pub = subprocess.check_output(["ssh-keygen", "-y", "-f", key], stdin=subprocess.DEVNULL,
                                          stderr=subprocess.DEVNULL, timeout=15)
            assert pub.split()[:2] == state["key"].encode().split()
        if name in ("ssh", "panel"):
            for entry in ("header", "menu"):
                new = Path(root) / (entry + ".setupvps")
                run_desktop(ssh, entry, new, VECTOR)
                assert not active.exists()
                run_desktop(ssh, "restore", new, VECTOR)
                run_desktop(ssh, "reopen", new, VECTOR)
                assert profiles.read_state(active) == state and key.read_bytes() == data["private"].encode()
            print(f"{sys.platform} {name} Qt export, removal, restart, restore and reopen passed twice", flush=True)


def run(mode):
    for name in CASES:
        path = Path("exchange") / (name + ".setupvps")
        if mode == "export":
            path.parent.mkdir(exist_ok=True)
            export(name, path)
        check(name, path)
        print(f"{sys.platform} {mode} and clean restore passed for {name}", flush=True)


if __name__ == "__main__":
    if sys.platform == "linux" and len(sys.argv) == 2:
        with tempfile.TemporaryDirectory() as home:
            runtime = Path(home) / "runtime"
            runtime.mkdir(mode=0o700)
            env = dict(os.environ, HOME=home, XDG_RUNTIME_DIR=str(runtime), XDG_DATA_HOME=home + "/data",
                       XDG_CONFIG_HOME=home + "/config", GNOME_KEYRING_CONTROL=str(runtime / "keyring"))
            script = """printf %s disposable | gnome-keyring-daemon --unlock --components=secrets > /dev/null
exec "$1" -B -m tests.integration.portable "$2" isolated"""
            subprocess.run(["dbus-run-session", "--", "sh", "-ec", script, "sh", sys.executable, sys.argv[1]],
                           env=env, check=True)
    else:
        run(sys.argv[1])
