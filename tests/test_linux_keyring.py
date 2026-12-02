"""Exercise the Secret Service client against a disposable desktop keyring."""

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


@unittest.skipUnless(sys.platform == "linux" and importlib.util.find_spec("cryptography") and all(
    shutil.which(tool) for tool in ("dbus-run-session", "gnome-keyring-daemon", "secret-tool")
), "Requires a Linux Secret Service test session")
class LinuxKeyringIntegrationTests(unittest.TestCase):
    def test_new_process_can_reopen_encrypted_profile_in_same_keyring(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime = root / "runtime"
            runtime.mkdir(mode=0o700)
            env = dict(os.environ, XDG_DATA_HOME=str(root / "data"), XDG_CONFIG_HOME=str(root / "config"),
                       XDG_RUNTIME_DIR=str(runtime), GNOME_KEYRING_CONTROL=str(runtime / "keyring"))
            env.pop("DISPLAY", None)
            env.pop("WAYLAND_DISPLAY", None)
            script = '''set -eu
printf '%s' test-passphrase | gnome-keyring-daemon --unlock --components=secrets > "$XDG_RUNTIME_DIR/daemon.log" 2>&1
"$1" -B -c 'from pathlib import Path; import sys; from setupvps import profiles; profiles.save_state(Path(sys.argv[1]), {"root": "test-secret"})' "$2"
"$1" -B -c 'from pathlib import Path; import sys; from setupvps import profiles; assert profiles.read_state(Path(sys.argv[1])) == {"root": "test-secret"}' "$2"
'''
            profile = root / "example.state"
            subprocess.run(["dbus-run-session", "--", "sh", "-ec", script, "sh", sys.executable, str(profile)],
                           cwd=Path(__file__).resolve().parents[1], env=env, check=True, timeout=45)
            self.assertNotIn(b"test-secret", profile.read_bytes())
