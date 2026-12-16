"""Run only as a child of the disposable VM controller."""

import os
import pwd
import subprocess
import sys
import threading
import time
from pathlib import Path
from uuid import UUID

from setupvps import profiles
from setupvps.desktop import archive
from setupvps.desktop.backend import DesktopBackend
from setupvps.desktop.maintenance.rotation import rotate
from tests.integration import vm_controller as vm
from tests.integration.recovery import fresh_workstation, wait_for_tunnel


def exercise(*, reboot=True):
    vm.require(pwd.getpwuid(os.getuid()).pw_dir == str(vm.HOME), "agent retained isolated passwd home")
    vm.require(Path.home().name.startswith("setupvps-vm-") and (vm.HOME / "monitor").is_socket(),
               "isolated SSH peer")
    backend = DesktopBackend()
    try:
        state = backend.profile("guest")
        vm.require(state["host"] == vm.HOST and state["username"] == "vpsuser", "loopback test account")
        original = vm.identity(state)
        old_file = vm.HOME / "old.setupvps"
        password = profiles.password()
        archive.export_profile(vm.SSH, state, old_file, password)
        panel = "3x-ui" in state["apps"]
        if panel:
            wait_for_tunnel(state["ports"]["local"])
        phrase = profiles.password()
        preview = rotate(backend, state, phrase, remember=True)
        vm.require(not preview.keep and preview.old != preview.new, "dedicated different keys")
        vm.require(rotate(backend, state, phrase, review=preview) == "retired", "retired key")
        backend.close()
        backend = DesktopBackend()
        state = backend.profile("guest")
        changed = vm.identity(state)
        vm.require(changed[:4] == original[:4] and changed[5] == original[5] and changed[7] == original[7]
                   and changed[4] != original[4] and changed[6] != original[6], "preserved trust, ports and credentials")
        expected = "panel" if panel else "ssh"
        vm.require(backend.verify_connection(state, threading.Event()) == expected, "protected login")
        fresh_workstation(old_file, password, "revoked")
        path = vm.HOME / "current.setupvps"
        archive.export_profile(vm.SSH, state, path, password, include=["key_passphrase"])
        if panel:
            wait_for_tunnel(state["ports"]["local"])
        fresh_workstation(path, password, "rotated-" + expected)
        if reboot:
            prior = UUID(vm.console(f"cat {vm.BOOT}"))
            vm.require(vm.console("systemctl reboot --no-block && echo OK") == "OK", "rotation reboot")
            deadline = time.monotonic() + 200
            while time.monotonic() < deadline:
                try:
                    boot = vm.login("guest", f"cat {vm.BOOT}")
                    if UUID(boot[0]) != prior and backend.verify_connection(state, None) == expected:
                        break
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
                time.sleep(3)
            else:
                raise RuntimeError("post-rotation login")
        vm.report("Protected key, rejected old backup, clean workstation and fresh OpenSSH verified")
        return state
    finally:
        backend.close()


if __name__ == "__main__":
    try:
        exercise()
    except Exception as error:
        import traceback
        vm.report("Key drill " + type(error).__name__ + " " + " ".join(
            f"{Path(frame.filename).name}:{frame.lineno}" for frame in traceback.extract_tb(error.__traceback__)))
        sys.exit(1)
