"""Drive real Qt controls on the disposable QEMU workstation, never print input values."""

import contextlib
import os
import subprocess
import sys
import time
from pathlib import Path

os.environ["QT_QPA_PLATFORM"] = "offscreen"
from PySide6.QtWidgets import QApplication, QPushButton

from setupvps.desktop.ui import MainWindow, ProfilePage


@contextlib.contextmanager
def desktop(vm):
    vm.require(vm.HOME.name.startswith("setupvps-vm-") and (vm.HOME / "monitor").is_socket(), "VM only")
    app = QApplication.instance() or QApplication([])
    window = MainWindow()
    window.show()

    def wait():
        deadline = time.monotonic() + 2400
        while window.busy and time.monotonic() < deadline:
            QApplication.processEvents()
            consent = window.page.findChild(QPushButton, "rebootNow")
            if consent and consent.isVisible():
                consent.click()
            time.sleep(0.03)
        app.processEvents()
        vm.require(not window.busy, "desktop deadline")

    def click(widget, name):
        control = widget.findChild(QPushButton, name)
        vm.require(control and control.isEnabled() and control.isVisible(), "available " + name)
        control.click()
        wait()
        return window.active_file_dialog

    try:
        wait()
        yield window, click
    finally:
        window.close()
        wait()


def fresh(vm, distro, port, shared):
    vm.require(vm.console("test ! -e /root/3x-ui && test ! -e /var/lib/setup-vps && "
                          "test ! -e /etc/setup-vps-install-id && echo CLEAN") == "CLEAN", "clean guest")
    with desktop(vm) as (window, click):
        vm.require(not window.profile_states, "empty workstation")
        click(window, "newVps")
        dialog = click(window.page, "restoreFresh")
        dialog.file.setText(str(shared / "test.svbackup"))
        dialog.password.setText((shared / "key").read_text())
        click(dialog, "submit")
        vm.require(not window.active_file_dialog, "authenticated compatible v1 archive")
        form = window.page
        form.host.setText(vm.HOST)
        form.bootstrap_user.setText(distro)
        form.initial_port.setValue(port)
        form.auth.setCurrentIndex(form.auth.findData("key"))
        form.key_path.setText(str(vm.HOME / "provider"))
        form.next.click()
        deadline = time.monotonic() + 1200
        while window.busy and time.monotonic() < deadline:
            confirm = window.page.findChild(QPushButton, "confirmRecovery")
            if confirm and confirm.isVisible():
                break
            QApplication.processEvents()
            time.sleep(0.03)
        vm.require(window.busy and vm.HOST in window.page.address.text() and "3x-ui" in window.page.plan.text(),
                   "target plan after preflight")
        vm.report("Clean OS, empty keyring and profile list. Starting recovery through the setup wizard")
        result = click(window.page, "confirmRecovery")
        vm.require(isinstance(window.page, ProfilePage) and result and result.observed and
                   result.observed["actions"] == ["undo", "keep"], "wizard completion and decisions")
        result.reject()
        vm.report("Fresh wizard verified installation, import, SSH tunnel and management")


def existing(vm, state, path, password, before):
    def submitted(dialog):
        click(dialog, "submit")
        vm.require(not dialog.message.isVisible(), "server operation")

    def restore():
        dialog = click(window.page, "restoreServer")
        dialog.file.setText(str(path))
        dialog.password.setText(password)
        submitted(dialog)
        vm.require(dialog.preview and not dialog.confirm.isChecked(), "read-only review")
        dialog.confirm.click()
        submitted(dialog)
        vm.require(dialog.observed and dialog.observed["actions"] == ["undo", "keep"], "both decisions")
        vm.require(vm.panel_snapshot(state)[:3] == before, "restored panel records and routes")
        vm.require(vm.console("test ! -e /root/3x-ui/cert/later && echo OK") == "OK", "restored files")
        vm.require(window.backend.verify_connection(state, None) == "panel", "working SSH and tunnel")
        return dialog

    def decide(dialog, choice):
        click(dialog, choice + "Restore")
        vm.require(not dialog.confirm.isChecked(), "explicit decision")
        dialog.confirm.click()
        submitted(dialog)
        vm.require(all(not button.isVisible() for button in dialog.decisions.values()), "retired actions")
        dialog.reject()

    with desktop(vm) as (window, click):
        dialog = click(window.page, "serverData")
        dialog.file.setText(str(path))
        dialog.password.setText(password)
        dialog.repeat.setText(password)
        dialog.confirm.click()
        submitted(dialog)
        vm.require(path.exists(), "new export")
        dialog.reject()
        backend = window.backend
        backend.connect(vm.ALIAS, lambda _: None)
        backend.manage(vm.ALIAS, "client.add", name="later", ports=[29101])
        backend.disconnect(vm.ALIAS)
        vm.require(vm.console("touch /root/3x-ui/cert/later && echo OK") == "OK", "identifiable edits")
        dialog = restore()
        from .server_drill import forward_traffic, traffic, reboot
        endpoints = forward_traffic(vm)
        traffic(vm, endpoints)
        decide(dialog, "undo")
        vm.require(vm.console("test -f /root/3x-ui/cert/later && echo OK") == "OK", "restored prior files")
        snapshot = backend.connect(vm.ALIAS, lambda _: None)
        vm.require(len(snapshot["clients"]) == 3, "undo restored the additional client")
        backend.disconnect(vm.ALIAS)
        decide(restore(), "keep")
        reboot(vm, state)
        vm.require(len(backend.connect(vm.ALIAS, lambda _: None)["clients"]) == 2, "accepted after reboot")
        backend.disconnect(vm.ALIAS)
        vm.require(vm.panel_snapshot(state)[:3] == before, "same installation after reboot")
        vm.report("Same UUID restore, traffic, undo, repeat, acceptance and reboot passed")
        baseline = os.environ.get("SETUPVPS_TEST_BASELINE")
        if baseline:
            # Give the clean wizard a real archive created by the version before #47.
            source = Path(baseline).resolve(strict=True)
            script = """from setupvps.desktop.backend import DesktopBackend
from setupvps.desktop.server_archive import operate
import sys
with_backend = DesktopBackend()
try:
    operate(with_backend, with_backend.profile('guest'), 'export', sys.argv[1],
            sys.stdin.read(), '', None, lambda _: None)
finally:
    with_backend.close()
"""
            subprocess.run([sys.executable, "-B", "-c", script, str(path)], cwd=source, input=password,
                           text=True, capture_output=True, timeout=300, check=True)
            vm.report("Exported a v1 backup with cc15acb for the clean guest")
        return endpoints
