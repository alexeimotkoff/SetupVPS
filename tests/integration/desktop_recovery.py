"""One real Qt process per recovery step, with a disposable profile and OS keystore."""

import os
import socket
import subprocess
import sys
import time
import traceback
import webbrowser
from pathlib import Path
from urllib.parse import urlsplit


class PanelBrowser:
    """Use the actual URL handed off by Open 3x-ui on a headless VM runner."""

    def __init__(self, state):
        self.state = state
        self.port = None

    def open(self, url, new=0, autoraise=True):
        from setupvps.server import vps_client
        from setupvps.server.panel_api import Panel

        target = urlsplit(url)
        assert target.hostname == "127.0.0.1" and target.path == self.state["panel_path"]
        panel = Panel(url, self.state["username"], self.state["panel_password"])
        assert panel.request(vps_client.CLIENTS + "get/fixture")["inboundIds"]
        self.port = target.port
        return True


def run_desktop(sshdir, phase, path, password, *, source=None):
    source = source or Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, "-B", Path(__file__).resolve(), sshdir, phase, path],
        env=dict(os.environ, PYTHONPATH=str(source), QT_QPA_PLATFORM="offscreen"),
        input=password.encode(), capture_output=True, timeout=240,
    )
    if result.returncode:
        # Never pass Qt diagnostics, application logs or user input through to CI.
        locations = [line for line in result.stdout.splitlines() if line.isdigit()]
        print(f"Desktop {phase} failed at lines {locations}", file=sys.__stdout__, flush=True)
        raise RuntimeError("Desktop recovery failed")


def exercise(sshdir, phase, path, password):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QMessageBox, QPushButton

    from setupvps.desktop.backend import DesktopBackend
    from setupvps.desktop.ui import MainWindow

    guest = (sshdir == Path.home() / ".ssh" and Path.home().name.startswith("setupvps-vm-")
             and (Path.home() / "monitor").is_socket())
    if not guest and not (sshdir.parent.name.startswith("setupvps-pc-") and
                          phase in ("old", "header", "menu", "restore", "reopen")):
        raise RuntimeError("Expected a disposable workstation")
    alias = "guest" if guest else "demo"
    app = QApplication([])
    window = MainWindow(DesktopBackend(sshdir))
    window.show()

    def wait():
        deadline = time.monotonic() + 100
        while window.busy and time.monotonic() < deadline:
            QTest.qWait(20)
        QTest.qWait(30)
        assert not window.busy

    def click(name):
        control = window.findChild(QPushButton, name)
        assert control.isVisible() and control.isEnabled()
        control.click()
        wait()
        return window.active_file_dialog

    try:
        wait()
        if phase == "restore":
            assert alias not in window.profile_states
            dialog = click("restoreBackup")
            dialog.file.setText(str(path))
            dialog.password.setText(password + "!")
            dialog.submit.click()
            wait()
            assert dialog.message.isVisible() and not dialog.preview
            dialog.password.setText(password)
            dialog.submit.click()
            wait()
            assert dialog.preview and dialog.preview.alias == alias and alias not in window.profile_states
            dialog.submit.click()
            wait()
            assert not window.active_file_dialog
        page = window.page
        assert page.state["alias"] == alias and not page.connected
        if guest:
            assert page.state["host"] == "127.0.0.1" and page.state["username"] == "vpsuser"
        if phase in ("restore", "reopen"):
            assert window.backend._configured(alias) == page.state
            return
        if phase in ("verify", "old"):
            page.tabs.setCurrentWidget(page.credentials_page)
        if guest and phase in ("verify", "old"):
            dialog = click("verifyConnection")
            assert dialog.submit.isHidden() and "UUID verified" in dialog.info.text()
            if page.has_panel:
                assert "3x-ui login verified" in dialog.info.text()
            dialog.reject()
            wait()
            if phase == "verify":
                return
        if phase == "connect":
            if page.has_panel:
                browser = PanelBrowser(page.state)
                webbrowser.register("panel", None, browser, preferred=True)
            for _ in range(2):
                click("connectVps")
                assert page.connected
                if page.has_panel:
                    previous = page.snapshot
                    click("refreshSnapshot")
                    assert previous is not None and page.snapshot is not previous
                    for table, text in ((page.inbounds, "29101"), (page.clients, "fixture"),
                                        (page.ports, str(page.state["ports"]["inbound"]))):
                        assert table.findItems(text, Qt.MatchFlag.MatchExactly)
                    browser.port = None
                    click("openPanel")
                    assert browser.port
                click("serverHealth")
                health = window.health_dialog
                assert health.data["ssh"] == "running" and isinstance(health.data["cpu"], (float, int))
                if page.has_panel:
                    assert health.data["panel"] == "running" and health.data["tunnel"] == "open"
                health.reject()
                click("disconnectVps")
                assert not page.connected and not window.backend.is_connected(alias)
                if page.has_panel:
                    with socket.socket() as probe:
                        assert probe.connect_ex(("127.0.0.1", browser.port)) != 0
            return
        assert phase in ("old", "header", "menu")
        if phase == "menu":
            sidebar = window.profiles
            pos = sidebar.visualItemRect(sidebar.currentItem()).center()
            if not guest:
                sidebar.setCurrentRow(1)
                assert window.page.state["alias"] == "spare"
            window.profile_context_menu(pos)
            menu = app.activePopupWidget()
            action = next(a for a in menu.actions() if a.text() == "Create backup")
            QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(action).center())
            dialog = window.active_file_dialog
        else:
            dialog = click("createBackup")
        assert dialog.state == page.state
        dialog.file.setText(str(path))
        dialog.password.setText(password)
        dialog.repeat.setText(password)
        if "key_passphrase" in dialog.options:
            dialog.options["key_passphrase"].setChecked(True)
        dialog.submit.click()
        wait()
        assert path.is_file() and not window.active_file_dialog
        if phase == "menu" and not guest:
            assert window.page.state["alias"] == "spare"
            sidebar.setCurrentRow(0)
            wait()
            assert window.page.state["alias"] == alias
        click("deleteProfile")
        box = app.activeModalWidget()
        next(b for b in box.buttons() if box.buttonRole(b) == QMessageBox.ButtonRole.DestructiveRole).click()
        wait()
        assert alias not in window.profile_states
    finally:
        window.close()
        wait()
        assert window.closed


if __name__ == "__main__":
    try:
        exercise(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), sys.stdin.buffer.read().decode())
    except Exception as error:
        for frame in traceback.extract_tb(error.__traceback__):
            print(frame.lineno, flush=True)
        sys.exit(1)
