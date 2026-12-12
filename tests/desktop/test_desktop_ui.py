import copy
import base64
from contextlib import contextmanager
import importlib.util
import os
import sys
import tempfile
import threading
import time
import unittest
import weakref
from pathlib import Path
from unittest.mock import patch

from tests.desktop import delete_widget


QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QBuffer, QCoreApplication, QEvent, QIODevice, QSettings, Qt, QTimer
    from PySide6.QtGui import QImage
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import (
        QApplication, QCheckBox, QDialog, QFrame, QLabel, QLineEdit, QMessageBox, QPushButton, QScrollArea,
        QSpinBox, QSystemTrayIcon,
    )


class OfflineBackend:
    def __init__(self):
        self.states = {
            "demo": {
                "alias": "demo", "host": "192.0.2.10", "username": "demo_user",
                "verified": True, "ports": {"ssh": 50122}, "panel_path": "/test/",
            },
            "paused": {
                "alias": "paused", "host": "198.51.100.10", "username": "lab_user",
                "verified": False, "cutover": True, "ssh_secured": True,
                "ports": {"inbound": 21000}, "panel_path": "/former/",
                "desktop": {"bootstrap_user": "ubuntu", "initial_port": 2222},
            },
        }
        self.network = []
        self.installed = None
        self.release = threading.Event()
        self.release.set()
        self.failure = None
        self.closed = False
        self.sessions = set()
        self.connections = []
        self.disconnections = []

    def profile_snapshot(self):
        states = copy.deepcopy(self.states)
        return list(states.values()), states

    def credentials(self, profile):
        return [("Логин", profile["username"], False), ("Пароль", "fake secret", True)]

    def credential_text(self, profile):
        return "ДАННЫЕ ДЛЯ ВХОДА\n" + profile["alias"] + "\nfake secret\n"

    def delete_profile(self, profile, progress):
        self.release.wait(4)
        if self.failure is not None:
            raise self.failure
        del self.states[profile["alias"]]
        return "local-test-archive"

    def manage(self, alias, action, **params):
        self.network.append((alias, action, params))
        self.release.wait(4)
        if self.failure is not None:
            raise self.failure
        if action == "snapshot":
            return {
                "inbounds": [
                    {"port": 21000, "protocol": "trojan", "remark": "", "compatible": True,
                     "enabled": True, "clients": ["phone"]},
                    {"port": 22000, "protocol": "vless", "remark": "Вручную", "compatible": True,
                     "enabled": True, "clients": []},
                    {"port": 23000, "protocol": "socks", "remark": "", "compatible": False,
                     "enabled": False, "clients": []},
                ],
                "clients": [{"name": "phone", "ports": [21000]}],
                "ports": [{"port": 21000, "protocol": "tcp"}, {"port": 24000, "protocol": "udp"}],
            }
        if action == "client.show":
            return {"links": [], "notes": ["Для этого протокола используйте файл конфигурации."]}
        if action.startswith("client."):
            return {"links": [{"label": "Вход 21000", "url": "example://test", "qr": self.qr}]}
        return {}

    def connect(self, alias, progress, *, cancel_event=None, expected_installation=None):
        self.connections.append(alias)
        if expected_installation is not None and self.states[alias].get("installation") != expected_installation:
            raise ValueError("Профиль VPS изменился.")
        snapshot = None if self.states[alias].get("apps") == [] else self.manage(alias, "snapshot")
        if cancel_event is not None and cancel_event.is_set():
            raise ValueError("Подключение отменено.")
        self.sessions.add(alias)
        return snapshot

    def disconnect(self, alias, installation=None):
        self.disconnections.append(alias)
        self.sessions.discard(alias)
        self.release.set()

    def is_connected(self, alias, installation=None, *, app_ids=None):
        return alias in self.sessions

    def install(self, settings, progress, *, on_phase=None):
        self.installed = dict(settings)
        if on_phase is not None:
            on_phase("ssh", "packages" if settings["resume"] else "ssh")
        progress("Проверка входа по новому SSH-ключу")
        self.release.wait(4)
        if self.failure is not None:
            raise self.failure
        self.states[settings["alias"]] = {**settings, "verified": True, "panel_path": "/test/"}

    def add_applications(self, state, selected, settings, progress, *, on_phase):
        self.sessions.discard(state["alias"])
        on_phase("panel", "panel")
        progress("Установка 3x-ui")
        self.release.wait(4)
        self.states[state["alias"]].update(apps=selected, app_status={"3x-ui": "verified"},
                                          panel_path=settings["3x-ui"]["panel_path"])

    def open_log(self, alias):
        self.log_alias = alias

    def unlock(self, alias, passphrase, *, expected_installation=None):
        self.unlocked = (alias, passphrase)
        self.failure = None

    def close(self):
        self.closed = True


@unittest.skipUnless(QT_AVAILABLE, "Для проверки интерфейса требуется PySide6")
class DesktopUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        from setupvps.desktop.ui import MainWindow

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        settings_path = str(Path(directory.name) / "desktop.ini")
        preferences = patch("setupvps.desktop.ui.QSettings",
                            side_effect=lambda *_: QSettings(settings_path, QSettings.Format.IniFormat))
        preferences.start()
        self.addCleanup(preferences.stop)
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        system_ui = patch("setupvps.desktop.ui.system_language", return_value="ru")
        system_ui.start()
        self.addCleanup(system_ui.stop)
        notifications = patch("setupvps.desktop.ui.send_windows_notification")
        self.send_notification = notifications.start()
        self.addCleanup(notifications.stop)
        self.backend = OfflineBackend()
        sample = QImage(8, 8, QImage.Format.Format_RGB32)
        sample.fill(Qt.GlobalColor.black)
        data = QBuffer()
        data.open(QIODevice.OpenModeFlag.WriteOnly)
        sample.save(data, "PNG")
        self.backend.qr = base64.b64encode(bytes(data.data())).decode("ascii")
        self.window = MainWindow(self.backend)
        self.window.show()
        self.until(lambda: not self.window.busy)

    def tearDown(self):
        self.backend.release.set()
        for dialog in self.window.findChildren(QDialog):
            dialog.reject()
        self.until(lambda: not self.window.busy)
        self.window.close()
        self.until(lambda: self.window.closed and not self.window.busy)
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def until(self, predicate):
        timeout = time.monotonic() + 4
        while time.monotonic() < timeout:
            self.app.processEvents()
            if predicate():
                return
            QTest.qWait(8)
        self.fail("Истекло ожидание события интерфейса.")

    def button(self, owner, name):
        button = owner.findChild(QPushButton, name)
        self.assertIsNotNone(button, name)
        self.assertTrue(button.isEnabled(), name)
        button.click()
        self.app.processEvents()

    def load_snapshot(self):
        self.button(self.window, "connectVps")
        self.until(lambda: self.window.job is None)
        self.assertEqual(self.backend.network, [("demo", "snapshot", {})])

    @unittest.skipUnless(sys.platform == "linux", "Linux Secret Service profiles")
    def test_slow_keyring_keeps_startup_and_refresh_responsive_and_selection_offline(self):
        from setupvps import profiles
        from setupvps.desktop.backend import DesktopBackend
        from setupvps.desktop.ui import MainWindow
        from tests.profile_store import use_test_keyring

        use_test_keyring(self)
        with tempfile.TemporaryDirectory() as directory:
            backend = DesktopBackend(directory)
            backend.store.mkdir()
            for alias, state in self.backend.states.items():
                profiles.save_state(backend.store / (alias + ".state"), dict(state, installation="fixture"))
            lookup = profiles._secret_tool
            released = threading.Event()
            blocked_ui = []

            def slow_lookup(*args):
                if not released.wait(1):
                    blocked_ui.append(True)
                return lookup(*args)

            with patch.object(profiles, "_secret_tool", side_effect=slow_lookup) as keyring:
                QTimer.singleShot(50, released.set)
                window = MainWindow(backend)
                try:
                    window.show()
                    self.until(lambda: not window.busy)
                    self.assertEqual(window.page.state["alias"], "demo")
                    released.clear()
                    QTimer.singleShot(50, released.set)
                    window.reload_profiles(preferred="paused")
                    self.until(lambda: not window.busy)
                    self.assertEqual(window.page.state["alias"], "paused")
                    reads = keyring.call_count
                    window.profiles.setCurrentRow(0)
                    self.assertEqual(window.page.state["alias"], "demo")
                    self.assertEqual(keyring.call_count, reads)
                    self.assertFalse(blocked_ui, "A Secret Service lookup blocked the Qt timer")
                finally:
                    released.set()
                    window.close()
                    self.until(lambda: window.closed and not window.busy)
                    delete_widget(window)

    def test_header_icons_group_refresh_disconnect_and_delete_in_both_connection_states(self):
        page = self.window.page
        remove = page.findChild(QPushButton, "deleteProfile")
        self.assertTrue(remove.isVisible())
        self.assertFalse(page.disconnect.isVisible())
        self.load_snapshot()
        controls = (page.refresh, page.disconnect, remove)
        for control, word in zip(controls, ("обновить", "отключиться", "удалить")):
            self.assertEqual(control.text(), "")
            self.assertFalse(control.icon().isNull())
            self.assertIn(word, control.accessibleName().casefold())
            self.assertIn(word, control.toolTip().casefold())
            self.assertEqual(control.geometry().center().y(), page.refresh.geometry().center().y())
        self.assertLess(page.refresh.x(), page.disconnect.x())
        self.assertLess(page.disconnect.x(), remove.x())
        self.button(page, "disconnectVps")
        self.until(lambda: not self.window.busy)
        self.assertTrue(remove.isVisible())
        self.assertFalse(page.disconnect.isVisible())

    def test_theme_menu_preserves_the_page_and_persists_for_a_new_window(self):
        from setupvps.desktop.ui import MainWindow, stylesheet
        self.addCleanup(self.app.styleHints().unsetColorScheme)
        toggle = self.window.findChild(QPushButton, "toggleTheme")
        self.assertFalse(toggle.icon().isNull())
        menu = toggle.menu()
        self.assertIsNotNone(menu, "Кнопка темы должна открывать меню")
        choices = {action.text(): action for action in menu.actions()}
        self.assertEqual(list(choices), ["Системная", "Светлая", "Тёмная"])
        self.assertTrue(choices["Системная"].isChecked())
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.clients_page)
        for name, mode in (("Тёмная", "dark"), ("Светлая", "light")):
            with self.subTest(mode=mode):
                QTest.mouseClick(toggle, Qt.MouseButton.LeftButton)
                self.until(menu.isVisible)
                QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(choices[name]).center())
                self.until(lambda: not menu.isVisible())
                self.assertEqual([a.text() for a in choices.values() if a.isChecked()], [name])
                self.assertIn(name, toggle.toolTip())
                self.assertEqual(self.window.settings.value("theme"), mode)
                self.assertIs(self.window.page, page)
                self.assertTrue(page.connected)
                self.assertIs(page.tabs.currentWidget(), page.clients_page)
                self.assertEqual(self.window.styleSheet(), stylesheet(mode == "dark"))
                self.button(page, "addClient")
                dialog = self.app.activeModalWidget()
                self.assertEqual(dialog.palette().window().color().lightness() < 128, mode == "dark")
                dialog.reject()
                second = MainWindow(OfflineBackend())
                try:
                    self.assertEqual(second.styleSheet(), self.window.styleSheet())
                    selected = [a.text() for a in second.theme_button.menu().actions() if a.isChecked()]
                    self.assertEqual(selected, [name])
                finally:
                    second.close()
                    self.until(lambda: second.closed)
                    delete_widget(second)

    def test_system_theme_follows_os_changes_and_can_be_selected_again(self):
        from setupvps.desktop.ui import stylesheet
        hints = self.app.styleHints()
        self.addCleanup(hints.unsetColorScheme)
        self.assertIsNotNone(self.window.theme_button.menu(), "Выбор системной темы недоступен")
        choices = {a.text(): a for a in self.window.theme_button.menu().actions()}
        hints.colorSchemeChanged.emit(Qt.ColorScheme.Dark)
        self.assertEqual(self.window.styleSheet(), stylesheet(True))
        choices["Светлая"].trigger()
        hints.colorSchemeChanged.emit(Qt.ColorScheme.Dark)
        self.assertEqual(self.window.styleSheet(), stylesheet(False))
        choices["Системная"].trigger()
        self.assertEqual(self.window.settings.value("theme"), "system")
        for scheme in (Qt.ColorScheme.Dark, Qt.ColorScheme.Light):
            hints.colorSchemeChanged.emit(scheme)
            self.assertEqual(self.window.styleSheet(), stylesheet(scheme == Qt.ColorScheme.Dark))
            self.assertTrue(choices["Системная"].isChecked())

    def test_finished_job_releases_callbacks_and_worker_traceback_on_gui_thread(self):
        errors, released = [], []
        gui_thread = threading.get_ident()

        class Work:
            def __call__(self, progress):
                raise ValueError("fixture failure")

        class Report:
            def __call__(self, error):
                errors.append(error)

        work, report = Work(), Report()
        for callback in (work, report):
            weakref.finalize(callback, lambda: released.append(threading.get_ident()))
        del callback
        self.window.run_task("fixture", work, failure=report)
        job = self.window.job
        del work, report
        self.until(lambda: not self.window.busy)
        self.assertEqual(str(errors[0]), "fixture failure")
        self.assertIsNone(errors[0].__traceback__)
        self.assertIsNone(job.work)
        self.assertEqual(released, [gui_thread, gui_thread])

    def test_connect_gate_blocks_remote_actions_until_connected_and_returns_on_disconnect(self):
        page = self.window.page
        self.assertFalse(self.backend.network)
        self.assertIsNone(page.findChild(QPushButton, "updateTools"))
        self.assertFalse(page.findChild(QPushButton, "openConsole").isEnabled())
        for tab in (page.clients_page, page.ports_page, page.inbound_page):
            page.tabs.setCurrentWidget(tab)
            self.app.processEvents()
            self.assertTrue(page.findChild(QPushButton, "connectVps").isVisible())
            self.assertFalse(page.open_port.isEnabled())
        self.load_snapshot()
        self.assertTrue(page.open_port.isEnabled())
        self.assertFalse(page.findChild(QPushButton, "connectVps").isVisible())
        self.button(page, "disconnectVps")
        self.until(lambda: not self.window.busy)
        self.assertEqual(self.backend.disconnections, ["demo"])
        self.assertFalse(page.open_port.isEnabled())
        self.assertIsNone(page.snapshot)
        self.assertTrue(page.findChild(QPushButton, "connectVps").isVisible())

    def test_disconnect_interrupts_reads_and_late_results_cannot_reopen_the_profile(self):
        self.load_snapshot()
        self.backend.release.clear()
        finish_disconnect = threading.Event()
        disconnect = self.backend.disconnect

        def delayed_disconnect(alias, installation=None):
            disconnect(alias, installation)
            finish_disconnect.wait(4)

        self.backend.disconnect = delayed_disconnect
        try:
            self.button(self.window, "refreshSnapshot")
            self.until(lambda: len(self.backend.network) == 2)
            overlay = self.window.findChild(QFrame, "profileBusy")
            self.assertTrue(overlay.isVisible(), "Ожидание ручного обновления")
            self.assertFalse(self.window.page.tabs.isEnabled())
            cancel = self.window.page.disconnect
            self.assertIs(self.window.childAt(cancel.mapTo(self.window, cancel.rect().center())), cancel)
            QTest.mouseClick(cancel, Qt.MouseButton.LeftButton)
            self.until(lambda: self.backend.disconnections and self.window.job is None)
            self.assertTrue(overlay.isVisible(), "Отключение SSH ещё выполняется")
        finally:
            finish_disconnect.set()
            self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertFalse(overlay.isVisible())
        self.assertFalse(self.backend.sessions)
        self.assertIsNone(self.window.page.snapshot)
        self.assertTrue(self.window.page.findChild(QPushButton, "connectVps").isEnabled())

    def test_return_to_connected_profile_reuses_the_session(self):
        self.load_snapshot()
        self.window.profiles.setCurrentRow(1)
        self.assertEqual(self.backend.connections, ["demo"])
        self.backend.release.clear()
        try:
            self.window.profiles.setCurrentRow(0)
            self.until(lambda: len(self.backend.network) == 2)
            self.assertTrue(self.window.findChild(QFrame, "profileBusy").isVisible(), "Автообновление карточки")
        finally:
            self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertTrue(self.window.page.connected)
        self.assertEqual(self.backend.connections, ["demo"])
        self.assertEqual(self.backend.network, [("demo", "snapshot", {})] * 2)

    def test_lost_ssh_connection_restores_gate_and_clears_remote_data(self):
        self.load_snapshot()
        self.backend.sessions.remove("demo")
        self.window.check_connection()
        self.until(lambda: not self.window.busy)
        page = self.window.page
        self.assertTrue(page.connect_button.isVisible())
        self.assertEqual(page.clients.rowCount(), 0)
        self.assertFalse(page.open_port.isEnabled())
        self.assertIn("SSH-соединение прервано", self.window.message.text())

    def test_connect_attempt_can_be_cancelled_then_retried(self):
        self.backend.release.clear()
        self.button(self.window, "connectVps")
        self.until(lambda: bool(self.backend.connections))
        overlay = self.window.findChild(QFrame, "profileBusy")
        self.assertTrue(overlay.isVisible(), "Ожидание первого подключения")
        self.assertTrue(overlay.timer.isActive())
        self.assertEqual(self.window.page.disconnect.text(), "")
        self.assertEqual(self.window.page.disconnect.toolTip(), "Отменить подключение")
        cancel = self.window.page.disconnect
        self.assertIs(self.window.childAt(cancel.mapTo(self.window, cancel.rect().center())), cancel)
        self.button(self.window, "disconnectVps")
        self.until(lambda: not self.window.busy)
        self.assertFalse(self.backend.sessions)
        self.assertIsNone(self.window.page.snapshot)
        self.button(self.window, "connectVps")
        self.until(lambda: not self.window.busy)
        self.assertEqual(self.backend.sessions, {"demo"})
        self.assertEqual(self.window.page.clients.rowCount(), 1)

    def test_connect_uses_the_installation_shown_on_the_card(self):
        self.backend.states["demo"]["installation"] = "first"
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.backend.states["demo"]["installation"] = "replacement"
        self.button(self.window.page, "connectVps")
        self.until(lambda: not self.window.busy)
        self.assertFalse(self.backend.network)
        self.assertFalse(self.window.page.connected)
        self.assertTrue(self.window.page.connect_button.isEnabled())

    def test_description_is_the_title_and_the_alias_is_the_smaller_subtitle(self):
        self.backend.states["demo"]["description"] = "Офис в Омске"
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        page = self.window.page
        self.assertEqual(page.findChild(QLabel, "profileTitle").text(), "Офис в Омске")
        self.assertEqual(page.findChild(QLabel, "profileAlias").text(), "demo")
        row = self.window.profiles.itemWidget(self.window.profiles.currentItem())
        self.assertEqual(row.findChild(QLabel, "profileTitle").text(), "Офис в Омске")
        self.assertEqual(row.findChild(QLabel, "profileAlias").text(), "demo")
        self.window.profiles.setCurrentRow(1)
        self.assertEqual(self.window.page.findChild(QLabel, "profileTitle").text(), "paused")
        self.assertIsNone(self.window.page.findChild(QLabel, "profileAlias"))
        self.window.profiles.keyboardSearch("Офис")
        self.assertEqual(self.window.page.state["alias"], "demo")

    def test_credentials_are_available_offline_masked_and_can_be_copied(self):
        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        secret = page.credentials_page.findChild(QLineEdit, "credentialValue1")
        self.assertEqual(secret.echoMode(), QLineEdit.EchoMode.Password)
        self.button(page, "revealCredential1")
        self.assertEqual(secret.displayText(), "fake secret")
        self.button(page, "copyCredential1")
        self.assertEqual(self.app.clipboard().text(), "fake secret")
        page.tabs.setCurrentIndex(0)
        self.assertEqual(secret.echoMode(), QLineEdit.EchoMode.Password)
        self.assertFalse(self.backend.network)

    def test_copy_wizard_text_for_selected_profile_keeps_secrets_masked(self):
        self.window.profiles.setCurrentRow(1)
        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        self.button(page, "copyReceipt")
        self.assertEqual(self.app.clipboard().text(), "ДАННЫЕ ДЛЯ ВХОДА\npaused\nfake secret\n")
        self.assertEqual(page.findChild(QLineEdit, "credentialValue1").echoMode(), QLineEdit.EchoMode.Password)
        self.assertNotIn("fake secret", self.window.message.text())
        self.assertFalse(self.backend.network)

    def test_finished_profile_displays_speedtest_warning_outside_credentials(self):
        self.backend.states["demo"]["speedtest_status"] = "failed"
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)
        page = self.window.page
        warnings = [label for label in page.findChildren(QLabel) if "Ookla Speedtest" in label.text()]
        self.assertEqual(len(warnings), 1)
        self.assertFalse(page.tabs.isAncestorOf(warnings[0]))
        self.assertTrue(page.ready)

    def test_legacy_profile_keeps_delete_and_copy_visible_alongside_its_recovery_action(self):
        del self.backend.states["demo"]["panel_path"]
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        self.app.processEvents()
        viewport = self.window.scroll.viewport()
        # Allow enough space for the existing footer using the platform's font metrics.
        tools = [page.findChild(QPushButton, name) for name in ("openLog", "resumeInstall")]
        tools_width = sum(b.sizeHint().width() for b in tools) + 4 * page.layout().spacing()
        self.window.resize(self.window.width() - viewport.width() + tools_width, 540)
        self.app.processEvents()
        for name in ("deleteProfile", "copyReceipt"):
            control = page.findChild(QPushButton, name)
            self.assertTrue(viewport.rect().contains(control.mapTo(viewport, control.rect().topRight())), name)

    def delete_dialog(self):
        self.button(self.window.page, "deleteProfile")
        dialog = self.app.activeModalWidget()
        self.assertIsInstance(dialog, QMessageBox)
        return dialog

    def open_profile_context(self, row):
        from PySide6.QtGui import QContextMenuEvent

        profiles = self.window.profiles
        viewport = profiles.viewport()
        pos = profiles.visualItemRect(profiles.item(row)).center()
        QTest.mouseClick(viewport, Qt.MouseButton.RightButton, pos=pos)
        if self.app.activePopupWidget() is None:
            event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, pos, viewport.mapToGlobal(pos))
            self.app.sendEvent(viewport, event)
        return self.app.activePopupWidget()

    def test_context_menu_connects_to_the_clicked_vps(self):
        self.backend.states["paused"]["verified"] = True
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)
        menu = self.open_profile_context(1)
        self.assertIsNotNone(menu)
        self.assertFalse(self.backend.network)
        connect, remove = menu.actions()
        self.assertEqual(connect.text(), "Подключиться")
        self.assertIn("Удалить", remove.text())
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(connect).center())
        self.until(lambda: self.window.job is None and self.window.page.connected)
        self.assertEqual(self.window.page.state["alias"], "paused")
        self.assertEqual(self.backend.connections, ["paused"])

    def test_context_menu_delete_targets_clicked_vps_even_if_already_connected(self):
        self.backend.states["paused"]["verified"] = True
        self.backend.sessions.add("paused")
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)
        menu = self.open_profile_context(1)
        self.assertIsNotNone(menu)
        connect, remove = menu.actions()
        self.assertFalse(connect.isEnabled())
        self.assertFalse(self.backend.network)
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(remove).center())
        dialog = self.app.activeModalWidget()
        self.assertIsInstance(dialog, QMessageBox)
        self.assertIn("paused", dialog.text())
        self.assertIn("198.51.100.10", dialog.text())
        self.assertEqual(dialog.defaultButton().text(), "Отмена")
        self.confirm_deletion(dialog)
        self.assertEqual(set(self.backend.states), {"demo"})

    def test_unfinished_profile_has_no_connection_context_menu(self):
        self.assertIsNone(self.open_profile_context(1))
        self.assertFalse(self.backend.network)

    def confirm_deletion(self, dialog):
        remove = next(b for b in dialog.buttons() if dialog.buttonRole(b) == QMessageBox.ButtonRole.DestructiveRole)
        remove.click()
        self.until(lambda: self.window.job is None)

    def test_deletion_warns_and_enter_cancels_without_removing_the_profile(self):
        dialog = self.delete_dialog()
        warning = (dialog.text() + dialog.informativeText()).casefold()
        for part in ("demo", "192.0.2.10", "данн", "архив", "провайдер"):
            self.assertIn(part, warning)
        self.assertEqual(dialog.icon(), QMessageBox.Icon.Warning)
        self.assertIs(dialog.defaultButton(), dialog.escapeButton())
        self.assertEqual(dialog.defaultButton().text(), "Отмена")
        QTest.keyClick(dialog, Qt.Key.Key_Return)
        self.until(lambda: self.app.activeModalWidget() is None and self.window.job is None)
        self.assertEqual(set(self.backend.states), {"demo", "paused"})
        self.assertEqual(self.window.page.state["alias"], "demo")
        self.assertFalse(self.backend.network)

    def test_deleting_ready_then_unfinished_profile_refreshes_list_and_reminds_about_provider(self):
        for alias, host in (("demo", "192.0.2.10"), ("paused", "198.51.100.10")):
            self.assertEqual(self.window.page.state["alias"], alias)
            self.confirm_deletion(self.delete_dialog())
            self.assertNotIn(alias, self.backend.states)
            self.assertEqual(self.window.profiles.count(), len(self.backend.states))
            self.assertIn(host, self.window.message.text())
            self.assertIn("провайдер", self.window.message.text().casefold())
        self.assertIsNotNone(self.window.page.findChild(QPushButton, "nextStep"))
        self.assertFalse(self.backend.network)

    def test_rollback_failure_keeps_the_profile_available_for_retry(self):
        self.backend.failure = ValueError("Конфликт в SSH-конфигурации")
        self.confirm_deletion(self.delete_dialog())
        self.assertEqual(self.window.page.state["alias"], "demo")
        self.assertEqual(self.window.profiles.count(), 2)
        self.assertIn("Конфликт", self.window.message.text())
        self.assertEqual(self.window.message.property("role"), "error")
        self.backend.failure = None
        self.confirm_deletion(self.delete_dialog())
        self.assertEqual(self.window.profiles.count(), 1)

    def test_long_offline_receipt_scrolls_inside_the_tab_at_laptop_window_size(self):
        self.backend.credentials = lambda _: [(f"Поле {i}", "значение", bool(i % 2)) for i in range(24)]
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.window.resize(800, 540)
        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        self.app.processEvents()
        self.assertFalse(page.refresh.isVisible())
        self.assertEqual(self.window.scroll.verticalScrollBar().maximum(), 0)
        self.assertFalse(self.backend.network)

    def test_client_add_accepts_multiple_compatible_inbounds_and_displays_png(self):
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.clients_page)
        self.button(page, "addClient")
        dialog = self.app.activeModalWidget()
        dialog.name.setText("laptop")
        self.assertEqual(dialog.inbounds.count(), 2)
        for row in range(dialog.inbounds.count()):
            dialog.inbounds.item(row).setCheckState(Qt.CheckState.Checked)
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None and self.app.activeModalWidget() is not None)
        links = self.app.activeModalWidget()
        self.assertIn(("demo", "client.add", {"name": "laptop", "ports": [21000, 22000]}),
                      self.backend.network)
        self.assertFalse(links.qr.pixmap().isNull())
        self.button(links, "copyLink")
        self.assertEqual(self.app.clipboard().text(), "example://test")

    def test_attaching_keeps_previous_ports_and_show_handles_notes_only(self):
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.clients_page)
        page.clients.setCurrentCell(0, 0)
        self.button(page, "attachClient")
        dialog = self.app.activeModalWidget()
        self.assertEqual(dialog.name.text(), "phone")
        self.assertEqual(dialog.inbounds.count(), 1)
        dialog.inbounds.item(0).setCheckState(Qt.CheckState.Checked)
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None and self.app.activeModalWidget() is not None)
        self.assertIn(("demo", "client.attach", {"name": "phone", "ports": [22000]}),
                      self.backend.network)
        self.app.activeModalWidget().accept()
        page.clients.setCurrentCell(0, 0)
        self.button(page, "showClient")
        self.until(lambda: self.window.job is None and self.app.activeModalWidget() is not None)
        self.assertIn(("demo", "client.show", {"name": "phone"}), self.backend.network)
        self.assertTrue(any("файл конфигурации" in label.text()
                            for label in self.app.activeModalWidget().findChildren(QLabel)))

    def test_empty_client_name_allows_server_to_assign_it(self):
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.clients_page)
        self.button(page, "addClient")
        dialog = self.app.activeModalWidget()
        dialog.inbounds.item(1).setCheckState(Qt.CheckState.Checked)
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "client.add", {"name": "", "ports": [22000]}), self.backend.network)

    def test_same_port_on_two_nodes_uses_inbound_and_client_ids(self):
        current = {
            "inbounds": [
                {"id": 40, "port": 21000, "protocol": "trojan", "node": "", "remark": "Локальный",
                 "compatible": True, "enabled": True, "clients": ["phone"]},
                {"id": 41, "port": 21000, "protocol": "trojan", "node": "Узел Б", "remark": "Второй",
                 "compatible": True, "enabled": True, "clients": []},
            ],
            "clients": [{"id": 7, "name": "phone", "ports": [21000], "inbound_ids": [40]}],
            "ports": [{"port": 21000, "protocol": "tcp"}],
        }
        backend_manage = self.backend.manage

        def manage(alias, action, **params):
            if action == "snapshot":
                return current
            return backend_manage(alias, action, **params)

        self.backend.manage = manage
        self.button(self.window, "connectVps")
        self.until(lambda: self.window.job is None)
        page = self.window.page
        local = page.ports.item(0, 2)
        self.assertIsNotNone(local)
        self.assertIn("Локальный", local.text())
        self.assertNotIn("Второй", local.text())
        page.tabs.setCurrentWidget(page.clients_page)
        self.button(page, "attachClient")
        dialog = self.app.activeModalWidget()
        self.assertEqual(dialog.inbounds.count(), 1)
        choice = dialog.inbounds.item(0)
        self.assertIn("Узел Б", choice.text())
        choice.setCheckState(Qt.CheckState.Checked)
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None and self.app.activeModalWidget() is not None)
        self.assertIn(("demo", "client.attach", {"name": "phone", "client_id": 7, "inbound_ids": [41]}),
                      self.backend.network)
        self.app.activeModalWidget().accept()
        self.button(page, "showClient")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "client.show", {"name": "phone", "client_id": 7}), self.backend.network)

    def test_missing_agent_key_requests_masked_phrase_then_retries_preflight(self):
        from setupvps.desktop.install import KeyUnlockRequired

        self.backend.failure = KeyUnlockRequired("нужен ключ")
        self.button(self.window, "connectVps")
        self.until(lambda: self.app.activeModalWidget() is not None)
        unlock = self.app.activeModalWidget()
        phrase = unlock.findChild(QLineEdit)
        self.assertEqual(phrase.echoMode(), QLineEdit.EchoMode.Password)
        phrase.setText("local test phrase")
        self.button(unlock, "submit")
        self.until(lambda: self.window.job is None)
        self.assertEqual(self.backend.unlocked, ("demo", "local test phrase"))
        self.assertEqual(self.window.page.clients.rowCount(), 1)
        self.assertEqual(len(self.backend.network), 2)

    def test_key_prompt_cannot_unlock_a_replacement_profile(self):
        from setupvps import profiles
        from setupvps.desktop.backend import DesktopBackend
        from setupvps.desktop.install import KeyUnlockRequired
        from tests.profile_store import use_test_keyring

        use_test_keyring(self)
        with tempfile.TemporaryDirectory() as directory:
            local = DesktopBackend(directory)
            local.store.mkdir()
            path = local.store / "demo.state"
            original = dict(self.backend.states["demo"], installation="774d8061-5896-4b6a-9c2a-a87193d8e6e5",
                            layout=4, apps=[])
            profiles.save_state(path, original)
            self.window.backend = local
            self.window.reload_profiles()
            self.until(lambda: not self.window.busy)
            with patch.object(local, "_connection", side_effect=KeyUnlockRequired("key required")), \
                    patch("setupvps.desktop.backend.unlock_profile") as use_key:
                self.button(self.window, "connectVps")
                self.until(lambda: self.app.activeModalWidget() is not None)
                prompt = self.app.activeModalWidget()
                profiles.save_state(path, dict(original, installation="540895a9-037e-47e3-a630-a685def2b7c8"))
                prompt.findChild(QLineEdit).setText("fixture")
                self.button(prompt, "submit")
                self.until(lambda: not self.window.busy)
                use_key.assert_not_called()
                self.assertIn("другая установка", self.window.message.text())

    def test_malformed_profiles_are_isolated_across_reload_and_restart(self):
        from setupvps import profiles
        from setupvps.desktop.backend import DesktopBackend
        from setupvps.desktop.ui import MainWindow
        from tests.profile_store import use_test_keyring

        keys = use_test_keyring(self)
        with tempfile.TemporaryDirectory() as directory, patch.object(sys, "excepthook") as uncaught:
            root = Path(directory)
            store = root / "vps-setup"
            store.mkdir()
            (root / "config").write_text("Host unrelated\n")
            good = dict(self.backend.states["demo"], installation="fixture")
            for alias, state in (("aaa", dict(good, host=None)), ("demo", good), ("zzz", dict(good, description=1))):
                profiles.save_state(store / (alias + ".state"), state)
            (store / "broken.state").write_bytes(b"damaged")

            def files():
                return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}

            before, saved = files(), keys.copy()
            for _ in range(2):
                window = MainWindow(DesktopBackend(root))
                try:
                    window.show()
                    for reload in (False, True):
                        if reload:
                            window.reload_profiles()
                        self.until(lambda: not window.busy)
                        uncaught.assert_not_called()
                        self.assertEqual(window.profiles.count(), 4)
                        self.assertEqual(list(window.profile_states), ["demo"])
                        for index in (0, 1, 3):
                            window.profiles.setCurrentRow(index)
                            self.assertIn("профил", window.profiles.item(index).toolTip())
                            window.profiles.setCurrentRow(2)
                            self.assertEqual(window.page.state["alias"], "demo")
                finally:
                    window.close()
                    self.until(lambda: window.closed and not window.busy)
                    window.deleteLater()
            uncaught.assert_not_called()
            self.assertEqual(files(), before)
            self.assertEqual(keys, saved)

    def test_snapshot_rejects_malformed_nested_fields_but_accepts_legacy_and_empty_lists(self):
        from setupvps.desktop.ui import snapshot_rows

        data = self.backend.manage("demo", "snapshot")
        self.assertEqual(snapshot_rows(data)[1][0][1], ("phone", "21000"))
        self.assertEqual(snapshot_rows(dict.fromkeys(data, [])), ([], [], []))
        for group, fields in (
            ("clients", {"id": True, "name": [], "ports": [None], "inbound_ids": [{}]}),
            ("inbounds", {"id": 0, "protocol": [], "node_id": -1, "tag": {}, "node": [],
                          "enabled": "false", "clients": "phone", "compatible": 1, "remark": 3}),
            ("ports", {"port": 65536, "protocol": "unknown"}),
        ):
            for key, value in fields.items():
                with self.subTest(group=group, key=key), self.assertRaises(ValueError):
                    snapshot_rows(dict(data, **{group: [dict(data[group][0], **{key: value})]}))
            with self.subTest(group=group), self.assertRaises(ValueError):
                snapshot_rows(dict(data, **{group: [{}]}))

    def test_selected_client_with_null_ports_never_enables_writes_and_recovers_in_one_read(self):
        self.load_snapshot()
        page = self.window.page
        page.clients.selectRow(0)
        original = self.backend.manage
        bad = False

        def manage(alias, action, **params):
            data = original(alias, action, **params)
            if bad and action == "snapshot":
                data["clients"][0].update(inbound_ids=[1], ports=None)
                data["inbounds"] = []
            return data

        self.backend.manage = manage
        with patch.object(sys, "excepthook") as uncaught, patch("setupvps.desktop.ui.SNAPSHOT_RETRY_DELAY", 0):
            for write in (False, True):
                bad = True
                self.backend.network.clear()
                if write:
                    self.window.manage("Open", "port.add", {"port": 32001, "protocol": "tcp"})
                else:
                    self.window.refresh()
                self.until(lambda: not self.window.busy)
                uncaught.assert_not_called()
                self.assertIsNone(page.snapshot)
                self.assertTrue(page.refresh.property("refreshRequired"))
                self.assertEqual(page.inbounds.rowCount(), 3)
                for control in (page.open_port, page.trojan, page.add, page.remove_client, page.attach):
                    self.assertFalse(control.isEnabled())
                page.tabs.setCurrentWidget(page.credentials_page)
                self.button(page, "copyCredential1")
                self.assertEqual(self.app.clipboard().text(), "fake secret")
                bad = False
                self.window.refresh()
                self.until(lambda: not self.window.busy)
                self.assertTrue(page.open_port.isEnabled())
                self.assertEqual([op for _, op, _ in self.backend.network],
                                 (["port.add"] if write else []) + ["snapshot"] * 3)
                uncaught.assert_not_called()

    def test_invalid_snapshot_clears_stale_controls_and_keeps_offline_credentials(self):
        self.load_snapshot()
        self.backend.manage = lambda *_args, **_params: {"unexpected": []}
        self.button(self.window, "refreshSnapshot")
        self.until(lambda: self.window.job is None)
        self.assertIsNone(self.window.page.snapshot)
        self.assertFalse(self.window.page.open_port.isEnabled())
        self.assertTrue(self.window.message.isVisible())
        self.window.page.tabs.setCurrentWidget(self.window.page.credentials_page)
        self.button(self.window.page, "copyCredential1")
        self.assertEqual(self.app.clipboard().text(), "fake secret")

    def test_occupied_explicit_trojan_port_refreshes_lists_and_reenables_creation(self):
        self.load_snapshot()
        page = self.window.page
        original = self.backend.manage
        error = "Порт 21000/tcp или тег подключения уже занят в 3x-ui."

        def manage(alias, action, **params):
            if action == "trojan.create":
                self.backend.network.append((alias, action, params))
                raise ValueError(error)
            data = original(alias, action, **params)
            data["inbounds"][0]["remark"] = "Актуальный вход"
            return data

        self.backend.manage = manage
        self.button(page, "createTrojan")
        self.app.activeModalWidget().port.setValue(21000)
        self.button(self.app.activeModalWidget(), "submit")
        self.until(lambda: not self.window.busy)
        self.assertEqual([op for _, op, _ in self.backend.network], ["snapshot", "trojan.create", "snapshot"])
        self.assertEqual(self.backend.network[1][2]["port"], 21000)
        self.assertEqual(page.inbounds.item(0, 2).text(), "Актуальный вход")
        self.assertTrue(page.trojan.isEnabled())
        self.assertIn(error, self.window.message.text())
        self.assertIn("Списки обновлены", self.window.message.text())
        self.assertEqual(self.window.message.property("role"), "error")

    def test_mutation_blocks_the_profile_with_a_rotating_indicator_through_refresh(self):
        self.load_snapshot()
        page = self.window.page
        original = self.backend.manage
        write, read = threading.Event(), threading.Event()
        calls = []

        def delayed(alias, action, **params):
            calls.append(action)
            (read if action == "snapshot" else write).wait(4)
            return original(alias, action, **params)

        self.backend.manage = delayed
        try:
            self.button(page, "createTrojan")
            self.button(self.app.activeModalWidget(), "submit")
            self.until(lambda: calls == ["trojan.create"])
            overlay = self.window.findChild(QFrame, "profileBusy")
            self.assertIsNotNone(overlay, "При записи на VPS должен отображаться индикатор")
            self.assertTrue(overlay.isVisible())
            self.assertIs(self.window.childAt(overlay.mapTo(self.window, overlay.rect().center())), overlay)
            self.assertFalse(page.tabs.isEnabled())
            self.assertFalse(page.disconnect.isEnabled())
            self.assertFalse(self.window.profiles.isEnabled())
            frame = overlay.grab().toImage()
            self.until(lambda: overlay.grab().toImage() != frame)
            write.set()
            self.until(lambda: calls == ["trojan.create", "snapshot"])
            self.assertTrue(overlay.isVisible())
            self.assertFalse(page.tabs.isEnabled())
        finally:
            write.set()
            read.set()
        self.until(lambda: not self.window.busy)
        self.assertFalse(overlay.isVisible())
        self.assertTrue(page.trojan.isEnabled())
        self.assertTrue(self.window.profiles.isEnabled())

    def test_unlock_dialog_stays_usable_during_a_profile_mutation(self):
        from setupvps.desktop.install import KeyUnlockRequired
        self.load_snapshot()
        self.backend.failure = KeyUnlockRequired("Требуется фраза")
        self.window.manage("Открытие порта", "port.add", {"port": 25000, "protocol": "tcp"})
        self.until(lambda: self.app.activeModalWidget() is not None)
        dialog = self.app.activeModalWidget()
        overlay = self.window.findChild(QFrame, "profileBusy")
        self.assertIsNotNone(overlay)
        self.assertFalse(overlay.isVisible())
        phrase = dialog.findChild(QLineEdit)
        self.assertTrue(phrase.isEnabled())
        phrase.setText("тест")
        self.assertTrue(dialog.submit.isEnabled())
        dialog.reject()
        self.assertTrue(self.window.page.open_port.isEnabled())

    def test_cancelling_unlock_for_the_post_write_refresh_exposes_manual_retry(self):
        from setupvps.desktop.install import KeyUnlockRequired
        self.load_snapshot()
        page = self.window.page
        original = self.backend.manage

        def locked(alias, action, **params):
            if action == "snapshot":
                raise KeyUnlockRequired("Требуется фраза")
            return original(alias, action, **params)

        self.backend.manage = locked
        self.window.manage("Закрытие порта", "port.remove", {"port": 24000, "protocol": "udp"})
        self.until(lambda: self.app.activeModalWidget() is not None)
        self.app.activeModalWidget().reject()
        self.assertIsNone(page.snapshot, "После записи старый список портов больше не актуален")
        self.assertTrue(page.refresh.isEnabled())
        self.assertFalse(page.close_port.isEnabled())
        self.backend.manage = original
        self.button(page, "refreshSnapshot")
        self.until(lambda: not self.window.busy)
        self.assertTrue(page.close_port.isEnabled())

    def test_failed_server_actions_request_fresh_data_even_for_client_links(self):
        self.load_snapshot()
        original = self.backend.manage

        def manage(alias, action, **params):
            if action == "snapshot":
                return original(alias, action, **params)
            self.backend.network.append((alias, action, params))
            raise ValueError("Состояние VPS изменилось.")

        self.backend.manage = manage
        for action in ("client.add", "client.attach", "client.show", "port.add", "port.remove"):
            with self.subTest(action=action):
                self.backend.network.clear()
                self.window.manage("Операция", action, {})
                self.until(lambda: not self.window.busy)
                self.assertEqual([op for _, op, _ in self.backend.network], [action, "snapshot"])
                self.assertTrue(self.window.page.open_port.isEnabled())

    def test_automatic_second_read_recovers_after_successful_write_without_repeating_it(self):
        self.load_snapshot()
        calls = []
        original = self.backend.manage

        def manage(alias, action, **params):
            calls.append(action)
            if calls == ["port.add", "snapshot"]:
                raise ValueError("Панель занята.")
            return original(alias, action, **params)

        self.backend.manage = manage
        self.window.manage("Открытие порта", "port.add", {"port": 31000, "protocol": "tcp"})
        self.until(lambda: not self.window.busy)
        self.assertEqual(calls, ["port.add", "snapshot", "snapshot"])
        self.assertTrue(self.window.page.open_port.isEnabled())
        self.assertIn("применены", self.window.message.text())

    def test_incomplete_operation_result_still_refreshes_the_profile(self):
        self.load_snapshot()
        calls = []
        original = self.backend.manage

        def manage(alias, action, **params):
            calls.append(action)
            if action == "client.add":
                return {"links": [{"url": "example://test"}]}
            return original(alias, action, **params)

        self.backend.manage = manage
        self.window.manage("Добавление клиента", "client.add", {"name": "laptop", "ports": [21000]})
        self.until(lambda: not self.window.busy)
        self.assertEqual(calls, ["client.add", "snapshot"])
        self.assertTrue(self.window.page.add.isEnabled())
        self.assertIn("неполный результат", self.window.message.text())

    def test_exhausted_reads_keep_last_complete_rows_and_prompt_for_header_icon(self):
        self.load_snapshot()
        page = self.window.page
        calls = []
        original = self.backend.manage

        def manage(alias, action, **params):
            calls.append(action)
            if action == "port.remove":
                raise ValueError("Не удалось закрыть порт.")
            data = original(alias, action, **params)
            data["inbounds"] = []
            data["clients"] = [{"name": "неполная запись"}]
            return data

        self.backend.manage = manage
        self.window.manage("Закрытие порта", "port.remove", {"port": 24000, "protocol": "udp"})
        self.until(lambda: not self.window.busy)
        self.assertEqual(calls, ["port.remove", "snapshot", "snapshot"])
        self.assertIsNone(page.snapshot)
        self.assertEqual(page.inbounds.rowCount(), 3)
        self.assertEqual(page.clients.item(0, 0).text(), "phone")
        self.assertFalse(page.open_port.isEnabled())
        self.assertTrue(page.refresh.isEnabled())
        self.assertIn("нажмите", page.loaded.text().casefold())
        self.assertIn("повтор", page.refresh.toolTip().casefold())
        self.assertIn("Не удалось закрыть порт", self.window.message.text())
        self.assertIn("неполные данные", self.window.message.text())
        self.backend.manage = original
        self.button(page, "refreshSnapshot")
        self.until(lambda: not self.window.busy)
        self.assertTrue(page.open_port.isEnabled())
        self.assertNotIn("нажмите", page.loaded.text().casefold())
        self.assertNotIn("повтор", page.refresh.toolTip().casefold())

    def test_refresh_icon_sits_beside_the_profile_heading(self):
        self.backend.states["demo"]["description"] = "Омск"
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.load_snapshot()
        page = self.window.page
        title = page.findChild(QLabel, "profileTitle")
        icon = page.refresh
        self.assertEqual(icon.text(), "")
        self.assertFalse(icon.icon().isNull())
        self.assertLessEqual(icon.width(), 36)
        self.assertIn("обнов", icon.accessibleName().casefold())
        self.assertIn("обнов", icon.toolTip().casefold())
        self.assertLess(abs(icon.geometry().center().y() - title.geometry().center().y()), title.height())
        self.assertTrue(0 <= icon.x() - title.geometry().right() <= 20)

    def test_losing_ssh_during_recovery_offers_reconnect_without_another_request(self):
        self.load_snapshot()
        calls = []

        def manage(alias, action, **params):
            calls.append(action)
            if action == "snapshot":
                self.backend.sessions.discard(alias)
                raise ValueError("Связь прервана.")
            raise ValueError("Порт занят.")

        self.backend.manage = manage
        self.window.manage("Открытие порта", "port.add", {"port": 31000, "protocol": "tcp"})
        self.until(lambda: not self.window.busy)
        self.assertEqual(calls, ["port.add", "snapshot"])
        self.assertTrue(self.window.page.connect_button.isVisible())
        self.assertFalse(self.window.page.refresh.isVisible())
        self.assertIn("Порт занят", self.window.message.text())
        self.assertIn("Связь прервана", self.window.message.text())

    def test_explicit_disconnect_cancels_a_scheduled_snapshot_retry(self):
        self.load_snapshot()
        reads = []
        first = threading.Event()

        def offline(alias, action, **params):
            reads.append(action)
            first.set()
            raise ValueError("Панель занята.")

        self.backend.manage = offline
        self.button(self.window.page, "refreshSnapshot")
        self.until(first.is_set)
        self.button(self.window.page, "disconnectVps")
        self.until(lambda: not self.window.busy)
        self.assertEqual(reads, ["snapshot"])
        self.assertFalse(self.window.page.connected)
        self.assertEqual(self.window.page.inbounds.rowCount(), 0)
        self.assertFalse(self.window.page.refresh.isVisible())

    def test_panel_and_console_run_in_background_for_connected_profile(self):
        calls = []

        def record(action, alias):
            calls.append((action, alias, threading.get_ident()))
            self.backend.release.wait(4)

        self.backend.open_console = lambda alias, **_: record("console", alias)
        self.backend.open_panel = lambda alias: record("panel", alias)

        self.load_snapshot()
        overlay = self.window.findChild(QFrame, "profileBusy")
        for name in ("openConsole", "openPanel"):
            self.backend.release.clear()
            try:
                self.button(self.window, name)
                self.assertTrue(overlay.isVisible(), name)
                self.assertFalse(self.window.page.refresh.isEnabled())
            finally:
                self.backend.release.set()
            self.until(lambda: self.window.job is None)
            self.assertFalse(overlay.isVisible(), name)
        self.assertEqual([(action, alias) for action, alias, _ in calls],
                         [("console", "demo"), ("panel", "demo")])
        self.assertTrue(all(tid != threading.get_ident() for _, _, tid in calls))
        self.assertEqual(self.window.page.inbounds.rowCount(), 3)

    def test_port_add_and_trojan_send_the_chosen_port_and_optional_ip(self):
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.ports_page)
        self.button(page, "addPort")
        dialog = self.app.activeModalWidget()
        self.assertFalse(dialog.submit.isEnabled())
        dialog.port.setValue(25000)
        dialog.protocol.setCurrentText("UDP")
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "port.add", {"port": 25000, "protocol": "udp"}), self.backend.network)
        page.tabs.setCurrentWidget(page.inbound_page)
        self.button(page, "createTrojan")
        dialog = self.app.activeModalWidget()
        dialog.public_ip.setText("invalid")
        self.button(dialog, "submit")
        self.assertIs(self.app.activeModalWidget(), dialog)
        dialog.public_ip.clear()
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "trojan.create", {"port": None, "public_ip": None, "routes": "ru-route"}),
                      self.backend.network)

    def test_trojan_routes_follow_the_current_language_and_allow_an_explicit_choice(self):
        from setupvps.desktop.forms import TrojanDialog
        from setupvps.server.setup_i18n import set_language

        for language, expected, other in (("ru", "ru-route", "none"), ("en", "none", "ru-route")):
            with self.subTest(language=language):
                set_language(language)
                dialog = TrojanDialog(self.window)
                dialog.show()
                self.assertEqual(dialog.parameters()["routes"], expected)
                heights = {}
                for choice in (expected, other, expected):
                    dialog.routes.setCurrentIndex(dialog.routes.findData(choice))
                    self.app.processEvents()
                    self.assertEqual(dialog.parameters()["routes"], choice)
                    hints = [hint.text() for hint in dialog.findChildren(QLabel) if hint.isVisible()]
                    self.assertEqual(any("ru-route" in text for text in hints), choice == "ru-route")
                    port_hint = "первый VPN-порт" if language == "ru" else "first VPN port"
                    self.assertTrue(any(port_hint in text for text in hints))
                    heights[choice] = dialog.height()
                self.assertLess(heights["none"], heights["ru-route"])
                dialog.close()

    def test_trojan_dialog_shows_the_selected_catalog_description(self):
        from setupvps.desktop.forms import TrojanDialog
        from setupvps.server import vps_trojan

        other = vps_trojan.RoutePreset("example-route", ("Описание примера", "Example routing"),
                                       {"domain": ("domain:example.org",)})
        with patch.dict(vps_trojan.ROUTE_CHOICES, {other.name: other}), patch.dict(os.environ, SETUPVPS_LANGUAGE="en"):
            dialog = TrojanDialog(self.window)
            dialog.show()
            dialog.routes.setCurrentIndex(dialog.routes.findData(other.name))
            self.app.processEvents()
            self.assertEqual(dialog.parameters()["routes"], other.name)
            hints = [hint.text() for hint in dialog.findChildren(QLabel) if hint.isVisible()]
            self.assertIn("Example routing", hints)
            self.assertFalse(any("ru-route" in text for text in hints))
            dialog.close()

    def test_port_removal_requires_confirmation_and_preserves_protocol(self):
        self.load_snapshot()
        page = self.window.page
        page.tabs.setCurrentWidget(page.ports_page)
        page.ports.setCurrentCell(1, 0)
        self.button(page, "removePort")
        self.app.activeModalWidget().reject()
        self.assertEqual(len(self.backend.network), 1)
        self.button(page, "removePort")
        dialog = self.app.activeModalWidget()
        self.button(dialog, "submit")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "port.remove", {"port": 24000, "protocol": "udp"}), self.backend.network)

    def test_deleting_selected_records_requires_confirmation_and_refreshes_each_snapshot(self):
        snapshot = {
            "inbounds": [
                {"id": 3, "port": 21000, "protocol": "trojan", "remark": "First", "tag": "first",
                 "node": "", "node_id": 0, "enabled": True, "clients": ["phone"]},
                {"id": 8, "port": 21000, "protocol": "vless", "remark": "Second", "tag": "second",
                 "node": "node2", "node_id": 2, "enabled": True, "clients": ["phone"]},
            ],
            "clients": [{"id": 11, "name": "phone", "inbound_ids": [3, 8], "ports": [21000]}],
            "ports": [{"port": 21000, "protocol": "tcp"}],
        }

        def manage(alias, action, **params):
            self.backend.network.append((alias, action, params))
            if action == "snapshot":
                return snapshot
            if action == "inbound.delete":
                snapshot["inbounds"] = [r for r in snapshot["inbounds"] if r["id"] != params["inbound_id"]]
                for client in snapshot["clients"]:
                    client["inbound_ids"].remove(params["inbound_id"])
                if not params["node_id"]:
                    snapshot["ports"].clear()
            if action == "client.delete":
                snapshot["clients"].clear()
                return {"notes": ["Имя клиента защищено до перезапуска панели."]}
            return {}

        self.backend.manage = manage
        self.load_snapshot()
        page = self.window.page
        for action, tab, grid, row, name, identifier, expected in (
            ("inbound.delete", page.inbound_page, page.inbounds, 1, "deleteInbound", "Second", {
                "inbound_id": 8, "port": 21000, "protocol": "vless", "remark": "Second", "tag": "second",
                "node_id": 2,
            }),
            ("client.delete", page.clients_page, page.clients, 0, "deleteClient", "phone", {
                "client_id": 11, "name": "phone",
            }),
        ):
            with self.subTest(action=action):
                page.tabs.setCurrentWidget(tab)
                grid.setCurrentCell(row, 0)
                before = len(self.backend.network)
                self.button(page, name)
                dialog = self.app.activeModalWidget()
                self.assertIn(identifier, dialog.text())
                self.assertEqual(dialog.buttonRole(dialog.defaultButton()), QMessageBox.ButtonRole.RejectRole)
                dialog.reject()
                self.assertEqual(len(self.backend.network), before)
                self.button(page, name)
                dialog = self.app.activeModalWidget()
                next(b for b in dialog.buttons() if dialog.buttonRole(b) == QMessageBox.ButtonRole.DestructiveRole).click()
                self.until(lambda: self.window.job is None)
                self.assertEqual(self.backend.network[before:], [("demo", action, expected), ("demo", "snapshot", {})])
                if action == "client.delete":
                    result = self.app.activeModalWidget()
                    self.assertEqual(result.windowTitle(), "Удаление клиента")
                    self.assertTrue(any("до перезапуска" in label.text() for label in result.findChildren(QLabel)))
                    result.accept()
        self.assertEqual(page.inbounds.rowCount(), 1)
        self.assertEqual(page.ports.rowCount(), 1)
        self.assertFalse(page.findChild(QPushButton, "deleteClient").isEnabled())
        page.tabs.setCurrentWidget(page.inbound_page)
        page.inbounds.setCurrentCell(0, 0)
        self.button(page, "deleteInbound")
        dialog = self.app.activeModalWidget()
        self.assertIn("закроет порт", dialog.informativeText())
        self.assertIn("TCP", dialog.informativeText())
        next(b for b in dialog.buttons() if dialog.buttonRole(b) == QMessageBox.ButtonRole.DestructiveRole).click()
        self.until(lambda: self.window.job is None)
        self.assertEqual(page.ports.rowCount(), 0)

    def test_old_snapshots_without_record_ids_disable_destructive_actions(self):
        self.load_snapshot()
        for name in ("deleteInbound", "deleteClient"):
            btn = self.window.page.findChild(QPushButton, name)
            self.assertIsNotNone(btn, name)
            self.assertFalse(btn.isEnabled(), name)

    def test_new_install_collects_only_chosen_auth_and_reports_real_progress(self):
        self.button(self.window, "newVps")
        wizard = self.window.page
        self.button(wizard, "nextStep")
        self.assertEqual(wizard.steps.currentIndex(), 0)
        wizard.host.setText("192.0.2.24")
        wizard.alias.setText("lab")
        wizard.description.setText("Тестовый сервер")
        wizard.password.setText("unused provider password")
        wizard.auth.setCurrentIndex(wizard.auth.findData("key"))
        wizard.key_path.setText(__file__)
        wizard.provider_phrase.setText("provider phrase")
        self.button(wizard, "nextStep")
        wizard.username.setText("labuser")
        wizard.key_phrase.setText("different phrase")
        self.assertFalse(wizard.speedtest.isChecked())
        self.assertFalse(any("зеркал" in box.text().lower() for box in wizard.findChildren(QCheckBox)))
        wizard.speedtest.setChecked(True)
        for word in ("провайдера", "ключа", "профил", "root", "приложений"):
            self.assertIn(word, wizard.remember.toolTip())
        self.button(wizard, "nextStep")
        self.assertIn("Приложения", wizard.caption.text())
        check = wizard.findChild(QCheckBox, "choose-3x-ui")
        self.assertFalse(check.isChecked())
        path = wizard.findChild(QLineEdit, "setting-3x-ui-panel_path")
        self.assertFalse(path.isVisible())
        check.click()
        wizard.findChild(QSpinBox, "setting-3x-ui-vpn_port").setValue(26001)
        path.setText("/manual/")
        self.backend.release.clear()
        self.button(wizard, "startInstall")
        self.until(lambda: "новому SSH-ключу" in self.window.page.history.toPlainText())
        settings = self.backend.installed
        self.assertEqual(settings["description"], "Тестовый сервер")
        self.assertEqual((settings["host"], settings["alias"], settings["username"]),
                         ("192.0.2.24", "lab", "labuser"))
        self.assertEqual((settings["bootstrap_user"], settings["initial_port"]), ("root", 22))
        self.assertEqual((settings["auth"], settings["bootstrap_key"], settings["bootstrap_password"]),
                         ("key", __file__, ""))
        self.assertEqual((settings["bootstrap_key_passphrase"], settings["key_passphrase"]),
                         ("provider phrase", "different phrase"))
        self.assertEqual((settings["vpn_port"], settings["panel_path"], settings["remember"]),
                         (26001, "/manual/", False))
        self.assertFalse(settings["resume"])
        self.assertIs(settings["speedtest"], True)
        percentages = []
        self.window.page.indicator.valueChanged.connect(percentages.append)
        self.assertLess(self.window.page.indicator.value(), 100)
        self.backend.release.set()
        self.until(lambda: self.window.job is None)
        self.assertEqual(percentages[-1], 100)
        self.assertEqual(self.window.page.state["alias"], "lab")

    def test_application_step_fits_visible_choices_and_settings(self):
        from setupvps import applications

        extra = applications.Application("extra", ("Пример", "Example"))
        with patch.dict(applications.APPLICATIONS, extra=extra):
            self.button(self.window, "newVps")
            wizard = self.window.page
            button_y = wizard.next.y()
            wizard.set_step(2)
            self.app.processEvents()
            card = wizard.applications
            collapsed = card.height()
            self.assertEqual(collapsed, card.sizeHint().height())
            self.assertEqual(wizard.back.y(), button_y)
            self.assertEqual(wizard.start.y(), button_y)

            card.checks["extra"].click()
            self.app.processEvents()
            self.assertEqual(card.height(), collapsed)
            card.checks["3x-ui"].click()
            self.app.processEvents()
            self.assertTrue(card.findChild(QLineEdit, "setting-3x-ui-panel_path").isVisible())
            self.assertGreater(card.height(), collapsed)
            self.assertEqual(wizard.start.y(), button_y)

            card.checks["3x-ui"].click()
            self.until(lambda: card.height() == collapsed)
            self.assertEqual(wizard.start.y(), button_y)

    def test_long_application_settings_scroll_without_moving_navigation(self):
        from setupvps import applications

        options = tuple(applications.Setting(f"field{i}", "text", (f"Поле {i}", f"Field {i}")) for i in range(25))
        extra = applications.Application("extra", ("Пример", "Example"), settings=options)
        with patch.dict(applications.APPLICATIONS, extra=extra):
            self.button(self.window, "newVps")
            wizard = self.window.page
            button_y = wizard.next.y()
            wizard.set_step(2)
            self.app.processEvents()
            scroll = wizard.findChild(QScrollArea)
            self.assertIsNotNone(scroll)
            bar = scroll.verticalScrollBar()
            self.assertFalse(bar.isVisible())

            card = wizard.applications
            card.checks["extra"].click()
            self.until(bar.isVisible)
            bar.setValue(bar.maximum())
            last = card.findChild(QLineEdit, f"setting-extra-{options[-1].key}")
            self.assertTrue(scroll.viewport().rect().contains(last.mapTo(scroll.viewport(), last.rect().center())))
            self.assertEqual(self.window.scroll.verticalScrollBar().maximum(), 0)
            self.assertEqual(wizard.back.y(), button_y)
            self.assertEqual(wizard.start.y(), button_y)

            card.checks["extra"].click()
            self.until(lambda: not bar.isVisible())
            self.assertEqual(bar.value(), 0)
            self.assertEqual(wizard.start.y(), button_y)

    def test_base_setup_submits_an_explicit_empty_plan_and_skips_panel_settings(self):
        self.button(self.window, "newVps")
        wizard = self.window.page
        wizard.host.setText("192.0.2.24")
        wizard.alias.setText("base")
        wizard.password.setText("provider")
        self.button(wizard, "nextStep")
        wizard.username.setText("operator")
        self.button(wizard, "nextStep")
        self.assertIn("Приложения", wizard.caption.text())
        self.button(wizard, "startInstall")
        self.until(lambda: self.window.job is None)
        self.assertEqual(self.backend.installed["apps"], [])
        self.assertNotIn("panel_path", self.backend.installed)
        self.assertNotIn("vpn_port", self.backend.installed)

    def test_install_form_waits_for_profile_refresh_before_submitting(self):
        self.button(self.window, "newVps")
        form = self.window.page
        form.host.setText("192.0.2.24")
        form.alias.setText("workstation-test")
        form.password.setText("fixture")
        self.button(form, "nextStep")
        form.username.setText("operator")
        self.button(form, "nextStep")
        snapshot = self.backend.profile_snapshot
        self.backend.release.clear()

        def delayed():
            self.backend.release.wait(4)
            return snapshot()

        with patch.object(self.backend, "profile_snapshot", delayed):
            self.window.reload_profiles(preserve_page=True)
            try:
                form.start.click()
                self.assertIs(self.window.page, form)
                self.assertFalse(form.start.isEnabled())
            finally:
                self.backend.release.set()
            self.until(lambda: not self.window.busy)
        self.button(form, "startInstall")
        self.until(lambda: not self.window.busy)
        self.assertEqual(self.backend.installed["alias"], "workstation-test")

    def test_interrupted_install_keeps_log_available_while_refreshing_for_retry(self):
        snapshot = self.backend.profile_snapshot
        entered, release = threading.Event(), threading.Event()

        def delayed():
            entered.set()
            release.wait(4)
            return snapshot()

        self.backend.failure = ValueError("fixture interrupted")
        with patch.object(self.backend, "profile_snapshot", delayed):
            self.window.install({"alias": "test-retry", "host": "192.0.2.24", "apps": [], "resume": False})
            try:
                self.until(entered.is_set)
                retry = self.window.page.findChild(QPushButton, "retryInstall")
                self.assertFalse(retry.isEnabled())
                self.button(self.window.page, "openLog")
                self.assertEqual(self.backend.log_alias, "test-retry")
            finally:
                release.set()
            self.until(lambda: not self.window.busy)
            self.assertTrue(retry.isEnabled())

    def test_base_profile_connects_and_adds_apps_without_provider_settings(self):
        state = self.backend.states["demo"]
        state.update(apps=[], base_verified=True, description="Резерв")
        state.pop("panel_path")
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        page = self.window.page
        for name in ("openPanel", "createTrojan", "resumeInstall"):
            self.assertIsNone(page.findChild(QPushButton, name))
        self.button(page, "connectVps")
        self.until(lambda: self.window.job is None)
        self.assertTrue(page.connected)
        self.assertTrue(page.findChild(QPushButton, "openConsole").isEnabled())
        self.assertEqual(self.backend.network, [])
        self.button(page, "addApplications")
        dialog = self.window.findChild(QDialog)
        self.assertFalse(dialog.submit.isEnabled())
        choice = dialog.findChild(QCheckBox, "choose-3x-ui")
        self.assertFalse(choice.isChecked())
        choice.click()
        self.assertFalse(any("зеркал" in box.text().lower() for box in dialog.findChildren(QCheckBox)))
        dialog.findChild(QLineEdit, "setting-3x-ui-panel_path").setText("/added/")
        self.backend.release.clear()
        with self.notification_area() as send:
            self.button(dialog, "submit")
            self.until(lambda: "3x-ui" in self.window.page.history.toPlainText())
            send.assert_not_called()
            self.backend.release.set()
            self.until(lambda: self.window.job is None)
            send.assert_called_once()
            title, body, _ = send.call_args.args
            self.assertEqual(title, "Приложения установлены")
            self.assertIn("«Резерв» (demo)", body)
            self.assertIn("3x-ui", body)
        self.assertEqual(state["panel_path"], "/added/")
        self.assertIsNotNone(self.window.page.findChild(QPushButton, "openPanel"))
        self.button(self.window.page, "addApplications")
        dialog = next(d for d in self.window.findChildren(QDialog) if d.isVisible())
        self.assertFalse(dialog.submit.isEnabled())
        self.assertFalse(dialog.findChild(QCheckBox, "choose-3x-ui").isEnabled())

    def test_both_application_pickers_support_independent_and_combined_selections(self):
        from setupvps import applications
        from setupvps.desktop.forms import AddApplicationsDialog, InstallForm

        service = applications.Application("example", ("Пример", "Example"),
                                           settings=(applications.Setting("domain", "text", ("Домен", "Domain")),))
        with patch.dict(applications.APPLICATIONS, example=service):
            for selected in (["example"], ["3x-ui", "example"]):
                with self.subTest(selected=selected):
                    form = InstallForm()
                    self.addCleanup(delete_widget, form)
                    form.host.setText("192.0.2.4")
                    form.alias.setText("sample")
                    form.password.setText("fixture")
                    form.advance()
                    form.username.setText("operator")
                    form.advance()
                    dialog = AddApplicationsDialog(self.window, {"apps": [], "ports": {"ssh": 22222}})
                    for picker in (form.applications, dialog.applications):
                        for app in selected:
                            picker.checks[app].click()
                        picker.findChild(QLineEdit, "setting-example-domain").setText("example.org")
                    submissions = []
                    form.submitted.connect(submissions.append)
                    form.submit()
                    dialog.validate()
                    self.assertEqual(submissions[0]["apps"], selected)
                    self.assertEqual(dialog.requested, selected)
                    self.assertEqual(submissions[0]["app_settings"]["example"], {"domain": "example.org"})
                    self.assertEqual(dialog.options, submissions[0]["app_settings"])
                    if "3x-ui" not in selected:
                        self.assertNotIn("3x-ui", dialog.options)

    def test_interrupted_addition_reopens_saved_plan_and_preserves_settings(self):
        state = self.backend.states["demo"]
        state.update(apps=["3x-ui"], app_status={"3x-ui": "installed"}, base_verified=True,
                     app_settings={"3x-ui": {"vpn_port": 24443}}, panel_path="/pending/",
                     add_apps_apt_security_mirror=True)
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.assertIsNone(self.window.page.findChild(QPushButton, "openPanel"))
        self.button(self.window.page, "addApplications")
        dialog = self.app.activeModalWidget()
        self.assertTrue(dialog.submit.isEnabled())
        choice = dialog.applications.checks["3x-ui"]
        self.assertTrue(choice.isChecked())
        self.assertFalse(choice.isEnabled())
        self.assertEqual(dialog.findChild(QSpinBox, "setting-3x-ui-vpn_port").value(), 24443)
        self.assertFalse(dialog.findChild(QLineEdit, "setting-3x-ui-panel_path").isEnabled())

    def test_reopening_profile_after_failed_addition_uses_saved_plan(self):
        state = self.backend.states["demo"]
        state.update(apps=[], base_verified=True)
        state.pop("panel_path")
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        options = {"3x-ui": {"panel_path": "/pending/"}}

        def save_then_fail(profile, selected, settings, progress, *, on_phase):
            state.update(apps=selected, app_status={"3x-ui": "pending"}, app_settings=settings,
                         panel_path=settings["3x-ui"]["panel_path"])
            raise ValueError("fixture interrupted")

        with patch.object(self.backend, "add_applications", save_then_fail):
            self.window.add_applications(self.window.page.state, ["3x-ui"], options)
            self.until(lambda: not self.window.busy)
        self.window.profiles.setCurrentRow(1)
        self.window.profiles.setCurrentRow(0)
        self.button(self.window.page, "addApplications")
        dialog = self.app.activeModalWidget()
        self.assertTrue(dialog.submit.isEnabled())
        self.assertFalse(dialog.applications.checks["3x-ui"].isEnabled())
        self.assertEqual(dialog.findChild(QLineEdit, "setting-3x-ui-panel_path").text(), "/pending/")

    def test_retry_can_replace_a_rejected_vpn_port_before_allocation(self):
        state = self.backend.states["demo"]
        state.update(apps=["3x-ui"], app_status={"3x-ui": "pending"}, base_verified=True,
                     app_settings={"3x-ui": {"panel_path": "/saved/"}}, panel_path="/saved/")
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.button(self.window.page, "addApplications")
        dialog = self.app.activeModalWidget()
        dialog.findChild(QSpinBox, "setting-3x-ui-vpn_port").setValue(24443)
        with self.notification_area() as send, \
                patch.object(self.backend, "add_applications", side_effect=ValueError("Port is already in use")):
            self.button(dialog, "submit")
            self.until(lambda: self.window.job is None)
            send.assert_called_once()
            title, body, _ = send.call_args.args
            self.assertEqual(title, "Установка приложений прервана")
            self.assertIn("demo", body)
            self.assertIn("журнал", body)
            self.assertNotIn("Port is already in use", body)
        self.assertIn("Port is already in use", self.window.page.history.toPlainText())

        self.button(self.window, "retryInstall")
        self.until(lambda: self.app.activeModalWidget() is not None)
        dialog = self.app.activeModalWidget()
        port = dialog.findChild(QSpinBox, "setting-3x-ui-vpn_port")
        self.assertTrue(port.isEnabled())
        self.assertEqual(port.value(), 0)
        port.setValue(34443)
        dialog.validate()
        self.assertEqual(dialog.options["3x-ui"], {"panel_path": "/saved/", "vpn_port": 34443})

    @contextmanager
    def notification_area(self, platform="win32"):
        with patch("sys.platform", platform), patch.object(QSystemTrayIcon, "show") as show:
            yield self.send_notification
            show.assert_not_called()
            self.assertIsNone(self.window.findChild(QSystemTrayIcon))

    def test_install_notifies_once_for_success_and_once_for_a_failed_resume(self):
        settings = dict(alias="lab", description="Резерв", host="192.0.2.24", username="tester", resume=False)
        with self.notification_area() as send:
            self.window.showMinimized()
            self.backend.release.clear()
            self.window.install(settings)
            self.until(lambda: self.backend.installed is not None)
            send.assert_not_called()
            self.backend.release.set()
            self.until(lambda: not self.window.busy)
            self.assertEqual(send.call_count, 1)
            title, body, clicked = send.call_args.args
            self.assertIn("завершена", title.lower())
            self.assertIn("Резерв", body)
            self.assertIn("lab", body)
            self.assertTrue(self.window.isMinimized())
            thread = threading.Thread(target=clicked)
            thread.start()
            thread.join()
            self.assertTrue(self.window.isMinimized())
            self.until(lambda: not self.window.isMinimized())

            self.backend.failure = ValueError("secret-from-install-output")
            self.window.install(dict(settings, description="", resume=True))
            self.until(lambda: not self.window.busy)
            self.assertEqual(send.call_count, 2)
            title, body, _ = send.call_args.args
            self.assertIn("прервана", title.lower())
            self.assertIn("lab", body)
            self.assertIn("журнал", body.lower())
            self.assertNotIn("secret-from-install-output", title + body)
            self.assertIn("secret-from-install-output", self.window.page.history.toPlainText())

    def test_install_finishes_when_system_notifications_are_unavailable(self):
        with self.notification_area("linux") as send:
            self.window.install(dict(alias="paused", host="198.51.100.10", username="tester", resume=True))
            self.until(lambda: not self.window.busy)
            self.assertEqual(self.window.page.state["alias"], "paused")
            self.assertIn("завершена", self.window.message.text())
            send.assert_not_called()

    def test_resumed_install_keeps_the_last_percentage_and_stage_on_failure(self):
        self.backend.failure = ValueError("test interruption")
        self.window.install(dict(alias="paused", host="198.51.100.10", username="tester", resume=True))
        self.until(lambda: not self.window.busy)
        page = self.window.page
        self.assertEqual(page.indicator.maximum(), 100)
        self.assertTrue(page.indicator.isVisible())
        self.assertGreater(page.indicator.value(), 40)
        self.assertLess(page.indicator.value(), 100)
        self.assertIn(f"{page.indicator.value()}%", page.percentage.text())
        self.assertIn("SSH", page.current.text())
        self.assertIn("Осталось шагов", page.remaining.text())
        self.assertIn("test interruption", page.history.toPlainText())
        with patch.dict(os.environ, SETUPVPS_LANGUAGE="en"):
            page.retranslate()
            self.assertIn("Installation interrupted", page.current.text())
            self.assertIn("SSH", page.current.text())
            self.assertIn("Steps remaining", page.remaining.text())

    def test_apt_cache_lock_info_updates_the_heading_without_advancing_progress(self):
        from setupvps.desktop.ui import InstallProgress
        from setupvps.log import RunLog
        from setupvps.server import provision

        for lang, waiting in (("ru", "Ожидание освобождения блокировки APT"), ("en", "Waiting for the APT lock")):
            with self.subTest(lang=lang), patch.dict(os.environ, SETUPVPS_LANGUAGE=lang), tempfile.TemporaryDirectory() as root:
                page = InstallProgress("fixture", "192.0.2.1", lambda: None)
                self.addCleanup(delete_widget, page)
                with RunLog(Path(root), "fixture", page.append, on_phase=page.phase_changed.emit) as log, \
                        patch.object(provision, "event", side_effect=lambda **event: log.note(event["info"])):
                    log.step("APT", phase="update")
                    self.app.processEvents()
                    active, percent = page.current.text(), page.indicator.value()
                    monitor = provision.AptAcquireProgress()
                    monitor.line("Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend.", 0)
                    self.app.processEvents()
                    self.assertEqual(page.current.text(), waiting)
                    self.assertEqual(page.indicator.value(), percent)
                    monitor.line("dlstatus:1:5.0000:Retrieving file 1 of 5", 10)
                    monitor.tick(10)
                    self.app.processEvents()
                    self.assertEqual(page.current.text(), active)
                    self.assertEqual(page.indicator.value(), percent)

    def test_close_waiting_for_setup_reports_only_install_result(self):
        with self.notification_area() as send:
            self.load_snapshot()
            send.assert_not_called()
            self.backend.release.clear()
            self.window.install(dict(alias="lab", host="192.0.2.24", username="tester", resume=False))
            self.until(lambda: self.backend.installed is not None)
            self.window.close()
            self.backend.release.set()
            self.until(lambda: self.window.closed)
            send.assert_called_once()

    def test_app_install_notifies_after_unlock_and_completion_while_closing(self):
        from setupvps.desktop.install import KeyUnlockRequired

        state = self.backend.states["demo"]
        state.update(apps=[], base_verified=True)
        with self.notification_area() as send, patch.dict(os.environ, SETUPVPS_LANGUAGE="en"):
            with patch.object(self.backend, "add_applications", side_effect=KeyUnlockRequired("Passphrase required")):
                self.window.add_applications(state, ["3x-ui"], {"3x-ui": {"panel_path": "/added/"}})
                self.until(lambda: self.app.activeModalWidget() is not None)
            send.assert_not_called()
            dialog = self.app.activeModalWidget()
            dialog.findChild(QLineEdit).setText("test phrase")
            self.backend.release.clear()
            self.button(dialog, "submit")
            self.until(lambda: self.window.page.indicator.value() > 0)
            send.assert_not_called()
            self.window.close()
            self.backend.release.set()
            self.until(lambda: self.window.closed)
            send.assert_called_once()
            self.assertEqual(send.call_args.args[:2], ("Applications installed", "Server demo · 3x-ui"))

    def test_unavailable_notification_service_preserves_install_result(self):
        with self.notification_area() as send:
            send.side_effect = OSError("Windows notifications unavailable")
            self.window.install(dict(alias="lab", host="192.0.2.24", username="tester", resume=False))
            self.until(lambda: not self.window.busy)
            send.assert_called_once()
            self.assertIn("завершена", self.window.message.text())
            self.assertEqual(self.window.page.state["alias"], "lab")

    @unittest.skipUnless(os.name == "nt" and importlib.util.find_spec("windows_toasts"), "Windows-Toasts")
    def test_native_notification_registers_user_identity_and_forwards_the_click(self):
        import winreg
        from setupvps import desktop as notifications
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QIcon

        notifications._toaster.cache_clear()
        self.addCleanup(notifications._toaster.cache_clear)
        clicked = threading.Event()
        with tempfile.TemporaryDirectory(prefix="значок #") as folder, patch.dict(os.environ, LOCALAPPDATA=folder), \
                patch.object(winreg, "CreateKey") as register, patch.object(winreg, "SetValueEx") as write, \
                patch("windows_toasts.InteractableWindowsToaster") as toaster:
            notifications.send_windows_notification("Завершено", "VPS «Тест & резерв»", clicked.set)
            register.assert_called_once_with(winreg.HKEY_CURRENT_USER, r"Software\Classes\AppUserModelId\SetupVPS.Desktop")
            key = register.return_value.__enter__.return_value
            write.assert_any_call(key, "DisplayName", 0, winreg.REG_SZ, "SetupVPS")
            toaster.assert_called_once_with("SetupVPS", notifications.WINDOWS_APP_ID)
            toast, = toaster.return_value.show_toast.call_args.args
            self.assertEqual(list(toast.text_fields), ["Завершено", "VPS «Тест & резерв»"])
            logo, = toast.images
            self.assertEqual(logo.position.value, "appLogoOverride")
            icon = Path(QUrl(logo.image.path).toLocalFile())
            write.assert_any_call(key, "IconUri", 0, winreg.REG_SZ, str(icon))
            self.assertTrue(icon.is_relative_to(folder))
            image = QImage(str(icon))
            self.assertGreaterEqual(image.width(), 48)
            app_icon = notifications.APP_ICON
            expected = QIcon(str(app_icon)).pixmap(image.size()).toImage()
            rgba = QImage.Format.Format_RGBA8888
            self.assertEqual(image.convertToFormat(rgba), expected.convertToFormat(rgba))
            toast.on_activated(None)
            self.assertTrue(clicked.is_set())

    def test_notification_icons_outlive_the_extracted_bundle_and_follow_icon_updates(self):
        from setupvps import desktop as notifications

        with tempfile.TemporaryDirectory() as local_data, patch.dict(os.environ, LOCALAPPDATA=local_data):
            icons = []
            for color in (Qt.GlobalColor.red, Qt.GlobalColor.red, Qt.GlobalColor.blue):
                with tempfile.TemporaryDirectory() as bundle, \
                        patch.object(notifications, "APP_ICON", Path(bundle) / "setupvps.ico"):
                    source = Path(bundle) / "setupvps.ico"
                    image = QImage(64, 64, QImage.Format.Format_ARGB32)
                    image.fill(color)
                    self.assertTrue(image.save(str(source), "ICO"))
                    icons.append(notifications._notification_icon())
            self.assertEqual(icons[0], icons[1])
            self.assertNotEqual(icons[0], icons[2])
            self.assertEqual(QImage(str(icons[0])).pixelColor(32, 32), Qt.GlobalColor.red)
            self.assertEqual(QImage(str(icons[2])).pixelColor(32, 32), Qt.GlobalColor.blue)

    @unittest.skipUnless(os.name == "nt" and importlib.util.find_spec("windows_toasts"), "Windows-Toasts")
    def test_native_notification_still_sends_when_its_image_cannot_be_saved(self):
        import winreg
        from setupvps import desktop as notifications

        notifications._toaster.cache_clear()
        self.addCleanup(notifications._toaster.cache_clear)
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, LOCALAPPDATA=folder), \
                patch.object(winreg, "CreateKey"), patch.object(winreg, "SetValueEx"), \
                patch("windows_toasts.InteractableWindowsToaster") as toaster:
            (Path(folder) / "SetupVPS").touch()
            notifications.send_windows_notification("Завершено", "Сервер готов", lambda: None)
            toast, = toaster.return_value.show_toast.call_args.args
            self.assertEqual(list(toast.text_fields), ["Завершено", "Сервер готов"])
            self.assertEqual(list(toast.images), [])

    def test_interrupted_install_resumes_saved_settings_without_provider_after_ssh_switch(self):
        self.backend.states["paused"]["speedtest"] = True
        self.backend.states["paused"]["description"] = "Резерв"
        self.backend.states["paused"]["installation"] = "fixture-installation"
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.window.profiles.setCurrentRow(1)
        self.button(self.window, "resumeInstall")
        wizard = self.window.page
        self.assertEqual(wizard.description.text(), "Резерв")
        self.assertEqual(wizard.host.text(), "198.51.100.10")
        self.assertEqual(wizard.initial_port.value(), 2222)
        self.button(wizard, "nextStep")
        self.assertEqual(wizard.username.text(), "lab_user")
        self.assertTrue(wizard.speedtest.isChecked())
        wizard.speedtest.setChecked(False)
        self.button(wizard, "nextStep")
        self.assertEqual(wizard.findChild(QLineEdit, "setting-3x-ui-panel_path").text(), "/former/")
        self.assertFalse(wizard.findChild(QCheckBox, "choose-3x-ui").isEnabled())
        self.backend.failure = RuntimeError("Проверка SSH прервана")
        self.button(wizard, "startInstall")
        self.until(lambda: self.window.job is None)
        self.assertTrue(self.backend.installed["resume"])
        self.assertEqual(self.backend.installed["expected_installation"], "fixture-installation")
        self.assertIs(self.backend.installed["speedtest"], False)
        self.assertNotIn("apt_security_mirror", self.backend.installed)
        self.assertEqual(self.backend.installed["vpn_port"], 21000)
        self.assertIn("Проверка SSH прервана", self.window.page.history.toPlainText())
        self.button(self.window.page, "openLog")
        self.assertEqual(self.backend.log_alias, "paused")
        self.backend.failure = None
        self.button(self.window, "retryInstall")
        self.until(lambda: not self.window.busy)
        self.assertEqual(self.window.page.host.text(), "198.51.100.10")

    def finish_pending_close(self, release):
        tick = []
        with patch.object(sys, "excepthook") as uncaught:
            try:
                self.assertFalse(self.window.close())
                QTimer.singleShot(0, lambda: tick.append(True))
                self.until(lambda: tick)
                self.assertIn("закроется", self.window.message.text())
                self.assertTrue(self.window.isVisible())
                self.assertTrue(self.window.busy)
                self.assertFalse(self.backend.closed)
            finally:
                release.set()
            self.until(lambda: self.window.closed and not self.window.busy)
            self.app.processEvents()
            self.assertTrue(self.backend.closed)
            self.assertFalse(self.window.isVisible())
            uncaught.assert_not_called()

    def check_close_during_read(self, after_write):
        self.load_snapshot()
        page = self.window.page
        previous = page.displayed_snapshot
        original = self.backend.manage
        started = threading.Event()

        def delayed(alias, action, **params):
            if action == "snapshot":
                self.backend.release.clear()
                started.set()
            return original(alias, action, **params)

        self.backend.manage = delayed
        if after_write:
            self.window.manage("Open", "port.add", {"port": 32001, "protocol": "tcp"})
        else:
            self.window.refresh()
        self.until(started.is_set)
        if after_write:
            self.backend.failure = ValueError("late response")
        self.finish_pending_close(self.backend.release)
        self.assertIs(page.displayed_snapshot, previous)
        self.assertEqual([op for _, op, _ in self.backend.network],
                         ["snapshot"] + (["port.add"] if after_write else []) + ["snapshot"])

    def test_close_during_slow_refresh_ignores_late_success(self):
        self.check_close_during_read(False)

    def test_close_during_post_write_refresh_ignores_late_failure(self):
        self.check_close_during_read(True)

    def test_close_cancels_pending_read_retry(self):
        self.load_snapshot()
        self.backend.failure = ValueError("read failed")
        self.backend.release.clear()
        waiting = threading.Event()
        with patch("setupvps.desktop.ui.SNAPSHOT_RETRY_DELAY", 10):
            self.window.refresh()
            cancel = self.window.snapshot_cancel
            wait = cancel.wait

            def observed_wait(timeout):
                waiting.set()
                return wait(timeout)

            with patch.object(cancel, "wait", observed_wait):
                self.backend.release.set()
                self.until(waiting.is_set)
                self.assertFalse(self.window.close())
                self.until(lambda: self.window.closed and not self.window.busy)
        self.assertTrue(cancel.is_set())
        self.assertEqual([op for _, op, _ in self.backend.network], ["snapshot", "snapshot"])

    def test_close_waits_for_install_without_restarting_it(self):
        self.backend.release.clear()
        with patch.object(self.backend, "install", wraps=self.backend.install) as install:
            self.window.install(dict(self.backend.states["paused"], resume=True))
            self.until(lambda: self.backend.installed is not None)
            self.finish_pending_close(self.backend.release)
            self.assertTrue(self.backend.states["paused"]["verified"])
            self.assertEqual(install.call_count, 1)

    def test_close_waits_for_pending_ssh_disconnect(self):
        self.load_snapshot()
        entered = threading.Event()
        disconnect = self.backend.disconnect
        self.backend.release.clear()

        def delayed(*args):
            entered.set()
            self.backend.release.wait(4)
            disconnect(*args)

        self.backend.disconnect = delayed
        self.window.disconnect_profile()
        self.until(entered.is_set)
        self.finish_pending_close(self.backend.release)
        self.assertEqual(self.backend.disconnections, ["demo"])

    def test_close_waits_for_inflight_work_without_destroying_thread(self):
        self.backend.release.clear()
        self.button(self.window, "connectVps")
        self.until(lambda: bool(self.backend.network))
        self.assertFalse(self.window.close())
        self.assertFalse(self.backend.closed)
        self.assertFalse(self.window.profiles.isEnabled())
        self.backend.release.set()
        self.until(lambda: self.window.closed)
        self.assertFalse(self.window.isVisible())

    def test_resume_keeps_opted_in_provider_key_data_after_ssh_switch(self):
        self.backend.states["paused"]["desktop"].update(
            auth="key", bootstrap_key="former.key", remember=True, bootstrap_key_passphrase="remembered"
        )
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.window.profiles.setCurrentRow(1)
        self.button(self.window, "resumeInstall")
        wizard = self.window.page
        self.button(wizard, "nextStep")
        self.button(wizard, "nextStep")
        self.button(wizard, "startInstall")
        self.until(lambda: self.window.job is None)
        self.assertEqual(self.backend.installed["bootstrap_key"], "former.key")
        self.assertEqual(self.backend.installed["bootstrap_key_passphrase"], "remembered")

    def test_cleaning_up_tunnels_does_not_block_the_gui_event_loop(self):
        running = threading.Event()
        finished = threading.Event()
        try:
            def close_tunnels():
                running.set()
                finished.wait(2)
                self.backend.closed = True

            self.backend.close = close_tunnels
            self.assertFalse(self.window.close())
            self.until(running.is_set)
            self.assertFalse(self.backend.closed)
        finally:
            finished.set()
        self.until(lambda: not self.window.isVisible())
