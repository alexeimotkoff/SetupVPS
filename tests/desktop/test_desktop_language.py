import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.desktop.test_desktop_ui import OfflineBackend


QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton, QSpinBox


@unittest.skipUnless(QT_AVAILABLE, "PySide6 required")
class DesktopLanguageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        environment = patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        filename = str(Path(self.directory.name) / "desktop.ini")
        self.settings = QSettings(filename, QSettings.Format.IniFormat)
        prefs = patch("setupvps.desktop.ui.QSettings", return_value=self.settings)
        prefs.start()
        self.addCleanup(prefs.stop)
        system = patch("setupvps.desktop.ui.system_language", return_value="en")
        self.system = system.start()
        self.addCleanup(system.stop)

    def window(self):
        from setupvps.desktop.ui import MainWindow

        window = MainWindow(OfflineBackend())
        window.show()
        self.until(lambda: not window.busy)

        def close():
            window.close()
            self.until(lambda: window.closed and not window.busy)
            window.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

        self.addCleanup(close)
        return window

    def until(self, condition):
        end = time.monotonic() + 5
        while not condition() and time.monotonic() < end:
            QTest.qWait(10)
        self.assertTrue(condition())

    def choose(self, window, code):
        action = next(a for a in window.language_menu.actions() if a.data() == code)
        action.trigger()
        self.app.processEvents()
        self.assertTrue(action.isChecked())

    def test_language_button_opens_beside_theme_in_the_sidebar(self):
        window = self.window()
        window.resize(window.minimumSize())
        self.app.processEvents()
        button = window.findChild(QPushButton, "chooseLanguage")
        self.assertIsNotNone(button)
        theme = window.theme_button
        self.assertIs(button.parentWidget(), theme.parentWidget())
        self.assertEqual(button.geometry().center().y(), theme.geometry().center().y())
        self.assertTrue(0 < button.x() - theme.geometry().right() <= 10)
        self.assertTrue(button.parentWidget().rect().contains(button.geometry()))
        self.assertIsNone(window.menuWidget())
        self.assertEqual(button.text(), "")
        self.assertFalse(button.icon().isNull())
        self.assertIn("Language", button.accessibleName())

        menu = button.menu()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.until(menu.isVisible)
        russian = next(a for a in menu.actions() if a.data() == "ru")
        QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=menu.actionGeometry(russian).center())
        self.until(lambda: not menu.isVisible())
        self.assertEqual(self.settings.value("language"), "ru")
        self.assertIn("Язык", button.toolTip())
        self.assertTrue(russian.isChecked())

    def test_system_default_and_manual_override_across_launches(self):
        first = self.window()
        self.assertEqual(first.language_menu.title(), "Language")
        self.assertEqual(first.new.text(), "Set up VPS")
        self.assertEqual([a.text() for a in first.language_menu.actions() if a.data() != "system"],
                         ["Русский", "English"])
        self.choose(first, "ru")
        self.assertEqual(self.settings.value("language"), "ru")
        self.assertEqual(first.new.text(), "Настроить VPS")
        second = self.window()
        self.assertEqual(second.language_menu.title(), "Язык")
        self.choose(second, "system")
        self.assertEqual(second.language_menu.title(), "Language")
        self.system.return_value = "ru"
        third = self.window()
        self.assertEqual(third.language_menu.title(), "Язык")
        self.choose(third, "en")
        self.assertEqual(self.settings.value("language"), "en")
        self.assertEqual(self.window().language_menu.title(), "Language")

    def test_wizard_switch_keeps_values_step_and_password(self):
        window = self.window()
        window.new_wizard()
        window.page.findChild(QPushButton, "installScratch").click()
        form = window.page
        form.host.setText("192.0.2.10")
        form.alias.setText("demo-wizard")
        form.password.setText("Пароль")
        form.description.setText("Описание")
        form.advance()
        form.username.setText("local-user")
        form.key_phrase.setText("Фраза")
        form.advance()
        form.applications.checks["3x-ui"].click()
        form.findChild(QSpinBox, "setting-3x-ui-vpn_port").setValue(20313)
        form.remember.setChecked(True)
        self.choose(window, "ru")
        form = window.page
        self.assertIn("Шаг 3 из 3", form.caption.text())
        self.assertEqual([form.password.text(), form.description.text(), form.key_phrase.text()],
                         ["Пароль", "Описание", "Фраза"])
        self.assertTrue(form.applications.checks["3x-ui"].isChecked())
        self.assertEqual(form.findChild(QSpinBox, "setting-3x-ui-vpn_port").value(), 20313)
        self.assertTrue(form.remember.isChecked())
        self.assertEqual(form.username.text(), "local-user")
        self.assertEqual(form.password.echoMode(), QLineEdit.EchoMode.Password)
        self.choose(window, "en")
        self.assertIn("Step 3 of 3", window.page.caption.text())
        self.assertEqual(window.page.back.text(), "Back")
        self.assertNotIn("Windows сохранит", window.page.remember.toolTip())
        if sys.platform.startswith("linux"):
            self.assertIn("keyring", window.page.remember.toolTip())
            self.assertNotIn("%USERPROFILE%", window.page.remember.toolTip())

    def test_language_switch_keeps_snapshot_and_session_and_preserves_server_text(self):
        window = self.window()
        window.connect_profile()
        self.until(lambda: not window.busy)
        window.page.tabs.setCurrentWidget(window.page.clients_page)
        self.choose(window, "ru")
        self.choose(window, "en")
        page = window.page
        self.assertTrue(page.connected)
        self.assertIs(page.tabs.currentWidget(), page.clients_page)
        self.assertEqual(page.inbounds.horizontalHeaderItem(3).text(), "Node")
        self.assertEqual(page.inbounds.item(1, 2).text(), "Вручную")
        self.assertEqual(page.inbounds.item(0, 4).text(), "Enabled")
        self.assertEqual(window.backend.network, [("demo", "snapshot", {})])
        self.assertEqual(window.backend.disconnections, [])

    def test_offline_credentials_and_clipboard_keep_original_values(self):
        from setupvps.desktop.backend import DesktopBackend

        window = self.window()
        local = DesktopBackend(self.directory.name)
        window.backend.credentials = local.credentials
        window.backend.credential_text = local.credential_text
        window.backend.states["demo"].update(user_password="Секрет", panel_password="Отдельный", root="demo-root", db="demo-db",
            ports={"ssh": 50122, "inbound": 24443, "panel": 19999, "local": 23333},
            desktop={"bootstrap_password": "Пароль", "bootstrap_key_passphrase": "Фраза"})
        window.reload_profiles()
        self.until(lambda: not window.busy)
        self.choose(window, "ru")
        window.page.tabs.setCurrentWidget(window.page.credentials_page)
        self.choose(window, "en")
        page = window.page
        self.assertEqual(page.tabs.tabText(page.tabs.currentIndex()), "Login details")
        fields = {field.accessibleName(): field for field in page.findChildren(QLineEdit)}
        self.assertEqual(fields["Provider key passphrase"].text(), "Фраза")
        self.assertEqual(fields["Original provider password"].text(), "Пароль")
        for title in ("OS password", "3x-ui password"):
            self.assertEqual(fields[title].echoMode(), QLineEdit.EchoMode.Password)
        page.copy_value(fields["3x-ui password"])
        self.assertEqual(self.app.clipboard().text(), "Отдельный")
        page.copy_value(fields["OS password"])
        self.assertEqual(self.app.clipboard().text(), "Секрет")
        page.copy_receipt()
        copied = self.app.clipboard().text()
        self.assertIn("LOGIN DETAILS", copied)
        self.assertIn("Секрет", copied)
        self.assertIn("Отдельный", copied)
        self.assertIn("ssh demo", copied)
        self.assertNotIn("ДАННЫЕ ДЛЯ ВХОДА", copied)

    def test_visible_validation_and_standard_qt_menu_switch_with_the_form(self):
        window = self.window()
        window.new_wizard()
        window.page.findChild(QPushButton, "installScratch").click()
        window.page.advance()
        self.assertIn("IPv4 or IPv6", window.page.message.text())
        for code, command, error in (("ru", "Копировать", "IPv4- или IPv6"), ("en", "Copy", "IPv4 or IPv6")):
            self.choose(window, code)
            self.assertIn(error, window.page.message.text())
            self.assertTrue(window.page.message.isVisible())
            menu = window.page.host.createStandardContextMenu()
            self.assertTrue(any(command in a.text().replace("&", "") for a in menu.actions()))
            menu.deleteLater()

    def test_installation_uses_selected_language_for_notifications(self):
        window = self.window()
        window.backend.release.clear()
        with patch.object(window, "show_system_message") as notification:
            try:
                window.install({"alias": "new-demo", "host": "192.0.2.44", "username": "demo-user",
                                "description": "Пример", "resume": False})
                self.assertFalse(window.language_button.isEnabled())
                self.assertEqual(window.page.address.text(), "192.0.2.44")
                self.assertIn("Steps remaining", window.page.remaining.text())
            finally:
                window.backend.release.set()
            self.until(lambda: not window.busy)
            self.assertTrue(window.language_button.isEnabled())
            notification.assert_called_once_with("VPS setup complete", "Server “Пример” (new-demo) is ready to connect.")
