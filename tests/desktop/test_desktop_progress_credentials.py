import importlib.util
import os
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch

from tests.desktop import delete_widget


QT_AVAILABLE = importlib.util.find_spec("PySide6") is not None
if QT_AVAILABLE:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QPoint
    from PySide6.QtGui import QTextCursor
    from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton, QScrollArea

    from setupvps.desktop.ui import InstallProgress, ProfilePage, stylesheet


@unittest.skipUnless(QT_AVAILABLE, "Для проверки интерфейса требуется PySide6")
class DesktopProgressCredentialsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_native_qt_setters_survive_repeated_calls(self):
        # A PySide 6.12.0 void setter consumed a borrowed None reference on Python 3.11.
        # Run separately so a broken binding reports a single failed test with its native traceback.
        script = """
from PySide6.QtWidgets import QApplication, QWidget
app = QApplication([])
widget = QWidget()
for index in range(100_000):
    widget.setEnabled(bool(index % 2))
"""
        process = subprocess.run([sys.executable, "-X", "faulthandler", "-c", script],
                                 capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr.decode(errors="replace"))

    def progress(self):
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet(stylesheet(False))
        scroll.resize(480, 400)
        page = InstallProgress("demo", "192.0.2.10", lambda: None)
        scroll.setWidget(page)
        scroll.show()
        self.addCleanup(delete_widget, scroll)
        self.app.processEvents()
        return scroll, page

    def test_docker_choices_and_operator_ports_in_both_languages(self):
        from setupvps.desktop.forms import ApplicationChoices

        for language in ("ru", "en"):
            with patch.dict(os.environ, SETUPVPS_LANGUAGE=language):
                picker = ApplicationChoices()
                self.addCleanup(delete_widget, picker)
                self.assertEqual(tuple(picker.checks), ("3x-ui", "speedtest", "docker"))
                self.assertIn("3x-ui", picker.checks["docker"].text())
                self.assertEqual(picker.approved_ports(), ())
                for mask in range(8):
                    selected = [k for n, k in enumerate(picker.checks) if mask & (1 << n)]
                    for key, check in picker.checks.items():
                        check.setChecked(key in selected)
                    self.assertEqual(picker.selected(), selected)
                picker.findChild(QLineEdit, "approvedTcpPorts").setText("443, 8443,443")
                self.assertEqual(picker.approved_ports(), (443, 8443))
                recheck = ApplicationChoices(installed=["docker"])
                self.addCleanup(delete_widget, recheck)
                self.assertEqual(recheck.selected(), [])
                recheck.checks["docker"].click()
                self.assertEqual(recheck.selected(), ["docker"])

    def test_configured_vps_reboot_approval_is_required_again_on_each_attempt(self):
        for language in ("ru", "en"):
            with self.subTest(language=language), patch.dict(os.environ, SETUPVPS_LANGUAGE=language):
                _, page = self.progress()
                page.request = object()
                for choice in ("deferReboot", "rebootNow", "close"):
                    phase, result = page.begin(), []
                    worker = threading.Thread(target=lambda: result.append(phase("ask_reboot", "192.0.2.10")), daemon=True)
                    worker.start()
                    try:
                        deadline = time.monotonic() + 3
                        while not page.reboot_note.isVisible() and time.monotonic() < deadline:
                            self.app.processEvents()
                            time.sleep(0.01)
                        self.assertTrue(page.reboot_note.isVisible())
                        self.assertEqual(page.reboot_note.text(), "192.0.2.10")
                        self.assertTrue(worker.is_alive())
                        if choice == "close":
                            page.decide(False)
                        else:
                            page.findChild(QPushButton, choice).click()
                    finally:
                        page.decide(False)
                        worker.join(3)
                    self.assertEqual(result, [choice == "rebootNow"])
                    self.assertFalse(page.reboot_note.isVisible())

    def test_long_messages_fit_inside_the_window_and_follow_the_last_line(self):
        scroll, page = self.progress()
        for message in ("x" * 4000, "\n".join(f"Строка {i}" for i in range(100))):
            page.append(message)
            self.app.processEvents()
            self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
            self.assertEqual(scroll.verticalScrollBar().maximum(), 0)
            log = page.history
            self.assertTrue(scroll.viewport().rect().contains(log.mapTo(scroll.viewport(), log.rect().bottomRight())))
            self.assertGreater(log.verticalScrollBar().maximum(), 0)
            self.assertEqual(log.verticalScrollBar().value(), log.verticalScrollBar().maximum())
            self.assertTrue(log.toPlainText().endswith(message))

    @patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
    def test_checked_stages_advance_without_counting_repeated_checks_or_log_messages(self):
        _, page = self.progress()
        self.assertEqual((page.indicator.value(), page.indicator.maximum()), (0, 100))
        self.assertIn("13", page.remaining.text())
        page.set_phase("build", "build")
        self.assertIn("3x-ui", page.current.text())
        self.assertIn("6", page.remaining.text())
        percent = page.indicator.value()
        self.assertGreater(percent, 50)
        page.set_phase("apt_wait", "build")
        self.assertIn("APT lock", page.current.text())
        self.assertEqual(page.indicator.value(), percent)
        page.set_phase("firewall", "firewall")
        page.append("unrelated log detail")
        page.set_phase("verified", "verified")
        self.assertIn("firewall", page.current.text().lower())
        self.assertEqual(page.indicator.value(), percent)
        self.assertIn("6", page.remaining.text())
        page.set_phase("tunnel", "tunnel")
        self.assertLess(page.indicator.value(), 100)
        self.assertIn("1", page.remaining.text())
        page.complete()
        self.assertEqual(page.indicator.value(), 100)
        self.assertIn("0", page.remaining.text())
        self.assertIn("complete", page.current.text().lower())

    @patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
    def test_updating_an_installed_panel_only_counts_its_remaining_checks(self):
        _, page = self.progress()
        page.set_phase("update", "configured_update")
        self.assertIn("4", page.remaining.text())
        percent = page.indicator.value()
        self.assertGreater(percent, 50)
        page.set_phase("reboot", "configured_reboot")
        self.assertGreater(page.indicator.value(), percent)
        self.assertIn("3", page.remaining.text())
        page.set_phase("alias", "alias")
        self.assertIn("2", page.remaining.text())

    def test_progress_only_advances_through_selected_application_phases(self):
        from setupvps import applications
        module = applications.Application("sample", ("Пример", "Sample"), phases=("sample_build",))
        with patch.dict(applications.APPLICATIONS, sample=module):
            base = InstallProgress("demo", "192.0.2.24", lambda: None, app_ids=[])
            add = InstallProgress("demo", "192.0.2.24", lambda: None, app_ids=["sample"], adding=True)
            self.addCleanup(delete_widget, base)
            self.addCleanup(delete_widget, add)
            base.set_phase("firewall", "firewall")
            before = base.indicator.value()
            base.set_phase("build", "build")
            self.assertEqual(base.indicator.value(), before)
            base.set_phase("packages", "packages")
            self.assertGreater(base.indicator.value(), before)
            self.assertNotIn("Docker", base.current.text())
            add.set_phase("sample_build", "sample_build")
            before = add.indicator.value()
            self.assertGreater(before, 0)
            add.set_phase("alias", "alias")
            self.assertGreater(add.indicator.value(), before)
            self.assertEqual(add.steps_left, 1)

    def test_scrolling_up_keeps_the_visible_text_as_old_blocks_expire(self):
        _, page = self.progress()
        log = page.history
        for i in range(log.maximumBlockCount() - 1):
            page.append(f"Запись {i}")
        page.append("Шаг длинного журнала " * 200)
        self.app.processEvents()
        bar = log.verticalScrollBar()
        bar.setValue(bar.maximum() - 1)
        point = QPoint(0, log.fontMetrics().height() // 2)
        first = log.cursorForPosition(point)
        text, offset = first.block().text(), first.positionInBlock()
        self.assertGreater(offset, 0)
        for i in range(6):
            oldest = log.document().firstBlock().text()
            page.append(f"Новая запись {i}\nПродолжение {i}")
            self.app.processEvents()
            self.assertNotEqual(log.document().firstBlock().text(), oldest)
            first = log.cursorForPosition(point)
            self.assertEqual(first.block().text(), text)
            self.assertEqual(first.positionInBlock(), offset)
            self.assertLess(bar.value(), bar.maximum())
        bar.setValue(bar.maximum())
        page.append("Последняя запись")
        self.app.processEvents()
        self.assertEqual(bar.value(), bar.maximum())
        self.assertEqual(log.cursorForPosition(log.viewport().rect().bottomRight()).block().text(),
                         "Последняя запись")

    def test_appending_preserves_the_selected_text_and_keyboard_focus(self):
        _, page = self.progress()
        log = page.history
        button = page.findChild(QPushButton, "openLog")
        for backwards in (False, True):
            with self.subTest(backwards=backwards):
                page.append("Выделено")
                cursor = log.document().find("Выделено", log.document().lastBlock().position())
                if backwards:
                    start = cursor.selectionStart()
                    cursor.clearSelection()
                    cursor.setPosition(start, QTextCursor.MoveMode.KeepAnchor)
                log.setTextCursor(cursor)
                button.setFocus()
                page.append("Следующая строка")
                self.app.processEvents()
                self.assertEqual(log.textCursor().selectedText(), "Выделено")
                self.assertEqual(log.textCursor().position() < log.textCursor().anchor(), backwards)
                self.assertIs(self.app.focusWidget(), button)

    @patch.dict(os.environ, SETUPVPS_LANGUAGE="ru")
    def test_credential_icons_identify_actions_and_follow_the_page_theme(self):
        owner = Mock()
        owner.backend.credentials.return_value = [("Пароль", "проба", True)]
        page = ProfilePage(owner, {"alias": "demo", "verified": False})
        page.setStyleSheet(stylesheet(False))
        page.tabs.setCurrentWidget(page.credentials_page)
        page.show()
        self.addCleanup(delete_widget, page)
        self.app.processEvents()
        reveal, copy, receipt = (page.findChild(QPushButton, name) for name in
                                 ("revealCredential0", "copyCredential0", "copyReceipt"))

        def icon_image(control):
            self.assertFalse(control.icon().isNull(), control.objectName())
            return control.icon().pixmap(control.iconSize()).toImage()

        def ink_lightness(control):
            image = icon_image(control)
            pixels = (image.pixelColor(x, y) for y in range(image.height()) for x in range(image.width()))
            ink = max(pixels, key=lambda color: color.alpha())
            self.assertGreater(ink.alpha(), 200)
            return ink.lightness()

        for control, action, target in ((reveal, "Показать", "Пароль"), (copy, "Копировать", "Пароль"),
                                        (receipt, "копировать", "вывод мастера")):
            self.assertEqual(control.text(), "")
            self.assertIn(action.casefold(), control.accessibleName().casefold())
            self.assertIn(target.casefold(), control.accessibleName().casefold())
            self.assertIn(target.casefold(), control.toolTip().casefold())
            self.assertLess(ink_lightness(control), 128)
        eye = icon_image(reveal)
        self.assertNotEqual(eye, icon_image(copy))
        reveal.click()
        self.assertNotEqual(icon_image(reveal), eye)
        self.assertIn("Скрыть", reveal.accessibleName())
        self.assertIn("Скрыть", reveal.toolTip())
        page.setStyleSheet(stylesheet(True))
        self.app.processEvents()
        for control in (reveal, copy, receipt):
            self.assertGreater(ink_lightness(control), 128)
        reveal.click()
        self.assertIn("Показать", reveal.accessibleName())
        self.assertGreater(ink_lightness(reveal), 128)
