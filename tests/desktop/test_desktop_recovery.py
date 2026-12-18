"""Offscreen regressions for local profiles, inventory and pending shutdown."""

import json
import os
import subprocess
import sys
import unittest
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from tests.desktop.test_desktop_ui import DesktopUiCase, QT_AVAILABLE

if QT_AVAILABLE:
    from PySide6.QtCore import QTimer


class DesktopRecoveryTests(DesktopUiCase):
    def select_accessible_profile(self, row):
        from PySide6.QtGui import QAccessible

        sidebar = QAccessible.queryAccessibleInterface(self.window.profiles)
        sidebar.child(row).actionInterface().doAction("Toggle")
        self.app.processEvents()

    def test_accessible_profile_switch_cancels_health_and_opens_the_selected_profile(self):
        checks = []

        def delayed(state, cancel):
            checks.append(cancel)
            self.backend.release.wait(3)
            return {"cpu": 99}, True

        self.backend.server_health = delayed
        self.backend.release.clear()
        self.button(self.window.page, "serverHealth")
        self.until(lambda: len(checks) == 1)
        self.select_accessible_profile(1)
        self.assertTrue(checks[0].is_set())
        self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertIsNone(self.window.health_dialog)
        self.assertEqual(self.window.profiles.currentRow(), 1)
        self.assertEqual(self.window.page.state["alias"], "paused")
        self.select_accessible_profile(0)
        self.assertEqual(self.window.page.state["alias"], "demo")
        self.assertFalse(self.backend.network)

    def test_accessible_selection_cannot_move_a_disabled_sidebar_during_refresh(self):
        self.load_snapshot()
        self.backend.release.clear()
        self.button(self.window, "refreshSnapshot")
        self.until(lambda: len(self.backend.network) == 2)
        sidebar = self.window.profiles
        self.assertFalse(sidebar.isEnabled())
        self.select_accessible_profile(1)
        self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertEqual(sidebar.selectedItems(), [sidebar.item(0)])
        self.assertEqual(sidebar.currentRow(), 0)
        self.assertEqual(self.window.page.state["alias"], "demo")
        self.assertEqual(self.backend.connections, ["demo"])

    def test_accessible_selection_targets_the_highlighted_client_and_survives_refresh(self):
        from PySide6.QtGui import QAccessible

        self.load_snapshot()
        page = self.window.page
        data = dict(page.snapshot, clients=[{"name": name, "id": i, "ports": [21000]}
                                            for i, name in enumerate(("first", "second"), 1)])
        page.show_snapshot(data)
        page.tabs.setCurrentWidget(page.clients_page)
        self.app.processEvents()
        grid = page.clients
        interface = QAccessible.queryAccessibleInterface(grid)
        cell = next(child for i in range(interface.childCount()) if (child := interface.child(i))
                    and child.text(QAccessible.Text.Name) == "second")
        cell.actionInterface().doAction("Toggle")
        self.assertEqual([item.row() for item in grid.selectionModel().selectedRows()], [1])
        self.button(page, "deleteClient")
        dialog = self.app.activeModalWidget()
        self.assertIn("second", dialog.text())
        dialog.reject()
        self.assertEqual(self.backend.network, [("demo", "snapshot", {})])
        translated = page.retranslated()
        self.addCleanup(translated.deleteLater)
        self.assertEqual(translated.clients.currentRow(), 1)
        page.show_snapshot(data)
        self.assertEqual(grid.currentRow(), 1)
        self.button(page, "showClient")
        self.until(lambda: self.window.job is None)
        self.assertIn(("demo", "client.show", {"name": "second", "client_id": 2}), self.backend.network)

    def test_deselected_rows_cannot_supply_a_stale_client_or_port(self):
        self.load_snapshot()
        page = self.window.page
        page.clients.clearSelection()
        page.ports.clearSelection()
        for action in (page.links, page.attach, page.remove_client, page.close_port):
            with self.subTest(action=action.objectName()):
                self.assertFalse(action.isEnabled())
        translated = page.retranslated()
        self.addCleanup(translated.deleteLater)
        self.assertFalse(translated.links.isEnabled())
        self.assertFalse(translated.close_port.isEnabled())
        self.window.remove_port()
        self.assertIsNone(self.app.activeModalWidget())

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

    def test_invalid_dialog_inputs_stay_out_of_the_profile_menu(self):
        from setupvps import profiles
        from setupvps.desktop.backend import DesktopBackend
        from tests.profile_store import use_test_keyring

        use_test_keyring(self)
        with tempfile.TemporaryDirectory() as directory:
            backend = DesktopBackend(directory)
            self.addCleanup(backend.close)
            backend.store.mkdir()
            valid = dict(self.backend.states["demo"], installation="fixture")
            profiles.save_state(backend.store / "demo.state", valid)
            invalid = (dict(desktop=None), dict(ports={}), dict(ports={"ssh": 2**40}),
                       dict(desktop={"initial_port": "22"}), dict(app_settings={"3x-ui": None}),
                       dict(apps=["unknown"]), dict(server_recovery=True))
            for i, change in enumerate(invalid):
                profiles.save_state(backend.store / f"bad{i}.state", dict(valid, **change))
            rows, states = backend.profile_snapshot()
            self.assertEqual(list(states), ["demo"])
            self.assertEqual(sum(bool(row.get("error")) for row in rows), len(invalid))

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

    def test_short_header_keeps_the_entire_health_button(self):
        from PySide6.QtWidgets import QPushButton

        self.backend.states["demo"]["description"] = "Сервер-Тестовый-123"
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        page = self.window.page
        health = page.findChild(QPushButton, "serverHealth")
        for width in range(870, 921):
            self.window.resize(width, 494)
            self.app.processEvents()
            self.assertGreaterEqual(health.width(), health.sizeHint().width())
            self.assertTrue(page.rect().contains(health.geometry()))

    def test_qr_without_notes_is_fully_visible_on_open(self):
        from setupvps.desktop.forms import LinksDialog

        dialog = LinksDialog(self.window, [dict(label="demo", url="", qr=self.backend.qr)], [])
        dialog.open()
        self.app.processEvents()
        self.assertFalse(dialog.qr.pixmap().isNull())
        self.assertTrue(dialog.qr.visibleRegion().boundingRect().contains(dialog.qr.rect()))

    def test_scaled_work_area(self):
        # The platform plugin reads its screen configuration before QApplication starts.
        with tempfile.TemporaryDirectory(dir=".") as directory:
            config = Path(directory).resolve().relative_to(Path.cwd()) / "screen.json"
            config.write_text(json.dumps({"screens": [{"name": "small", "width": 1366, "height": 768}]}))
            env = dict(os.environ, QT_QPA_PLATFORM="offscreen:configfile=" + config.as_posix(), QT_SCALE_FACTOR="2")
            subprocess.run([sys.executable, "-B", "-m", "tests.desktop.test_desktop_recovery"], check=True, env=env)


if __name__ == "__main__":
    from PySide6.QtWidgets import QPushButton
    from setupvps.desktop.forms import LinksDialog, PasswordDialog, TrojanDialog
    from setupvps.desktop.health import HealthDialog

    class LayoutTests(DesktopUiCase):
        def check_bounds(self, widget):
            self.app.processEvents()
            self.assertTrue(widget.screen().availableGeometry().contains(widget.frameGeometry()),
                            (widget.windowTitle(), widget.frameGeometry()))

        def test_main_and_health(self):
            self.assertEqual(self.window.screen().availableGeometry().height(), 384)
            self.check_bounds(self.window)
            health = HealthDialog(self.window, self.window.page.state)
            health.show()
            self.check_bounds(health)
            health.reject()

        def test_validation_and_qr(self):
            for code in ("ru", "en"):
                next(a for a in self.window.language_menu.actions() if a.data() == code).trigger()
                for dialog in (TrojanDialog(self.window), PasswordDialog(self.window, self.window.page.state),
                               LinksDialog(self.window, [dict(label="demo", url="", qr=self.backend.qr)], [])):
                    with self.subTest(language=code, dialog=dialog.windowTitle()):
                        dialog.show()
                        if isinstance(dialog, TrojanDialog):
                            dialog.routes.setCurrentIndex(dialog.routes.findData("ru-route"))
                            dialog.public_ip.setText("invalid")
                            dialog.submit.click()
                            inputs = (dialog.port, dialog.public_ip, dialog.routes)
                        elif isinstance(dialog, PasswordDialog):
                            dialog.password.setText("x")
                            dialog.repeat.setText("y")
                            dialog.submit.click()
                            inputs = (dialog.account, dialog.password, dialog.repeat)
                        else:
                            inputs = (dialog.url,)
                        self.app.processEvents()
                        self.check_bounds(dialog)
                        if isinstance(dialog, LinksDialog):
                            self.assertGreaterEqual(dialog.form_scroll.viewport().height(), dialog.qr.pixmap().height())
                        for field in inputs:
                            self.assertGreaterEqual(field.height(), field.sizeHint().height())
                        action = getattr(dialog, "submit", None) or dialog.findChild(QPushButton, "closeLinks")
                        self.assertTrue(action.visibleRegion().contains(action.rect().center()))
                        dialog.reject()

    unittest.main(defaultTest="LayoutTests")
