"""Offscreen regressions for local profiles, inventory and pending shutdown."""

import sys
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from tests.desktop.test_desktop_ui import DesktopUiCase, QT_AVAILABLE

if QT_AVAILABLE:
    from PySide6.QtCore import QTimer


class DesktopRecoveryTests(DesktopUiCase):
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
