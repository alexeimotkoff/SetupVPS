"""One-shot health traffic on a disposable pinned-channel stand-in."""

import sys
import threading
import time
import unittest
from unittest.mock import patch

from setupvps import profiles
from tests.desktop.test_desktop_backend import DesktopBackendFixture
from tests.desktop.test_desktop_ui import DesktopUiCase, QT_AVAILABLE

if QT_AVAILABLE:
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QLabel, QPushButton


PEER = r"""
import json, sys, time
mode, installation, command = sys.argv[1:]
assert 'setup-vps-install-id' in command and 'id -un' in command and '/var/lib/setup-vps/username' in command
assert '--health' in command and 'root-demo' not in command and 'panel-demo' not in command
if mode == 'down':
    sys.exit(255)
if mode == 'slow':
    time.sleep(20)
r = sys.stdin.buffer
print('SETUPVPS-SU', installation, flush=True)
assert r.readline() == b'root-demo\n'
if mode == 'wrong':
    print('SETUPVPS-READY wrong')
    sys.exit(1)
print('SETUPVPS-READY', installation, flush=True)
source = r.read(int(r.readline()))
assert b'def collect' in source and b'snapshot' not in source and b'provision' not in source
assert json.loads(r.readline()) == ({} if mode == 'base' else {'3x-ui':'verified'})
print('["ssh","running"]', flush=True)
if mode == 'lost':
    sys.exit(255)
if mode == 'partial':
    print('malformed private response')
    print('["os","untrusted private server name"]')
    print('["unknown-key","private"]')
    print('["ram",{}]')
print('["cpu",12.5]')
"""


class HealthBackendTests(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)
        self.file = self.store / "demo.state"

    def run_peer(self, mode, cancel=None):
        state = self.backend.profile("demo")
        peer = [sys.executable, "-c", PEER, mode, state["installation"]]
        with patch.object(self.backend, "_connection", return_value=peer), \
                patch.object(self.backend, "connect", side_effect=AssertionError), \
                patch.object(self.backend, "manage", side_effect=AssertionError):
            return self.backend.server_health(state, cancel or threading.Event())

    def test_base_legacy_repeated_checks_do_not_touch_state_or_open_tunnels(self):
        before = self.file.read_bytes()
        for _ in range(3):
            values, complete = self.run_peer("legacy")
            self.assertTrue(complete)
            self.assertEqual(values["tunnel"], "closed")
            self.assertEqual(self.file.read_bytes(), before)
            self.assertFalse(self.backend.is_connected("demo"))
        profiles.save_state(self.file, dict(self.state, apps=[], base_verified=True))
        self.assertEqual(self.run_peer("base"), ({"ssh": "running", "cpu": 12.5}, True))

    def test_health_observes_owned_tunnel_without_snapshot_or_restarting_it(self):
        with self.transport() as (requests, processes, _, _), \
                patch.object(self.module, "check_panel_token"), \
                patch.object(self.module.webbrowser, "open", return_value=True):
            self.backend.connect("demo", lambda _: None)
            self.backend.open_panel("demo")
            before = len(requests)
            tunnel = processes[1]
            self.assertEqual(self.run_peer("legacy")[0]["tunnel"], "open")
            self.assertEqual(len(requests), before)
            self.assertIsNone(tunnel.poll())
            self.assertTrue(self.backend.is_connected("demo"))

    def test_unavailable_wrong_installation_and_cancel_slow_connection(self):
        for mode in ("down", "wrong"):
            with self.assertRaises(ValueError):
                self.run_peer(mode)
        cancel = threading.Event()
        timer = threading.Timer(0.35, cancel.set)
        timer.start()
        self.addCleanup(timer.join)
        start = time.monotonic()
        with self.assertRaises(ValueError):
            self.run_peer("slow", cancel)
        self.assertTrue(cancel.is_set())
        self.assertLess(time.monotonic() - start, 6)

    def test_disconnect_or_bad_output_keeps_only_valid_observations(self):
        for mode in ("partial", "lost"):
            data, complete = self.run_peer(mode)
            self.assertFalse(complete)
            self.assertEqual(data["ssh"], "running")
            self.assertNotIn("private", repr(data))
            if mode == "partial":
                self.assertEqual(data["cpu"], 12.5)
                self.assertEqual(data["os"], "unknown")
                self.assertEqual(data["ram"], "unknown")


class HealthUiTests(DesktopUiCase):
    def test_health_languages_themes_units_partial_data_and_stale_refresh(self):
        data = {"ssh": "running", "cpu": 7.5, "ram": [2**29, 2**30], "swap": [0, 0],
                "disk": [2**30, 3 * 2**30], "uptime": 3660, "docker": "stopped",
                "postgres": "unavailable", "panel": "unknown", "kernel": "6.12.0-1-amd64"}
        self.backend.server_health = lambda *_: (data, False)
        for language, theme, title, size in (("ru", "light", "Состояние сервера", "МиБ"),
                                             ("en", "dark", "Server health", "MiB")):
            action = next(a for a in self.window.language_menu.actions() if a.data() == language)
            action.trigger()
            self.window.set_theme(theme)
            self.window.resize(730, 480)
            self.button(self.window.page, "serverHealth")
            self.until(lambda: not self.window.busy)
            dialog = self.window.health_dialog
            self.assertIn(title, dialog.windowTitle())
            self.assertRegex(dialog.when.text(), r"\d\d:\d\d:\d\d")
            self.assertTrue(dialog.message.isVisible())
            dialog.display(dict(data, firewall="stopped", ingress="running"))
            self.assertEqual(dialog.fields["firewall"].property("role"), "error")
            self.assertNotEqual(dialog.fields["ingress"].property("role"), "error")
            dialog.display(data)
            self.assertNotIn("ingress", dialog.fields)
            for width in (750, 440):
                dialog.resize(width, 420)
                self.app.processEvents()
                self.assertEqual(dialog.scroll.horizontalScrollBar().maximum(), 0)
                for key, text in (("ram", size), ("cpu", "7.5%"), ("disk", "25%")):
                    self.assertIn(text, dialog.findChild(QLabel, "health_" + key).text())
            self.assertFalse(self.backend.network)
            dialog.reject()
        self.button(self.window.page, "serverHealth")
        self.until(lambda: not self.window.busy)
        dialog = self.window.health_dialog
        stamp = dialog.when.text()
        with patch.object(self.backend, "server_health", side_effect=ValueError("SSH")):
            self.button(dialog, "refreshHealth")
            self.until(lambda: not self.window.busy)
        self.assertIn("stale", dialog.message.text())
        self.assertEqual(dialog.when.text(), stamp)
        self.assertIn("7.5%", dialog.findChild(QLabel, "health_cpu").text())

    def test_timer_updates_in_place_and_remembers_manual_mode(self):
        calls = []

        def read(state, cancel):
            calls.append(state["alias"])
            return {"cpu": len(calls), "ssh": "running", "panel": "stopped" if len(calls) == 1 else "running"}, True

        self.backend.server_health = read
        self.button(self.window.page, "serverHealth")
        self.until(lambda: not self.window.busy)
        dialog = self.window.health_dialog
        self.assertEqual(dialog.timer.interval(), 5000)
        self.assertEqual([dialog.period.itemData(i) for i in range(dialog.period.count())], [0, 5, 10, 30, 60])
        dialog.resize(440, 350)
        self.app.processEvents()
        cpu = dialog.findChild(QLabel, "health_cpu")
        panel = dialog.findChild(QLabel, "health_panel")
        self.assertEqual(cpu.text(), "1%")
        self.assertEqual(panel.property("role"), "error")
        bar = dialog.scroll.verticalScrollBar()
        bar.setValue(30)
        dialog.period.setCurrentIndex(2)
        self.assertEqual(dialog.timer.interval(), 10000)
        dialog.timer.setInterval(80)
        self.until(lambda: cpu.text() != "1%")
        dialog.period.setCurrentIndex(0)
        count = len(calls)
        self.assertEqual(cpu.text(), f"{count}%")
        self.assertIsNone(panel.property("role"))
        self.assertEqual(bar.value(), 30)
        self.assertFalse(dialog.timer.isActive())
        QTest.qWait(120)
        self.assertEqual(len(calls), count)
        dialog.reject()
        self.button(self.window.page, "serverHealth")
        self.until(lambda: not self.window.busy)
        self.assertFalse(self.window.health_dialog.timer.isActive())
        self.assertEqual(len(calls), count + 1)

    def test_automatic_checks_skip_busy_ticks_and_stop_on_error_or_close(self):
        calls = []

        def read(state, cancel):
            calls.append(cancel)
            if len(calls) == 2:
                self.backend.release.wait(3)
                raise ValueError("SSH")
            return {"cpu": 12}, True

        self.backend.server_health = read
        self.button(self.window.page, "serverHealth")
        self.until(lambda: not self.window.busy)
        dialog = self.window.health_dialog
        self.backend.release.clear()
        dialog.timer.setInterval(45)
        self.until(lambda: len(calls) == 2)
        QTest.qWait(150)
        self.assertEqual(len(calls), 2)
        self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertFalse(dialog.timer.isActive())
        self.assertEqual(dialog.period.currentData(), 0)
        self.assertIn("устарели", dialog.message.text())
        dialog.period.setCurrentIndex(1)
        dialog.timer.setInterval(40)
        dialog.reject()
        QTest.qWait(100)
        self.assertEqual(len(calls), 2)

    def test_long_alias_keeps_health_action_in_view_without_changing_the_request(self):
        alias = "W" * 56
        calls = []
        self.backend.states = {alias: dict(self.backend.states["demo"], alias=alias)}

        def check(state, cancel):
            calls.append(state["alias"])
            return {"ssh": "running"}, True

        self.backend.server_health = check
        self.window.resize(730, 480)
        self.window.reload_profiles(preferred=alias)
        self.until(lambda: not self.window.busy)
        self.app.processEvents()
        scroll = self.window.scroll
        action = self.window.page.findChild(QPushButton, "serverHealth")
        self.assertEqual(scroll.horizontalScrollBar().maximum(), 0,
                         (scroll.viewport().size(), self.window.page.minimumSizeHint(), self.window.page.size()))
        self.assertLessEqual(action.geometry().right(), scroll.viewport().width())
        self.button(self.window.page, "serverHealth")
        self.until(lambda: not self.window.busy)
        self.assertEqual(calls, [alias])
        dialog = self.window.health_dialog
        dialog.resize(440, 420)
        self.app.processEvents()
        self.assertEqual(dialog.width(), 440)
        self.assertEqual(dialog.scroll.horizontalScrollBar().maximum(), 0)

    def test_health_cancel_repeat_switch_and_close_discard_late_results(self):
        calls = []

        def slow(state, cancel):
            calls.append(cancel)
            self.backend.release.wait(3)
            return {"cpu": 99}, True

        self.backend.server_health = slow
        self.backend.release.clear()
        self.button(self.window.page, "serverHealth")
        self.until(lambda: len(calls) == 1)
        dialog = self.window.health_dialog
        self.assertTrue(dialog.progress.isVisible())
        self.assertFalse(dialog.refresh.isEnabled())
        dialog.check()
        self.button(dialog, "cancelHealth")
        self.assertTrue(calls[0].is_set())
        self.backend.release.set()
        self.until(lambda: not self.window.busy)
        self.assertIsNone(dialog.scroll.widget())
        self.assertFalse(dialog.timer.isActive())
        self.assertEqual(len(calls), 1)
        self.backend.release.clear()
        self.button(dialog, "refreshHealth")
        self.until(lambda: len(calls) == 2)
        self.window.profiles.setCurrentRow(1)
        self.assertTrue(calls[-1].is_set())
        self.backend.release.set()
        self.until(lambda: self.window.page.state["alias"] == "paused")
        self.assertIsNone(self.window.health_dialog)
        self.assertIsNone(self.window.page.findChild(QPushButton, "serverHealth"))
        self.window.profiles.setCurrentRow(0)
        self.backend.release.clear()
        self.button(self.window.page, "serverHealth")
        self.until(lambda: len(calls) == 3)
        self.window.close()
        self.assertTrue(calls[-1].is_set())
        self.backend.release.set()
        self.until(lambda: self.window.closed and not self.window.busy)
        self.assertIsNone(self.window.health_dialog)
        self.assertFalse(self.backend.network)
