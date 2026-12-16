"""Desktop connection lifecycle around the independently authenticated upgrade worker."""

import io
import threading
import unittest
import uuid
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from setupvps import profiles
from setupvps.desktop.archive import BackupError, PassphraseRequired
from setupvps.desktop.maintenance import upgrade
from setupvps.server.standalone import records
from tests.desktop.test_desktop_backend import DesktopBackendFixture, SNAPSHOT
from tests.desktop.test_desktop_ui import DesktopUiCase


READY = dict(phase="ready", panel="3.11.0", xray="26.10.21", token="a" * 64)
UPGRADED = dict(phase="upgraded", panel="3.12.0", xray="26.11.9")
REVERTED = dict(phase="error", code="reverted")


@contextmanager
def worker(backend, *results):
    """Substitute only the one-shot VPS channel and fresh key proof."""
    replies = iter(results)
    sessions = []

    @contextmanager
    def channel(state, *args):
        sessions.append(backend.is_connected(state["alias"], state["installation"]))
        reply = next(replies)
        wire = b"" if reply is None else b"RESULT " + records.encode(reply) + b"\n"
        yield SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(wire), wait=lambda: 0)

    with patch.object(backend, "server_task", channel), patch.object(upgrade, "script", return_value=b""), \
            patch.object(backend, "verify_connection", return_value="panel"):
        yield sessions


class UpgradeSessionTests(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)
        self.selected = self.backend.profile("demo")

    def operate(self, action):
        return upgrade.operate(self.backend, self.selected, action, expected=READY["token"])

    def test_check_and_failed_check_preserve_both_tunnels_and_keep_uses_separate_port(self):
        with self.transport() as (_, processes, _, _), patch.object(self.module, "check_panel_token"), \
                patch.object(self.module.webbrowser, "open") as browser, \
                worker(self.backend, READY, None, dict(phase="kept")) as sessions:
            self.backend.connect("demo", lambda _: None)
            self.backend.open_panel("demo")
            self.assertEqual(self.operate("check"), READY)
            with self.assertRaises(BackupError):
                self.operate("check")
            self.assertEqual(self.operate("keep")["phase"], "kept")
            self.assertTrue(self.backend.verify_connection.call_args.kwargs["temporary_port"])
            self.assertEqual(sessions, [True, True, True])
            self.assertEqual(len(processes), 2)
            self.assertTrue(all(proc.poll() is None for proc in processes))
            browser.assert_called_once()

    def test_active_upgrade_both_rollback_paths_and_lost_reply_restore_only_selected_tunnels(self):
        other = dict(self.state, installation=str(uuid.uuid4()))
        profiles.save_state(self.store / "other.state", other)
        with self.transport(alias="other") as second:
            self.backend.connect("other", lambda _: None)
            untouched = self.backend._active_session("other")
            with self.transport() as (_, processes, commands, _), patch.object(self.module, "check_panel_token"), \
                    patch.object(self.module.webbrowser, "open") as browser, \
                    worker(self.backend, UPGRADED, dict(phase="restored"), REVERTED, None) as sessions:
                self.backend.connect("demo", lambda _: None)
                self.backend.open_panel("demo")
                for action, phase in (("apply", "upgraded"), ("undo", "restored"), ("apply", "reverted"),
                                      ("apply", "transfer")):
                    previous = processes[-2:]
                    if phase in upgrade.ERRORS:
                        with self.assertRaises(BackupError) as error:
                            self.operate(action)
                        self.assertIn(str(error.exception), upgrade.ERRORS[phase])
                    else:
                        self.assertEqual(self.operate(action)["phase"], phase)
                    self.assertTrue(all(proc.poll() is not None for proc in previous))
                    self.assertTrue(all(proc.poll() is None for proc in processes[-2:]))
                    self.assertIn("127.0.0.1:23115:127.0.0.1:13881", commands[-1])
                    self.assertEqual(self.backend.manage("demo", "snapshot"), SNAPSHOT)
                    self.assertIs(self.backend._active_session("other"), untouched)
                    self.assertIsNone(second[1][0].poll())
                self.assertEqual(sessions, [False] * 4)
                browser.assert_called_once()

    def test_disconnected_profile_stays_offline_after_upgrade_and_both_rollbacks(self):
        with worker(self.backend, UPGRADED, REVERTED, dict(phase="restored")) as sessions, \
                patch.object(self.backend, "connect") as connect, \
                patch.object(self.backend, "disconnect") as disconnect:
            self.operate("apply")
            with self.assertRaises(BackupError):
                self.operate("apply")
            self.operate("undo")
            self.assertEqual(sessions, [False] * 3)
            connect.assert_not_called()
            disconnect.assert_not_called()

    def test_cancellation_and_changed_profile_leave_the_existing_session_alone(self):
        with self.transport() as (_, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            cancel = threading.Event()
            cancel.set()
            with self.assertRaises(BackupError):
                upgrade.operate(self.backend, self.selected, "apply", cancel=cancel)
            self.selected["host"] = "192.0.2.17"
            with self.assertRaises(BackupError):
                self.operate("undo")
            self.assertEqual(len(processes), 1)
            self.assertIsNone(processes[0].poll())

    def test_passphrase_failure_restores_management_without_creating_a_panel_tunnel(self):
        with self.transport() as (_, processes, _, _), \
                patch.object(self.backend, "verify_connection", side_effect=PassphraseRequired("phrase")):
            self.backend.connect("demo", lambda _: None)
            with self.assertRaises(PassphraseRequired):
                self.operate("apply")
            self.assertEqual(len(processes), 2)
            self.assertIsNotNone(processes[0].poll())
            self.assertTrue(self.backend.is_connected("demo"))

    def test_reused_alias_does_not_connect_to_a_replacement_installation(self):
        with self.transport(), worker(self.backend, UPGRADED):
            self.backend.connect("demo", lambda _: None)

            def replace_profile(_):
                if not self.backend.is_connected("demo"):
                    profiles.save_state(self.store / "demo.state", dict(self.state, installation=str(uuid.uuid4())))

            with patch.object(self.backend, "connect") as connect:
                result = upgrade.operate(self.backend, self.selected, "apply", progress=replace_profile)
                self.assertEqual(result, UPGRADED)
                connect.assert_not_called()


class UpgradeDialogTests(DesktopUiCase):
    def setUp(self):
        super().setUp()
        self.fixture = DesktopBackendFixture()
        self.fixture.setup_backend(self)
        self.window.backend = self.fixture.backend
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)

    def check_connected(self, action="apply"):
        self.window.connect_profile()
        self.until(lambda: not self.window.busy)
        self.assertTrue(self.window.page.connected)
        self.button(self.window, "upgradeStack")
        dialog = self.window.active_file_dialog
        dialog.submit.click()
        self.until(lambda: not self.window.busy)
        self.assertEqual(dialog.action, action)
        return dialog

    def test_success_and_automatic_rollback_replace_stale_client_rows(self):
        backend = self.fixture.backend
        for outcome in (UPGRADED, REVERTED):
            with self.subTest(outcome=outcome["phase"]):
                replies = iter([dict(SNAPSHOT, clients=[dict(name=name, ports=[])]) for name in ("before", "after")])
                with self.fixture.transport(reply=lambda _: next(replies)), worker(backend, READY, outcome) as sessions:
                    dialog = self.check_connected()
                    self.assertEqual(self.window.page.snapshot["clients"][0]["name"], "before")
                    dialog.submit.click()
                    self.until(lambda: not self.window.busy)
                    self.assertEqual(sessions, [True, False])
                    self.assertTrue(self.window.page.connected)
                    self.assertEqual(self.window.page.snapshot["clients"][0]["name"], "after")
                    self.assertTrue(dialog.isVisible())
                    self.assertEqual(dialog.message.isVisible(), outcome == REVERTED)
                    dialog.reject()
                    self.window.disconnect_profile()
                    self.until(lambda: not self.window.busy)

    def test_confirmed_rollback_stays_busy_through_reconnect_and_cannot_run_twice(self):
        backend = self.fixture.backend
        entered, release = threading.Event(), threading.Event()
        connect = backend.connect

        def delayed(*args, **kwargs):
            entered.set()
            release.wait(8)
            return connect(*args, **kwargs)

        retained = dict(UPGRADED, phase="retained", token="b" * 64)
        with self.fixture.transport(), worker(backend, retained, dict(phase="restored")) as sessions:
            dialog = self.check_connected("keep")
            dialog.undo.click()
            dialog.confirm.click()
            with patch.object(backend, "connect", side_effect=delayed):
                dialog.submit.click()
                try:
                    self.until(entered.is_set)
                    self.assertTrue(self.window.busy)
                    self.assertFalse(backend.is_connected("demo"))
                    self.assertFalse(dialog.submit.isEnabled())
                    dialog.submit.click()
                    dialog.reject()
                    self.assertTrue(dialog.isVisible())
                finally:
                    release.set()
                self.until(lambda: not self.window.busy)
            self.assertEqual(sessions, [True, False])
            self.assertTrue(self.window.page.connected)
            self.assertIn("Прежнее состояние восстановлено", dialog.details.text())
            self.assertIn("Соединение с VPS восстановлено", dialog.details.text())
            dialog.reject()

    def test_reconnect_error_keeps_the_operation_result_and_clears_the_tables(self):
        backend = self.fixture.backend
        for outcome, label in ((UPGRADED, "Обновление проверено"), (REVERTED, "Прежняя версия")):
            with self.subTest(outcome=outcome["phase"]), self.fixture.transport(), worker(backend, READY, outcome):
                dialog = self.check_connected()
                with patch.object(backend, "connect", side_effect=ValueError("private diagnostic")):
                    dialog.submit.click()
                    self.until(lambda: not self.window.busy)
                message = dialog.message if outcome == REVERTED else dialog.details
                self.assertTrue(message.isVisible())
                self.assertIn(label, message.text())
                self.assertIn("подключитесь вручную", message.text())
                self.assertNotIn("private diagnostic", message.text())
                self.assertFalse(self.window.page.connected)
                self.assertIsNone(self.window.page.displayed_snapshot)
                self.assertTrue(self.window.page.connect_button.isEnabled())
                dialog.reject()

    def test_unavailable_panel_port_keeps_management_connected(self):
        backend = self.fixture.backend
        with self.fixture.transport(), worker(backend, READY, UPGRADED):
            dialog = self.check_connected()
            with patch.object(self.fixture.module, "check_panel_token"), \
                    patch.object(self.fixture.module.webbrowser, "open"):
                backend.open_panel("demo")
            with patch.object(backend, "open_panel", side_effect=OSError("private diagnostic")):
                dialog.submit.click()
                self.until(lambda: not self.window.busy)
            self.assertTrue(self.window.page.connected)
            self.assertEqual(self.window.page.snapshot, SNAPSHOT)
            self.assertIn("Откройте панель заново", dialog.details.text())
            self.assertNotIn("private diagnostic", dialog.details.text())
            dialog.reject()
