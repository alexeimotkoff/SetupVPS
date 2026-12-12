"""Only the operator can decide whether to repeat an unconfirmed creation."""

import os
import uuid
from unittest.mock import patch

from setupvps import profiles
from tests.desktop.test_desktop_backend import DesktopBackendFixture, SNAPSHOT
from tests.desktop.test_desktop_ui import DesktopUiCase


class CreationResultTests(DesktopUiCase):
    def setUp(self):
        super().setUp()
        self.fixture = DesktopBackendFixture()
        self.fixture.setup_backend(self)
        self.window.backend = self.fixture.backend
        self.another = dict(self.fixture.state, installation=str(uuid.uuid4()))
        profiles.save_state(self.fixture.store / "other.state", self.another)
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)

    def connect(self):
        self.window.connect_profile()
        self.until(lambda: not self.window.busy)
        self.assertTrue(self.window.page.connected)

    def submit(self, action):
        params = {"name": "phone", "inbound_ids": [5]} if action == "client.add" else {"port": None}
        self.window.manage("Create", action, params)
        self.until(lambda: not self.window.busy)

    def lost_reply(self, action, language, advice):
        writes = []

        def reply(request):
            if request["action"] == "snapshot":
                return SNAPSHOT
            writes.append(request["action"])
            if len(writes) == 1:
                raise ConnectionResetError("discard the final reply")
            return {"notes": []}

        with patch.dict(os.environ, SETUPVPS_LANGUAGE=language), self.fixture.transport(reply=reply) as fixture:
            self.connect()
            self.submit(action)
            self.assertFalse(self.window.page.connected)
            warning = self.window.creation_warning
            self.assertTrue(warning.isVisible())
            self.connect()
            self.assertTrue(warning.isVisible())
            for word in advice:
                self.assertIn(word, warning.text())
            for private in ("phone", "panel-demo", "discard", "://"):
                self.assertNotIn(private, warning.text())
            self.window.refresh()
            self.until(lambda: not self.window.busy)
            self.assertEqual([q["request"]["action"] for q in fixture[0]], ["snapshot", action, "snapshot", "snapshot"])
            self.assertTrue(warning.isVisible())
            self.window.profiles.setCurrentRow(1)
            self.assertFalse(warning.isVisible())
            self.window.profiles.setCurrentRow(0)
            self.until(lambda: not self.window.busy)
            self.assertTrue(warning.isVisible())
            self.button(self.window, "dismissCreationWarning")
            self.submit(action)
            self.assertFalse(warning.isVisible())
            self.assertEqual(writes, [action, action])

    def test_client_reply_lost_after_write_is_visible_on_reconnect_and_dismissible(self):
        self.lost_reply("client.add", "ru", ("мог", "клиент", "привязк"))

    def test_trojan_reply_lost_after_write_is_visible_on_reconnect_and_dismissible(self):
        self.lost_reply("trojan.create", "en", ("may have", "inbounds", "ports"))

    def test_unconfirmed_panel_write_survives_refresh_but_not_alias_reuse(self):
        def reply(request):
            if request["action"] == "snapshot":
                return SNAPSHOT
            raise ValueError("Не удалось подтвердить создание Trojan. Проверьте вход на 24123/tcp.")

        with self.fixture.transport(reply=reply) as fixture:
            self.connect()
            self.submit("trojan.create")
            self.assertTrue(self.window.page.connected)
            self.assertIn("24123", self.window.message.text())
            self.assertTrue(self.window.creation_warning.isVisible())
            self.assertIn("порт", self.window.creation_warning.text())
            self.assertEqual([q["request"]["action"] for q in fixture[0]], ["snapshot", "trojan.create", "snapshot"])
        profiles.save_state(self.fixture.store / "demo.state", dict(self.another, installation=str(uuid.uuid4())))
        self.window.reload_profiles(preferred="demo")
        self.until(lambda: not self.window.busy)
        self.assertFalse(self.window.creation_warning.isVisible())

    def test_failed_client_readback_is_retranslated_and_keeps_only_the_installation_id(self):
        def reply(request):
            if request["action"] == "snapshot":
                return SNAPSHOT
            raise ValueError("Could not confirm the result. Refresh the client list and check the assignments.")

        with self.fixture.transport(reply=reply) as fixture:
            self.connect()
            self.submit("client.add")
            self.assertTrue(self.window.creation_warning.isVisible())
            self.assertIn("привязк", self.window.creation_warning.text())
            language = next(a for a in self.window.language_menu.actions() if a.data() == "en")
            self.window.choose_language(language)
            self.assertIn("assignments", self.window.creation_warning.text())
            self.assertEqual([q["request"]["action"] for q in fixture[0]], ["snapshot", "client.add", "snapshot"])

    def test_rejection_and_failure_before_send_do_not_mark_a_creation_uncertain(self):
        def reject(request):
            if request["action"] == "snapshot":
                return SNAPSHOT
            raise ValueError("Port already occupied")

        with self.fixture.transport(reply=reject) as fixture:
            self.connect()
            self.submit("trojan.create")
            self.assertIn("Port already occupied", self.window.message.text())
            self.assertFalse(self.window.creation_warning.isVisible())
            with patch("setupvps.desktop.backend.socket.socket.connect", side_effect=ConnectionRefusedError):
                self.submit("client.add")
            self.assertFalse(self.window.creation_warning.isVisible())
            self.assertEqual([q["request"]["action"] for q in fixture[0]], ["snapshot", "trojan.create", "snapshot"])
