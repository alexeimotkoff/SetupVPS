"""One setup operation spanning installer, database import and access verification."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps import profiles
from setupvps.desktop import server_archive as archive
from setupvps.desktop.backend import DesktopBackend
from setupvps.desktop.install import InstallRequest
from setupvps.server.standalone import generation, records
from tests.management.test_server_data import APPS, ID, ROLES, VERSIONS, database, files, payload
from tests.profile_store import use_test_keyring


class FreshTests(unittest.TestCase):
    def setUp(self):
        use_test_keyring(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / "before.svbackup"
        self.key = profiles.password()
        self.backend = DesktopBackend(self.folder / "ssh")
        self.addCleanup(self.backend.close)
        self.backend.store.mkdir(parents=True)
        self.statepath = self.backend.store / "new.state"
        self.info = archive.save(self.path, self.key, payload())
        self.settings = dict(alias="new", host="192.0.2.10", username="operator", apps=["3x-ui"],
                             initial_port=22, resume=False)
        self.calls = []
        self.status = {}

    def prepare(self):
        schema = generation.digest(records.encode(database()["schema"]))
        check = patch.dict(generation.SCHEMAS, {"3.12.0": schema})
        check.start()
        self.addCleanup(check.stop)
        recovery = archive.Recovery(self.path, self.key, self.info)
        return InstallRequest(dict(self.settings, recovery=recovery))

    def install(self, settings, *args, **kwargs):
        self.calls.append("install")
        self.assertNotIn(self.key, str(settings))
        state = dict(installation="332e7807-c2b7-46b7-bdd8-3baef2e6a988", host=settings["host"], apps=["3x-ui"],
                     app_status=APPS, username="operator", verified=True, server_recovery=settings["server_recovery"])
        profiles.save_state(self.statepath, state)
        return state

    def exchange(self, backend, state, action, payload=b"", expected=None, phrase="", cancel=None):
        self.calls.append(action)
        if action == "status":
            return records.encode(self.status)
        if action == "plan":
            return b"b" * 64
        if action == "apply":
            self.assertEqual(expected, "b" * 64)
            self.status = dict(phase="verified", archive=generation.digest(payload), token="a" * 64,
                               actions=["undo", "keep"])
            raise archive.failure("transfer")
        self.fail(action)

    def test_lost_reply_and_failed_tunnel_never_repeat_setup_or_import(self):
        request = self.prepare()
        with patch.object(self.backend, "install", self.install), patch.object(archive, "exchange", self.exchange), \
                patch.object(self.backend, "verify_connection", side_effect=["rejected", "panel"]), \
                patch.object(self.backend, "connect", return_value={"clients": [], "inbounds": [], "ports": []}):
            run = lambda: request.run(self.backend, lambda _: None, lambda *args: None)
            with self.assertRaises(archive.BackupError):
                run()
            state = self.backend.profile("new")
            self.assertNotIn(self.key, str(state))
            self.assertTrue(state["verified"])
            self.assertEqual(state["server_recovery"]["phase"], "import")
            request = self.prepare()
            request.profile.update(resume=True, expected_installation=state["installation"])
            with self.assertRaises(archive.BackupError):
                run()
            self.assertEqual(self.backend.profile("new")["server_recovery"]["phase"], "verify")
            run()
            self.assertNotIn("server_recovery", self.backend.profile("new"))
            self.assertEqual(self.calls.count("install"), 1)
            self.assertEqual(self.calls.count("apply"), 1)

    def test_file_replaced_or_wrong_target_refuses_to_install(self):
        request = self.prepare()
        archive.save(self.path, self.key, payload())
        with patch.object(self.backend, "install", self.install), self.assertRaises(archive.BackupError):
            request.run(self.backend, lambda _: None, lambda *args: None)
        self.assertEqual(self.calls, [])
        self.assertFalse(self.statepath.exists())

    def test_modified_compose_rejected_before_provider_access(self):
        self.prepare()
        parts = files()
        parts["compose.yaml"] += b"\n# external service\n"
        archive.save(self.path, self.key, generation.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts))
        with self.assertRaises(archive.BackupError) as error:
            archive.operate(None, None, "fresh", self.path, self.key, "", None, lambda _: None)
        self.assertEqual(str(error.exception), str(archive.failure("compose")))
