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

    def test_lost_undo_acknowledgement_is_reconciled_without_reimport(self):
        request = self.prepare()
        state = self.install({**request.profile, "server_recovery": dict(
            phase="verify", archive=self.info["archive"], digest=self.info["digest"], target="b" * 64)})
        request.profile.update(resume=True, expected_installation=state["installation"])
        self.status = dict(phase="rolled-back", archive=self.info["archive"], token="c" * 64)
        with patch.object(archive, "exchange", self.exchange):
            with self.assertRaises(archive.BackupError):
                request.run(self.backend, lambda _: None, lambda *_: True)
            self.assertIn("server_recovery", self.backend.profile("new"))
            self.status["token"] = "b" * 64
            request.run(self.backend, lambda _: None, lambda *_: True)
        self.assertTrue(request.recovery.rolled_back)
        self.assertNotIn("server_recovery", self.backend.profile("new"))
        self.assertEqual(self.calls, ["install", "status", "status"])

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

    def test_failed_optional_application_retries_only_the_missing_package(self):
        request = self.prepare()
        apps = {"3x-ui": "verified", "speedtest": "verified"}
        raw = generation.manifest(ID, "operator", apps, dict(VERSIONS, speedtest="1.2.0.84-1.ea6b6773cf"), ROLES,
                                  files())
        request.recovery.info = archive.save(self.path, self.key, raw)
        request.profile["apps"].append("speedtest")
        state = self.install({**request.profile, "server_recovery": dict(
            phase="setup", archive=generation.digest(raw), digest=request.recovery.info["digest"])})
        state["app_status"] = dict(apps, speedtest="failed")
        profiles.save_state(self.statepath, state)
        request.profile.update(resume=True, expected_installation=state["installation"])
        with patch.object(self.backend, "install", side_effect=AssertionError), patch.object(
                self.backend, "add_applications", side_effect=ConnectionError) as add:
            with self.assertRaises(ConnectionError):
                request.run(self.backend, lambda _: None, lambda *args: None)
        self.assertEqual(list(add.call_args.args[1]), ["speedtest"])

    def test_invalid_subscription_or_missing_local_settings_block_the_clean_installer(self):
        self.prepare()
        for row in ({"key": "subPort", "value": "443"}, {"key": "subPort", "value": "NaN"}, None):
            data = database()
            if row:
                data["rows"]["settings"].append(row)
            else:
                data["rows"]["settings"].clear()
            parts = dict(files(), **{"postgres.json": records.encode(data)})
            with self.assertRaises(archive.BackupError):
                archive.deployment(generation.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts))

    def test_archive_rechecked_at_confirmation_before_ssh_cutover(self):
        request = self.prepare()

        def during_preflight(settings, progress, *, on_phase, guard):
            archive.save(self.path, self.key, payload())
            on_phase("confirm", "preflight")
            self.fail("unexpected permission to proceed")

        with patch.object(self.backend, "install", during_preflight), self.assertRaises(archive.BackupError):
            request.run(self.backend, lambda _: None, lambda *_: True)

    def test_changed_target_after_lost_transfer_requires_new_consent_without_reinstall(self):
        request = self.prepare()
        state = self.install({**request.profile, "server_recovery": dict(
            phase="import", archive=self.info["archive"], digest=self.info["digest"], target="a" * 64)})
        request.profile.update(resume=True, expected_installation=state["installation"])
        confirmed = []

        def decide(phase, checkpoint):
            if phase == "confirm":
                confirmed.append(checkpoint)
                return len(confirmed) == 2

        with patch.object(archive, "exchange", self.exchange):
            for expected in [0, 1]:
                with self.assertRaises(archive.BackupError):
                    request.run(self.backend, lambda _: None, decide)
                self.assertEqual(self.calls.count("apply"), expected)
        self.assertEqual(confirmed, ["import", "import"])
        self.assertEqual(self.calls.count("install"), 1)
