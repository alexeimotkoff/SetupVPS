import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps import profiles
from setupvps.desktop import server_archive as archive
from setupvps.server import ingress, vps_ports as ports
from setupvps.server.standalone import generation as gen, records, server_data as remote
from tests.desktop.test_desktop_ui import DesktopUiCase

ID = "48ff2452-b875-49c7-99dd-f7d8f669bbc3"
ROLES = {"ssh": 22001, "panel": 22002, "inbound": 443}
VERSIONS = {"3x-ui": "3.12.0", "xray": "26.11.9", "docker": "29.0", "postgres": "16.16"}
APPS = {"3x-ui": "verified"}


def database():
    rows = {
        "users": [{"username": "operator", "password": "private-fixture"}],
        "settings": [{"key": "webPort", "value": "22002"}],
        "clients": [{"id": 7, "email": "private-client"}],
        "inbounds": [{"id": 5, "port": 443}],
        "client_inbounds": [{"inbound_id": 5, "client_id": 7}],
    }
    tables = {name: [[key, "text"] for key in values[0]] for name, values in rows.items()}
    return {"schema": {"tables": tables, "sequences": ["users_id_seq"]},
            "rows": rows, "counters": {"users_id_seq": [5, True]}}


def files():
    return {"compose.yaml": Path(ports.__file__).with_name("compose.yaml").read_bytes(),
            gen.PUBLICATIONS: b"443/tcp\n", "ingress.nft": ingress.nft_rules(22001, {(443, "tcp")}).encode(),
            "postgres.json": records.encode(database()), "cert/site.crt": b"private-cert",
            "db/settings": b"private-settings",
            "trojan-443.json": b'{"address":"192.0.2.1","tag":"private","email":"private"}'}


def payload():
    return gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, files())


class ServerArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "example.svbackup"
        self.password = profiles.password()

    def test_roundtrip_integrity_wrong_key_and_incomplete_transfer(self):
        raw = payload()
        summary = archive.save(self.path, self.password, raw)
        self.assertEqual(summary["ports"], [(443, "tcp")])
        self.assertNotIn("private", str(summary))
        sealed = self.path.read_bytes()
        self.assertNotIn(b"private", sealed)
        self.assertEqual(archive.read(self.path, self.password), (raw, summary))
        for bad in (sealed[:10], sealed[:-1], sealed[:14] + b"\x02" + sealed[15:],
                    sealed[:-4] + bytes([sealed[-4] ^ 1]) + sealed[-3:]):
            with self.assertRaises(archive.BackupError):
                archive.decode(bad, self.password)
        with self.assertRaises(archive.BackupError):
            archive.read(self.path, profiles.password())

    def test_required_members_manifest_schema_and_paths(self):
        for name in gen.REQUIRED:
            parts = files()
            del parts[name]
            with self.assertRaises(ValueError):
                gen.unpack(gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts))
        for name in ("../cert", "/tmp/file", "cert/../x", "db//x", "db/x\\y", "db/C:/x",
                     "install.lock", "trojan-routes-transaction.json", "logs/test", "pgdata/main"):
            with self.assertRaises(ValueError):
                gen.unpack(gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, {**files(), name: b""}))
        obj = records.decode(payload())
        obj["manifest"]["files"]["cert/site.crt"][1] = "0" * 64
        with self.assertRaises(ValueError):
            gen.unpack(records.encode(obj))
        data = database()
        data["rows"]["clients"].clear()
        with self.assertRaises(ValueError):
            records.validate(data)
        with self.assertRaises(ValueError):
            records.decode(b'{"a":1,"a":2}')

    def test_ssh_and_speedtest_metadata_only(self):
        for apps, versions in (({}, {}), ({"speedtest": "verified"}, {"speedtest": "1.2.0"}),
                               ({"speedtest": "failed"}, {})):
            raw = gen.manifest(ID, "operator", apps, versions, {"ssh": 22101}, {})
            self.assertEqual(gen.unpack(raw)[1:], ({}, None, set()))
            with self.assertRaisesRegex(ValueError, "metadata"):
                remote.preflight({}, raw)

    def test_existing_archive_survives_no_space_failed_publication_and_cancel(self):
        self.path.write_bytes(b"prior")
        cancel = threading.Event()
        for failure in (patch.object(archive.shutil, "disk_usage", return_value=SimpleNamespace(free=0)),
                        patch.object(profiles.os, "replace", side_effect=PermissionError),
                        patch.object(archive, "decode", side_effect=ValueError)):
            with failure, self.assertRaises((ValueError, OSError)):
                archive.save(self.path, self.password, payload())
            self.assertEqual(self.path.read_bytes(), b"prior")
        cancel.set()
        with self.assertRaises(archive.BackupError):
            archive.save(self.path, self.password, payload(), cancel)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        self.assertEqual(self.path.read_bytes(), b"prior")

    def test_changed_archive_between_plan_and_apply_never_sent(self):
        original = archive.save(self.path, self.password, payload())
        archive.save(self.path, self.password, payload())
        with patch.object(archive, "exchange", side_effect=AssertionError), self.assertRaises(archive.BackupError):
            archive.operate(None, None, "apply", self.path, self.password, "", None, lambda _: None, original)

    @unittest.skipUnless(os.name == "posix", "SSH helper runs on POSIX")
    def test_real_in_memory_reader_handles_truncated_input_without_dispatch(self):
        source = archive.server_script("sys.modules['server_data'].serve()", archive.MODULES)
        request = records.encode({"length": 123, "digest": "invalid"})
        loader = "import sys; s=sys.stdin.buffer; exec(s.read(int(s.readline())))"
        result = subprocess.run([sys.executable, "-IB", "-c", loader], capture_output=True, check=True,
                                input=str(len(source)).encode() + b"\n" + source + request + b"\nshort", timeout=10)
        self.assertEqual(result.stdout.strip(), b"ERROR transfer")
        self.assertFalse(result.stderr)


class ServerDialogTests(DesktopUiCase):
    def test_offline_file_and_narrow_dialog(self):
        from setupvps.desktop.backup import ServerDialog
        from PySide6.QtWidgets import QPushButton

        for language, theme in (("ru", "dark"), ("en", "light"), ("ru", "light"), ("en", "dark")):
            next(a for a in self.window.language_menu.actions() if a.data() == language).trigger()
            self.window.set_theme(theme)
            self.button(self.window.page, "serverData")
            form = self.window.active_file_dialog
            self.assertIsInstance(form, ServerDialog)
            form.file.setText("/" + "example/" * 80 + "test.svbackup")
            form.error("test " * 400)
            form.resize(425, 320)
            self.app.processEvents()
            self.assertTrue(form.rect().contains(form.submit.geometry()))
            self.assertEqual(form.scroll.horizontalScrollBar().maximum(), 0)
            form.mode.setCurrentIndex(form.mode.findData("plan"))
            self.assertFalse(form.file.text())
            form.done_task("plan", dict(source=ID, versions=VERSIONS, apps=APPS, ports=[(443, "tcp")],
                                        clients=2, inbounds=3))
            self.assertFalse(form.confirm.isHidden())
            self.assertFalse(form.confirm.isChecked())
            self.assertFalse(form.findChild(QPushButton, "browse").isEnabled())
            form.reject()
        self.button(self.window, "restoreBackup")
        self.button(self.window.active_file_dialog, "checkServerFile")
        form = self.window.active_file_dialog
        self.assertIsNone(form.state)
        self.assertEqual(form.mode.currentData(), "verify")
        self.assertFalse(self.backend.network)
        form.reject()
