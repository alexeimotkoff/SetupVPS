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
        "settings": [{"key": k, "value": v} for k, v in (
            ("webPort", "22002"), ("webBasePath", "/test/"), ("webListen", "0.0.0.0"),
            ("webDomain", "127.0.0.1"), ("secret", "private-fixture"))],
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

    def test_authenticated_preview_includes_source_and_roles_but_no_credentials(self):
        raw = payload()
        info = archive.save(self.path, self.password, raw)
        self.assertEqual(info.get("username"), "operator")
        self.assertEqual(info.get("roles"), ROLES)
        self.assertEqual(info.get("created"), gen.unpack(raw)[0]["created"])
        self.assertEqual(info.get("archive"), gen.digest(raw))
        self.assertNotIn("private", str(info))

    def test_incompatible_release_or_schema_stops_before_provisioning(self):
        for versions, reason in ((dict(VERSIONS, xray="0.0"), "version"), (VERSIONS, "schema")):
            archive.save(self.path, self.password, gen.manifest(ID, "operator", APPS, versions, ROLES, files()))
            with self.assertRaises(archive.BackupError) as error:
                archive.operate(None, None, "fresh", self.path, self.password, "", None, lambda _: None)
            self.assertEqual(str(error.exception), str(archive.failure(reason)))

    def test_panel_identity_is_target_local_even_if_only_one_panel_has_generated_it(self):
        for source_has, target_has in ((False, True), (True, False), (True, True)):
            source, target = database(), database()
            for data, exists, value in ((source, source_has, "source"), (target, target_has, "target")):
                data["counters"]["settings_id_seq"] = [20, True]
                for i, row in enumerate(data["rows"]["settings"]):
                    row["id"] = i + 1
                if exists:
                    data["rows"]["settings"].append({"key": "panelGuid", "id": 6, "value": value})
            records.adapt(source, target, "operator")
            values = [r["value"] for r in source["rows"]["settings"] if r["key"] == "panelGuid"]
            self.assertEqual(values, ["target"] if target_has else [])
            if target_has and not source_has:
                self.assertEqual(source["counters"]["settings_id_seq"], [21, True])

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

    def test_legacy_speedtest_and_manual_binary_do_not_block_server_backup(self):
        root = self.path.parent
        state = dict(installation=ID, username="operator", ports={"ssh": 22101}, apps=[], app_status={},
                     speedtest=True, verified=True)
        for name in ("installation", "username"):
            (root / name).write_text(state[name])
        (root / "ports.json").write_bytes(records.encode(state["ports"]))
        binary = root / "speedtest"
        binary.touch()
        with patch.object(ports, "command", return_value="installed 1.2.0.84-1") as query:
            self.assertEqual(gen.speedtest_version(), "1.2.0.84-1")
            query.assert_called_once()
        for saved in ({}, {"speedtest": "verified"}):
            (root / "applications.json").write_bytes(records.encode(dict(apps=list(saved), app_status=saved)))
            package = "config-files 1.1.0-1" if saved else RuntimeError()
            with patch.object(gen, "DATA", root), patch.object(gen, "Path", side_effect=lambda name:
                    binary if name == "/usr/local/bin/speedtest" else root / "missing"), \
                    patch.object(ports, "command", side_effect=[package, "Speedtest by Ookla 1.2.0.84 (test)"]):
                request = archive.server_request(state, "export")
                meta = gen.unpack(gen.export(request))[0]
                self.assertEqual(meta["versions"], {"speedtest": "1.2.0.84"})
                self.assertEqual(meta["apps"], {"speedtest": "verified"})
        (root / "applications.json").write_bytes(records.encode(dict(apps=[], app_status={})))
        with patch.object(gen, "DATA", root), patch.object(ports, "command", side_effect=AssertionError):
            request = archive.server_request(dict(state, speedtest_status="failed"), "export")
            self.assertEqual(gen.unpack(gen.export(request))[0]["apps"], {"speedtest": "failed"})
            request["apps"]["docker"] = "verified"
            with self.assertRaisesRegex(ValueError, "changed"):
                gen.components(request)

    def test_failed_speedtest_rechecked_after_successful_cli_retry(self):
        root = self.path.parent
        request = dict(installation=ID, username="operator", roles={"ssh": 22001}, apps={"speedtest": "verified"})
        for key in ("installation", "username"):
            (root / key).write_text(request[key])
        (root / "ports.json").write_bytes(records.encode(request["roles"]))
        (root / "applications.json").write_text('{"apps":["speedtest"],"app_status":{"speedtest":"failed"}}')
        with patch.object(gen, "DATA", root), patch.object(ports, "command", return_value="installed 1.2.0.84-1"):
            self.assertEqual(gen.unpack(gen.export(request))[0]["versions"]["speedtest"], "1.2.0.84-1")
            with patch.object(gen, "speedtest_version", side_effect=ValueError("version")), \
                    self.assertRaisesRegex(ValueError, "version"):
                gen.export(request)

    def test_ssh_and_speedtest_metadata_only(self):
        for apps, versions in (({}, {}), ({"speedtest": "verified"}, {"speedtest": "1.2.0"}),
                               ({"speedtest": "failed"}, {})):
            raw = gen.manifest(ID, "operator", apps, versions, {"ssh": 22101}, {})
            self.assertEqual(gen.unpack(raw)[1:], ({}, None, set()))
            with self.assertRaisesRegex(ValueError, "metadata"):
                remote.preflight({}, raw)

    def test_require_referenced_certificate_and_reject_pending_ownership(self):
        data = database()
        for path in ("/root/cert/missing.crt", "/tmp/bad", "/etc/x-ui/../../tmp/bad"):
            data["rows"]["settings"].append({"key": "webCertFile", "value": path})
            parts = {**files(), "postgres.json": records.encode(data)}
            with self.assertRaises(ValueError):
                gen.unpack(gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts))
            data["rows"]["settings"].pop()
        parts = files()
        parts["trojan-443.json"] = records.encode(dict(records.decode(parts["trojan-443.json"]), enabling=True))
        with self.assertRaisesRegex(ValueError, "pending"):
            gen.unpack(gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts))

    def test_lost_transfer_wrong_source_and_busy_session_preserve_old_file(self):
        self.path.write_bytes(b"prior")
        state = dict(installation=ID, username="different", alias="test")
        backend = SimpleNamespace(sshdir=self.path.parent / "ssh", is_connected=lambda *a: False)
        for error in (archive.failure("transfer"), None):
            with patch.object(archive, "exchange", return_value=payload(), side_effect=error), \
                    self.assertRaises(archive.BackupError):
                archive.operate(backend, state, "export", self.path, self.password, "", None, lambda _: None)
            self.assertEqual(self.path.read_bytes(), b"prior")
        backend.is_connected = lambda *a: True
        with patch.object(archive, "exchange", side_effect=AssertionError), self.assertRaises(archive.BackupError):
            archive.operate(backend, state, "undo", "", "", "", None, lambda _: None)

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
            backend = SimpleNamespace(is_connected=lambda *a: False)
            state = {"alias": "test", "installation": ID}
            archive.operate(backend, state, "apply", self.path, self.password, "", None, lambda _: None, original)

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
    def test_large_system_font_keeps_the_receipt_scroll_inside_the_tab(self):
        from PySide6.QtWidgets import QPushButton

        self.window.setStyleSheet(self.window.styleSheet() + "QPushButton { font-size: 16px; }")
        self.window.resize(800, 540)
        page = self.window.page
        page.tabs.setCurrentWidget(page.credentials_page)
        self.app.processEvents()
        self.app.processEvents()  # Settle the responsive button layout.
        self.assertEqual(self.window.scroll.verticalScrollBar().maximum(), 0)
        viewport = self.window.scroll.viewport()
        for name in ("serverData", "restoreServer", "verifyServer", "copyReceipt"):
            control = page.findChild(QPushButton, name)
            self.assertTrue(control.isVisible(), name)
            corner = control.mapTo(viewport, control.rect().bottomRight())
            self.assertTrue(viewport.rect().contains(corner), (name, corner, viewport.rect(), page.size()))

    def test_separate_actions_and_empty_workstation_entry(self):
        from PySide6.QtWidgets import QPushButton, QComboBox
        for name, action in (("serverData", "export"), ("restoreServer", "plan"), ("verifyServer", "verify")):
            self.button(self.window.page, name)
            dialog = self.window.active_file_dialog
            self.assertFalse(dialog.findChildren(QComboBox))
            self.assertEqual(dialog.action, action)
            if action != "verify":
                self.assertIn("192.0.2.10", dialog.info.text())
            dialog.reject()
        self.backend.states.clear()
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.assertIsNotNone(self.window.page.findChild(QPushButton, "restoreFresh"))
        self.button(self.window.page, "restoreFresh")
        self.assertEqual(self.window.active_file_dialog.action, "fresh")
        self.assertFalse(self.backend.network)

    def test_wrong_archive_type_offers_explicit_switch_without_network(self):
        self.button(self.window.page, "restoreServer")
        dialog = self.window.active_file_dialog
        dialog.file.setText("test.setupvps")
        dialog.submit.click()
        self.until(lambda: not self.window.busy)
        self.assertIn(".svbackup", dialog.message.text())
        self.assertIn(".setupvps", dialog.message.text())
        self.button(dialog, "openProfileBackup")
        self.assertEqual(self.window.active_file_dialog.file.text(), "test.setupvps")
        self.assertFalse(self.backend.network)

    def test_clean_wizard_uses_archive_and_waits_for_permission_after_preflight(self):
        from PySide6.QtWidgets import QPushButton

        def install(settings, progress, *, on_phase, guard):
            self.derived = settings
            self.confirmed = on_phase("confirm", "preflight")
            raise ConnectionError("controlled stop")

        with tempfile.TemporaryDirectory() as folder, patch.object(self.backend, "install", install):
            path = Path(folder) / "before.svbackup"
            key = profiles.password()
            archive.save(path, key, payload())
            schema = gen.digest(records.encode(database()["schema"]))
            self.button(self.window, "newVps")
            self.button(self.window.page, "restoreFresh")
            dialog = self.window.active_file_dialog
            dialog.file.setText(str(path))
            dialog.password.setText(key)
            with patch.dict(gen.SCHEMAS, {"3.12.0": schema}):
                dialog.submit.click()
                self.until(lambda: not self.window.busy)
                form = self.window.page
                form.host.setText("203.0.113.47")
                form.initial_port.setValue(2222)
                form.password.setText("synthetic-login")
                self.button(form, "nextStep")
                page = self.window.page
                confirm = page.findChild(QPushButton, "confirmRecovery")
                self.assertIsNotNone(confirm)
                try:
                    self.until(confirm.isVisible)
                    self.assertTrue(self.window.busy)
                    self.assertIn("203.0.113.47", page.address.text())
                    self.assertIn("3.12.0", page.plan.text())
                    self.assertFalse(hasattr(self, "confirmed"))
                    self.assertNotIn(key, repr(self.derived))
                    self.assertEqual(self.derived["username"], "operator")
                    self.assertEqual(self.derived["apps"], ["3x-ui"])
                    self.assertEqual(self.derived["vpn_port"], 443)
                    self.assertEqual(self.derived["initial_port"], 2222)
                    confirm.click()
                    self.until(lambda: not self.window.busy)
                    self.assertTrue(self.confirmed)
                    self.assertFalse(confirm.isVisible())
                    self.button(page, "retryInstallation")
                    self.until(confirm.isVisible)
                    self.button(page, "cancelRecovery")
                    self.until(lambda: not self.window.busy)
                    self.assertFalse(self.confirmed)
                    self.button(page, "retryInstall")
                    self.until(lambda: not self.window.busy)
                    self.assertIsNotNone(self.window.page.recovery)
                finally:
                    if self.window.busy:
                        self.window.close()

    def test_partial_generation_never_offers_acceptance(self):
        from PySide6.QtWidgets import QPushButton
        with patch.object(archive, "operate", return_value={"phase": "loading", "actions": ["undo"]}):
            self.button(self.window.page, "restoreStatus")
            self.until(lambda: not self.window.busy)
        dialog = self.window.active_file_dialog
        self.assertFalse(dialog.findChild(QPushButton, "keepRestore").isVisible())
        self.button(dialog, "undoRestore")
        self.assertFalse(dialog.confirm.isChecked())
        self.assertTrue(dialog.confirm.isVisible())
        dialog.submit.click()
        self.assertTrue(dialog.message.isVisible())

    def test_close_and_second_submit_during_export(self):
        active, release = threading.Event(), threading.Event()

        def working(*args):
            active.set()
            release.wait(5)
            return {}

        self.button(self.window.page, "serverData")
        form = self.window.active_file_dialog
        form.file.setText("test.svbackup")
        form.confirm.setChecked(True)
        with patch.object(archive, "operate", side_effect=working) as job:
            form.submit.click()
            try:
                self.until(active.is_set)
                form.submit.click()
                form.reject()
                self.assertTrue(form.isVisible())
                self.window.close()
                self.assertTrue(self.window.busy)
                self.assertFalse(form.cancel.is_set())
                job.assert_called_once()
            finally:
                release.set()
            self.until(lambda: self.window.closed and not self.window.busy)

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
            form.reject()
            self.button(self.window.page, "restoreServer")
            form = self.window.active_file_dialog
            self.assertFalse(form.file.text())
            form.done_task("plan", dict(source=ID, versions=VERSIONS, apps=APPS, ports=[(443, "tcp")],
                                        created=1700000000, username="operator", roles=ROLES,
                                        clients=2, inbounds=3))
            self.assertFalse(form.confirm.isHidden())
            self.assertFalse(form.confirm.isChecked())
            self.assertFalse(form.findChild(QPushButton, "browse").isEnabled())
            form.reject()
            self.button(self.window.page, "verifyServer")
            form = self.window.active_file_dialog
            self.assertTrue(form.password.isEnabled())
            self.assertTrue(form.findChild(QPushButton, "browse").isEnabled())
            form.reject()
        self.button(self.window, "restoreBackup")
        self.button(self.window.active_file_dialog, "checkServerFile")
        form = self.window.active_file_dialog
        self.assertIsNone(form.state)
        self.assertEqual(form.action, "verify")
        self.assertFalse(self.backend.network)
        form.reject()

@unittest.skipUnless(os.name == "posix", "The server runs on POSIX")
class RecoveryFailures(unittest.TestCase):
    """Real file moves, flock and restart from disk. Stand-ins for Docker and the SQL catalog."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.raw = payload()
        self.request = dict(installation=ID, username="operator", roles=ROLES, apps=APPS, path="/test/")
        self.active, self.previous = root / gen.ACTIVE, root / gen.PREVIOUS
        self.catalog = {"xui": "1"}
        self.ident = {"container": "postgres", "started": "now", "database": "123|1"}
        self.started, self.cut = True, None
        self.original = files()
        self.original.pop("postgres.json")
        self.original["db/settings"] = b"old"
        self.original["cert/site.crt"] = b"old"
        self.original["trojan-443.json"] = b'{"address":"192.0.2.9","tag":"old","email":"old"}'
        for name, value in self.original.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(value)
        (root / "install.lock").touch()
        (root / "public-ip").write_text("192.0.2.11")
        self.enter(patch.multiple(remote, DATA=root, PROJECT=root, ACTIVE=self.active, PREVIOUS=self.previous))
        self.enter(patch.multiple(gen, DATA=root, PROJECT=root))
        self.enter(patch.object(ingress, "CONFIG", root / "ingress.nft"))
        self.enter(patch.object(ports, "Stack", return_value=self))
        self.enter(patch.object(ports, "inspect_locked", return_value={"status": "clean"}))
        self.enter(patch.object(gen, "components", return_value=(self, VERSIONS)))
        self.enter(patch.object(gen, "verify_panel", side_effect=lambda *a: self.interrupt("verify")))
        self.enter(patch.object(records, "sql", side_effect=self.query))
        self.enter(patch.object(records, "populate", side_effect=lambda *a: self.interrupt("import")))
        self.snapshot = self.enter(patch.object(records, "snapshot", return_value=database()))
        self.login = self.enter(patch.object(records, "current_login", return_value=("private-fixture", "/test/")))
        rename = remote.rename

        def replace(source, dest):
            rename(source, dest)
            self.interrupt(dest.name)

        self.enter(patch.object(remote, "rename", side_effect=replace))

    def enter(self, mock):
        result = mock.start()
        self.addCleanup(mock.stop)
        return result

    def interrupt(self, label):
        if self.cut == label:
            self.cut = None
            raise SystemExit(75)

    def query(self, container, database, query):
        self.assertEqual((container, database), ("postgres", "postgres"))
        parts = query.rstrip(";").split()
        if query.startswith("SELECT system_identifier"):
            return "123"
        if query.startswith("SELECT oid"):
            return self.catalog.get(query.split("'")[1], "")
        if parts[0] == "CREATE":
            self.catalog[parts[2]] = "2"
            self.interrupt("create")
        elif parts[0] == "ALTER":
            self.assertNotIn(parts[-1], self.catalog)
            self.catalog[parts[-1]] = self.catalog.pop(parts[2])
            self.interrupt("switch" if parts[2] == "xui" else "activated")
        elif parts[0] == "DROP":
            self.assertNotEqual(parts[2], "xui")
            self.catalog.pop(parts[2])
        else:
            self.fail("unexpected statement")

    def inspect(self, name):
        if name == "3xui" and not self.started:
            raise RuntimeError("stopped")
        return {"id": name}

    def database(self, expected=None):
        value = dict(self.ident, database="123|" + self.catalog["xui"])
        if expected is not None:
            self.assertEqual(expected, value)
        return value

    def settings(self, roles):
        return "/test/"

    def ingress(self, action):
        self.assertEqual(action, "--sync")

    def compose(self, *args, **kwargs):
        self.assertEqual(args[0], "stop")
        self.started = False
        self.interrupt("stop")

    def up(self):
        self.started = True
        self.interrupt("start")

    def health(self, port, path, managed):
        self.assertTrue(self.started)
        self.assertEqual((self.root / gen.PUBLICATIONS).read_bytes(), ports.port_text(managed).encode())

    def call(self, action, expected=None):
        if action in ("undo", "keep") and expected is None:
            expected = records.decode(self.call("status")).get("token")
        return remote.execute(dict(self.request, action=action, expected=expected), self.raw)

    def unchanged(self):
        self.assertEqual(self.catalog, {"xui": "1"})
        self.assertTrue(self.started)
        self.assertEqual(gen.read_files(), self.original)
        self.assertFalse(self.active.exists() or self.previous.exists() or list(self.root.glob(".restore-*")))
        with ports.installation_lock(self.root, mode="rb"):
            pass

    def test_restored_trojan_share_address_tracks_the_target_without_rewriting_custom_routes(self):
        old, new = "4000:5376:706e::27", "4000:5376:706e::28"
        # 3x-ui stores IPv6 share addresses in brackets. The owner uses raw IPs.
        previous = f"[{old}]"
        (self.root / "public-ip").write_text(new)
        source = database()
        inbound = dict(id=5, port=443, protocol="trojan", node_id=None, tag="managed",
                       share_addr_strategy="custom", share_addr=previous)
        source["rows"]["inbounds"] = [inbound, dict(inbound, id=6, port=444, tag="manual"),
                                      dict(inbound, id=7, port=445, tag="edited", share_addr="vpn.example.org"),
                                      dict(inbound, id=8, port=446, tag="other", share_addr_strategy="listen"),
                                      dict(inbound, id=9, port=447, tag="ipv4", share_addr="1.1.1.1")]
        source["schema"]["tables"]["inbounds"] = [[key, "text"] for key in inbound]
        self.snapshot.return_value = source
        parts = files()
        parts["postgres.json"] = records.encode(source)
        parts["trojan-447.json"] = records.encode(dict(address="1.1.1.1", tag="ipv4", email="private"))
        for port, tag in ((443, "managed"), (445, "edited"), (446, "other")):
            parts[f"trojan-{port}.json"] = records.encode(dict(address=old, tag=tag, email="private"))
        raw = gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, parts)
        target = dict(self.request, installation="ce7e5633-0214-4cae-b12f-396e4a6246da")
        _, _, _, _, staged, data, _ = remote.preflight(target, raw)
        self.assertEqual(records.decode(staged["trojan-443.json"])["address"], new)
        self.assertEqual([row["share_addr"] for row in data["rows"]["inbounds"]],
                         [f"[{new}]", previous, "vpn.example.org", previous, f"[{new}]"])
        self.assertEqual(data["rows"]["client_inbounds"], source["rows"]["client_inbounds"])
        self.assertEqual(data["rows"]["clients"], source["rows"]["clients"])
        self.assertEqual(gen.unpack(raw)[2]["rows"]["inbounds"][0]["share_addr"], previous)

        # IPv4 is advertised without brackets, including on a change of family.
        (self.root / "public-ip").write_text("8.8.8.8")
        staged, data = remote.preflight(target, raw)[4:6]
        self.assertEqual(records.decode(staged["trojan-443.json"])["address"], "8.8.8.8")
        self.assertEqual(data["rows"]["inbounds"][0]["share_addr"], "8.8.8.8")

        # On the original VPS a custom address may point at a NAT gateway.
        for request, address in ((self.request, new), (target, "10.0.0.2")):
            (self.root / "public-ip").write_text(address)
            staged, data = remote.preflight(request, raw)[4:6]
            self.assertEqual(records.decode(staged["trojan-443.json"])["address"], old)
            self.assertEqual(data["rows"]["inbounds"][0]["share_addr"], previous)

    def test_restart_after_each_destructive_step_and_during_rollback(self):
        for step in ("stop", "create", "import", "prior-db", "db", "prior-cert", "cert",
                     "switch", "activated", "start", "verify"):
            with self.subTest(step=step):
                ready = self.call("plan")
                self.cut = step
                with self.assertRaises(SystemExit):
                    self.call("apply", ready.decode())
                self.assertTrue(self.active.is_file())
                with self.assertRaises(ports.OperatorError):
                    self.call("export")
                if step == "activated":
                    self.cut = "failed-db"
                    with self.assertRaises(SystemExit):
                        self.call("undo")
                self.assertEqual(self.call("undo"), b"rolled-back")
                self.unchanged()

    def test_status_distinguishes_uncertain_commit_and_rejects_stale_confirmation(self):
        self.assertEqual(records.decode(self.call("status")), {})
        ready = self.call("plan")
        self.cut = "activated"
        with self.assertRaises(SystemExit):
            self.call("apply", ready.decode())
        partial = records.decode(self.call("status"))
        self.assertEqual(partial["actions"], ["undo"])
        with self.assertRaises((ValueError, ports.OperatorError)):
            self.call("keep", partial["token"])
        self.call("undo", partial["token"])
        self.unchanged()
        self.call("apply", self.call("plan").decode())
        current = records.decode(self.call("status"))
        self.assertEqual(current["actions"], ["undo", "keep"])
        self.assertEqual(current["archive"], gen.digest(self.raw))
        for action in ("undo", "keep"):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.call(action, partial["token"])
        self.assertTrue(self.previous.exists())
        self.call("keep", current["token"])
        self.assertEqual(records.decode(self.call("status")), {})

    def test_interruption_before_publishing_verified_generation_cannot_finish_the_wizard(self):
        self.call("apply", self.call("plan").decode())
        self.previous.replace(self.active)
        status = records.decode(self.call("status"))
        self.assertEqual(status["actions"], ["undo"])
        self.assertNotEqual(status["phase"], "verified")
        self.call("undo", status["token"])
        self.unchanged()

    def change_login(self):
        from copy import deepcopy
        self.request.update(path="/moved/", password="current")
        previous, current = database(), database()
        user, route = records.login_rows(current, "operator")
        user["password"], route["value"] = "changed", "/moved/"
        self.login.return_value = ("changed", "/moved/")

        def read(container, name="xui"):
            return deepcopy(previous if self.catalog[name] == "1" else current)

        def write(container, name, username, password, path):
            self.assertEqual(self.catalog["xui"], "2")
            self.assertEqual(self.catalog[name], "1")
            user, route = records.login_rows(previous, username)
            user["password"], route["value"] = password, path

        def verify(stack, request):
            user, route = records.login_rows(read("postgres"), request["username"])
            self.assertEqual((user["password"], route["value"]), ("changed", "/moved/"))

        self.snapshot.side_effect = read
        self.enter(patch.object(gen, "verify_panel", side_effect=verify))
        self.enter(patch.object(gen.panel_api, "verify_login"))
        return self.enter(patch.object(records, "write_login", side_effect=write))

    def test_undo_preserves_changed_panel_login_and_reopens_ports(self):
        self.call("apply", self.call("plan").decode())
        write = self.change_login()
        with patch.object(gen.panel_api, "verify_login", side_effect=ValueError("account")), \
                self.assertRaisesRegex(ValueError, "account"):
            self.call("undo")
        self.assertTrue(self.previous.exists() and self.started)
        self.assertEqual((self.root / gen.PUBLICATIONS).read_bytes(), self.original[gen.PUBLICATIONS])
        write.assert_not_called()
        self.call("undo")
        write.assert_called_once()
        self.unchanged()

    def test_fresh_status_and_undo_require_the_original_plan_even_for_the_same_archive(self):
        plan = self.call("plan").decode()
        self.call("apply", plan)
        token = records.decode(self.call("status"))["token"]
        self.request.update(fresh=gen.digest(self.raw), plan="0" * 64)
        for action in ("status", "undo"):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.call(action, token)
        self.assertTrue(self.started and self.previous.is_file())
        self.assertEqual(self.catalog["xui"], "2")
        self.request["plan"] = plan
        self.call("undo", token)
        self.unchanged()

    def test_lost_undo_reply_requires_matching_archive_plan_and_original_database(self):
        plan = self.call("plan").decode()
        self.call("apply", plan)
        self.request.update(fresh=gen.digest(self.raw), plan=plan)
        self.call("undo")
        self.assertEqual(records.decode(self.call("status"))["phase"], "rolled-back")
        self.catalog["xui"] = "3"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.call("status")
        self.request["plan"] = "0" * 64
        self.assertEqual(records.decode(self.call("status")), {})

    def test_successful_generation_retained_until_undo_or_keep(self):
        for choice in ("undo", "keep"):
            self.assertEqual(self.call("apply", self.call("plan").decode()), b"verified")
            self.assertEqual(self.catalog["xui"], "2")
            self.assertTrue(self.previous.is_file())
            with self.assertRaisesRegex(ValueError, "previous"):
                self.call("plan")
            self.call(choice)
            if choice == "undo":
                self.unchanged()
            else:
                self.assertEqual(self.catalog, {"xui": "2"})
                self.assertFalse(self.previous.exists())
                self.assertEqual((self.root / "cert/site.crt").read_bytes(), b"private-cert")
                with self.assertRaisesRegex(ValueError, "absent"):
                    self.call("undo")

    def test_shutdown_chart_history_is_local_to_each_generation(self):
        metrics = self.root / "db/system_metrics.gob"
        metrics.write_bytes(b"old")
        ready = self.call("plan").decode()
        metrics.write_bytes(b"updated")
        self.assertEqual(self.call("apply", ready), b"verified")
        self.assertFalse(metrics.exists())
        self.call("undo")
        self.assertEqual(metrics.read_bytes(), b"updated")
        self.unchanged()
        with self.assertRaisesRegex(ValueError, "files"):
            gen.filename("db/system_metrics.gob")

    def test_another_payload_or_missing_rollback_cannot_replace_the_target(self):
        token = self.call("plan").decode()
        self.raw = gen.manifest(ID, "operator", APPS, VERSIONS, ROLES, {**files(), "db/new": b"changed"})
        with self.assertRaisesRegex(ValueError, "changed"):
            self.call("apply", token)
        self.unchanged()
        self.call("apply", self.call("plan").decode())
        current = records.decode(self.call("status"))
        previous = next(self.root.glob(".restore-*/prior-db"))
        previous.rename(previous.with_name("missing"))
        for action in ("status", "undo", "keep"):
            with self.assertRaisesRegex(ValueError, "changed"):
                self.call(action, current["token"])
        self.assertTrue(self.started)
        self.assertEqual(self.catalog["xui"], "2")

    def test_settings_and_certificate_changes_invalidate_preview(self):
        for name in ("db/settings", "cert/site.crt"):
            with self.subTest(name=name):
                ready = self.call("plan").decode()
                (self.root / name).write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "changed"):
                    self.call("apply", ready)
                self.assertEqual((self.root / name).read_bytes(), b"changed")
                (self.root / name).write_bytes(self.original[name])
                self.unchanged()

    def test_unavailable_database_automatic_rollback_and_stale_preview(self):
        ready = self.call("plan").decode()
        with patch.object(records, "populate", side_effect=ConnectionError), \
                self.assertRaisesRegex(ValueError, "^reverted-loading$"):
            self.call("apply", ready)
        for phase in remote.PHASES:
            self.assertIn("reverted-" + phase, archive.ERRORS)
        self.unchanged()
        self.snapshot.return_value["rows"]["clients"][0]["email"] = "changed"
        with self.assertRaisesRegex(ValueError, "changed"):
            self.call("apply", ready)
        self.unchanged()

    def test_concurrent_operation_pending_journal_and_port_conflict(self):
        with ports.installation_lock(self.root, mode="rb"), self.assertRaises(ports.OperatorError):
            self.call("plan")
        marker = self.root / ports.JOURNAL
        marker.write_text("invalid")
        with self.assertRaisesRegex(ValueError, "pending"):
            self.call("undo")
        self.assertEqual(marker.read_text(), "invalid")
        self.request["roles"] = dict(ROLES, ssh=443)
        with self.assertRaisesRegex(ValueError, "port"):
            self.call("plan")
        self.unchanged()

    def test_export_restarts_after_failed_read_and_never_uses_pending_state(self):
        with patch.object(ports, "command") as command, patch.object(records, "snapshot", side_effect=ConnectionError):
            with self.assertRaises(ConnectionError):
                self.call("export")
            commands = [c.args[0][:2] for c in command.call_args_list]
            self.assertEqual(commands, [["systemd-run", "--quiet"], ["docker", "stop"],
                                        ["docker", "start"], ["systemctl", "stop"]])
        self.unchanged()
        self.active.write_text("invalid")
        with patch.object(ports, "DATA", self.root):
            self.assertEqual(ports.diagnose(True), {"status": "restore"})
        with self.assertRaises(ports.OperatorError):
            self.call("export")
        self.assertEqual(self.active.read_text(), "invalid")

    def test_unavailable_docker_panel_and_postgres_do_not_stop_the_source(self):
        for error in (OSError, TimeoutError, ConnectionError):
            with patch.object(gen, "components", side_effect=error), patch.object(ports, "command") as command:
                with self.assertRaises(error):
                    self.call("export")
                command.assert_not_called()
                self.unchanged()
