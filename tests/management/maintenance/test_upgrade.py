import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps.desktop.maintenance import upgrade as client
from setupvps.server import provision, provision_3xui, vps_ports as ports
from setupvps.server.standalone import generation as gen, records, server_data, upgrade
from tests.management import test_server_data as fixtures


class Contract(unittest.TestCase):
    def test_required_versions_use_the_inspected_container_when_the_optional_probe_times_out(self):
        image, container = "sha256:" + "a" * 64, "b" * 64
        stack = ports.Stack.__new__(ports.Stack)
        stack.inspect = lambda service: {"id": container}

        def delayed(*args, **kwargs):
            if kwargs.get("timeout") == 3:
                raise subprocess.TimeoutExpired("docker compose", 3)
            self.fail("expected version reads on the inspected container")

        stack.compose = delayed
        self.assertIsNone(stack.panel_version())
        for version in (upgrade.OLD, upgrade.NEW):
            core = upgrade.release(version).XRAY_VERSION
            with self.subTest(version=version), patch.object(
                ports, "command", side_effect=[image, image, version, "Xray " + core]
            ) as command:
                upgrade.live_versions(stack, version, image)
                self.assertEqual(command.call_args_list[2].args[0], ["docker", "exec", container, "/app/x-ui", "-v"])
                self.assertEqual(command.call_args_list[3].args[0][:3], ["docker", "exec", container])

    def test_mandatory_versions_reject_mismatch_and_incomplete_output(self):
        image = "sha256:" + "a" * 64
        stack = SimpleNamespace(inspect=lambda service: {"id": "b" * 64})
        for seen, panel, core, reason in (
            ("other", upgrade.NEW, "Xray " + provision.XRAY_VERSION, "image"),
            (image, upgrade.OLD, "Xray " + provision.XRAY_VERSION, "version"),
            (image, upgrade.NEW, "Xray " + provision_3xui.PREVIOUS_XRAY, "version"),
            (image, upgrade.NEW, "Xray", "version"),
        ):
            stack.panel_version = lambda value=panel: value
            stack.compose = lambda *args, value=core: value
            with self.subTest(image=seen, panel=panel, core=core), patch.object(
                ports, "command", side_effect=[seen, image, panel, core]
            ), self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                upgrade.live_versions(stack, upgrade.NEW, image)

    def test_isolated_bundled_payload_loads_all_dependencies(self):
        source = client.script().split(b"sys.modules['upgrade'].serve(")[0]
        subprocess.run([sys.executable, "-IuB", "-c", "import sys; exec(sys.stdin.buffer.read())"],
                       input=source + b"assert sys.modules['upgrade'].NEW == '3.12.0'", check=True)

    def test_no_confirmation_without_proof_and_no_remote_error_text(self):
        proc = SimpleNamespace(stdin=io.BytesIO(), wait=lambda: 0)
        for actual in (True, False):
            proc.stdout = io.BytesIO(b'STEP proof\nRESULT {"phase":"error","code":"reverted"}\n')
            self.assertEqual(client.exchange(proc, lambda: actual, lambda _: None)["code"], "reverted")
        self.assertEqual(proc.stdin.getvalue(), b"confirmed\nfailed\n")
        proc.stdout = io.BytesIO(b"STEP unsafe-message\n")
        with self.assertRaisesRegex(ValueError, "^transfer$"):
            client.exchange(proc, self.fail, self.fail)

    def test_reject_changed_data_and_unknown_layout(self):
        data = fixtures.database()
        fingerprint = upgrade.protected(data)
        for table in sorted(records.REQUIRED):
            other = fixtures.database()
            other["rows"][table].pop(0)
            self.assertNotEqual(upgrade.protected(other), fingerprint)
        with self.assertRaisesRegex(ValueError, "schema"):
            upgrade.validate(data, upgrade.OLD)
        other = fixtures.database()
        other["schema"]["tables"]["clients"].reverse()
        with self.assertRaisesRegex(ValueError, "schema"):
            gen.align_columns(data, other, upgrade.NEW)

    def test_insufficient_ram_swap_and_space(self):
        with patch.object(Path, "read_text") as read, patch.object(ports, "command", return_value="/docker"), \
                patch.object(upgrade.shutil, "disk_usage", return_value=SimpleNamespace(free=2**20)):
            for ram, swap, reason in ((1, 2000000, "memory"), (600000, 0, "memory"), (2000000, 0, "space")):
                read.return_value = f"MemAvailable: {ram} kB\nSwapFree: {swap} kB\n"
                with self.assertRaisesRegex(ValueError, reason):
                    upgrade.resources()


@unittest.skipUnless(os.name == "posix", "Real server locks and file moves require POSIX")
class Checkpoints(unittest.TestCase):
    def setUp(self):
        # Share the restore suite's SQL catalog and real filesystem.
        self.f = f = fixtures.RecoveryFailures()
        self.addCleanup(f.doCleanups)
        f.setUp()
        f.request["db"] = "fixture"
        self.steps = []
        self.template = f.original["compose.yaml"].decode()
        old = self.template.replace(provision.IMAGE, provision_3xui.PREVIOUS_IMAGE).encode()
        f.original["compose.yaml"] = old
        (f.root / "compose.yaml").write_bytes(old)
        (f.root / "src/.git").mkdir(parents=True)
        for name in ("built", "panel-configured", "Dockerfile.setup"):
            (f.root / name).write_text(provision_3xui.PREVIOUS_COMMIT)
        for name in ("installation", "username"):
            (f.root / name).write_text(f.request[name])
        versions = dict(fixtures.VERSIONS, xray=provision_3xui.PREVIOUS_XRAY)
        versions["3x-ui"] = upgrade.OLD
        self.components = f.enter(patch.object(gen, "components", return_value=(f, versions)))
        self.source = f.enter(patch.object(provision.ProvisionHost, "panel_source", create=True))
        self.known = f.enter(patch.object(gen, "known_schema", return_value=True))
        self.stage = f.enter(patch.object(upgrade, "stage_release", side_effect=self.stage_release))
        self.migrate = f.enter(patch.object(upgrade, "migrate"))
        f.enter(patch.object(ports, "command"))
        for name, result in (("listeners", ["443/tcp"]), ("resources", None), ("security", None),
                             ("live_versions", None), ("image_id", "image"), ("copy_live", None)):
            f.enter(patch.object(upgrade, name, return_value=result))

    def stage_release(self, folder):
        (folder / "src").mkdir()
        (folder / "Dockerfile.setup").write_text(provision.COMMIT)
        return "image"

    def run_step(self, action="check", plan=None, proof=True):
        def notify(phase):
            self.steps.append(phase)
            self.f.interrupt(phase)
            return proof

        request = dict(self.f.request, action=action, expected=plan and plan["token"])
        return upgrade.execute(request, self.template, notify)

    def original(self):
        self.f.unchanged()
        self.assertTrue((self.f.root / "src/.git").is_dir())
        for name in ("built", "panel-configured", "Dockerfile.setup"):
            self.assertEqual((self.f.root / name).read_text(), provision_3xui.PREVIOUS_COMMIT)

    def test_cut_after_every_checkpoint_and_each_rename(self):
        for step in (*upgrade.PHASES[:-2], "stop", "create", "prior-db", "cert", "src", "prior-Dockerfile.setup",
                     "switch", "activated", "start"):
            with self.subTest(step=step):
                self.f.cut = step
                with self.assertRaises(SystemExit):
                    self.run_step("apply", self.run_step())
                self.assertEqual(self.run_step()["phase"], "interrupted")
                with self.assertRaises(ports.OperatorError):
                    self.f.call("export")
                with self.assertRaisesRegex(ValueError, "upgrade"):
                    self.f.call("undo")
                if step == "activated":
                    self.f.cut = "rollback"
                    with self.assertRaises(SystemExit):
                        self.run_step("undo", self.run_step())
                self.assertEqual(self.run_step("undo", self.run_step())["phase"], "restored")
                self.original()

    def test_download_backup_migration_start_and_pc_errors_then_retry(self):
        for failure, reason in (("download", "image"), ("corrupt", "backup"), ("missing", "backup"),
                                ("migration", "reverted"), ("startup", "reverted"), ("login", "reverted")):
            with self.subTest(failure=failure):
                self.steps.clear()
                plan = self.run_step()
                up, unpack = self.f.up, gen.unpack

                def start():
                    if failure == "startup" and self.f.catalog["xui"] == "2":
                        raise RuntimeError
                    up()

                def verify(raw):
                    if failure in ("missing", "corrupt"):
                        raise ValueError("backup")
                    return unpack(raw)

                self.stage.side_effect = ValueError("image") if failure == "download" else self.stage_release
                self.migrate.side_effect = [None, RuntimeError()] if failure == "migration" else None
                with patch.object(gen, "unpack", verify), patch.object(self.f, "up", start):
                    with self.assertRaisesRegex(ValueError, reason):
                        self.run_step("apply", plan, failure != "login")
                if reason != "reverted":
                    self.assertNotIn("stopping", self.steps)
                self.original()
        self.assertEqual(self.run_step("apply", self.run_step())["phase"], "upgraded")
        self.assertEqual(self.run_step()["phase"], "retained")
        self.assertEqual(self.run_step("undo", self.run_step())["phase"], "restored")
        self.original()

    def test_manual_rollback_requires_intact_prior_database_archive_files_and_image(self):
        self.run_step("apply", self.run_step())
        f = self.f
        folder = next(f.root.glob(".restore-*"))
        plan = self.run_step()
        for filename in ("rollback.data", "prior-cert/site.crt", "prior-db/settings"):
            file = folder / filename
            raw = file.read_bytes()
            for corruption in ("missing", "corrupt"):
                with self.subTest(filename=filename, corruption=corruption):
                    if corruption == "missing":
                        file.unlink()
                    else:
                        file.write_bytes(raw + b"bad")
                    with self.assertRaisesRegex(ValueError, "backup"):
                        self.run_step("undo", plan)
                    self.assertTrue(f.started and f.previous.is_file() and not f.active.exists())
                    self.assertEqual(f.catalog["xui"], "2")
                    file.write_bytes(raw)
        with patch.object(upgrade, "image_id", return_value="changed"), self.assertRaisesRegex(ValueError, "image"):
            self.run_step("undo", plan)
        altered = fixtures.database()
        altered["rows"]["clients"][0]["email"] = "different"
        with patch.object(records, "snapshot", return_value=altered), self.assertRaisesRegex(ValueError, "backup"):
            self.run_step("undo", plan)
        self.assertTrue(f.started and f.previous.is_file() and not f.active.exists())
        self.run_step("undo", plan)
        self.original()

    def test_undo_keeps_current_administrator_and_path(self):
        self.run_step("apply", self.run_step())
        write = self.f.change_login()
        self.assertEqual(self.run_step("undo", self.run_step())["phase"], "restored")
        write.assert_called_once()
        self.original()

    def test_unreadable_new_version_still_offers_a_validated_rollback(self):
        self.run_step("apply", self.run_step())
        with patch.object(upgrade, "live_versions", side_effect=ValueError("version")):
            report = self.run_step()
            self.assertEqual(report["phase"], "interrupted")
            with self.assertRaisesRegex(ValueError, "version"):
                self.run_step("keep", report)
        self.assertEqual(self.run_step("undo", report)["phase"], "restored")
        self.original()

    def test_stopped_new_panel_offers_only_a_validated_rollback(self):
        self.run_step("apply", self.run_step())
        f = self.f
        write = f.change_login()
        f.started = False
        (f.root / "applications.json").write_bytes(records.encode({"settings_digests": {"3x-ui": "a" * 64}}))
        with patch.object(upgrade, "live_versions", side_effect=lambda stack, *_: stack.inspect("3xui")):
            report = self.run_step()
            self.assertEqual(report["phase"], "interrupted")
            with self.assertRaises(RuntimeError):
                self.run_step("keep", report)
            with self.assertRaisesRegex(ValueError, "account"):
                self.run_step("undo", report)
            write.assert_not_called()
            f.request["access"] = "a" * 64
            self.assertEqual(self.run_step("undo", report)["phase"], "restored")
            write.assert_called_once()
        self.original()

    def test_stale_review_keep_noop_lock_and_identity(self):
        plan = self.run_step()
        with self.assertRaisesRegex(ValueError, "changed"):
            self.run_step("apply", dict(plan, token="0" * 64))
        with ports.installation_lock(self.f.root, mode="rb"), self.assertRaises(ports.OperatorError):
            self.run_step()
        self.assertEqual(self.run_step("apply", plan)["phase"], "upgraded")
        self.assertEqual(self.run_step("keep", self.run_step())["phase"], "kept")
        self.assertEqual(self.f.catalog, {"xui": "2"})
        self.components.return_value = self.f, fixtures.VERSIONS
        self.assertEqual(self.run_step()["phase"], "current")
        self.assertEqual(self.run_step("apply", plan)["phase"], "current")
        self.stage.assert_called_once()
        (self.f.root / "installation").write_text("different")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.run_step()
