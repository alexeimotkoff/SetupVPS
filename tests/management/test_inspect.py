"""Crash fixtures use real files and flock. Docker, SQL and nft observations are spies."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import vps_ports as ports
from tests.management.test_port_firewall import StackFixture


@unittest.skipUnless(os.name == "posix", "VPS installation lock uses flock")
class InspectionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = root = Path(folder.name)
        (root / "install.lock").touch()
        (root / "compose.yaml").write_bytes(Path(ports.__file__).with_name("compose.yaml").read_bytes())
        (root / "ports.json").write_text('{"ssh":22001,"panel":22002,"inbound":443}')
        (root / ports.PUBLISHED).parent.mkdir(parents=True)
        ports.write_list(root, {(443, "tcp")})
        self.stack = StackFixture(root)
        self.journal = root / ports.JOURNAL
        self.deletion = root / ("setup-vps-delete-" + "a" * 32 + ".json")
        self.allowed = lambda *_: {ports.parse_port(item) for item in self.stack.allowed}
        for name, value in (("DATA", root), ("PROJECT", root), ("firewall", self.allowed),
                            ("observe", self.observed), ("Stack", lambda _: self.stack)):
            mock = patch.object(ports, name, value)
            mock.start()
            self.addCleanup(mock.stop)

    def observed(self, roles):
        actual = {ports.parse_port(item) for item in self.stack.active}
        return actual, self.stack.database(), False

    def snapshot(self):
        files = {f: (f.read_bytes(), f.stat().st_mtime_ns) for f in self.root.rglob("*") if f.is_file()}
        return (files, self.stack.active.copy(), self.stack.allowed.copy(), self.stack.db_identity,
                self.stack.recreates.copy())

    def preview(self):
        before = self.snapshot()
        with patch.object(ports, "recover_deletions", side_effect=AssertionError), \
                patch.object(ports, "atomic", side_effect=AssertionError), \
                patch.object(self.stack, "ingress", side_effect=AssertionError):
            result = ports.diagnose(False)
            self.assertEqual(result, ports.diagnose(False))
        self.assertEqual(before, self.snapshot())
        self.assertNotIn("private", json.dumps(result))
        return result

    def crash(self, action):
        self.stack.interrupt = True
        item = (5300, "udp") if action == "add" else (443, "tcp")
        with self.assertRaises(SystemExit):
            ports.manage(self.root, self.root, self.stack, action, item)

    def test_clean_add_remove_and_repeated_recovery(self):
        self.assertEqual(self.preview()["status"], "clean")
        for action in ("add", "remove"):
            self.crash(action)
            result = self.preview()
            self.assertEqual(result["before"], ["443/tcp"])
            self.assertEqual(result["after"], ["443/tcp", "5300/udp"] if action == "add" else [])
            self.assertEqual(result["published"], result["docker"])
            self.assertEqual(result["status"], "pending")
            if action == "add":
                self.assertIn("firewall", result["conflicts"])
            self.assertEqual(ports.diagnose(True)["status"], "recovered")
            self.assertEqual(ports.diagnose(True)["status"], "clean")
            self.assertEqual(self.stack.allowed, {"443/tcp"})

    def test_legacy_and_changed_identity_and_concurrent_edit(self):
        self.crash("remove")
        record = json.loads(self.journal.read_bytes())
        record["postgres"] = [self.stack.db_container, "previous start"]
        self.journal.write_text(json.dumps(record))
        self.assertNotIn("database", self.preview()["conflicts"])
        self.stack.db_container = "b" * 64
        self.assertIn("database", self.preview()["conflicts"])
        self.assertEqual(ports.diagnose(True)["status"], "failed")
        self.assertEqual(self.stack.allowed, set())
        self.assertTrue(self.journal.exists())
        self.stack.db_container = record["postgres"][0]
        self.preview()
        path = self.root / "compose.yaml"
        new = path.read_bytes().replace(ports.END, b'      - "4430:4430/tcp"\n' + ports.END)
        path.write_bytes(new)
        self.assertEqual(ports.diagnose(True)["status"], "failed")
        self.assertEqual(path.read_bytes(), new)
        self.assertTrue(self.journal.exists())

    def test_combined_and_corrupt_journals(self):
        self.crash("add")
        self.deletion.write_text(json.dumps({
            "action": "inbound.delete", "owner": False, "sending": False, "close_ports": ["tcp"],
            "target": {"port": 443, "node_id": 0, "inbound_id": 5, "protocol": "trojan",
                       "tag": "private", "remark": "private"}}))
        self.assertEqual(self.preview()["deletions"], [["local", ["443/tcp"], False]])
        self.deletion.write_text("{private")
        self.journal.write_text("{private")
        self.assertIn("journal", self.preview()["conflicts"])
        self.assertEqual(ports.diagnose(True)["status"], "failed")
        self.assertTrue(self.journal.exists() and self.deletion.exists())

    def test_busy_or_absent_lock_never_created(self):
        with ports.installation_lock(self.root):
            self.assertEqual(self.preview()["status"], "busy")
        (self.root / "install.lock").unlink()
        self.assertEqual(self.preview()["status"], "unknown")
