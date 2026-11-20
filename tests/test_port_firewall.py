import json
import tempfile
import unittest
from pathlib import Path

import vps_ports


class StackFixture:
    """Docker recreation and the firewall run in other processes on a real VPS."""

    def __init__(self, project):
        self.project = project
        self.active = self.published()
        self.allowed = self.active.copy()
        self.recreates = []
        self.interrupt = False

    def published(self):
        return set((self.project / vps_ports.PUBLISHED).read_text().splitlines())

    def ingress(self, action):
        if action == "--verify":
            assert self.allowed == self.published()
        else:
            self.allowed = self.published()

    def config(self, path, roles, entries):
        return {
            (p, proto, p, "")
            for p, proto in vps_ports.Block(path.read_bytes(), roles["inbound"]).entries
        }

    def up(self):
        self.recreates.append(self.allowed.copy())
        self.active = self.published()
        if self.interrupt:
            self.interrupt = False
            raise SystemExit("simulated power loss")

    def app_bindings(self, bindings):
        if self.active != {f"{p}/{proto}" for p, proto, _, _ in bindings}:
            raise ValueError("running container has different bindings")

    def database(self, expected=None):
        return ["container", "start"]

    def settings(self, roles, require_private=True):
        return "/"

    def health(self, port, path, entries):
        assert self.active == {f"{p}/{proto}" for p, proto in entries}

    def free(self, item):
        pass


class PortFirewallTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.project = Path(temp.name)
        (self.project / "compose.yaml").write_bytes(
            (Path(vps_ports.__file__).parent / "compose.yaml").read_bytes()
        )
        (self.project / "ports.json").write_text(
            json.dumps({"ssh": 22001, "panel": 22002, "inbound": 443})
        )
        (self.project / vps_ports.PUBLISHED).parent.mkdir(parents=True)
        vps_ports.write_list(self.project, {(443, "tcp")})
        self.stack = StackFixture(self.project)

    def manage(self, action, item=None):
        return vps_ports.manage(self.project, self.project, self.stack, action, item)

    def test_open_after_recreation_and_close_before_recreation(self):
        self.manage("add", (5300, "udp"))
        self.assertEqual(self.stack.allowed, {"443/tcp", "5300/udp"})
        self.manage("remove", (443, "tcp"))
        self.assertEqual(self.stack.recreates, [{"443/tcp"}, {"5300/udp"}])
        self.assertEqual(self.stack.allowed, {"5300/udp"})

    def test_interrupted_add_and_remove_recover_on_list(self):
        for action, item, during in [
            ("add", (5300, "udp"), {"443/tcp"}),
            ("remove", (443, "tcp"), set()),
        ]:
            self.stack.interrupt = True
            with self.assertRaises(SystemExit):
                self.manage(action, item)
            self.assertEqual(self.stack.allowed, during)
            self.assertEqual(self.manage("list"), [(443, "tcp")])
            self.assertEqual(self.stack.allowed, {"443/tcp"})
            self.assertFalse((self.project / vps_ports.JOURNAL).exists())
