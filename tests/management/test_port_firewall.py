import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import vps_ports


class ComposeCompatibilityTests(unittest.TestCase):
    def test_panel_version_is_optional_and_has_a_short_deadline(self):
        stack = vps_ports.Stack.__new__(vps_ports.Stack)
        calls = []

        def compose(*args, **kwargs):
            calls.append((args, kwargs))
            if isinstance(result, Exception):
                raise result
            return result

        stack.compose = compose
        for result in ("3.3.1", RuntimeError("unavailable"), TimeoutError(), OSError()):
            with self.subTest(result=result):
                self.assertEqual(stack.panel_version(), result if isinstance(result, str) else None)
                self.assertEqual(calls[-1], (("exec", "-T", "3xui", "/app/x-ui", "-v"), {"timeout": 3}))
        self.assertEqual(len(calls), 4)

    def test_selects_by_project_support_even_without_a_version_string(self):
        model = '{"services":{"3xui":{},"postgres":{}}}'
        for plugin, expected in ((model, ("docker", "compose")), ("not json", ("docker-compose",)),
                                 ('{"services":{}}', ("docker-compose",)), (None, ("docker-compose",))):
            def run(args, **kwargs):
                if args[-3:] == ["config", "--format", "json"]:
                    if args[0] == "docker-compose":
                        return model
                    if plugin is None:
                        raise RuntimeError("no plugin")
                    return plugin
                if args[-3:] == ["ps", "-q", "postgres"]:
                    return "a" * 64
                raise AssertionError(args)

            with self.subTest(plugin=plugin):
                stack = vps_ports.Stack(Path("project"), runner=run)
                self.assertEqual(stack.cli, expected)

    def test_unusable_compose_stops_after_read_only_checks(self):
        def run(args, **kwargs):
            if args[-3:] == ["config", "--format", "json"]:
                return '{"services":{"3xui":{},"postgres":{}}}'
            if args[-3:] == ["ps", "-q", "postgres"]:
                raise RuntimeError("engine unavailable")
            raise AssertionError(args)

        with self.assertRaises(RuntimeError):
            vps_ports.Stack(Path("project"), runner=run)


class StackFixture(vps_ports.Stack):
    """Docker recreation and the firewall run in other processes on a real VPS."""

    def __init__(self, project):
        self.project = project
        self.active = self.published()
        self.allowed = self.active.copy()
        self.recreates = []
        self.interrupt = False
        self.db_container = "a" * 64
        self.db_start = "first start"
        self.db_ports = {"5432/tcp": None}
        self.db_identity = "7200000000000000000|16384"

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
            for p, proto in vps_ports.Block(path.read_bytes(), roles["inbound"]).ports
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

    def inspect(self, service):
        assert service == "postgres"
        return {"id": self.db_container, "started": self.db_start, "ports": self.db_ports}

    def run(self, args):
        assert args[:3] == ["docker", "exec", self.db_container]
        assert "psql" in args and "pg_control_system()" in args[-1]
        return self.db_identity

    def settings(self, roles, require_private=True):
        return "/"

    def panel_version(self):
        return "3.11.0"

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

    def test_listener_and_docker_nat_conflicts_are_reported_as_port_in_use(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with self.assertRaises(vps_ports.PortInUse):
                vps_ports.check_free(listener.getsockname()[1], "tcp")
        replies = ["container-id", '{"443/tcp":[{"HostPort":"24443","HostIp":"0.0.0.0"}]}']
        with patch.object(vps_ports, "check_free"), patch.object(self.stack, "run", side_effect=replies):
            with self.assertRaises(vps_ports.PortInUse):
                vps_ports.Stack.free(self.stack, (24443, "tcp"))

    def test_open_after_recreation_and_close_before_recreation(self):
        self.manage("add", (5300, "udp"))
        self.assertEqual(self.stack.allowed, {"443/tcp", "5300/udp"})
        self.manage("remove", (443, "tcp"))
        self.assertEqual(self.stack.recreates, [{"443/tcp"}, {"5300/udp"}])
        self.assertEqual(self.stack.allowed, {"5300/udp"})

    def test_failed_listener_check_rolls_back_only_the_new_publication(self):
        self.manage("add", (5300, "udp"))
        before = {"443/tcp", "5300/udp"}
        checked = []

        def listener():
            checked.append((self.stack.active.copy(), self.stack.allowed.copy()))
            raise ValueError("Xray не открыл 5300/tcp")

        with self.assertRaisesRegex(RuntimeError, "Xray не открыл"):
            vps_ports.manage(
                self.project, self.project, self.stack, "add", (5300, "tcp"), verify_ready=listener
            )
        self.assertEqual(checked, [(before | {"5300/tcp"}, before)])
        self.assertEqual(self.stack.active, before)
        self.assertEqual(self.stack.allowed, before)
        self.assertEqual(self.stack.published(), before)
        self.assertFalse((self.project / vps_ports.JOURNAL).exists())

    def test_listener_failure_on_an_existing_publication_preserves_it(self):
        def listener():
            raise ValueError("Xray не открыл 443/tcp")

        with self.assertRaisesRegex(ValueError, "Xray не открыл"):
            vps_ports.manage(
                self.project, self.project, self.stack, "add", (443, "tcp"), verify_ready=listener
            )
        self.assertEqual(self.stack.recreates, [])
        self.assertEqual(self.stack.active, {"443/tcp"})
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertEqual(self.stack.published(), {"443/tcp"})

    def test_failure_after_journal_unlink_recovers_the_new_publication(self):
        finish = vps_ports.finish
        calls = []

        def fail_once(journal):
            finish(journal)
            calls.append(journal)
            if len(calls) == 1:
                raise OSError("journal directory sync failed")

        with patch.object(vps_ports, "finish", fail_once), self.assertRaisesRegex(
            RuntimeError, "Прежние публикации восстановлены"
        ):
            self.manage("add", (5300, "tcp"))
        self.assertEqual(self.stack.active, {"443/tcp"})
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertEqual(self.stack.published(), {"443/tcp"})
        self.assertFalse((self.project / vps_ports.JOURNAL).exists())

    def test_interrupted_add_and_remove_recover_on_list(self):
        for action, item, during in [
            ("add", (5300, "udp"), {"443/tcp"}),
            ("remove", (443, "tcp"), set()),
        ]:
            self.stack.interrupt = True
            with self.assertRaises(SystemExit):
                self.manage(action, item)
            self.assertEqual(self.stack.allowed, during)
            self.stack.db_start += " restarted"
            self.assertEqual(self.manage("list"), [(443, "tcp")])
            self.assertEqual(self.stack.allowed, {"443/tcp"})
            self.assertFalse((self.project / vps_ports.JOURNAL).exists())

    def interrupt_remove(self):
        self.stack.interrupt = True
        with self.assertRaises(SystemExit):
            self.manage("remove", (443, "tcp"))
        return self.project / vps_ports.JOURNAL

    def test_recreated_postgres_can_recover_with_same_database(self):
        journal = self.interrupt_remove()
        self.stack.db_container = "b" * 64
        self.assertEqual(self.manage("list"), [(443, "tcp")])
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertFalse(journal.exists())

    def test_recovery_closes_removed_port_before_checking_database(self):
        self.manage("add", (5300, "udp"))
        original = {"443/tcp", "5300/udp"}
        remaining = {"5300/udp"}
        journal = self.project / vps_ports.JOURNAL
        published = self.project / vps_ports.PUBLISHED
        save = vps_ports.atomic
        for last_saved, list_at_crash in [(journal, original), (published, remaining)]:
            with self.subTest(last_saved=last_saved.name):
                def interrupt_after_save(path, *args):
                    save(path, *args)
                    if path == last_saved:
                        raise SystemExit("simulated power loss")

                with patch.object(vps_ports, "atomic", interrupt_after_save):
                    with self.assertRaises(SystemExit):
                        self.manage("remove", (443, "tcp"))
                self.assertEqual(self.stack.published(), list_at_crash)
                self.assertEqual(self.stack.allowed, original)
                with patch.object(self.stack, "run", side_effect=RuntimeError("database offline")):
                    with self.assertRaisesRegex(RuntimeError, "database offline"):
                        self.manage("list")
                self.assertEqual(self.stack.allowed, remaining)
                self.assertEqual(self.stack.published(), remaining)
                self.assertTrue(journal.exists())
                self.assertEqual(self.manage("list"), [(443, "tcp"), (5300, "udp")])
                self.assertEqual(self.stack.allowed, original)
                self.assertFalse(journal.exists())

    def test_restart_during_active_add_rolls_back_without_opening_port(self):
        recreate = self.stack.up

        def recreate_with_restart():
            recreate()
            self.stack.db_start = "second start"

        with patch.object(self.stack, "up", recreate_with_restart):
            with self.assertRaisesRegex(RuntimeError, "Прежние публикации восстановлены"):
                self.manage("add", (5300, "udp"))
        self.assertEqual(self.manage("list"), [(443, "tcp")])
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertFalse((self.project / vps_ports.JOURNAL).exists())

    def test_recovery_waits_for_original_private_database(self):
        journal = self.interrupt_remove()
        original = self.stack.db_identity
        before_retry = (self.project / "compose.yaml").read_bytes()
        for identity, ports in [
            ("7300000000000000000|16384", {}),
            ("7200000000000000000|16400", {}),
            (original, {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}]}),
        ]:
            with self.subTest(identity=identity, ports=ports):
                self.stack.db_identity, self.stack.db_ports = identity, ports
                with self.assertRaises(ValueError):
                    self.manage("list")
                self.assertEqual(self.stack.allowed, set())
                self.assertEqual(self.stack.published(), set())
                self.assertEqual((self.project / "compose.yaml").read_bytes(), before_retry)
                self.assertTrue(journal.exists())
        self.stack.db_identity, self.stack.db_ports = original, {}
        self.assertEqual(self.manage("list"), [(443, "tcp")])
        self.assertFalse(journal.exists())

    def test_legacy_journal_requires_original_container_and_allows_restart(self):
        journal = self.interrupt_remove()
        record = json.loads(journal.read_bytes())
        record["postgres"] = [self.stack.db_container, self.stack.db_start]
        journal.write_text(json.dumps(record))
        self.stack.db_start = "second start"
        self.stack.db_container = "b" * 64
        with self.assertRaises(ValueError):
            self.manage("list")
        self.assertTrue(journal.exists())
        self.assertEqual(self.stack.allowed, set())
        self.stack.db_container = record["postgres"][0]
        self.assertEqual(self.manage("list"), [(443, "tcp")])
        self.assertFalse(journal.exists())
