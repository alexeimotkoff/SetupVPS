import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch
from urllib.parse import unquote

from setupvps.server import vps_delete
from setupvps.server import vps_delete_journal
from setupvps.server import vps_ports
from setupvps.server.panel_api import PanelRejected
from tests.management import test_desktop_remote
from tests.management.test_vps_client import PanelFixture


TARGET = dict(inbound_id=5, port=24443, tag="setupvps-trojan-24443-fixture",
              protocol="trojan", remark="entry-5", node_id=0)
CLIENT = dict(client_id=23, name="work+#")


class DeletingPanel(PanelFixture):
    """The two 3.11.0 delete routes, including partial fan-out and lost responses."""

    def __init__(self):
        super().__init__()
        self.inbounds[0]["tag"] = TARGET["tag"]
        self.inbounds[1]["tag"] = "manual"
        self.records = {"work+#": ({"id": 23, "email": "work+#", "password": "original"}, [5, 9]),
                        "spare": ({"id": 24, "email": "spare", "subId": "untouched"}, [5])}
        self.failure = None

    def request(self, path, body=None):
        if body is None:
            return super().request(path, body)
        self.posts.append((path, body))
        if self.failure == "unchanged":
            return
        if self.failure == "delayed":
            raise ConnectionResetError("lost reply while delete is still running")
        if path.startswith("panel/api/inbounds/del/"):
            inbound_id = int(path.rsplit("/", 1)[1])
            self.inbounds = [row for row in self.inbounds if row["id"] != inbound_id]
            for _, assignments in self.records.values():
                if inbound_id in assignments:
                    assignments.remove(inbound_id)
        elif path.startswith("panel/api/clients/del/"):
            name = unquote(path.rsplit("/", 1)[1])
            if self.failure == "partial":
                self.records[name][1].remove(5)
                raise PanelRejected("one inbound failed")
            del self.records[name]
        else:
            raise AssertionError(path)
        if self.failure == "lost":
            raise ConnectionResetError("lost POST reply")
        if self.failure == "interrupt":
            raise KeyboardInterrupt


class GuardFixture:
    def __init__(self, panel, stack):
        self.panel = panel
        self.stack = stack
        self.other_listeners = []
        self.held = set()
        self.before_guard = None
        self.alive = True
        self.dangling = False

    def recover(self, notify=print):
        pass

    def generation(self):
        return "a" * 64, "2026-01-01T00:00:00Z"

    def generation_alive(self, container, started):
        return self.alive

    def sql(self, query, **values):
        if "ADD CONSTRAINT" in query:
            if self.before_guard:
                self.before_guard()
            self.held.add(values["guard"])
        elif "DROP CONSTRAINT" in query:
            self.held.discard(values["guard"])
        elif "WITH listeners" in query:
            rows = [r for r in self.panel.inbounds if not r.get("nodeId") and r["port"] == values["port"]]
            return json.dumps(rows + self.other_listeners)
        elif "client_inbounds" in query:
            present = any(row["id"] == values.get("inbound_id") for row in self.panel.inbounds)
            return "f" if self.dangling or present else "t"
        elif "AND tag =" in query:
            return "1" if any(not r.get("nodeId") and r["port"] == values["port"] and r.get("tag") == values["tag"]
                              for r in self.panel.inbounds) else ""
        elif "WHERE id =" in query:
            return "1" if any(r["id"] == values["inbound_id"] for r in self.panel.inbounds) else ""
        else:
            raise AssertionError(query)
        return ""


class DesktopDeletions(unittest.TestCase):
    receive = test_desktop_remote.DesktopRequests.receive
    submit = test_desktop_remote.DesktopRequests.submit

    def setUp(self):
        test_desktop_remote.DesktopRequests.setUp(self)
        self.panel = DeletingPanel()
        self.open_panel.return_value = self.panel
        self.guards = GuardFixture(self.panel, self.stack)
        guard_patch = patch("setupvps.server.vps_client.ClientAttachPins", return_value=self.guards)
        guard_patch.start()
        self.addCleanup(guard_patch.stop)
        for method in ("sql", "generation_alive"):
            database_patch = patch.object(vps_delete_journal.RecordDatabase, method,
                                          side_effect=getattr(self.guards, method))
            database_patch.start()
            self.addCleanup(database_patch.stop)
        self.owner = self.data / "trojan-24443.json"
        self.owner.write_text(json.dumps({"tag": TARGET["tag"], "email": "spare", "address": "192.0.2.1"}))

    def test_remove_inbound_closes_its_tcp_port_and_keeps_accounts_and_unrelated_udp(self):
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="tcp")["ok"])
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="udp")["ok"])
        other = copy.deepcopy(self.panel.inbounds[1])
        accounts = {key: rec.copy() for key, (rec, _) in self.panel.records.items()}
        reply = self.submit("inbound.delete", **TARGET)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.panel.inbounds, [other])
        self.assertEqual(self.panel.records, {"work+#": (accounts["work+#"], [9]), "spare": (accounts["spare"], [])})
        remaining = {"443/tcp", "24443/udp"}
        self.assertEqual(self.stack.allowed, remaining)
        self.assertEqual(self.stack.active, remaining)
        self.assertEqual(self.stack.published(), remaining)
        self.assertFalse(self.owner.exists())
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="tcp")["ok"])
        self.assertTrue(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertEqual(self.panel.posts, [("panel/api/inbounds/del/5", {})])

    def test_another_local_inbound_on_the_same_port_survives_a_confirmed_delete_and_retry(self):
        other = self.panel.inbounds[1]
        other.update(port=TARGET["port"], tag="manual", enable=False)
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="tcp")["ok"])
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="udp")["ok"])
        for _ in range(2):
            reply = self.submit("inbound.delete", **TARGET)
            self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.panel.inbounds, [other])
        self.assertEqual(self.panel.records["work+#"][1], [9])
        self.assertEqual(self.stack.allowed, {"443/tcp", "24443/tcp", "24443/udp"})
        self.assertEqual(self.panel.posts, [("panel/api/inbounds/del/5", {})])

    def test_target_on_remote_node_preserves_the_local_owner_at_the_same_port(self):
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="tcp")["ok"])
        self.panel.inbounds[0]["nodeId"] = 18
        reply = self.submit("inbound.delete", **dict(TARGET, node_id=18))
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(self.owner.exists())
        self.assertIn("24443/tcp", self.stack.allowed)

    def test_same_number_different_transports_and_other_panel_users(self):
        self.panel.inbounds[0].update(protocol="shadowsocks", networks=["tcp", "udp"])
        self.guards.other_listeners = [{"id": 14, "port": 24443, "protocol": "wireguard"}]
        for proto in ("tcp", "udp"):
            self.assertTrue(self.submit("port.add", port=24443, protocol=proto)["ok"])
        reply = self.submit("inbound.delete", **dict(TARGET, protocol="shadowsocks"))
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.stack.allowed, {"443/tcp", "24443/udp"})

    def test_template_port_range_preserves_its_tcp_mapping(self):
        self.guards.other_listeners = [{"id": None, "port": "24440-24450", "protocol": "vless"}]
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.assertTrue(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)

    def test_deleting_the_last_inbound_can_close_the_installers_first_port(self):
        self.panel.inbounds[0]["port"] = 443
        reply = self.submit("inbound.delete", **dict(TARGET, port=443))
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.stack.allowed, set())

    def test_failed_or_unconfirmed_panel_delete_preserves_the_port(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.failure = "unchanged"
        self.assertFalse(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertFalse(list(self.data.glob("setup-vps-delete-*.json")))

    def test_failed_port_close_is_reported_and_refresh_retries_without_another_delete(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        with patch.object(self.stack, "up", side_effect=[ValueError("recreate failed"), None]):
            reply = self.submit("inbound.delete", **TARGET)
        self.assertFalse(reply["ok"], reply)
        self.assertIn("24443/tcp", reply["error"])
        self.assertTrue(list(self.data.glob("setup-vps-delete-*.json")))
        snapshot = self.submit("snapshot")
        self.assertTrue(snapshot["ok"], snapshot)
        self.assertEqual(snapshot["result"]["ports"], [{"port": 443, "protocol": "tcp"}])
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertFalse(list(self.data.glob("setup-vps-delete-*.json")))
        self.assertEqual(self.panel.posts, [("panel/api/inbounds/del/5", {})])

    def interrupt_inbound_deletion(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.stack.interrupt = True
        with self.assertRaises(SystemExit):
            self.submit("inbound.delete", **TARGET)
        self.assertTrue((self.data / vps_ports.JOURNAL).exists())

    def test_deletion_guard_not_released_in_replacement_database(self):
        self.interrupt_inbound_deletion()
        vps_ports.manage(self.data, self.data, self.stack, "list")
        self.assertFalse((self.data / vps_ports.JOURNAL).exists())
        self.stack.db_identity = "7300000000000000000|16384"
        self.assertFalse(self.submit("snapshot")["ok"])
        self.assertTrue(list(self.data.glob("setup-vps-delete-*.json")))
        self.assertIn("24443/tcp", self.stack.allowed)

    def test_explicit_reopen_after_interruption_survives_later_refresh(self):
        self.interrupt_inbound_deletion()
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertEqual(len(self.panel.posts), 1)

    def test_cli_reopen_after_interruption_survives_later_refresh(self):
        self.interrupt_inbound_deletion()
        with patch.object(vps_ports, "DATA", self.data), patch.object(vps_ports, "PROJECT", self.data), \
                patch.object(vps_ports, "Stack", return_value=self.stack), redirect_stdout(io.StringIO()) as output:
            vps_ports.main(["add", "24443/tcp"])
        self.assertEqual(output.getvalue(), "443/tcp\n24443/tcp\n")
        self.assertFalse((self.data / vps_ports.JOURNAL).exists())
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertEqual(len(self.panel.posts), 1)

    def test_explicit_open_while_delete_reply_is_missing_overrides_old_close_intent(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.failure = "delayed"
        self.assertFalse(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.inbounds.pop(0)
        for _, assignments in self.panel.records.values():
            assignments.remove(5)
        self.guards.alive = False
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertFalse(list(self.data.glob("setup-vps-delete-*.json")))

    def test_client_removal_supports_many_assignments_and_unassigned_clients(self):
        original = copy.deepcopy(self.panel.inbounds)
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(self.panel.records, {"spare": ({"id": 24, "email": "spare", "subId": "untouched"}, [5])})
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.panel.records["spare"][1].clear()
        self.assertTrue(self.submit("client.delete", client_id=24, name="spare")["ok"])
        self.assertEqual(self.panel.records, {})
        self.assertEqual(self.panel.inbounds, original)
        self.assertTrue(self.owner.is_file())
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertEqual(self.panel.posts, [("panel/api/clients/del/work%2B%23", {}), ("panel/api/clients/del/spare", {})])

    def test_legacy_options_cannot_make_a_remote_inbound_look_local(self):
        row = dict(self.panel.inbounds[0])
        del row["enable"]
        details = dict(row, nodeId=42, enable=True)
        read = Mock(side_effect=[[row], [details]])
        with self.assertRaises(vps_delete.OperatorError):
            vps_delete.selected(read, vps_delete.INBOUND, TARGET, None)
        self.assertEqual([c.args for c in read.call_args_list],
                         [("panel/api/inbounds/options",), ("panel/api/inbounds/list/slim",)])

    def test_stale_selection_and_incomplete_fields_never_write(self):
        for changes in ({"inbound_id": 6}, {"port": 24444}, {"protocol": "vless"}, {"remark": ""},
                        {"node_id": 1}, {"tag": "changed"}, {"tag": None}, {"node_id": True}):
            with self.subTest(changes=changes):
                self.assertFalse(self.submit("inbound.delete", **dict(TARGET, **changes))["ok"])
        for fields in ({"name": "work+#"}, {"client_id": 23}, {"name": "WORK+#", "client_id": 23},
                       {"name": "work+#", "client_id": 24}, {"name": "work+#", "client_id": True}):
            self.assertFalse(self.submit("client.delete", **fields)["ok"])
        self.assertEqual(self.panel.posts, [])

    def test_replacement_between_selection_and_write_is_not_deleted(self):
        def replace():
            self.panel.records["work+#"][0]["id"] = 25
        self.guards.before_guard = replace
        self.assertFalse(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(self.panel.posts, [])
        self.assertEqual(self.panel.records["work+#"][0]["id"], 25)
        self.assertFalse(self.guards.held)

    def test_partial_client_deletion_and_false_success_remain_retryable(self):
        for failure in ("partial", "unchanged"):
            self.panel.failure = failure
            self.assertFalse(self.submit("client.delete", **CLIENT)["ok"])
            self.assertIn("work+#", self.panel.records)
            self.assertFalse(self.guards.held)
        self.panel.failure = None
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(set(self.panel.records), {"spare"})

    def test_dangling_assignment_prevents_a_success_reply(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.guards.dangling = True
        self.assertFalse(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.guards.dangling = False
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertNotIn("24443/tcp", self.stack.allowed)

    def test_old_journal_has_no_authority_to_close_an_existing_publication(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.inbounds.pop(0)
        path = self.data / ("setup-vps-delete-" + "c" * 32 + ".json")
        path.write_text(json.dumps({"action": "inbound.delete", "target": TARGET, "owner": True,
                                    "generation": self.guards.generation(), "sending": False}))
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(path.exists())
        self.assertFalse(self.owner.exists())
        self.assertIn("24443/tcp", self.stack.allowed)

    def test_concurrent_assignment_during_port_removal_restores_the_mapping(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        recreate = self.stack.up

        def replace_listener():
            self.guards.other_listeners = [{"id": 15, "port": 24443, "protocol": "trojan"}]
            recreate()

        with patch.object(self.stack, "up", side_effect=replace_listener):
            self.assertFalse(self.submit("inbound.delete", **TARGET)["ok"])
        self.assertIn("24443/tcp", self.stack.allowed)
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(list(self.data.glob("setup-vps-delete-*.json")))
        self.assertEqual(len(self.panel.posts), 1)

    def test_transports_use_the_listening_socket_and_unknown_modes_are_preserved(self):
        cases = [
            ({"protocol": "trojan", "network": "kcp"}, {"udp"}),
            ({"protocol": "vless", "network": "ws"}, {"tcp"}),
            ({"protocol": "vless", "network": "xdrive"}, set()),
            ({"protocol": "vless", "network": "xhttp", "security": "tls", "alpn": ["h3"]}, {"udp"}),
            ({"protocol": "masque", "alpn": ["h2", "h3"]}, {"tcp", "udp"}),
            ({"protocol": "tunnel", "networks": "udp"}, {"udp"}),
            ({"protocol": "socks", "udp": True}, {"tcp", "udp"}),
            ({"protocol": "shadowsocks", "networks": "tcp", "udp": True}, {"tcp"}),
            ({"protocol": "vless", "network": "unrecognized"}, None),
        ]
        for row, expected in cases:
            with self.subTest(row=row):
                self.assertEqual(vps_delete_journal.listener_transports(row), expected)

    def test_unrecognized_listener_reports_preserved_port_in_english(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.inbounds[0]["network"] = "unrecognized"
        reply = self.submit("inbound.delete", language="en", **TARGET)
        self.assertTrue(reply["ok"], reply)
        self.assertIn("Check port 24443", reply["result"]["notes"][0])
        self.assertIn("24443/tcp", self.stack.allowed)

    def test_lost_post_reply_is_verified_without_sending_another_delete(self):
        self.panel.failure = "lost"
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(len(self.panel.posts), 1)
        self.assertTrue(self.guards.held)
        self.guards.alive = False
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(self.guards.held)

    def test_interrupted_owner_cleanup_can_finish_on_refresh_without_replaying_delete(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.panel.failure = "interrupt"
        self.submit("inbound.delete", **TARGET)
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(self.owner.exists())
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertEqual(len(self.panel.posts), 1)
        self.assertEqual(set(self.panel.records), {"work+#", "spare"})

    def run_console(self, arguments, prompts):
        with patch.object(vps_delete, "DATA", self.data), patch.object(vps_delete, "Stack", return_value=self.stack), \
                patch("setupvps.server.vps_client.local_panel", return_value=self.panel), \
                patch("builtins.input", side_effect=prompts), redirect_stdout(io.StringIO()) as output:
            vps_delete.main(arguments)
        return output.getvalue()

    def test_console_empty_confirmation_cancels_a_named_client_delete(self):
        self.run_console(["client", "work+#"], [""])
        self.assertEqual(self.panel.posts, [])

    def test_console_confirms_the_selected_inbound_and_can_delete_an_unassigned_client(self):
        self.assertTrue(self.submit("port.add", port=24443, protocol="tcp")["ok"])
        self.run_console(["inbound"], ["1", "yes"])
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.assertEqual([r["id"] for r in self.panel.inbounds], [9])
        self.assertEqual(self.panel.records["spare"][1], [])
        self.run_console(["client", "spare"], ["yes"])
        self.assertEqual(set(self.panel.records), {"work+#"})


if __name__ == "__main__":
    unittest.main()
