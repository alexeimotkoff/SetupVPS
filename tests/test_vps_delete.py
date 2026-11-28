import copy
import importlib.util
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
from urllib.parse import unquote

from panel_api import PanelRejected
from tests import test_desktop_remote
from tests.test_vps_client import PanelFixture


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
    def __init__(self, panel):
        self.panel = panel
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
        elif "client_inbounds" in query:
            return "f" if self.dangling else "t"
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
        self.guards = GuardFixture(self.panel)
        guard_patch = patch("vps_client.ClientAttachPins", return_value=self.guards)
        guard_patch.start()
        self.addCleanup(guard_patch.stop)
        self.owner = self.data / "trojan-24443.json"
        self.owner.write_text(json.dumps({"tag": TARGET["tag"], "email": "spare", "address": "192.0.2.1"}))

    def test_remove_inbound_keeps_every_account_other_assignments_and_publication(self):
        self.assertTrue(self.submit("port.add", port=TARGET["port"], protocol="tcp")["ok"])
        other = copy.deepcopy(self.panel.inbounds[1])
        accounts = {key: rec.copy() for key, (rec, _) in self.panel.records.items()}
        reply = self.submit("inbound.delete", **TARGET)
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.panel.inbounds, [other])
        self.assertEqual(self.panel.records, {"work+#": (accounts["work+#"], [9]), "spare": (accounts["spare"], [])})
        self.assertEqual(self.stack.allowed, {"443/tcp", "24443/tcp"})
        self.assertFalse(self.owner.exists())
        self.assertTrue(self.submit("inbound.delete", **TARGET)["ok"])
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
        self.panel.inbounds[0]["nodeId"] = 18
        reply = self.submit("inbound.delete", **dict(TARGET, node_id=18))
        self.assertTrue(reply["ok"], reply)
        self.assertTrue(self.owner.exists())

    def test_client_removal_supports_many_assignments_and_unassigned_clients(self):
        original = copy.deepcopy(self.panel.inbounds)
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(self.panel.records, {"spare": ({"id": 24, "email": "spare", "subId": "untouched"}, [5])})
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.panel.records["spare"][1].clear()
        self.assertTrue(self.submit("client.delete", client_id=24, name="spare")["ok"])
        self.assertEqual(self.panel.records, {})
        self.assertEqual(self.panel.inbounds, original)
        self.assertTrue(self.owner.is_file())
        self.assertEqual(self.panel.posts, [("panel/api/clients/del/work%2B%23", {}), ("panel/api/clients/del/spare", {})])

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
        self.guards.dangling = True
        self.assertFalse(self.submit("inbound.delete", **TARGET)["ok"])

    def test_lost_post_reply_is_verified_without_sending_another_delete(self):
        self.panel.failure = "lost"
        self.assertTrue(self.submit("client.delete", **CLIENT)["ok"])
        self.assertEqual(len(self.panel.posts), 1)
        self.assertTrue(self.guards.held)
        self.guards.alive = False
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(self.guards.held)

    def test_interrupted_owner_cleanup_can_finish_on_refresh_without_replaying_delete(self):
        self.panel.failure = "interrupt"
        self.submit("inbound.delete", **TARGET)
        self.assertTrue(self.submit("snapshot")["ok"])
        self.assertFalse(self.owner.exists())
        self.assertEqual(len(self.panel.posts), 1)
        self.assertEqual(set(self.panel.records), {"work+#", "spare"})

    def run_console(self, arguments, prompts):
        self.assertIsNotNone(importlib.util.find_spec("vps_delete"), "vps-delete must share the desktop removal operation")
        import vps_delete
        with patch.object(vps_delete, "DATA", self.data), patch.object(vps_delete, "Stack", return_value=self.stack), \
                patch("vps_client.local_panel", return_value=self.panel), \
                patch("builtins.input", side_effect=prompts), redirect_stdout(io.StringIO()) as output:
            vps_delete.main(arguments)
        return output.getvalue()

    def test_console_empty_confirmation_cancels_a_named_client_delete(self):
        self.run_console(["client", "work+#"], [""])
        self.assertEqual(self.panel.posts, [])

    def test_console_confirms_the_selected_inbound_and_can_delete_an_unassigned_client(self):
        self.run_console(["inbound"], ["1", "yes"])
        self.assertEqual([r["id"] for r in self.panel.inbounds], [9])
        self.assertEqual(self.panel.records["spare"][1], [])
        self.run_console(["client", "spare"], ["yes"])
        self.assertEqual(set(self.panel.records), {"work+#"})


if __name__ == "__main__":
    unittest.main()
