import base64
import io
import json
import sys
import tempfile
import threading
import unittest
import uuid
from contextlib import ExitStack, contextmanager, redirect_stdout
from http.client import NotConnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import unquote

from setupvps.server import vps_client as cli
from setupvps.server import vps_state


class VersionSelection(unittest.TestCase):
    def test_numeric_floor_and_both_ends_of_the_known_range(self):
        variants = {(3, 10, 0): "new", (2, 0, 0): "first", (3, 3, 0): "middle"}
        cases = {
            "1.1.9": "first", "2": "first", "3.2.99": "first", "3.3.0": "middle",
            "3.3.1": "middle", "3.9.9": "middle", " v3.10.0 ": "new", "99.1": "new",
            "v3.3.1+build.2": "middle", "3.3.1-custom": "middle",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(vps_state.for_version(value, variants), expected)

    def test_no_readable_number_uses_the_latest_known_behavior(self):
        for value in (None, "", "unknown", "broken.3.2.1", "3.a.5", "1" * 5000):
            with self.subTest(value=str(value)[:20]):
                self.assertEqual(vps_state.for_version(value, {(3, 5, 0): "new", (3, 1, 0): "old"}), "new")


def inbound(key, protocol, port, **fields):
    return dict(id=key, protocol=protocol, port=port, remark=f"entry-{key}", enable=True, **fields)


class PanelFixture:
    """The 3.11 list response is flat; get returns {client, inboundIds}."""

    version = None

    def __init__(self):
        self.inbounds = [inbound(5, "trojan", 24443), inbound(9, "vless", 25443)]
        self.records = {}
        self.links = {}
        self.posts = []

    @contextmanager
    def connection(self):
        yield self.request

    def request(self, path, body=None):
        if path == "panel/api/inbounds/options":
            return self.inbounds
        prefix = "panel/api/clients/"
        assert path.startswith(prefix), path
        route = path[len(prefix) :]
        if body is None:
            if route == "list":
                return [dict(client, inboundIds=list(ids)) for client, ids in self.records.values()]
            action, encoded = route.split("/")
            name = unquote(encoded)
            if action == "links":
                return self.links.get(name, [])
            assert action == "get"
            if name not in self.records:
                raise RuntimeError("client missing")
            client, ids = self.records[name]
            return {"client": dict(client), "inboundIds": list(ids)}
        self.posts.append((route, body))
        if route == "add":
            client = body["client"].copy()
            self.records[client["email"]] = (
                dict(client, id=12, uuid=client["id"]),
                list(body["inboundIds"]),
            )
        else:
            encoded, action = route.split("/")
            assert action == "attach"
            self.records[unquote(encoded)][1].extend(body["inboundIds"])


class PinFixture:
    def __init__(self, panel):
        self.panel = panel
        self.held = {}
        self.acquire_count = 0

    def generation(self):
        return "a" * 64, "current"

    def recover(self):
        pass

    def acquire(self, client, generation):
        name = client["email"]
        if self.panel.records[name][0]["id"] != client["id"]:
            raise RuntimeError("Запись изменилась.")
        self.acquire_count += 1
        token = self.acquire_count
        self.held[token] = name
        return token

    def release(self, token):
        self.held.pop(token, None)


class ClientCommands(unittest.TestCase):
    def setUp(self):
        self.panel = PanelFixture()
        self.pins = PinFixture(self.panel)
        self.output = io.StringIO()
        display = patch.object(cli, "display")
        self.display = display.start()
        self.addCleanup(display.stop)

    def run_cli(self, action, name=None, ports=None, answers=()):
        with redirect_stdout(self.output), patch("builtins.input", side_effect=answers):
            return cli.run(self.panel, "192.0.2.10", action, name, ports, pins=self.pins)

    def test_current_or_unknown_panel_uses_options_directly(self):
        for version in (None, "future", "3.5.0", "v3.10.2", "99.0.0"):
            self.panel.version = version
            with patch.object(self.panel, "request", wraps=self.panel.request) as request:
                self.assertEqual(cli.inventory(self.panel), (self.panel.inbounds, []))
                requests = [call.args[0] for call in request.call_args_list]
                self.assertEqual(requests, ["panel/api/inbounds/options", "panel/api/clients/list"])

    def test_older_panel_reads_enabled_state_and_node_directly_from_slim_list(self):
        for version in ("1.1.9", "3.3.1", "3.4.99"):
            panel = Mock(version=version)
            entry = dict(id=9, protocol="trojan", tag="remote", port=24443, remark="test", enable=False,
                         nodeId=7, settings={"password": "private"}, streamSettings={"network": "tcp"})
            panel.request.side_effect = [[entry], []]
            with self.subTest(version=version):
                rows, _ = cli.inventory(panel)
                self.assertEqual([call.args for call in panel.request.call_args_list],
                                 [("panel/api/inbounds/list/slim",), ("panel/api/clients/list",)])
                self.assertEqual(rows[0]["nodeId"], 7)
                self.assertFalse(cli.compatible(rows[0]))
                self.assertNotIn("private", repr(rows))

    def test_older_options_use_slim_rows_without_exposing_nested_settings(self):
        first = dict(id=5, protocol="trojan", tag="local", port=24443, remark="local")
        second = dict(id=9, protocol="shadowsocks", tag="remote", port=25443, remark="remote")
        slim = [dict(second, enable=True, nodeId=4, settings={"method": "2022-blake3-aes-128-gcm",
                                                             "password": "private"}),
                dict(first, enable=False, streamSettings={"network": "tcp"})]
        panel = Mock(version=None)
        panel.request.side_effect = [[first, second], slim, []]
        rows, clients = cli.inventory(panel)
        self.assertEqual([call.args for call in panel.request.call_args_list], [
            ("panel/api/inbounds/options",), ("panel/api/inbounds/list/slim",), ("panel/api/clients/list",)])
        self.assertFalse(cli.compatible(rows[0]))
        self.assertEqual(rows[1]["nodeId"], 4)
        self.assertEqual(cli.ss_key_size(rows[1]), 16)
        self.assertNotIn("private", repr(rows))
        self.assertFalse(clients)

    def test_unreliable_legacy_status_never_enables_or_creates_a_client(self):
        old = dict(id=5, protocol="trojan", tag="local", port=24443)
        complete = dict(old, enable=True)
        for detail in ([], [old], [dict(old, enable="false")], [dict(old, port=24444, enable=True)],
                       [complete, complete], [complete, dict(complete, id=6)], [{"enable": True}]):
            with self.subTest(detail=detail), patch.object(self.panel, "request", side_effect=[[old], detail]) as read:
                with self.assertRaises(cli.OperatorError):
                    self.run_cli("add", "phone")
                self.assertTrue(all(len(item.args) == 1 for item in read.call_args_list))

    def test_unknown_panel_list_shape_cannot_be_taken_as_an_empty_inventory(self):
        panel = Mock(version=None)
        panel.request.side_effect = [[{"id": []}], []]
        with self.assertRaises(cli.OperatorError):
            cli.inventory(panel)
        for endpoint in ("panel/api/inbounds/options", "panel/api/clients/list"):
            for malformed in (None, {}, False):
                native = self.panel.request

                def request(path, body=None):
                    return malformed if path == endpoint else native(path, body)

                with self.subTest(endpoint=endpoint, body=malformed), patch.object(self.panel, "request", request):
                    with self.assertRaises(cli.OperatorError):
                        cli.inventory(self.panel)
                    self.assertFalse(self.panel.posts)

    def test_add_selects_manual_mixed_inbounds_and_unique_name(self):
        self.panel.records["PHONE"] = ({"email": "PHONE", "id": 1, "enable": False}, [])
        self.panel.inbounds.extend(
            [inbound(18, "http", 443), dict(inbound(19, "trojan", 443), enable=False)]
        )
        self.run_cli("add", answers=["1,2", "phone"])
        route, request = self.panel.posts[0]
        self.assertEqual((route, request["inboundIds"]), ("add", [5, 9]))
        client = request["client"]
        self.assertEqual(client["email"], "phone2")
        self.assertEqual(uuid.UUID(client["id"]).version, 4)
        self.assertTrue(client["subId"] and client["enable"])
        self.assertGreaterEqual(len(client["password"]), 22)
        self.assertNotEqual(client["auth"], client["password"])
        self.assertFalse(any(client.get(k) for k in ("expiryTime", "totalGB", "limitIp")))
        self.assertNotIn(client["password"], self.output.getvalue())
        self.assertNotIn("entry-18", self.output.getvalue())

    def test_single_eligible_inbound_and_blank_name(self):
        self.panel.inbounds = [
            inbound(2, "shadowsocks", 12002, ssMethod="2022-blake3-aes-128-gcm"),
            inbound(3, "shadowsocks", 12003, ssMethod="2022-blake3-chacha20-poly1305"),
        ]
        self.run_cli("add", answers=[""])
        client, ids = self.panel.records["client"]
        self.assertEqual(ids, [2])
        self.assertEqual(len(base64.b64decode(client["password"], validate=True)), 16)

    def test_attach_existing_client_is_repeatable_and_preserves_identity(self):
        name = "work+phone#1"
        original = {
            "id": 1,
            "email": name,
            "subId": "stable",
            "password": "already-set",
            "enable": True,
        }
        self.panel.records[name] = (original.copy(), [5])
        self.run_cli("attach", name, "24443,25443")
        self.run_cli("attach", name, "25443")
        self.assertEqual(self.panel.posts, [("work%2Bphone%231/attach", {"inboundIds": [9]})])
        self.assertEqual(self.panel.records[name], (original, [5, 9]))

    def test_attach_never_grants_the_target_inbound_to_a_reused_name(self):
        original = {"email": "phone", "id": 1, "subId": "original"}
        self.panel.records["phone"] = (original, [5])
        native = self.panel.request

        def reuse_name(path, body=None):
            result = native(path, body)
            if path.endswith("/get/phone") and self.panel.records["phone"][0]["id"] == 1:
                self.panel.records["renamed"] = (dict(original, email="renamed"), [5])
                self.panel.records["phone"] = ({"email": "phone", "id": 8, "subId": "other"}, [])
            return result

        self.panel.request = reuse_name
        with self.assertRaisesRegex(RuntimeError, "изменилась"):
            self.run_cli("attach", "phone", "25443")
        self.assertEqual(self.panel.records["phone"][1], [])
        self.display.assert_not_called()

    def test_name_reassigned_after_socket_check_is_refused_before_post(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 7}, [])
        acquire = self.pins.acquire

        def raced(client, generation):
            self.panel.records["phone"] = ({"email": "phone", "id": 8}, [])
            return acquire(client, generation)

        with patch.object(self.pins, "acquire", side_effect=raced):
            with self.assertRaisesRegex(RuntimeError, "изменилась"):
                self.run_cli("attach", "phone", "24443")
        self.assertEqual(self.panel.posts, [])
        self.assertEqual(self.panel.records["phone"][1], [])

    def test_attach_holds_identity_until_every_write_is_acknowledged(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 7}, [])
        native = self.panel.request

        def write(path, body=None):
            if body is not None:
                self.assertEqual(list(self.pins.held.values()), ["phone"])
            return native(path, body)

        self.panel.request = write
        self.run_cli("attach", "phone", "24443,25443")
        self.assertEqual(self.panel.records["phone"][1], [5, 9])
        self.assertEqual(self.pins.held, {})

    def test_lost_attach_reply_keeps_pin_even_after_readback_and_successful_retry(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 7}, [])
        native = self.panel.request

        def lose_reply(path, body=None):
            result = native(path, body)
            if body is not None:
                raise TimeoutError()
            return result

        self.panel.request = lose_reply
        self.run_cli("attach", "phone", "24443")
        self.panel.request = native
        self.run_cli("attach", "phone", "24443,25443")
        self.assertEqual(self.panel.records["phone"][1], [5, 9])
        self.assertEqual(list(self.pins.held.values()), ["phone"])

    def test_completed_rejection_releases_pin_and_reports_partial_result(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 7}, [])
        native = self.panel.request

        def reject(path, body=None):
            if body and body["inboundIds"] == [9]:
                raise cli.PanelRejected("3x-ui rejected attach")
            return native(path, body)

        self.panel.request = reject
        with self.assertRaisesRegex(RuntimeError, "Подтверждённые порты: 24443"):
            self.run_cli("attach", "phone", "24443,25443")
        self.assertEqual(self.panel.records["phone"][1], [5])
        self.assertEqual(self.pins.held, {})

    def test_restarted_panel_before_identity_pin_receives_no_write(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 7}, [])
        with patch.object(self.pins, "generation", side_effect=[("a", "1"), ("a", "2")]):
            with self.assertRaisesRegex(RuntimeError, "перезапустился"):
                self.run_cli("attach", "phone", "24443")
        self.assertEqual(self.panel.posts, [])
        self.assertEqual(self.pins.held, {})

    def test_partial_create_reports_confirmed_and_missing_ports_then_attach_resumes(self):
        native = self.panel.request

        def partial(path, body=None):
            if path.endswith("/add"):
                native(path, dict(body, inboundIds=[5]))
                raise RuntimeError("connection lost")
            return native(path, body)

        self.panel.request = partial
        with self.assertRaises(RuntimeError) as error:
            self.run_cli("add", "phone", "24443,25443")
        self.assertIn("24443", str(error.exception))
        self.assertIn("25443", str(error.exception))
        self.assertIn("vps-client attach", str(error.exception))
        self.run_cli("attach", "phone", "24443,25443")
        self.assertEqual(set(self.panel.records), {"phone"})
        self.assertEqual(self.panel.records["phone"][1], [5, 9])

    def test_show_uses_current_links_and_preserves_public_host_and_tls(self):
        self.panel.records["phone"] = (
            {"id": 3, "email": "phone", "subId": "sid", "enable": True},
            [5, 9],
        )
        self.panel.links["phone"] = [
            "trojan://s%2F@127.0.0.1:24443?type=tcp#p",
            "vless://uuid@proxy.example:9443?security=reality&sni=public.example#p",
        ]
        self.run_cli("show", "phone")
        self.assertEqual(
            [c.args[0] for c in self.display.call_args_list],
            ["trojan://s%2F@192.0.2.10:24443?type=tcp#p", self.panel.links["phone"][1]],
        )
        self.assertEqual(self.panel.posts, [])

    def test_no_eligible_target_does_not_create_a_client(self):
        self.panel.inbounds = [inbound(1, "tunnel", 1234)]
        with self.assertRaises(ValueError):
            self.run_cli("add", "phone")
        self.assertEqual(self.panel.posts, [])

    def test_port_shortcut_refuses_ambiguous_port(self):
        self.panel.inbounds.append(inbound(24, "hysteria", 24443))
        with self.assertRaisesRegex(ValueError, "24443"):
            self.run_cli("add", "phone", "24443")
        self.assertEqual(self.panel.posts, [])

    def test_incorrect_menu_entry_can_be_corrected_before_the_write(self):
        self.run_cli("add", answers=["9", "oops", "2", "device"])
        self.assertEqual(self.panel.records["device"][1], [9])
        self.assertEqual(len(self.panel.posts), 1)

    def test_entry_point_uses_local_panel_and_supports_positional_and_named_ports(self):
        with ExitStack() as ctx:
            data = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
            (data / "ports.json").write_text('{"panel":25555}')
            (data / "public-ip").write_text("192.0.2.10")
            (data / "username").write_text("fixture")
            ctx.enter_context(patch.object(cli, "DATA", data))
            ctx.enter_context(patch.object(cli.os, "geteuid", return_value=0, create=True))
            ctx.enter_context(patch.object(cli.os, "umask"))
            ctx.enter_context(patch.dict(cli.os.environ))
            ctx.enter_context(patch.dict(sys.modules, fcntl=Mock(LOCK_EX=2, LOCK_NB=4)))
            stack = ctx.enter_context(patch.object(cli, "Stack"))
            stack.return_value.settings.return_value = "/local/"
            stack.return_value.panel_version.return_value = "3.3.1"
            ctx.enter_context(patch.object(cli.getpass, "getpass", return_value="fixture-password"))
            panel = ctx.enter_context(patch.object(cli, "Panel", return_value=self.panel))
            ctx.enter_context(patch.object(cli, "ClientAttachPins", return_value=self.pins))
            ctx.enter_context(redirect_stdout(self.output))
            cli.main(["add", "24443", "phone"])
            cli.main(["attach", "phone", "--ports", "25443"])
            cli.main(["show", "24443", "phone"])
            self.assertEqual(self.panel.records["phone"][1], [5, 9])
            panel.assert_called_with("http://127.0.0.1:25555/local/", "fixture", "fixture-password", version="3.3.1")
            self.assertNotIn("fixture-password", self.output.getvalue())

    def test_collision_during_add_suffixes_without_attaching_to_the_other_client(self):
        native = self.panel.request

        def race(path, body=None):
            if path.endswith("/add") and body["client"]["email"] == "phone":
                self.panel.records["phone"] = ({"email": "phone", "id": 8, "subId": "other"}, [])
                raise cli.DuplicateClientEmail("name occupied")
            return native(path, body)

        self.panel.request = race
        self.run_cli("add", "phone", "24443")
        self.assertEqual(self.panel.records["phone"][1], [])
        self.assertEqual(self.panel.records["phone2"][1], [5])

    def test_reported_transport_error_after_commit_reads_back_the_same_identity(self):
        native = self.panel.request

        def lost_reply(path, body=None):
            result = native(path, body)
            if path.endswith("/add"):
                raise TimeoutError()
            return result

        self.panel.request = lost_reply
        self.run_cli("add", "phone", "24443")
        self.assertEqual([route for route, _ in self.panel.posts], ["add"])
        self.assertIn("подтвердила", self.output.getvalue())

    def test_unexpected_other_identity_does_not_print_its_links(self):
        native = self.panel.request

        def replaced(path, body=None):
            if path.endswith("/add"):
                self.panel.records["phone"] = ({"email": "phone", "id": 8, "subId": "other"}, [5])
                raise TimeoutError()
            return native(path, body)

        self.panel.request = replaced
        with self.assertRaisesRegex(RuntimeError, "изменилась"):
            self.run_cli("add", "phone", "24443")
        self.display.assert_not_called()

    def test_show_refuses_links_if_the_name_was_reassigned_during_the_read(self):
        self.panel.records["phone"] = ({"email": "phone", "id": 1, "subId": "old"}, [5])
        native = self.panel.request

        def replaced(path, body=None):
            if path.endswith("/links/phone"):
                self.panel.records["phone"] = ({"email": "phone", "id": 8, "subId": "new"}, [5])
                return ["trojan://other@proxy.example:24443"]
            return native(path, body)

        self.panel.request = replaced
        with self.assertRaisesRegex(RuntimeError, "изменилась"):
            self.run_cli("show", "phone")
        self.display.assert_not_called()

    def test_incompatible_shadowsocks_keys_do_not_change_existing_clients(self):
        self.panel.inbounds.extend(
            [
                inbound(12, "shadowsocks", 12012, ssMethod="2022-blake3-aes-128-gcm"),
                inbound(13, "shadowsocks", 12013, ssMethod="2022-blake3-aes-256-gcm"),
            ]
        )
        self.panel.records["old"] = ({"id": 7, "email": "old", "password": "existing"}, [5])
        with self.assertRaisesRegex(ValueError, "разной длины"):
            self.run_cli("add", "new", "12012,12013")
        with self.assertRaisesRegex(ValueError, "пароль"):
            self.run_cli("attach", "old", "12012")
        self.assertEqual(self.panel.posts, [])

    def test_attach_to_aes_first_when_panel_must_generate_a_legacy_clients_password(self):
        self.panel.inbounds.append(
            inbound(12, "shadowsocks", 12012, ssMethod="2022-blake3-aes-128-gcm")
        )
        self.panel.records["old"] = ({"id": 7, "email": "old", "password": ""}, [9])
        self.run_cli("attach", "old", "24443,12012")
        self.assertEqual([body["inboundIds"] for _, body in self.panel.posts], [[12], [5]])

    def test_only_portable_profiles_are_displayed_with_a_qr(self):
        self.panel.inbounds.extend(
            [inbound(12, "masque", 12012), inbound(13, "vless", 12013, network="xdrive")]
        )
        self.panel.records["phone"] = ({"id": 7, "email": "phone"}, [5, 12, 13])
        self.panel.links["phone"] = ["trojan://secret@127.0.0.1:24443", "bad\nprofile"]
        self.run_cli("show", answers=[])
        self.display.assert_called_once_with("trojan://secret@192.0.2.10:24443")
        self.assertEqual(self.output.getvalue().count("JSON"), 2)
        self.assertNotIn("bad\nprofile", self.output.getvalue())

    def test_node_managed_inbound_does_not_get_local_server_address(self):
        self.panel.inbounds.append(
            inbound(12, "hysteria", 12012, nodeId=2, nodeAddress="node.example")
        )
        self.panel.records["phone"] = ({"id": 7, "email": "phone"}, [5, 12])
        self.panel.links["phone"] = ["hysteria://127.0.0.1:12012?auth=secret"]
        self.run_cli("show", "phone")
        self.display.assert_called_once_with("hysteria://node.example:12012?auth=secret")

    def test_show_labels_the_links_and_reports_an_inbound_without_a_profile(self):
        self.panel.records["phone"] = ({"id": 7, "email": "phone"}, [5, 9])
        self.panel.links["phone"] = ["trojan://secret@vpn.example:24443"]
        self.run_cli("show", "phone")
        self.assertIn("entry-5 · trojan · порт 24443", self.output.getvalue())
        self.assertRegex(self.output.getvalue(), "entry-9.*3x-ui.*ссылк")

    def test_port_scope_with_two_indistinguishable_public_endpoints_does_not_guess(self):
        self.panel.inbounds.append(inbound(15, "trojan", 30443))
        self.panel.records["phone"] = ({"id": 7, "email": "phone"}, [5, 15])
        self.panel.links["phone"] = ["trojan://secret@vpn.example:443"]
        self.run_cli("show", "phone", "30443")
        self.display.assert_not_called()
        self.assertIn("vps-client show phone", self.output.getvalue())


class GuardedPanelConnection(unittest.TestCase):
    def test_authenticated_socket_never_follows_redirects_or_reconnects_to_a_new_process(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def handle_request(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                requests.append((self.path, self.client_address, self.headers))
                data = b"" if self.path == "/redirect" else json.dumps({"success": True, "obj": "token"}).encode()
                self.send_response(307 if self.path == "/redirect" else 200)
                if self.path == "/redirect":
                    self.send_header("Location", "/elsewhere")
                if self.path == "/login":
                    self.send_header("Set-Cookie", "session=fixture; Path=/")
                if self.path in {"/close", "/redirect"}:
                    self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_POST = do_GET = handle_request

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            try:
                panel = cli.Panel(f"http://127.0.0.1:{server.server_port}", "fixture", "pass")
                with panel.connection() as send:
                    send("get")
                    send("attach", {"inboundIds": [9]})
                    self.assertEqual(requests[-2][1], requests[-1][1])
                    self.assertEqual(requests[-1][2]["Cookie"], "session=fixture")
                    self.assertEqual(requests[-1][2]["X-CSRF-Token"], "token")
                    with self.assertRaises(OSError):
                        send("redirect", {})
                with panel.connection() as send:
                    send("close")
                    with self.assertRaises(NotConnected):
                        send("retry", {})
                self.assertNotIn("/elsewhere", [path for path, _, _ in requests])
                self.assertNotIn("/retry", [path for path, _, _ in requests])
            finally:
                server.shutdown()
                worker.join()


class AttachPinRecovery(unittest.TestCase):
    def test_removes_only_pins_of_exited_panel_processes(self):
        current, restarted, removed = (letter * 64 for letter in "abc")
        generations = {current: "first", restarted: "second"}
        released = []
        stack = Mock()
        pins = cli.ClientAttachPins(stack)

        def sql(query, **values):
            if not values:
                return "\n".join(f"{container}|first" for container in (current, restarted, removed))
            released.append((values["container"], values["started"]))

        def docker(args):
            if args[1] == "ps":
                container = args[-1].split("=")[1]
                return container if container in generations else ""
            self.assertEqual(args[1], "inspect")
            return generations[args[-1]]

        stack.run.side_effect = docker
        with patch.object(pins, "sql", side_effect=sql), redirect_stdout(io.StringIO()):
            pins.recover()
        self.assertEqual(released, [(restarted, "first"), (removed, "first")])


class ShareLinks(unittest.TestCase):
    def test_encoded_endpoints_change_without_altering_credentials(self):
        vm = {
            "add": "::1",
            "port": "443",
            "id": "test",
            "host": "localhost",
            "sni": "front.example",
        }
        packed = base64.b64encode(json.dumps(vm).encode()).decode()
        result = cli.public_link("vmess://" + packed, "2001:db8::1")
        self.assertEqual(json.loads(base64.b64decode(result[8:])), dict(vm, add="2001:db8::1"))
        peer = "[Interface]\nPrivateKey = example\n[Peer]\nEndpoint = 127.0.0.1:8080\n"

        def pack(value):
            return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")

        self.assertEqual(
            cli.public_link("vpn://" + pack(peer), "2001:db8::1"),
            "vpn://" + pack(peer.replace("127.0.0.1:8080", "[2001:db8::1]:8080")),
        )
        self.assertEqual(
            cli.public_link("tg://proxy?server=localhost&port=443&secret=xx", "192.0.2.10"),
            "tg://proxy?server=192.0.2.10&port=443&secret=xx",
        )

    def test_public_variants_are_preserved_exactly(self):
        links = [
            "ss://YWVzOmZvbw==@proxy.example:4443?plugin=z%3D1#one",
            "wireguard://key@[2001:db8::3]:443?address=127.0.0.1",
            "tuic://uuid:secret@vpn.example:8443?sni=localhost",
        ]
        for link in links:
            self.assertEqual(cli.public_link(link, "192.0.2.12"), link)
