import base64
import io
import json
import sys
import tempfile
import unittest
import uuid
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import unquote

import vps_client as cli


def inbound(key, protocol, port, **fields):
    return dict(id=key, protocol=protocol, port=port, remark=f"entry-{key}", enable=True, **fields)


class PanelFixture:
    """The 3.11 list response is flat; get returns {client, inboundIds}."""

    def __init__(self):
        self.inbounds = [inbound(5, "trojan", 24443), inbound(9, "vless", 25443)]
        self.records = {}
        self.links = {}
        self.posts = []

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


class ClientCommands(unittest.TestCase):
    def setUp(self):
        self.panel = PanelFixture()
        self.output = io.StringIO()
        display = patch.object(cli, "display")
        self.display = display.start()
        self.addCleanup(display.stop)

    def run_cli(self, action, name=None, ports=None, answers=()):
        with redirect_stdout(self.output), patch("builtins.input", side_effect=answers):
            return cli.run(self.panel, "192.0.2.10", action, name, ports)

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
            ctx.enter_context(patch.object(cli.getpass, "getpass", return_value="fixture-password"))
            panel = ctx.enter_context(patch.object(cli, "Panel", return_value=self.panel))
            ctx.enter_context(redirect_stdout(self.output))
            cli.main(["add", "24443", "phone"])
            cli.main(["attach", "phone", "--ports", "25443"])
            cli.main(["show", "24443", "phone"])
            self.assertEqual(self.panel.records["phone"][1], [5, 9])
            panel.assert_called_with("http://127.0.0.1:25555/local/", "fixture", "fixture-password")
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
