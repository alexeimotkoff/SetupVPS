import base64
import configparser
import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from setupvps.server import provision, vps_client, vps_ports, vps_trojan
from tests.management.test_port_firewall import StackFixture
from tests.management.test_vps_client import PanelFixture, PinFixture, inbound


INSTANCE = "5661cef7-9ab9-4be0-a25c-a402a060e235"
PASSWORD = "fixture-panel-password"
PNG = b"\x89PNG\r\n\x1a\nexample"


class DesktopDelivery(unittest.TestCase):
    def test_fresh_install_runs_json_helper_entirely_from_the_delivered_files(self):
        source = Path(provision.__file__).parent
        self.assertIn("vps_desktop.py", provision.SERVER_ASSETS)
        assets = {name: (source / name).read_text(encoding="utf8") for name in provision.SERVER_ASSETS}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(provision, "PROJECT", root / "stack"):
                provision.install_server_assets(assets, {"inbound": 443}, system_root=root)
            wrapper = root / "usr/local/sbin/vps-desktop"
            path = wrapper.read_text().split(" -EsB ")[1].split()[0]
            installed = root / path.lstrip("/")
            process = subprocess.run(
                [sys.executable, "-EsB", str(installed)], cwd=root,
                input=b"{}\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            self.assertFalse(json.loads(process.stdout)["ok"])
            self.assertEqual(process.stderr, b"")
            delete_wrapper = root / "usr/local/sbin/vps-delete"
            entrypoint = delete_wrapper.read_text().split(" -EsB ")[1].split()[0]
            help_text = subprocess.check_output(
                [sys.executable, "-EsB", str(root / entrypoint.lstrip("/")), "--help"], cwd=root,
                env={**os.environ, "SETUPVPS_LANGUAGE": "en"}, text=True,
            )
            self.assertIn("Delete a selected 3x-ui inbound or client.", help_text)
            if os.name == "posix":
                self.assertEqual(wrapper.stat().st_mode & 0o777, 0o755)
                self.assertEqual(installed.stat().st_mode & 0o777, 0o644)


class DesktopRequests(unittest.TestCase):
    def setUp(self):
        from setupvps.server import vps_desktop as desktop

        self.desktop = desktop
        ctx = ExitStack()
        self.addCleanup(ctx.close)
        self.data = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
        self.install_id = self.data / "etc-install-id"
        self.install_id.write_text(INSTANCE + "\n")
        (self.data / "installation").write_text(INSTANCE + "\n")
        (self.data / "install.lock").touch()
        (self.data / "username").write_text("operator\n")
        (self.data / "public-ip").write_text("1.1.1.1\n")
        (self.data / "ports.json").write_text('{"ssh":22001,"panel":22002,"inbound":443}')
        (self.data / "compose.yaml").write_bytes((Path(provision.__file__).parent / "compose.yaml").read_bytes())
        (self.data / vps_ports.PUBLISHED).parent.mkdir(parents=True)
        vps_ports.write_list(self.data, {(443, "tcp")})
        self.stack = StackFixture(self.data)
        self.panel = PanelFixture()
        self.pins = PinFixture(self.panel)
        self.pins.recover = Mock()
        self.lock = Mock(LOCK_EX=2, LOCK_NB=4)
        ctx.enter_context(patch.dict(sys.modules, fcntl=self.lock))
        ctx.enter_context(patch.dict(os.environ))
        ctx.enter_context(patch.object(os, "umask"))
        ctx.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
        for module in (desktop, vps_trojan):
            ctx.enter_context(patch.object(module, "DATA", self.data))
            ctx.enter_context(patch.object(module, "PROJECT", self.data))
        ctx.enter_context(patch.object(desktop, "INSTALL_ID_FILE", self.install_id))
        self.open_stack = ctx.enter_context(patch.object(desktop, "Stack", return_value=self.stack))
        self.open_panel = ctx.enter_context(patch.object(vps_client, "Panel", return_value=self.panel))
        ctx.enter_context(patch.object(vps_client, "ClientAttachPins", return_value=self.pins))
        ctx.enter_context(patch("builtins.input", side_effect=AssertionError("interactive input")))
        ctx.enter_context(patch.object(vps_client.getpass, "getpass", side_effect=AssertionError("interactive password")))
        self.encode = ctx.enter_context(patch.object(subprocess, "run", return_value=Mock(stdout=PNG)))

    def submit(self, action, **params):
        raw = json.dumps(dict(installation=INSTANCE, action=action, panel_password=PASSWORD, **params)).encode() + b"\n"
        return self.receive(raw)

    def receive(self, raw):
        output = io.StringIO()
        with redirect_stdout(output):
            code = self.desktop.main(io.BytesIO(raw))
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        reply = json.loads(lines[0])
        self.assertEqual(code == 0, reply["ok"], reply)
        self.assertNotIn(PASSWORD, lines[0])
        return reply

    def test_snapshot_projects_only_display_fields_for_manual_and_disabled_entries(self):
        self.panel.inbounds.append(dict(inbound(13, "http", 1234), enable=False))
        self.panel.records["телефон"] = ({"id": 2, "email": "телефон", "password": "private"}, [5, 9])
        self.panel.records["old"] = ({"id": 3, "email": "old", "subId": "private-2"}, [13])
        self.assertEqual(self.submit("snapshot"), {"ok": True, "result": {
            "inbounds": [
                {"id": 13, "node": "", "node_id": 0, "tag": "", "port": 1234, "protocol": "http", "remark": "entry-13", "enabled": False,
                 "compatible": False, "clients": ["old"]},
                {"id": 5, "node": "", "node_id": 0, "tag": "", "port": 24443, "protocol": "trojan", "remark": "entry-5", "enabled": True,
                 "compatible": True, "clients": ["телефон"]},
                {"id": 9, "node": "", "node_id": 0, "tag": "", "port": 25443, "protocol": "vless", "remark": "entry-9", "enabled": True,
                 "compatible": True, "clients": ["телефон"]},
            ],
            "clients": [
                {"id": 3, "name": "old", "ports": [1234], "inbound_ids": [13]},
                {"id": 2, "name": "телефон", "ports": [24443, 25443], "inbound_ids": [5, 9]},
            ],
            "ports": [{"port": 443, "protocol": "tcp"}],
        }})
        self.open_panel.assert_called_once_with("http://127.0.0.1:22002/", "operator", PASSWORD, version="3.11.0")

    def test_manual_client_resubmission_after_discarded_reply_is_another_creation(self):
        self.submit("client.add", name="phone", inbound_ids=[5])  # final response discarded
        self.assertEqual(list(self.panel.records), ["phone"])
        self.assertTrue(self.submit("client.add", name="phone", inbound_ids=[5])["ok"])
        self.assertEqual(list(self.panel.records), ["phone", "phone2"])
        self.assertNotEqual(self.panel.records["phone"][0]["subId"], self.panel.records["phone2"][0]["subId"])
        self.assertEqual([path for path, _ in self.panel.posts], ["add", "add"])

    def test_two_manual_auto_port_requests_can_publish_two_ports(self):
        def create(port, owner, panel, server, publish, **options):
            publish()
            return f"trojan://fixture@192.0.2.18:{port}#example"

        with patch.object(vps_trojan, "Server") as server, patch.object(vps_trojan, "Panel"), \
                patch.object(vps_trojan, "random_trojan_port", side_effect=[24123, 24124]), \
                patch.object(vps_trojan, "create", side_effect=create) as writer:
            server.return_value.has_local_inbound.return_value = True
            self.submit("trojan.create", port=None)
            self.assertEqual(self.stack.allowed, {"443/tcp", "24123/tcp"})
            self.assertTrue(self.submit("trojan.create", port=None)["ok"])
            self.assertEqual(self.stack.allowed, {"443/tcp", "24123/tcp", "24124/tcp"})
            self.assertEqual(writer.call_count, 2)

    def test_add_and_attach_through_the_protocol_preserve_existing_credentials(self):
        reply = self.submit("client.add", ports=[24443])
        self.assertEqual(reply["result"]["name"], "client")
        original = self.panel.records["client"][0].copy()
        self.panel.links["client"] = ["vless://key@127.0.0.1:25443?sni=example.org"]
        reply = self.submit("client.attach", name="CLIENT", ports=[25443])
        self.assertTrue(reply["ok"], reply)
        self.assertEqual(self.panel.records["client"], (original, [5, 9]))
        self.assertEqual(self.pins.acquire_count, 1)
        link = reply["result"]["links"][0]
        self.assertEqual(link["url"], "vless://key@1.1.1.1:25443?sni=example.org")
        self.assertIn("entry-9", link["label"])
        self.assertEqual(base64.b64decode(link["qr"], validate=True), PNG)
        args, kwargs = self.encode.call_args
        self.assertIn("PNG", args[0])
        self.assertNotIn(link["url"], args[0])
        self.assertEqual(kwargs["input"], link["url"].encode())
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    def test_show_can_select_the_only_client_and_explain_a_json_subscription(self):
        self.panel.inbounds.append(inbound(14, "vless", 31000, network="xdrive"))
        self.panel.records["phone"] = ({"id": 1, "email": "phone"}, [14])
        data = self.submit("client.show")["result"]
        self.assertEqual((data["name"], data["links"]), ("phone", []))
        self.assertIn("JSON-подписк", " ".join(data["notes"]))
        self.encode.assert_not_called()

    def test_english_client_response_preserves_operator_names_and_translates_notes(self):
        self.panel.inbounds.append(dict(inbound(14, "vless", 31000, network="xdrive"), remark="Восток"))
        self.panel.records["телефон"] = ({"id": 1, "email": "телефон"}, [14])
        reply = self.submit("client.show", language="en")
        self.assertTrue(reply["ok"], reply)
        profiles = reply["result"]
        self.assertEqual(profiles["name"], "телефон")
        self.assertIn("Восток · vless · port 31000", profiles["notes"][0])
        self.assertIn("JSON subscription", profiles["notes"][0])

    def test_selection_is_never_prompted_or_guessed(self):
        self.assertFalse(self.submit("client.add")["ok"])
        self.assertFalse(self.panel.posts)
        self.panel.inbounds = self.panel.inbounds[:1]
        self.assertEqual(self.submit("client.add")["result"]["name"], "client")
        self.assertEqual(self.submit("client.add")["result"]["name"], "client2")
        self.assertFalse(self.submit("client.show")["ok"])
        self.panel.inbounds.append(inbound(15, "trojan", 24443, nodeId=4))
        self.assertFalse(self.submit("client.add", ports=[24443])["ok"])
        self.assertEqual(len(self.panel.posts), 2)

    def test_inbound_ids_select_the_exact_node_despite_duplicate_port_numbers(self):
        self.panel.inbounds = [
            inbound(5, "trojan", 24443, nodeId=1, nodeAddress="west.example"),
            inbound(9, "vless", 24443, nodeId=2, nodeAddress="east.example"),
        ]
        snapshot = self.submit("snapshot")["result"]
        self.assertEqual([(r["id"], r["node"]) for r in snapshot["inbounds"]], [(5, "west.example"), (9, "east.example")])
        self.panel.links["phone"] = ["trojan://first@west.example:24443"]
        original = self.submit("client.add", name="phone", inbound_ids=[5])["result"]["links"][0]
        original_identity = self.panel.records["phone"][0].copy()
        cid = original_identity["id"]
        self.panel.links["phone"].append("vless://second@east.example:24443")
        attached = self.submit("client.attach", name="phone", client_id=cid, inbound_ids=[9])["result"]
        self.assertEqual([v["url"] for v in attached["links"]], self.panel.links["phone"])
        self.assertEqual(attached["links"][0], original)
        self.assertEqual(self.panel.records["phone"], (original_identity, [5, 9]))
        row = self.submit("snapshot")["result"]["clients"][0]
        self.assertEqual(row, {"id": cid, "name": "phone", "inbound_ids": [5, 9], "ports": [24443]})
        scoped = self.submit("client.show", client_id=cid, inbound_ids=[9])["result"]
        self.assertEqual([v["url"] for v in scoped["links"]], ["vless://second@east.example:24443"])

    def test_one_selected_id_cannot_claim_an_ambiguous_same_protocol_link(self):
        self.panel.inbounds = [
            inbound(5, "trojan", 24443, nodeId=1, nodeAddress="west.example"),
            inbound(9, "trojan", 24443, nodeId=2, nodeAddress="east.example"),
        ]
        self.panel.records["phone"] = ({"email": "phone", "id": 2}, [5, 9])
        self.panel.links["phone"] = ["trojan://secret@relay.example:24443"]
        result = self.submit("client.show", name="phone", client_id=2, inbound_ids=[9])["result"]
        self.assertFalse(result["links"])
        self.assertIn("нескольким", " ".join(result["notes"]))
        self.encode.assert_not_called()

    def test_stale_client_selection_discloses_no_links_and_performs_no_attach(self):
        self.panel.records["phone"] = ({"id": 3, "email": "phone"}, [5])
        selected = self.submit("snapshot")["result"]["clients"][0]
        self.panel.records["phone"] = ({"id": 4, "email": "phone"}, [5])
        self.panel.links["phone"] = ["trojan://other-secret@vpn.example:24443"]
        for action in ("client.attach", "client.show"):
            reply = self.submit(action, name=selected["name"], client_id=selected["id"], inbound_ids=[9])
            self.assertFalse(reply["ok"])
            self.assertIn("Обновите", reply["error"])
        self.assertFalse(self.panel.posts)
        self.encode.assert_not_called()

    def test_mismatched_identity_or_busy_lock_never_touches_the_stack(self):
        for marker in (self.install_id, self.data / "installation"):
            marker.write_text("00000000-0000-0000-0000-000000000000")
            failed = self.submit("port.add", port=24443, protocol="tcp")
            self.assertIn("установ", failed["error"])
            marker.write_text(INSTANCE)
        self.lock.flock.side_effect = BlockingIOError
        self.assertFalse(self.submit("client.add", name="phone", ports=[24443])["ok"])
        self.open_stack.assert_not_called()
        self.open_panel.assert_not_called()

    def test_invalid_wire_types_and_unknown_actions_return_only_a_safe_json_error(self):
        for action, params in (
            ("port.add", {"port": True, "protocol": "udp"}), ("port.remove", {"port": 70100, "protocol": "tcp"}),
            ("port.add", {"port": 22, "protocol": "shell"}), ("snapshot", {"shell": PASSWORD}),
            ("client.show", {"name": 11}), ("client.add", {"ports": [False]}),
            ("client.add", {"inbound_ids": [True]}), ("client.attach", {"inbound_ids": [0]}),
            ("client.show", {"ports": [443], "inbound_ids": [5]}), ("client.show", {"client_id": True}),
            ("client.add", {"client_id": 4}), ("client.show", {"inbound_ids": []}),
            ("client.attach", {"ports": "12345"}), ("trojan.create", {"public_ip": "localhost"}),
            ("rm -rf", {}), ([], {}),
        ):
            with self.subTest(action=action, params=params):
                reply = self.submit(action, **params)
                self.assertEqual(set(reply), {"ok", "error"})
                self.assertFalse(reply["ok"])
        self.assertFalse(self.receive(b"invalid\n")["ok"])
        self.open_stack.assert_not_called()
        self.open_panel.assert_not_called()

    def test_upstream_exception_with_secret_is_never_relayed(self):
        self.open_panel.side_effect = RuntimeError("trojan://private-data@localhost " + PASSWORD)
        reply = self.submit("snapshot")
        self.assertFalse(reply["ok"])
        self.assertNotIn("private-data", reply["error"])

    def test_socket_proves_server_then_accepts_one_signed_canonical_request(self):
        key = bytes(range(32))
        nonce = "a2" * 32
        request = {"installation": INSTANCE, "action": "snapshot", "panel_password": PASSWORD}
        canonical = json.dumps(request, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        server_tag = hmac.new(key, b"SetupVPS/desktop-server/v1\0" + nonce.encode(), hashlib.sha256).hexdigest()
        client_tag = hmac.new(key, b"SetupVPS/desktop-client/v1\0" + nonce.encode() + b"\0" + canonical, hashlib.sha256).hexdigest()
        self.assertEqual(self.desktop.desktop_proof(key, nonce), server_tag)
        self.assertEqual(self.desktop.desktop_proof(key, nonce, dict(reversed(list(request.items())))), client_tag)
        wire = json.dumps({"proof": client_tag, "request": request}).encode() + b"\n"
        with patch.object(self.desktop, "read_access_key", return_value=key), \
                patch.object(self.desktop.secrets, "token_hex", return_value=nonce), redirect_stdout(io.StringIO()) as output:
            code = self.desktop.main(io.BytesIO(wire), socket_mode=True)
        hello, response = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(hello, {"nonce": nonce, "proof": server_tag})
        self.assertTrue(response["ok"], response)
        self.assertEqual(code, 0)
        self.assertIn("inbounds", response["result"])
        self.assertNotIn(PASSWORD, output.getvalue())

    def test_socket_refuses_tampering_reflection_and_replay_before_opening_the_stack(self):
        key = bytes(range(32))
        nonce = "8f" * 32
        req = {"installation": INSTANCE, "action": "port.add", "port": 24443, "protocol": "tcp", "panel_password": PASSWORD}
        signed = self.desktop.desktop_proof(key, nonce, req)
        for envelope in (
            {"request": dict(req, port=24444), "proof": signed},
            {"request": req, "proof": self.desktop.desktop_proof(key, nonce)},
            {"request": None, "proof": self.desktop.desktop_proof(key, nonce)},
            {"request": req, "proof": self.desktop.desktop_proof(key, "00" * 32, req)},
            {"request": req, "proof": self.desktop.desktop_proof(b"-" * 32, nonce, req)},
            {"request": req, "proof": PASSWORD},
        ):
            with self.subTest(proof=envelope["proof"][:6]), \
                    patch.object(self.desktop, "read_access_key", return_value=key), \
                    patch.object(self.desktop.secrets, "token_hex", return_value=nonce), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(self.desktop.main(io.BytesIO(json.dumps(envelope).encode() + b"\n"), socket_mode=True), 1)
            hello, error = map(json.loads, output.getvalue().splitlines())
            self.assertEqual(hello["nonce"], nonce)
            self.assertEqual(set(error), {"error", "ok"})
            self.assertFalse(error["ok"])
            self.assertNotIn(PASSWORD, output.getvalue())
        self.open_stack.assert_not_called()
        self.assertEqual(self.stack.allowed, {"443/tcp"})

    def test_socket_rejects_a_non_private_or_malformed_service_key_before_sending_challenge(self):
        keyfile = self.data / "desktop-access.key"
        keyfile.write_text("invalid\n")
        keyfile.chmod(0o600)
        with self.assertRaises(vps_ports.OperatorError):
            self.desktop.read_access_key()
        keyfile.write_bytes(b"42" * 32 + b"\n")
        if os.name == "posix":
            keyfile.chmod(0o644)
            with self.assertRaises(vps_ports.OperatorError):
                self.desktop.read_access_key()
            keyfile.chmod(0o600)
        if os.name != "posix" or os.getuid() == 0:
            self.assertEqual(self.desktop.read_access_key(), b"B" * 32)
        with patch.object(os, "geteuid", return_value=1000, create=True), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.desktop.main(io.BytesIO(b"{}\n"), socket_mode=True), 1)
        self.assertEqual(set(json.loads(output.getvalue())), {"ok", "error"})
        self.open_stack.assert_not_called()

    def test_key_rotation_between_handshake_and_installation_lock_rejects_the_old_request(self):
        old_key = b"x" * 32
        nonce = "aa" * 32
        req = {"installation": INSTANCE, "action": "port.add", "port": 24443, "protocol": "tcp", "panel_password": PASSWORD}
        envelope = {"request": req, "proof": self.desktop.desktop_proof(old_key, nonce, req)}
        with patch.object(self.desktop, "read_access_key", side_effect=[old_key, b"y" * 32]), \
                patch.object(self.desktop.secrets, "token_hex", return_value=nonce), redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.desktop.main(io.BytesIO(json.dumps(envelope).encode()), socket_mode=True), 1)
        error = json.loads(output.getvalue().splitlines()[-1])
        self.assertFalse(error["ok"])
        self.assertIn("изменился", error["error"])
        self.open_stack.assert_not_called()

    def test_ports_use_the_recoverable_firewall_transaction(self):
        result = self.submit("port.add", port=24443, protocol="udp")["result"]
        self.assertEqual(result["ports"], [{"port": 443, "protocol": "tcp"}, {"port": 24443, "protocol": "udp"}])
        self.assertEqual(self.stack.allowed, {"443/tcp", "24443/udp"})
        self.submit("port.remove", port=24443, protocol="udp")
        self.assertEqual(self.stack.allowed, {"443/tcp"})
        self.stack.interrupt = True
        with self.assertRaises(SystemExit):
            vps_ports.manage(self.data, self.data, self.stack, "add", (30000, "tcp"))
        self.assertTrue((self.data / vps_ports.JOURNAL).exists())
        self.assertEqual(self.submit("snapshot")["result"]["ports"], [{"port": 443, "protocol": "tcp"}])
        self.assertFalse((self.data / vps_ports.JOURNAL).exists())

    def test_trojan_returns_a_png_for_the_link_from_the_existing_creator(self):
        link = "trojan://encoded@1.1.1.1:443?type=tcp#example"
        with patch.object(vps_trojan, "Server") as server, patch.object(vps_trojan, "Panel") as panel, \
                patch.object(vps_trojan, "create", return_value=link) as create:
            server.return_value.has_local_inbound.return_value = False
            result = self.submit("trojan.create", public_ip="1.1.1.1")["result"]
        panel.assert_called_once_with("http://127.0.0.1:22002/", "operator", PASSWORD, version="3.11.0")
        self.assertEqual(create.call_args.args[0], 443)
        self.assertFalse(create.call_args.kwargs["allow_resume"])
        self.assertIn("443", result["links"][0]["label"])
        self.assertEqual((result["links"][0]["url"], base64.b64decode(result["links"][0]["qr"])), (link, PNG))

    def test_trojan_passes_explicit_or_language_default_routes_and_rejects_unknown_presets(self):
        with patch.object(vps_trojan, "create_connection", return_value=(24443, "example://test")) as create:
            for language, parameters, expected in (
                ("ru", {}, "ru-route"), ("en", {}, "none"),
                ("ru", {"routes": "none"}, "none"), ("en", {"routes": "ru-route"}, "ru-route"),
            ):
                with self.subTest(language=language, parameters=parameters):
                    self.assertTrue(self.submit("trojan.create", language=language, **parameters)["ok"])
                    self.assertEqual(create.call_args.kwargs["routes"], expected)
            for invalid in ("all", None, 1, []):
                with self.subTest(invalid=invalid):
                    create.reset_mock()
                    self.assertFalse(self.submit("trojan.create", routes=invalid)["ok"])
                    create.assert_not_called()

    def test_trojan_on_an_occupied_first_port_publishes_and_reports_the_random_port(self):
        def create(port, owner, api, server, publish, *, allow_resume, already_published, routes):
            self.assertFalse(allow_resume)
            self.assertFalse(already_published)
            self.assertEqual(routes, "none")
            publish()
            return f"trojan://fixture@192.0.2.18:{port}#example"

        with patch.object(vps_trojan, "Server") as server, patch.object(vps_trojan, "Panel") as panel, \
                patch.object(vps_trojan, "create", side_effect=create):
            server.return_value.has_local_inbound.return_value = True
            server.return_value.listening.return_value = False
            panel.return_value.request.side_effect = lambda path, body=None: (
                [{"port": 443, "tag": "manual"}] if path.endswith("/list/slim") else {"xraySetting": {}}
            )
            result = self.submit("trojan.create", port=None, routes="none")["result"]
        link = result["links"][0]
        port = int(link["label"].split()[-1])
        self.assertTrue(10001 <= port < 32000)
        self.assertIn(f":{port}#", link["url"])
        self.assertEqual(base64.b64decode(link["qr"]), PNG)
        self.assertEqual(self.stack.allowed, {"443/tcp", f"{port}/tcp"})
        self.assertTrue((self.data / f"trojan-{port}.json").is_file())
        self.assertFalse((self.data / "trojan-443.json").exists())

    def test_failed_random_creation_reports_the_port_for_explicit_recovery(self):
        with patch.object(vps_trojan, "Server") as server, patch.object(vps_trojan, "Panel"), \
                patch.object(vps_trojan, "random_trojan_port", return_value=24123), \
                patch.object(vps_trojan, "create", side_effect=RuntimeError(PASSWORD)) as create:
            server.return_value.has_local_inbound.return_value = True
            reply = self.submit("trojan.create", port=None)
        self.assertFalse(reply["ok"])
        self.assertIn("24123/tcp", reply["error"])
        self.assertNotIn(PASSWORD, reply["error"])
        create.assert_called_once()


class DesktopSocketInstallation(unittest.TestCase):
    def test_access_key_is_scoped_to_canonical_uuid_and_root_password(self):
        domain = b"SetupVPS/desktop-access/v1\0"
        expected = hmac.new(b"example-root", domain + INSTANCE.encode("ascii"), hashlib.sha256).hexdigest()
        self.assertEqual(provision.desktop_access_key("example-root", INSTANCE.upper()), expected)
        self.assertNotEqual(provision.desktop_access_key("different", INSTANCE), expected)
        self.assertNotEqual(provision.desktop_access_key("example-root", INSTANCE[:-1] + "2"), expected)
        with self.assertRaises(ValueError):
            provision.desktop_access_key("example-root", "invalid")

    def test_installs_only_a_local_socket_and_retries_failed_activation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = root / "usr/local/sbin/vps-desktop"
            helper.parent.mkdir(parents=True)
            helper.write_bytes(b"fixture")
            pwd = Mock()
            pwd.getpwnam.return_value.pw_gid = 1203
            pwd.getpwnam.return_value.pw_uid = 1200
            calls = []

            def systemctl(*args, **kwargs):
                calls.append(args)
                if args[:2] == ("systemctl", "restart") and calls.count(args) == 1:
                    raise RuntimeError("activation failed")
                return 0

            key = "37" * 32
            with patch.dict(sys.modules, pwd=pwd), patch.object(provision, "command", side_effect=systemctl):
                with self.assertRaisesRegex(RuntimeError, "activation"):
                    provision.install_desktop_access("operator", key, system_root=root)
                provision.install_desktop_access("operator", key, system_root=root)
            units = root / "etc/systemd/system"
            socket = configparser.ConfigParser(interpolation=None)
            socket.read(units / "setup-vps-desktop.socket", encoding="utf8")
            self.assertEqual(socket["Socket"]["ListenStream"], "/run/setup-vps-desktop.sock")
            self.assertEqual(socket["Socket"]["SocketUser"], "root")
            self.assertEqual(socket["Socket"]["SocketGroup"], "1203")
            self.assertEqual(socket["Socket"]["SocketMode"], "0660")
            self.assertTrue(socket["Socket"].getboolean("Accept"))
            self.assertLessEqual(socket["Socket"].getint("MaxConnections"), 8)
            service = configparser.ConfigParser(interpolation=None)
            service.read(units / "setup-vps-desktop@.service", encoding="utf8")
            self.assertEqual(service["Service"]["ExecStart"], "/usr/local/sbin/vps-desktop --socket")
            self.assertEqual(service["Service"]["StandardInput"], "socket")
            self.assertIn(service["Service"]["StandardOutput"], ("socket", "inherit"))
            self.assertEqual(service["Service"]["StandardError"], "null")
            self.assertTrue(service["Service"]["RuntimeMaxSec"])
            keyfile = root / "var/lib/setup-vps/desktop-access.key"
            self.assertEqual(keyfile.read_text("ascii").strip(), key)
            if os.name == "posix":
                self.assertEqual(keyfile.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(key, str(calls))
            self.assertIn(("systemctl", "enable", "setup-vps-desktop.socket"), calls)
            self.assertEqual(calls.count(("systemctl", "restart", "setup-vps-desktop.socket")), 2)

    def test_verified_upgrade_with_an_unchanged_bundle_reports_completion_after_socket_activation(self):
        with ExitStack() as ctx:
            root = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
            data = root / "var/lib/setup-vps"
            data.mkdir(parents=True)
            (data / "install.lock").touch()
            (data / "installation").write_text(INSTANCE)
            (data / "username").write_text("operator")
            (data / "public-ip").write_text("192.0.2.40")
            for name in ("etc/systemd/system/setup-vps-ingress.service", "etc/setup-vps/ingress.nft",
                         "etc/setup-vps/ingress.active", "etc/setup-vps-install-id"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(INSTANCE)
            qr = root / "usr/bin" / ("qrencode.exe" if os.name == "nt" else "qrencode")
            qr.parent.mkdir(parents=True)
            qr.touch()
            qr.chmod(0o755)
            assets = {n: "pass\n" for n in provision.TOOL_FILES}
            request = {"username": "operator", "installation": INSTANCE, "tools": assets}
            pwd = Mock()
            pwd.getpwnam.return_value.pw_uid = pwd.getpwnam.return_value.pw_gid = 1100
            ctx.enter_context(patch.dict(sys.modules, pwd=pwd, fcntl=Mock(LOCK_EX=2, LOCK_NB=4)))
            ctx.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
            event = ctx.enter_context(patch.object(provision, "event"))
            systemctl = ctx.enter_context(patch.object(provision, "command"))
            provision.update_server_tools(request, system_root=root)
            self.assertFalse((data / "desktop-access.key").exists())
            systemctl.assert_not_called()
            key = provision.desktop_access_key("fresh-example-root", INSTANCE)
            request["desktop_access_key"] = key
            event.reset_mock()
            systemctl.side_effect = RuntimeError("mock systemd unavailable")
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                provision.update_server_tools(request, system_root=root)
            self.assertFalse(any("tools_after" in c.kwargs for c in event.call_args_list))
            systemctl.side_effect = None
            provision.update_server_tools(request, system_root=root)
            self.assertEqual((data / "desktop-access.key").read_text().strip(), key)
            self.assertIn("tools_after", event.call_args.kwargs)
            self.assertNotIn(key, str(event.call_args_list))
            self.assertNotIn(key, str(systemctl.call_args_list))


if __name__ == "__main__":
    unittest.main()
