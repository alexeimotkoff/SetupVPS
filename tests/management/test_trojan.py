import copy
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, unquote, urlsplit

from setupvps.server import provision
from setupvps.server import vps_ports
from setupvps.server import vps_trojan as trojan
from setupvps.server.vps_trojan import Server
from tests.management.test_port_firewall import StackFixture


def default_template():
    return {
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "blocked", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
                {"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"},
            ],
        },
    }


def disable_in_database(stored, expected, owner):
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE inbounds (id INTEGER PRIMARY KEY, tag, port INTEGER, protocol, node_id, enable)")
        db.execute("CREATE TABLE clients (id INTEGER PRIMARY KEY, email)")
        db.execute("CREATE TABLE client_inbounds (inbound_id INTEGER, client_id INTEGER)")
        db.execute(
            "INSERT INTO inbounds VALUES (?, ?, ?, ?, ?, ?)",
            (stored["id"], stored["tag"], stored["port"], stored["protocol"],
             stored.get("nodeId"), stored["enable"]),
        )
        for index, client in enumerate(stored["settings"]["clients"]):
            db.execute("INSERT INTO clients VALUES (?, ?)", (index, client["email"]))
            db.execute("INSERT INTO client_inbounds VALUES (?, ?)", (stored["id"], index))

        def sql(statement, *args):
            params = dict(pair.split("=", 1) for pair in args[1::2])
            query = statement.replace(":'tag'", ":tag").replace(":'email'", ":email")
            if sqlite3.sqlite_version_info < (3, 35) and query.rstrip().endswith("RETURNING 1;"):
                # Focal and Bullseye SQLite can report the same guarded UPDATE via rowcount.
                update, _ = query.rsplit("RETURNING 1;", 1)
                matched = db.execute(update, params).rowcount
            else:
                matched = db.execute(query, params).fetchone() is not None
            stored["enable"] = bool(db.execute("SELECT enable FROM inbounds").fetchone()[0])
            return "1" if matched else ""

        server = Server(None)
        server.sql = sql
        server.disable_owned(expected, owner)


class TrojanRoutingTests(unittest.TestCase):
    def test_xray_template_route_uses_the_most_recent_applicable_change(self):
        for version, path in (("1.1.9", "panel/xray/"), ("v3.2.99", "panel/xray/"),
                              ("3.3.0", "panel/api/xray/"), ("3.3.1", "panel/api/xray/"),
                              ("3.10.0", "panel/api/xray/"), (None, "panel/api/xray/")):
            with self.subTest(version=version):
                panel = Mock(version=version)
                panel.request.return_value = {"xraySetting": default_template()}
                self.assertEqual(trojan.panel_template(panel), default_template())
                panel.request.assert_called_once_with(path, {})

    def test_xray_template_uses_the_current_route_first_and_old_route_only_on_404(self):
        template = default_template()
        for missing in (False, True):
            with self.subTest(missing=missing):
                panel = Mock()
                replies = [json.dumps({"xraySetting": template})]
                if missing:
                    replies.insert(0, HTTPError("local", 404, "missing", {}, None))
                panel.request.side_effect = replies
                self.assertEqual(trojan.panel_template(panel), template)
                expected = [("panel/api/xray/", {})]
                if missing:
                    expected.append(("panel/xray/", {}))
                self.assertEqual([c.args for c in panel.request.call_args_list], expected)

    def test_xray_read_does_not_hide_rejections_or_transport_failures(self):
        for failure in (HTTPError("local", 403, "denied", {}, None), HTTPError("local", 500, "error", {}, None),
                        TimeoutError("no response"), RuntimeError("rejected")):
            panel = Mock()
            panel.request.side_effect = failure
            with self.assertRaises(type(failure)):
                trojan.panel_template(panel)
            panel.request.assert_called_once_with("panel/api/xray/", {})

    def test_install_only_configures_the_access_log(self):
        original = default_template()
        panel = Mock()
        panel.request.return_value = json.dumps(
            {"xraySetting": original, "outboundTestUrl": "fixture"}
        )
        provision.configure_access_log(panel)
        path, body = panel.request.call_args.args
        self.assertEqual(path, "panel/api/xray/update")
        self.assertEqual(json.loads(body["xraySetting"]), {**original, "log": provision.XRAY_LOG})
        panel.reset_mock()
        panel.request.return_value = {"xraySetting": json.loads(body["xraySetting"])}
        provision.configure_access_log(panel)
        panel.request.assert_called_once_with("panel/api/xray/", {})

    def test_factory_rules_gain_only_one_row_and_the_missing_ip(self):
        original = default_template()
        snapshot = copy.deepcopy(original)
        rules = trojan.required_rules(original)
        self.assertEqual(original, snapshot)
        self.assertEqual(
            rules[:3],
            [
                snapshot["routing"]["rules"][0],
                {
                    "type": "field",
                    "ip": ["geoip:private", "ext:geoip_RU.dat:ru"],
                    "outboundTag": "blocked",
                },
                snapshot["routing"]["rules"][2],
            ],
        )
        self.assertEqual(len(rules), 4)
        self.assertEqual(set(rules[3]), {"type", "outboundTag", "domain"})
        self.assertEqual(rules[3]["outboundTag"], "blocked")
        for name in (
            "ext:geosite_RU.dat:ru-available-only-inside",
            r"regexp:.*\.ru$",
            r"regexp:.*\.su$",
            r"regexp:.*\.xn--p1ai$",
            "geosite:category-ru",
            "domain:xn--p1ag",
            "domain:moscow",
            "domain:xn--p1acf",
            "domain:yandex",
        ):
            self.assertIn(name, rules[3]["domain"])
        original["routing"]["rules"] = rules
        self.assertEqual(trojan.required_rules(original), rules)
        self.assertNotIn("dns", original)
        self.assertEqual(original["routing"]["domainStrategy"], "AsIs")

    def test_shared_blocks_are_reused_before_conflicting_rules(self):
        original = default_template()
        original["outbounds"].insert(0, {"tag": "custom", "protocol": "freedom"})
        original["dns"] = {"servers": ["localhost"]}
        original["routing"]["domainStrategy"] = "IPIfNonMatch"
        domain = {"type": "field", "domain": ["domain:example"], "outboundTag": "blocked"}
        rules = original["routing"]["rules"]
        rules.extend(
            [
                dict(domain, outboundTag="direct"),
                dict(domain, comment="keep", ruleTag="one"),
                dict(domain, domain=["geosite:category-ru"], ruleTag="two"),
            ]
        )
        scoped = dict(domain, inboundTag=["other"])
        rules.insert(1, scoped)
        snapshot = copy.deepcopy(original)
        result = trojan.required_rules(original)
        self.assertEqual(original, snapshot)
        self.assertEqual(result[0:2], rules[0:2])
        self.assertEqual(result[3], rules[3])
        self.assertEqual(result[5:], rules[4:])
        self.assertEqual(result[4]["outboundTag"], "blocked")
        self.assertIn(r"regexp:.*\.ru$", result[4]["domain"])
        self.assertEqual(trojan.required_rules({**original, "routing": {"rules": result}}), result)

    def test_missing_or_disabled_base_is_added_without_changing_original_conditions(self):
        for rule_index, field in ((1, "ip"), (2, "protocol")):
            for change in ({}, {"enabled": False}, {"inboundTag": ["other"]}):
                with self.subTest(field=field, change=change):
                    template = default_template()
                    if change:
                        template["routing"]["rules"][rule_index].update(change)
                    else:
                        del template["routing"]["rules"][rule_index]
                    result = trojan.required_rules(template)
                    matches = [r for r in result if field in r and r.get("enabled", True) and "inboundTag" not in r]
                    self.assertEqual(len(matches), 1)
                    self.assertIn("geoip:private" if field == "ip" else "bittorrent", matches[0][field])
                    if change:
                        self.assertIn(template["routing"]["rules"][rule_index], result)
        template = default_template()
        template["routing"]["rules"].append(
            {"domain": ["domain:example"], "outboundTag": "blocked", "enabled": False}
        )
        result = trojan.required_rules(template)
        self.assertIn(template["routing"]["rules"][-1], result)
        self.assertIn(r"regexp:.*\.ru$", result[-1]["domain"])

    def test_missing_or_repurposed_standard_outbound_is_reported(self):
        for index, tag in ((0, "direct"), (1, "blocked")):
            template = default_template()
            template["outbounds"][index]["protocol"] = "custom"
            with self.assertRaisesRegex(ValueError, tag):
                trojan.required_rules(template)

    def test_catch_all_does_not_shadow_preset_and_already_effective_values_are_not_repeated(self):
        template = default_template()
        api, private, bittorrent = template["routing"]["rules"]
        domain = {"enabled": True, "domains": "geosite:category-ru", "outboundTag": "blocked", "comment": "keep"}
        catch_all = {"type": "field", "network": "tcp,udp", "balancerTag": "manual"}
        unrelated = {"domain": ["domain:example.net"], "outboundTag": "direct"}
        template["routing"]["rules"] = [api, domain, private, catch_all, bittorrent, unrelated]
        result = trojan.required_rules(template)
        self.assertEqual(result[0], api)
        self.assertEqual(result[result.index(catch_all):], [catch_all, bittorrent, unrelated])
        prefix = result[:result.index(catch_all)]
        self.assertEqual([r for r in prefix if "protocol" in r], [bittorrent])
        self.assertEqual([r["ip"] for r in prefix if "ip" in r], [["geoip:private", "ext:geoip_RU.dat:ru"]])
        domains = [r for r in result if "domains" in r]
        self.assertEqual(len(domains), 1)
        self.assertEqual(domains[0]["comment"], "keep")
        self.assertEqual(domains[0]["domains"].count("geosite:category-ru"), 1)
        self.assertIn(r"regexp:.*\.ru$", domains[0]["domains"])
        self.assertEqual(trojan.required_rules({**template, "routing": {"rules": result}}), result)

    def test_disjoint_protocol_and_domain_rules_do_not_duplicate_effective_blocks(self):
        for field, other, blocked in (
            ("protocol", "tls", "bittorrent"),
            ("domain", "domain:example.net", r"regexp:.*\.ru$"),
        ):
            with self.subTest(field=field):
                template = default_template()
                api = template["routing"]["rules"][0]
                direct = {field: [other], "outboundTag": "direct"}
                existing = {field: [blocked], "outboundTag": "blocked"}
                template["routing"]["rules"] = [api, direct, existing]
                result = trojan.required_rules(template)
                self.assertLess(result.index(direct), result.index(existing))
                self.assertEqual(sum(blocked in r.get(field, []) for r in result), 1)

    def test_existing_api_route_remains_reachable_when_an_earlier_user_rule_can_conflict(self):
        template = default_template()
        template["api"] = {"tag": "management"}
        api = {"inboundTag": ["panel-api"], "outboundTag": "management", "ruleTag": "admin-api"}
        manual = {"domain": ["domain:example.net"], "outboundTag": "direct"}
        template["routing"]["rules"] = [manual, api]
        result = trojan.required_rules(template)
        private = next(r for r in result if "geoip:private" in r.get("ip", []))
        self.assertLess(result.index(api), result.index(private))
        self.assertLess(result.index(private), result.index(manual))
        self.assertEqual(result.count(api), 1)
        self.assertEqual(result[result.index(manual):], [manual])
        self.assertEqual(trojan.required_rules({**template, "routing": {"rules": result}}), result)

    def test_existing_xray_string_lists_and_domains_alias_keep_one_rule(self):
        template = default_template()
        rows = template["routing"]["rules"]
        rows[1]["ip"] = "geoip:private,192.0.2.0/24"
        rows[2]["protocol"] = "bittorrent"
        rows.append({"domains": "domain:example,geosite:category-ru", "outboundTag": "blocked"})
        result = trojan.required_rules(template)
        self.assertEqual(len(result), 4)
        self.assertEqual(result[1]["ip"], ["geoip:private", "192.0.2.0/24", "ext:geoip_RU.dat:ru"])
        self.assertEqual(result[2], rows[2])
        self.assertNotIn("domain", result[3])
        self.assertEqual(result[3]["domains"].count("geosite:category-ru"), 1)
        self.assertIn(r"regexp:.*\.ru$", result[3]["domains"])

    def test_failed_core_check_precedes_add_and_publication(self):
        panel, server, publish = Mock(), Mock(spec=trojan.Server), Mock()
        panel.request.side_effect = [[], {"xraySetting": default_template()}]
        server.listening.return_value = False
        server.check_config.side_effect = RuntimeError("check_config")
        owner = {"tag": "test", "email": "test", "address": "1.1.1.1"}
        with self.assertRaisesRegex(RuntimeError, "check_config"):
            trojan.create(32145, owner, panel, server, publish)
        self.assertEqual(
            [c.args[0] for c in panel.request.call_args_list],
            ["panel/api/inbounds/list/slim", "panel/api/xray/"],
        )
        server.replace_rules.assert_not_called()
        publish.assert_not_called()

    def test_failed_activation_restores_previous_rules_and_stale_runtime_can_recover(self):
        original = default_template()
        desired = copy.deepcopy(original)
        desired["routing"]["rules"] = trojan.required_rules(original)
        panel, server = Mock(), Mock(spec=trojan.Server)
        server.routes_active.return_value = False
        row = {"id": 7, "port": 24443, "tag": "test", "enable": False}
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)):
            with self.assertRaisesRegex(RuntimeError, "не применил"):
                with trojan.apply_routes(panel, server, original, desired, row, False):
                    self.fail("unverified routing reached the inbound")
        self.assertEqual(
            [c.args for c in server.replace_rules.call_args_list],
            [(original, desired["routing"]["rules"]), (desired, original["routing"]["rules"])],
        )
        self.assertEqual(panel.request.call_count, 2)
        server.reset_mock()
        panel.reset_mock()
        server.routes_active.side_effect = [False, True]
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)):
            with trojan.apply_routes(panel, server, desired, desired, row, False):
                pass
        server.replace_rules.assert_not_called()
        panel.request.assert_called_once_with("panel/api/server/restartXrayService", {})


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        data = patch.object(trojan, "DATA", Path(temp.name))
        data.start()
        self.addCleanup(data.stop)
        self.owner = {"tag": "owned", "email": "client-one", "address": "2001:4860::1"}

    def test_cli_route_choice_respects_language_explicit_flags_and_redirected_input(self):
        with patch.object(os, "geteuid", create=True, return_value=0), patch.object(os, "umask"), \
                patch.object(trojan.shutil, "which", return_value="/usr/bin/qrencode"), \
                patch.object(trojan, "installation_lock"), patch.object(trojan, "Stack"), \
                patch.object(trojan, "create_connection", return_value=(24443, "link")) as create, \
                patch.object(trojan, "display"), patch.dict(os.environ):
            for language, arguments, tty, answers, expected, default in (
                ("ru", [], True, [""], "ru-route", "1"),
                ("en", [], True, [""], "none", "0"),
                ("ru", [], True, ["0"], "none", "1"),
                ("en", [], True, ["9", "1"], "ru-route", "0"),
                ("ru", ["--routes", "none"], True, [], "none", None),
                ("en", ["--routes", "ru-route"], False, [], "ru-route", None),
                ("en", [], False, [], "none", None),
            ):
                with self.subTest(language=language, arguments=arguments, tty=tty, answers=answers), \
                        patch.object(sys.stdin, "isatty", return_value=tty), \
                        patch("builtins.input", side_effect=answers) as ask, \
                        patch.object(sys, "stderr", new_callable=io.StringIO) as prompts:
                    trojan.set_language(language)
                    trojan.main(["create", "24443", *arguments])
                    self.assertEqual(create.call_args.kwargs.get("routes"), expected)
                    self.assertEqual(ask.call_count, len(answers))
                    if tty and not arguments:
                        menu = prompts.getvalue()
                        self.assertIn("0", menu)
                        self.assertIn("1", menu)
                        self.assertIn("ru-route", menu)
                        self.assertIn(f"[{default}]", menu)
                        self.assertIn("маршрут" if language == "ru" else "rout", menu.lower())

    def test_removed_inbound_points_to_client_and_port_cleanup(self):
        stack = Mock()
        stack.compose.side_effect = ["", ""]
        with self.assertRaises(ValueError) as failed:
            trojan.Server(stack).connection(32145, self.owner)
        for hint in ("Клиенты", "vps-port list", "vps-port remove 32145/tcp"):
            self.assertIn(hint, str(failed.exception))

    def test_missing_client_on_an_occupied_port_keeps_the_port_in_use(self):
        stack = Mock()
        stack.compose.side_effect = ["", "1"]
        with self.assertRaises(ValueError) as failed:
            trojan.Server(stack).connection(32145, self.owner)
        self.assertIn("32145/tcp", str(failed.exception))
        self.assertNotIn("vps-port remove", str(failed.exception))

    def test_client_created_disabled_inbound_with_no_quota_and_a_unique_secret(self):
        row = trojan.inbound_spec(32145, self.owner)
        self.assertFalse(row["enable"])
        self.assertEqual(row["remark"], "trojan-connection")
        self.assertEqual(row["shareAddrStrategy"], "custom")
        self.assertEqual(row["shareAddr"], self.owner["address"])
        self.assertIs(row["sniffing"]["routeOnly"], False)
        self.assertIs(row["sniffing"]["metadataOnly"], False)
        self.assertTrue(row["sniffing"]["enabled"])
        (client,) = row["settings"]["clients"]
        self.assertTrue(client["enable"])
        self.assertEqual([client[k] for k in ("totalGB", "expiryTime", "limitIp")], [0, 0, 0])
        self.assertRegex(client["password"], r"^[A-Za-z0-9_-]{43}$")
        self.assertEqual(uuid.UUID(client["id"]).version, 4)
        self.assertRegex(client["auth"], r"^[A-Za-z0-9_-]{43}$")
        self.assertNotEqual(client["auth"], client["password"])
        another = trojan.inbound_spec(32146, self.owner)["settings"]["clients"][0]
        for key in ("password", "id", "auth", "subId"):
            self.assertNotEqual(client[key], another[key])

    def test_link_uses_current_client_password_public_address_and_plain_tcp(self):
        row = trojan.inbound_spec(32145, self.owner)
        row["enable"] = True
        row["settings"]["clients"][0]["password"] = "a:/?+#@b"
        row["settings"]["clients"].insert(0, {"email": "another", "password": "other"})
        uri = urlsplit(trojan.client_link(row, self.owner))
        self.assertEqual(
            (uri.hostname, uri.port, uri.fragment), ("2001:4860::1", 32145, "trojan-connection")
        )
        self.assertEqual(unquote(uri.username), "a:/?+#@b")
        self.assertEqual(parse_qs(uri.query), {"security": ["none"], "type": ["tcp"]})
        row["remark"] = "trojan-connection2"
        self.assertEqual(
            urlsplit(trojan.client_link(row, self.owner)).fragment, "trojan-connection2"
        )
        row["remark"] = "Тест #2"
        self.assertTrue(trojan.client_link(row, self.owner).isascii())
        self.assertEqual(unquote(urlsplit(trojan.client_link(row, self.owner)).fragment), "Тест #2")
        self.owner["address"] = "127.0.0.1"
        with self.assertRaises(ValueError):
            trojan.client_link(row, self.owner)

    def test_installer_only_places_commands_and_module_files(self):
        source = Path(provision.__file__).parent
        assets = {k: (source / k).read_text(encoding="utf8") for k in provision.SERVER_ASSETS}
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp)
            with patch.object(provision, "PROJECT", target / "stack"):
                provision.install_server_assets(assets, {"inbound": 3240}, system_root=target)
            for name in ("vps-trojan", "vps-port", "vps-client"):
                body = (target / "usr/local/sbin" / name).read_text()
                module = body.split(" -EsB ")[1].split()[0].lstrip("/")
                self.assertTrue((target / module).is_file())
            self.assertFalse(list(target.rglob("trojan-*.json")))

    def test_crash_retry_reuses_port_identity_even_with_other_ports(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "public-ip").write_text("1.1.1.1\n")
            with self.assertRaises(ValueError):
                trojan.saved_owner(root, 20008, False)
            first = trojan.saved_owner(root, 20008, True)
            second = trojan.saved_owner(root, 20009, True)
            self.assertNotEqual(first["tag"], second["tag"])
            self.assertEqual(trojan.saved_owner(root, 20008, True), first)
            self.assertEqual(trojan.saved_owner(root, 20008, False), first)
            with self.assertRaises(ValueError):
                trojan.saved_owner(root, 20008, True, "8.8.8.8")
            self.assertEqual(json.loads((root / "trojan-20008.json").read_bytes()), first)

    def test_qr_encodes_exactly_the_displayed_uri_without_secret_in_arguments(self):
        link = "trojan://test-only@1.1.1.1:24443?type=tcp&security=none#Подключение"
        with patch("sys.stdout", new_callable=io.StringIO) as output, \
                patch("subprocess.run") as run:
            trojan.display(link)
        self.assertEqual(output.getvalue(), link + "\n")
        self.assertEqual(run.call_args.kwargs["input"], link.encode("utf-8"))
        self.assertNotIn(link, " ".join(run.call_args.args[0]))

    def test_client_taken_during_add_gets_the_next_suffix_on_the_original_name(self):
        owner = dict(self.owner, base_email="client-one", email="client-one2")
        spec = trojan.inbound_spec(32145, owner)
        attempts = []

        def add(path, body):
            client = body["settings"]["clients"][0]
            attempts.append((client["email"], client["password"]))
            if len(attempts) == 1:
                raise trojan.DuplicateClientEmail("Duplicate email")
            return dict(body, id=7)

        panel, server = Mock(), Mock(spec=trojan.Server)
        panel.request.side_effect = add
        server.occupied_names.side_effect = [
            ["client-one", "client-one2"],
            ["client-one", "client-one2", "CLIENT-ONE3"],
        ]
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)):
            _, final = trojan.add_named_inbound(panel, server, spec, owner)
            saved = trojan.saved_owner(Path(tmp), 32145, False)
        self.assertEqual([name for name, _ in attempts], ["client-one3", "client-one4"])
        self.assertEqual(attempts[0][1], attempts[1][1])
        self.assertEqual(saved, final)
        self.assertEqual((final["tag"], final["email"]), (owner["tag"], "client-one4"))

    def test_collision_is_rejected_without_changing_or_publishing_anything(self):
        panel = Mock()
        panel.request.return_value = [
            {"id": 1, "port": 32145, "tag": "private", "protocol": "trojan"}
        ]
        server, publish = Mock(), Mock()
        with self.assertRaisesRegex(ValueError, "занят"):
            trojan.create(32145, self.owner, panel, server, publish)
        self.assertEqual(len(panel.request.call_args_list), 1)
        self.assertEqual(server.mock_calls, [])
        publish.assert_not_called()

    def test_create_without_port_prefers_the_installers_port_then_chooses_a_new_one(self):
        with tempfile.TemporaryDirectory() as temp, \
                closing(sqlite3.connect(":memory:")) as db, \
                patch.object(trojan, "DATA", Path(temp)), \
                patch.dict(sys.modules, {"fcntl": Mock(LOCK_EX=2, LOCK_NB=4)}), \
                patch.dict(os.environ), \
                patch.object(os, "umask"), \
                patch.object(os, "geteuid", create=True, return_value=0), \
                patch.object(trojan.shutil, "which", return_value="/usr/bin/qrencode"), \
                patch.object(trojan, "Stack") as stack, \
                patch.object(trojan, "manage", return_value=[(31567, "tcp")]), \
                patch.object(trojan.getpass, "getpass"), \
                patch.object(trojan, "Panel") as panel, \
                patch.object(trojan.Server, "listening", return_value=False), \
                patch.object(trojan.secrets, "randbelow", return_value=0), \
                patch.object(sys, "stderr", new_callable=io.StringIO) as status, \
                patch.object(trojan, "create", return_value="test URI") as create, \
                patch.object(trojan, "display") as display:
            data = Path(temp)
            (data / "ports.json").write_text(
                json.dumps({"ssh": 31100, "panel": 31200, "inbound": 31567})
            )
            (data / "username").write_text("tester")
            (data / "public-ip").write_text("1.1.1.1")
            db.execute("CREATE TABLE inbounds (node_id INTEGER, port INTEGER, enable BOOLEAN)")
            db.executemany(
                "INSERT INTO inbounds VALUES (?, ?, ?)", [(7, 31567, 1), (None, 31299, 1)]
            )

            def query(*args, data):
                port = next(v.split("=")[1] for v in args if v.startswith("port="))
                return "1" if db.execute(data.decode(), {"port": int(port)}).fetchone() else ""

            stack.return_value.compose.side_effect = query
            stack.return_value.settings.return_value = "/"
            stack.return_value.config.return_value = {(31567, "tcp", 31567, "")}
            panel.return_value.request.side_effect = lambda path, body=None: (
                [{"port": p, "nodeId": node} for node, p in db.execute("SELECT node_id, port FROM inbounds")]
                if path.endswith("/list/slim") else {"xraySetting": {"inbounds": []}}
            )
            # A remote node may use the same port. The local published port is still free.
            trojan.main(["create", "--routes", "none"])
            self.assertEqual(create.call_args.args[0], 31567)
            self.assertEqual(create.call_args.kwargs["routes"], "none")
            self.assertFalse(create.call_args.kwargs["allow_resume"])
            display.assert_called_once_with("test URI")
            allocated = {31567}
            for enabled in (False, True):
                with self.subTest(enabled=enabled):
                    db.execute("DELETE FROM inbounds WHERE node_id IS NULL AND port = 31567")
                    db.execute("INSERT INTO inbounds VALUES (NULL, 31567, ?)", (enabled,))
                    trojan.main(["create", "--routes", "ru-route"])
                    chosen = create.call_args.args[0]
                    self.assertNotIn(chosen, allocated)
                    allocated.add(chosen)
                    self.assertFalse(create.call_args.kwargs["allow_resume"])
                    self.assertFalse(create.call_args.kwargs["already_published"])
                    self.assertIn(str(chosen), status.getvalue())
            self.assertEqual(create.call_count, 3)
            self.assertEqual(display.call_count, 3)
            trojan.main(["create", "31567", "--routes", "ru-route"])
            self.assertEqual(create.call_args.args[0], 31567)
            self.assertTrue(create.call_args.kwargs["allow_resume"])

    def test_unknown_inbound_list_shape_stops_before_port_selection_or_creation(self):
        panel, server, stack = Mock(), Mock(), Mock()
        stack.config.return_value = set()
        panel.request.side_effect = lambda path, body=None: None if path.endswith("/list/slim") else {"xraySetting": {}}
        server.listening.return_value = False
        with self.assertRaises(trojan.OperatorError):
            trojan.random_trojan_port(stack, server, panel, {"ssh": 22, "panel": 2053, "inbound": 443}, [])
        with self.assertRaises(trojan.OperatorError):
            trojan.create(32145, self.owner, panel, server, self.fail, routes="none")
        self.assertFalse(server.mock_calls)

    def test_implicit_create_cannot_resume_if_an_owned_inbound_appears_after_preflight(self):
        panel, server, publish = Mock(), Mock(spec=trojan.Server), Mock()
        panel.request.return_value = [
            {
                "id": 8,
                "port": 32145,
                "tag": self.owner["tag"],
                "protocol": "trojan",
                "enable": False,
            }
        ]
        with self.assertRaisesRegex(ValueError, "32145"):
            trojan.create(32145, self.owner, panel, server, publish, allow_resume=False)
        self.assertEqual(len(panel.request.call_args_list), 1)
        self.assertEqual(server.mock_calls, [])
        publish.assert_not_called()

    def test_random_port_skips_local_reservations_and_collisions_but_allows_remote_nodes_and_udp(self):
        roles = {"ssh": 10001, "panel": 10002, "subscription": 10003, "inbound": 10004}
        panel, server, stack = Mock(), Mock(), Mock()
        panel.request.side_effect = lambda path, body=None: (
            [{"port": 10005, "nodeId": 0, "enable": False}, {"port": 10016, "nodeId": 7}]
            if path.endswith("/list/slim") else {"xraySetting": {"inbounds": [{"port": "10007-10009"}]}}
        )
        published = [(10006, "tcp"), (10016, "udp")]
        stack.config.return_value = {
            (10006, "tcp", 10006, ""), (10016, "udp", 10016, ""), (10014, "tcp", 10015, "127.0.0.1")
        }
        server.listening.side_effect = lambda port: port == 10013

        def check_free(item):
            if item[0] in (10011, 10012):
                raise vps_ports.PortInUse("Адрес занят")

        stack.free.side_effect = check_free
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)), \
                patch.object(trojan.secrets, "randbelow", return_value=0):
            owner = Path(tmp) / "trojan-10010.json"
            owner.write_bytes(b"existing owner")
            self.assertEqual(trojan.random_trojan_port(stack, server, panel, roles, published), 10016)
            self.assertEqual(owner.read_bytes(), b"existing owner")

    def test_random_port_search_is_bounded_and_preserves_unrelated_errors(self):
        roles = {"ssh": 22001, "panel": 22002, "inbound": 443}
        panel, server, stack = Mock(), Mock(), Mock()
        panel.request.side_effect = lambda path, body=None: [] if path.endswith("/list/slim") else {"xraySetting": {}}
        stack.config.return_value = set()
        server.listening.return_value = False
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)):
            stack.free.side_effect = vps_ports.PortInUse("Адрес занят")
            with self.assertRaisesRegex(trojan.OperatorError, "свободный TCP-порт"):
                trojan.random_trojan_port(stack, server, panel, roles, [])
            self.assertLessEqual(stack.free.call_count, 256)
            stack.free.reset_mock()
            stack.free.side_effect = ValueError("Повреждён ответ Docker")
            with self.assertRaisesRegex(ValueError, "Повреждён ответ Docker"):
                trojan.random_trojan_port(stack, server, panel, roles, [])
            stack.free.assert_called_once()
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_two_new_inbounds_share_the_administrators_existing_routing(self):
        template = default_template()
        original = copy.deepcopy(template)
        panel, server, publish = Mock(), Mock(), Mock()
        server.routes_active.return_value = True

        def replace(before, rules):
            self.assertEqual(before, template)
            template["routing"]["rules"] = copy.deepcopy(rules)

        server.replace_rules.side_effect = replace
        rows = {}

        def request(path, body=None):
            if path == "panel/api/inbounds/list/slim":
                return list(rows.values())
            if path == "panel/api/xray/":
                return {"xraySetting": template}
            if path == "panel/api/server/restartXrayService":
                return
            if path == "panel/api/inbounds/add":
                row = dict(body, id=len(rows) + 1)
                rows[row["port"]] = row
                return row
            if path.startswith("panel/api/inbounds/setEnable/"):
                row = next(r for r in rows.values() if str(r["id"]) == path.rsplit("/", 1)[1])
                row["enable"] = body["enable"]
                return
            self.fail(f"Unexpected panel write: {path}")

        panel.request.side_effect = request
        server.listening.side_effect = lambda port: port in rows and rows[port]["enable"]
        server.connection.side_effect = lambda port, owner: rows[port]
        server.occupied_names.side_effect = lambda base, *, clients: (
            ["CLIENT-ONE2", *(r["settings"]["clients"][0]["email"] for r in rows.values())]
            if clients
            else [r["remark"] for r in rows.values()]
        )
        server.claim_remark.side_effect = lambda row, name: name
        with tempfile.TemporaryDirectory() as tmp, patch.object(trojan, "DATA", Path(tmp)):
            for port, name, email in (
                (32145, "trojan-connection", "client-one"),
                (32146, "trojan-connection2", "client-one3"),
                (32147, "trojan-connection3", "client-one4"),
            ):
                owner = dict(self.owner, tag=f"in-{port}")
                (Path(tmp) / f"trojan-{port}.json").write_text(json.dumps(owner))
                link = trojan.create(port, owner, panel, server, publish)
                self.assertEqual((urlsplit(link).port, urlsplit(link).fragment), (port, name))
                self.assertEqual(rows[port]["remark"], name)
                self.assertEqual(rows[port]["settings"]["clients"][0]["email"], email)
                saved = trojan.saved_owner(Path(tmp), port, False)
                self.assertEqual(trojan.client_link(rows[port], saved), link)
                candidate = server.check_config.call_args.args[0]
                self.assertEqual(candidate["routing"]["rules"], trojan.required_rules(original))
                self.assertEqual(candidate["routing"]["domainStrategy"], "AsIs")
                self.assertNotIn("dns", candidate)
                self.assertEqual(candidate["outbounds"], original["outbounds"])
            saved = trojan.saved_owner(Path(tmp), 32147, False)
            self.assertEqual(trojan.create(32147, saved, panel, server, publish), link)
        server.replace_rules.assert_called_once()
        self.assertEqual(
            [c.args[0] for c in panel.request.call_args_list].count(
                "panel/api/server/restartXrayService"
            ),
            1,
        )
        self.assertEqual(publish.call_count, 4)

    def test_failed_publication_leaves_newly_enabled_inbound_disabled_for_retry(self):
        template = default_template()
        template["routing"]["rules"] = trojan.required_rules(template)
        row = dict(trojan.inbound_spec(32145, self.owner), id=9)
        panel, server = Mock(), Mock()
        calls = []

        def request(path, body=None):
            calls.append((path, body))
            if path.endswith("/list/slim"):
                return [
                    {"id": 9, "tag": "owned", "port": 32145, "protocol": "trojan", "enable": False}
                ]
            if path.endswith("/xray/"):
                return {"xraySetting": template}
            if path.endswith("/setEnable/9"):
                row["enable"] = body["enable"]

        panel.request.side_effect = request
        server.listening.return_value = True
        server.connection.return_value = row
        server.disable_owned.side_effect = lambda expected, owner: disable_in_database(row, expected, owner)
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            trojan.create(
                32145,
                self.owner,
                panel,
                server,
                Mock(side_effect=RuntimeError("publication failed")),
            )
        self.assertFalse(row["enable"])
        self.assertEqual(
            [body["enable"] for path, body in calls if path.endswith("/setEnable/9")], [True]
        )

    def test_resume_retries_a_name_taken_while_the_inbound_was_disabled(self):
        template = default_template()
        template["routing"]["rules"] = trojan.required_rules(template)
        row = dict(trojan.inbound_spec(32145, self.owner, "[setup-vps] owned"), id=7)
        password = row["settings"]["clients"][0]["password"]
        panel, server = Mock(), Mock(spec=trojan.Server)
        panel.request.side_effect = [[row], {"xraySetting": template}, None]
        server.routes_active.return_value = server.listening.return_value = True
        server.occupied_names.side_effect = [
            ["TROJAN-CONNECTION", "trojan-connection4"],
            ["TROJAN-CONNECTION", "trojan-connection2", "trojan-connection4"],
        ]
        server.claim_remark.side_effect = [row["remark"], "trojan-connection3"]
        server.connection.side_effect = lambda port, owner: dict(row, enable=True)
        link = urlsplit(trojan.create(32145, self.owner, panel, server, lambda: None))
        self.assertEqual(
            [c.args[1] for c in server.claim_remark.call_args_list],
            ["trojan-connection2", "trojan-connection3"],
        )
        self.assertEqual((link.fragment, link.username), ("trojan-connection3", password))


class CreateRollbackTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        data = patch.object(trojan, "DATA", self.data)
        data.start()
        self.addCleanup(data.stop)
        self.port = 24443
        self.owner = trojan.saved_owner(self.data, self.port, True, "1.1.1.1")
        self.template = default_template()
        self.template["routing"]["rules"].insert(1, {"domain": ["example.net"], "outboundTag": "direct"})
        self.original = copy.deepcopy(self.template)
        self.active = copy.deepcopy(self.template)
        self.row = None
        self.panel = Mock()
        self.panel.request.side_effect = self.request
        self.server = Mock(spec=trojan.Server)
        self.server.listening.side_effect = lambda port: bool(self.row and self.row["enable"])
        self.server.routes_active.side_effect = lambda preset: (
            trojan.required_rules(self.active, preset) == self.active["routing"]["rules"]
        )
        self.server.replace_rules.side_effect = self.replace_rules
        self.server.occupied_names.return_value = []
        self.server.claim_remark.side_effect = self.rename
        self.server.connection.side_effect = lambda port, owner: copy.deepcopy(self.row)
        self.server.disable_owned.side_effect = lambda expected, owner: disable_in_database(self.row, expected, owner)

    def rename(self, row, name):
        self.row["remark"] = name
        return name

    def replace_rules(self, before, rules):
        if before["routing"]["rules"] != self.template["routing"]["rules"]:
            raise trojan.RoutingConflict("Шаблон Xray изменился")
        self.template["routing"]["rules"] = copy.deepcopy(rules)

    def request(self, path, body=None):
        if path.endswith("/list/slim"):
            return [copy.deepcopy(self.row)] if self.row else []
        if path.endswith("/xray/"):
            return {"xraySetting": copy.deepcopy(self.template)}
        if path.endswith("/add"):
            self.row = dict(copy.deepcopy(body), id=7)
            return copy.deepcopy(self.row)
        if path.endswith("/setEnable/7"):
            self.row["enable"] = body["enable"]
        elif path.endswith("/restartXrayService"):
            self.active = copy.deepcopy(self.template)
        else:
            self.fail(path)

    def create(self, publish=lambda: None):
        return trojan.create(self.port, self.owner, self.panel, self.server, publish)

    def test_none_keeps_custom_routing_and_does_not_apply_or_check_a_preset(self):
        self.template = {"outbounds": [{"tag": "custom", "protocol": "freedom"}], "routing": {"script": "custom"}}
        self.active = copy.deepcopy(self.template)
        original = copy.deepcopy(self.template)
        publish = Mock()
        for _ in range(2):
            link = trojan.create(self.port, self.owner, self.panel, self.server, publish, routes="none")
            self.assertEqual(urlsplit(link).port, self.port)
        self.assertEqual(self.template, original)
        self.assertEqual(self.active, original)
        checked = self.server.check_config.call_args.args[0]
        self.assertEqual({k: v for k, v in checked.items() if k != "inbounds"}, original)
        self.assertEqual(checked["inbounds"][0]["port"], self.port)
        self.assertEqual(publish.call_count, 2)
        self.server.routes_active.assert_not_called()
        self.server.replace_rules.assert_not_called()
        self.assertFalse(any(c.args[0].endswith("/restartXrayService") for c in self.panel.request.call_args_list))

    def test_another_listed_preset_uses_its_own_rules_in_the_cli_and_xray(self):
        other = trojan.RoutePreset("example-route", ("Описание примера", "Example routing"),
                                   {"domain": ("domain:example.org",)})
        with patch.dict(trojan.ROUTE_CHOICES, {other.name: other}), \
                patch.object(sys.stdin, "isatty", return_value=True), \
                patch("builtins.input", return_value="2"), patch.object(sys, "stderr", new_callable=io.StringIO) as menu:
            choice = trojan.prompt_routes()
            self.assertIn(f"2 — {other.name}", menu.getvalue())
            self.assertEqual(choice, other.name)
            trojan.create(self.port, self.owner, self.panel, self.server, Mock(), routes=choice)
            expected = {"type": "field", "outboundTag": "blocked", "domain": ["domain:example.org"]}
            self.assertEqual(self.active["routing"]["rules"], [
                self.original["routing"]["rules"][0], expected, *self.original["routing"]["rules"][1:],
            ])

    def test_preset_refuses_script_routing_before_add_or_restart(self):
        self.template["routing"]["script"] = "custom"
        with self.assertRaisesRegex(trojan.OperatorError, "script"):
            self.create()
        self.assertIsNone(self.row)
        self.server.replace_rules.assert_not_called()

    def test_rollback_restores_a_moved_management_rule_and_preserves_a_concurrent_edit(self):
        api = self.template["routing"]["rules"].pop(0)
        api["ruleTag"] = "api-control"
        self.template["routing"]["rules"].insert(2, api)
        original = copy.deepcopy(self.template["routing"]["rules"])
        manual = {"domain": ["admin.example"], "outboundTag": "direct"}

        def fail():
            self.template["routing"]["rules"].insert(0, manual)
            raise RuntimeError("publication failed")

        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(fail)
        self.assertEqual(self.template["routing"]["rules"], [manual, *original])

    def test_none_still_disables_the_new_inbound_after_failed_publication(self):
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            trojan.create(self.port, self.owner, self.panel, self.server,
                          Mock(side_effect=RuntimeError("publication failed")), routes="none")
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)
        self.server.replace_rules.assert_not_called()

    def test_none_retry_disables_only_an_activation_interrupted_before_publication(self):
        for published in (False, True):
            with self.subTest(published=published):
                self.row = None
                with self.assertRaises(SystemExit):
                    trojan.create(self.port, self.owner, self.panel, self.server,
                                  Mock(side_effect=SystemExit("power lost")), routes="none")
                self.assertTrue(self.row["enable"])
                saved = trojan.saved_owner(self.data, self.port, False)
                with self.assertRaisesRegex(RuntimeError, "publication failed"):
                    trojan.create(self.port, saved, self.panel, self.server,
                                  Mock(side_effect=RuntimeError("publication failed")), routes="none",
                                  already_published=published)
                self.assertEqual(self.row["enable"], published)
                self.assertEqual(self.template, self.original)
                self.server.replace_rules.assert_not_called()

    def test_failed_retry_of_an_older_journal_rolls_back_both_routing_changes(self):
        legacy = default_template()
        old_rules = trojan.required_rules(legacy)
        old_rules.insert(1, self.original["routing"]["rules"][1])
        self.template["routing"]["rules"] = copy.deepcopy(old_rules)
        self.active = copy.deepcopy(self.template)
        self.row = dict(trojan.inbound_spec(self.port, self.owner), id=7, enable=True)
        journal = {"inbound": [7, self.port, self.owner["tag"]], "disable_on_failure": True,
                   "before": self.original["routing"]["rules"], "after": old_rules}
        (self.data / trojan.ROUTE_JOURNAL).write_text(json.dumps(journal))
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(Mock(side_effect=RuntimeError("publication failed")))
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)
        self.assertEqual(self.active, self.original)

    def test_preset_can_create_routing_in_templates_without_rules(self):
        for routing in ({}, {"routing": None}, {"routing": {"domainStrategy": "AsIs"}}, {"routing": {"rules": None}}):
            with self.subTest(routing=routing):
                template = {"outbounds": self.original["outbounds"], **routing}
                self.template = copy.deepcopy(template)
                self.row = None

                def replace(expected, rules, *, empty_shape=None):
                    self.assertEqual(expected, self.template)
                    if empty_shape:
                        self.template = copy.deepcopy(template)
                    else:
                        self.template["routing"] = {**(self.template.get("routing") or {}), "rules": rules}

                self.server.replace_rules.side_effect = replace
                with self.assertRaisesRegex(RuntimeError, "publication failed"):
                    self.create(Mock(side_effect=RuntimeError("publication failed")))
                self.assertFalse(self.row["enable"])
                self.assertEqual(self.template, template)

    def test_rejected_add_preserves_saved_and_running_global_rules(self):
        def reject(path, body=None):
            if path.endswith("/inbounds/add"):
                raise RuntimeError("add rejected")
            return self.request(path, body)

        self.panel.request.side_effect = reject
        with self.assertRaisesRegex(RuntimeError, "add rejected"):
            self.create()
        self.assertEqual(self.template, self.original)
        self.assertEqual(self.active, self.original)
        self.assertIsNone(self.row)

    def test_stale_route_write_leaves_disabled_inbound_and_preserves_admin_settings(self):
        edited = copy.deepcopy(self.original)
        edited["routing"]["rules"].insert(0, {"ip": ["192.0.2.1"], "outboundTag": "direct"})

        def race(before, rules):
            self.template = copy.deepcopy(edited)
            self.replace_rules(before, rules)

        self.server.replace_rules.side_effect = race
        with self.assertRaisesRegex(trojan.RoutingConflict, "Шаблон"):
            self.create(lambda: self.fail("port was published"))
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, edited)

    def test_lost_add_response_leaves_a_disabled_row_resumable_with_the_same_client(self):
        def lose_response(path, body=None):
            result = self.request(path, body)
            if path.endswith("/inbounds/add"):
                raise OSError("connection lost")
            return result

        self.panel.request.side_effect = lose_response
        with self.assertRaisesRegex(OSError, "connection lost"):
            self.create()
        self.assertEqual(self.active, self.original)
        self.assertEqual(self.template, self.original)
        self.assertFalse(self.row["enable"])
        client = copy.deepcopy(self.row["settings"]["clients"][0])
        self.panel.request.side_effect = self.request
        self.assertEqual(urlsplit(self.create()).username, client["password"])
        self.assertEqual(self.row["settings"]["clients"], [client])

    def test_publication_failure_restores_rules_and_leaves_disabled_row_for_retry(self):
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(Mock(side_effect=RuntimeError("publication failed")))
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)
        self.assertEqual(self.active, self.original)

    def test_rollback_cannot_disable_a_replacement_inbound_with_the_same_numeric_id(self):
        def replace_and_fail():
            replacement = {**self.owner, "email": "manual-client", "tag": "manual-tag"}
            self.row = dict(trojan.inbound_spec(self.port, replacement), id=7, enable=True)
            raise RuntimeError("publication failed")

        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(replace_and_fail)
        self.assertTrue(self.row["enable"])
        self.assertEqual(self.row["tag"], "manual-tag")

    def test_failed_retry_of_an_interrupted_creation_restores_its_routing_changes(self):
        def interrupt(path, body=None):
            if path.endswith("/setEnable/7"):
                raise SystemExit("power lost")
            return self.request(path, body)

        self.panel.request.side_effect = interrupt
        with self.assertRaisesRegex(SystemExit, "power lost"):
            self.create()
        self.assertFalse(self.row["enable"])
        self.assertNotEqual(self.active, self.original)
        self.panel.request.side_effect = self.request
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(Mock(side_effect=RuntimeError("publication failed")))
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)
        self.assertEqual(self.active, self.original)

    def test_failed_retry_restores_an_enabled_unpublished_inbound_after_power_loss(self):
        with self.assertRaises(SystemExit):
            self.create(Mock(side_effect=SystemExit("power lost before publishing")))
        self.assertTrue(self.row["enable"])
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(Mock(side_effect=RuntimeError("publication failed")))
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)

    def test_failed_retry_preserves_a_previously_committed_publication_after_power_loss(self):
        with self.assertRaises(SystemExit):
            self.create(Mock(side_effect=SystemExit("power lost after publishing")))
        saved = copy.deepcopy(self.template)
        with self.assertRaisesRegex(RuntimeError, "verification failed"):
            trojan.create(
                self.port, self.owner, self.panel, self.server,
                Mock(side_effect=RuntimeError("verification failed")), already_published=True,
            )
        self.assertTrue(self.row["enable"])
        self.assertEqual(self.template, saved)

    def test_failure_keeps_enabled_inbound_and_preexisting_global_rules(self):
        link = self.create()
        before = copy.deepcopy(self.template)
        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(Mock(side_effect=RuntimeError("publication failed")))
        self.assertTrue(self.row["enable"])
        self.assertEqual(self.template, before)
        self.assertEqual(self.active, before)
        self.assertEqual(trojan.client_link(self.row, self.owner), link)

    def test_route_rollback_preserves_a_concurrent_panel_edit(self):
        manual = {"domain": ["admin.example"], "outboundTag": "direct"}

        def fail():
            self.template["routing"]["rules"].insert(0, manual)
            raise RuntimeError("publication failed")

        with self.assertRaisesRegex(RuntimeError, "publication failed"):
            self.create(fail)
        self.assertEqual(self.template["routing"]["rules"], [manual, *self.original["routing"]["rules"]])
        self.assertEqual(self.active, self.template)
        self.assertFalse(self.row["enable"])

    def test_route_rollback_reports_conflict_if_an_administrator_changed_an_affected_rule(self):
        def fail():
            block = next(r for r in self.template["routing"]["rules"] if r.get("outboundTag") == "blocked" and "domain" in r)
            block["domain"].append("domain:admin.example")
            raise RuntimeError("publication failed")

        with self.assertRaisesRegex(RuntimeError, "не удалось подтвердить откат"):
            self.create(fail)
        self.assertTrue(any("domain:admin.example" in r.get("domain", []) for r in self.template["routing"]["rules"]))
        self.assertFalse(self.row["enable"])

    def test_command_checks_recreated_listener_before_opening_the_firewall(self):
        (self.data / "ports.json").write_text(json.dumps({"ssh": 22001, "panel": 22002, "inbound": 443}))
        (self.data / "username").write_text("tester")
        (self.data / "compose.yaml").write_bytes(Path(trojan.__file__).with_name("compose.yaml").read_bytes())
        (self.data / vps_ports.PUBLISHED).parent.mkdir(parents=True)
        vps_ports.write_list(self.data, {(443, "tcp")})
        stack = StackFixture(self.data)
        checked = []

        def listener(port):
            checked.append(stack.allowed.copy())
            if stack.recreates:
                raise ValueError("Xray не открыл 24443/tcp")

        self.server.wait_listening.side_effect = listener
        with patch.object(trojan, "PROJECT", self.data), \
                patch.dict(sys.modules, {"fcntl": Mock(LOCK_EX=2, LOCK_NB=4)}), \
                patch.dict(os.environ), \
                patch.object(os, "umask"), \
                patch.object(os, "geteuid", create=True, return_value=0), \
                patch.object(trojan.shutil, "which", return_value="/usr/bin/qrencode"), \
                patch.object(trojan, "Stack", return_value=stack), \
                patch.object(trojan, "Server", return_value=self.server), \
                patch.object(trojan, "Panel", return_value=self.panel), \
                patch.object(trojan.getpass, "getpass", return_value="example"), \
                self.assertRaisesRegex((RuntimeError, ValueError), "Xray не открыл"):
            trojan.main(["create", str(self.port), "--routes", "ru-route"])
        self.assertEqual(checked, [{"443/tcp"}, {"443/tcp"}])
        self.assertFalse(self.row["enable"])
        self.assertEqual(self.template, self.original)
        self.assertEqual(stack.published(), {"443/tcp"})
        self.assertEqual(stack.allowed, {"443/tcp"})
