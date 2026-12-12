"""Create and display an optional Trojan inbound on a SetupVPS server."""

import base64
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
from typing import Tuple
from urllib.error import HTTPError
from urllib.parse import quote, urlencode

if __package__:
    from .panel_api import DuplicateClientEmail, Panel, check_xray_config
    from .setup_i18n import ArgumentParser, get_language, set_language, system_language, tr
    from .vps_ports import (
        DATA, PROJECT, PortInUse, Stack, installation_lock, manage, parse_port, recover_deletions, reserved,
    )
    from .vps_state import OperatorError, atomic, finish, for_version, panel_rows, port_ranges
else:
    from panel_api import DuplicateClientEmail, Panel, check_xray_config
    from setup_i18n import ArgumentParser, get_language, set_language, system_language, tr
    from vps_ports import (
        DATA, PROJECT, PortInUse, Stack, installation_lock, manage, parse_port, recover_deletions, reserved,
    )
    from vps_state import OperatorError, atomic, finish, for_version, panel_rows, port_ranges

NAME = "trojan-connection"
ROUTE_JOURNAL = "trojan-routes-transaction.json"
STANDARD_OUTBOUNDS = (("direct", "freedom"), ("blocked", "blackhole"))
RULE_METADATA = {"type", "outboundTag", "enabled", "comment", "ruleTag", "domainMatcher"}
BLOCK_VALUES = {
    "ip": ("geoip:private", "ext:geoip_RU.dat:ru"),
    "protocol": ("bittorrent",),
    "domain": (
        "ext:geosite_RU.dat:ru-available-only-inside",
        r"regexp:.*\.ru$",
        r"regexp:.*\.su$",
        r"regexp:.*\.xn--p1ai$",
        "geosite:category-ru",
        *(
            "domain:" + zone.encode("idna").decode()
            for zone in (
                "ру",
                "рус",
                "moscow",
                "москва",
                "tatar",
                "дети",
                "онлайн",
                "сайт",
                "орг",
                "yandex",
            )
        ),
    ),
}


@dataclass(frozen=True)
class RoutePreset:
    name: str
    description: Tuple[str, str]
    block_values: dict


RU_ROUTE = RoutePreset(
    name="ru-route",
    description=(
        "ru-route добавляет для всех входов панели правила блокировки российских адресов и доменов, "
        "частных IP и BitTorrent. Уже действующие совпадения пропускаются.",
        "ru-route adds rules that block Russian IPs and domains, private IPs and BitTorrent "
        "for all panel inbounds. Rules already in effect are skipped.",
    ),
    block_values=BLOCK_VALUES,
)
ROUTE_CHOICES = {"none": None, RU_ROUTE.name: RU_ROUTE}


def route_preset(name):
    if isinstance(name, str) and name in ROUTE_CHOICES:
        return ROUTE_CHOICES[name]
    raise OperatorError(tr(
        "Неизвестный набор маршрутов. Доступные варианты: {}.",
        "Unknown routing preset. Available options: {}.",
    ).format(", ".join(ROUTE_CHOICES)))


def api_route(rule, api_tag):
    return rule.get("outboundTag") == api_tag and bool(rule.get("inboundTag"))


def competing_route(rule, api_tag):
    return rule.get("enabled", True) and rule.get("outboundTag") != "blocked" and not api_route(rule, api_tag)


def preset_position(rules, api_tag):
    boundary = next((i for i, rule in enumerate(rules) if competing_route(rule, api_tag)), len(rules))
    moved = [i for i in range(boundary, len(rules))
             if rules[i].get("enabled", True) and api_route(rules[i], api_tag)]
    return boundary, moved


def field_values(rule, field):
    key = "domains" if field == "domain" and rule.get("domains") is not None else field
    values = rule.get(key) or []
    return key, values.split(",") if isinstance(values, str) else values


def domain_suffix(value):
    match = re.fullmatch(r"(?:domain:|full:)([a-zA-Z0-9.-]+)|regexp:\.\*\\\.([a-zA-Z0-9-]+)\$", value)
    return (match[1] or match[2]).lower().rstrip(".") if match else None


def may_shadow(rule, field, value):
    # Different fields can match the same connection. For lists backed by geodata
    # or arbitrary regular expressions, retain the preset's priority on overlap.
    _, selectors = field_values(rule, field)
    if selectors and field == "protocol":
        return any(value.startswith(s) or s.startswith(value) for s in selectors)
    if selectors and field == "domain":
        wanted = domain_suffix(value)
        if wanted:
            for selector in selectors:
                other = domain_suffix(selector)
                if not other or wanted == other or wanted.endswith("." + other) or other.endswith("." + wanted):
                    return True
            return False
    return True


def required_rules(template, preset=RU_ROUTE):
    routing = template.get("routing") or {}
    if routing.get("script"):
        raise OperatorError(tr(
            "{name} требует маршрутизацию по правилам. В панели активен routing.script. "
            "Выберите none для работы с текущим скриптом.",
            "{name} requires rule-based routing. The panel has an active routing.script. "
            "Choose none to keep using the script.",
        ).format(name=preset.name))
    outbounds = {(row.get("tag"), row.get("protocol")) for row in template.get("outbounds", [])}
    for tag, protocol in STANDARD_OUTBOUNDS:
        if (tag, protocol) not in outbounds:
            raise ValueError(tr(
                "В 3x-ui отсутствует штатный выход {tag} ({protocol}).",
                "The standard outbound {tag} ({protocol}) is missing from 3x-ui.",
            ).format(tag=tag, protocol=protocol))

    rules = list(routing.get("rules") or ())
    api_tag = (template.get("api") or {}).get("tag", "api")
    boundary, moved_api = preset_position(rules, api_tag)
    additions = []
    for field, required in preset.block_values.items():
        # A rule with another condition applies only when BOTH conditions match.
        fields = {"domain", "domains"} if field == "domain" else {field}
        active = []
        present = set()
        competitors = []
        for index, rule in enumerate(rules):
            if competing_route(rule, api_tag):
                competitors.append(rule)
                continue
            if (rule.get("type", "field") != "field" or not rule.get("enabled", True)
                    or rule.get("outboundTag") != "blocked" or not fields.intersection(rule)
                    or not rule.keys() <= RULE_METADATA | fields):
                continue
            # Xray also accepts "domains" and comma-separated StringList values.
            key, values = field_values(rule, field)
            if not competitors:
                active.append((index, key, values))
                present.update(values)
            else:
                present.update(value for value in required if value in values
                               and not any(may_shadow(r, field, value) for r in competitors))
        missing = [value for value in required if value not in present]
        if not missing:
            continue
        if active and not moved_api:
            index, key, values = active[0]
            rules[index] = {**rules[index], key: [*values, *missing]}
        else:
            additions.append({"type": "field", "outboundTag": "blocked", field: missing})
    if additions:
        # Preserve the management rule and its unique ruleTag above the new blocks.
        management = [rules[index] for index in moved_api]
        for index in reversed(moved_api):
            del rules[index]
        rules[boundary:boundary] = management + additions
    return rules


def public_ip(value):
    address = ipaddress.ip_address(value.strip())
    if not address.is_global or address.is_multicast or getattr(address, "scope_id", None):
        raise ValueError(
            tr(
                "Для клиентской ссылки нужен публичный IPv4 или IPv6. Укажите --public-ip при создании.",
                "The client link requires a public IPv4 or IPv6 address. Supply --public-ip when creating "
                "the inbound.",
            )
        )
    return str(address)


def inbound_spec(port, owner, remark=NAME):
    tag, email = owner["tag"], owner["email"]
    client = {
        "email": email,
        "id": str(uuid.uuid4()),
        "password": secrets.token_urlsafe(32),
        "auth": secrets.token_urlsafe(32),
        "enable": True,
        "subId": secrets.token_hex(12),
        "totalGB": 0,
        "expiryTime": 0,
        "limitIp": 0,
        "reset": 0,
    }
    stream = {"network": "tcp", "security": "none", "tcpSettings": {"header": {"type": "none"}}}
    # Finish configuring the client before exposing the listener.
    return {
        "remark": remark,
        "tag": tag,
        "protocol": "trojan",
        "enable": False,
        "listen": "",
        "port": port,
        "total": 0,
        "expiryTime": 0,
        "shareAddrStrategy": "custom",
        "shareAddr": owner["address"],
        "settings": {"clients": [client], "fallbacks": []},
        "streamSettings": stream,
        "sniffing": {
            "enabled": True,
            "destOverride": ["http", "tls", "quic", "fakedns"],
            "metadataOnly": False,
            "routeOnly": False,
        },
    }


def client_link(row, owner):
    if row["tag"] != owner["tag"] or row["protocol"] != "trojan" or row.get("nodeId"):
        raise ValueError(tr("В панели найден другой вход.", "The panel contains a different inbound."))
    stream = row["streamSettings"]
    security = stream.get("security", "none")
    if stream.get("network") not in ("tcp", "raw") or security != "none":
        raise ValueError(tr(
            "Транспорт подключения изменён. Получите новую ссылку в панели.",
            "The connection transport has changed. Get a new link from the panel.",
        ))
    clients = [c for c in row["settings"]["clients"] if c["email"] == owner["email"]]
    if (
        not row["enable"]
        or len(clients) != 1
        or not clients[0].get("enable")
        or not clients[0].get("password")
    ):
        raise ValueError(tr(
            "Вход или его первоначальный клиент отключён либо удалён.",
            "The inbound or its original client is disabled or has been deleted.",
        ))
    host = public_ip(owner["address"])
    if ":" in host:
        host = "[" + host + "]"
    params = {"type": "tcp", "security": security}
    password = quote(clients[0]["password"], safe="")
    name = quote(row.get("remark") or NAME, safe="")
    return f"trojan://{password}@{host}:{row['port']}?{urlencode(params)}#{name}"


class RoutingConflict(RuntimeError):
    """The guarded template update matched no row."""


class InboundRollbackError(RuntimeError):
    """The enabled state of the inbound is uncertain."""


class Server:
    def __init__(self, stack):
        self.stack = stack

    def sql(self, statement, *variables):
        return self.stack.compose(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-XAtq",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "xui",
            "-d",
            "xui",
            *variables,
            data=statement.encode(),
        )

    def has_local_inbound(self, port):
        return bool(
            self.sql(
                "SELECT 1 FROM inbounds WHERE port = :port AND COALESCE(node_id, 0) = 0 LIMIT 1;",
                "-v",
                f"port={port:d}",
            )
        )

    def occupied_names(self, base, *, clients):
        # Include disabled inbounds, other nodes and clients with no inbound attached.
        table, column = ("clients", "email") if clients else ("inbounds", "remark")
        return json.loads(
            self.sql(
                f"SELECT COALESCE(json_agg({column}), '[]') FROM {table} "
                f"WHERE starts_with(lower({column}), lower(:'base'));",
                "-v",
                "base=" + base,
            )
        )

    def claim_remark(self, row, name):
        # Only rename our provisional row. On a race, return its current name so the
        # caller can try the next suffix or honor a manual rename.
        result = self.sql(
            """
            WITH renamed AS (
                UPDATE inbounds SET remark = :'name'
                WHERE id = :id AND tag = :'tag' AND remark = :'previous'
                  AND NOT EXISTS (SELECT 1 FROM inbounds WHERE lower(remark) = lower(:'name'))
                RETURNING remark
            )
            SELECT COALESCE((SELECT remark FROM renamed),
                            (SELECT remark FROM inbounds WHERE id = :id AND tag = :'tag'));
            """,
            "-v",
            f"id={int(row['id'])}",
            "-v",
            "tag=" + row["tag"],
            "-v",
            "previous=" + row["remark"],
            "-v",
            "name=" + name,
        )
        if not result:
            raise ValueError(tr(
                "3x-ui не подтвердила название созданного подключения.",
                "3x-ui did not confirm the name of the new inbound.",
            ))
        return result

    def disable_owned(self, row, owner):
        # setEnable takes only a numeric ID. Guard the compensating write in PostgreSQL
        # so deletion, ID reuse or a changed client binding cannot disable another inbound.
        result = self.sql(
            """
            UPDATE inbounds SET enable = FALSE
            WHERE id = :id AND port = :port AND tag = :'tag' AND protocol = 'trojan'
              AND COALESCE(node_id, 0) = 0
              AND EXISTS (SELECT 1 FROM client_inbounds ci JOIN clients c ON c.id = ci.client_id
                          WHERE ci.inbound_id = inbounds.id AND c.email = :'email')
            RETURNING 1;
            """,
            "-v", f"id={int(row['id'])}", "-v", f"port={int(row['port'])}",
            "-v", "tag=" + owner["tag"], "-v", "email=" + owner["email"],
        )
        if result != "1":
            raise ValueError(tr(
                "Изменился вход Trojan или привязка его клиента.",
                "The Trojan inbound or its client assignment has changed.",
            ))

    def connection(self, port, owner):
        # Read just this client from the panel's authoritative PostgreSQL records.
        raw = self.sql(
            """
            SELECT json_build_object('id', i.id, 'port', i.port, 'tag', i.tag, 'remark', i.remark,
                'protocol', i.protocol, 'enable', i.enable, 'streamSettings', i.stream_settings::json,
                'settings', json_build_object('clients', json_build_array(
                    json_build_object('email', c.email, 'enable', c.enable, 'password', c.password))))
            FROM inbounds i JOIN client_inbounds ci ON ci.inbound_id = i.id
            JOIN clients c ON c.id = ci.client_id
            WHERE COALESCE(i.node_id, 0) = 0 AND i.tag = :'tag' AND i.port = :port AND c.email = :'email';
        """,
            "-v",
            "tag=" + owner["tag"],
            "-v",
            "email=" + owner["email"],
            "-v",
            f"port={port}",
        )
        if not raw:
            if self.has_local_inbound(port):
                raise ValueError(
                    tr(
                        "На {port}/tcp есть вход 3x-ui. Проверьте в панели его тег и привязку клиента к "
                        "этому входу.",
                        "A 3x-ui inbound uses {port}/tcp. Check its tag and client assignment in the panel.",
                    ).format(port=port)
                )
            raise ValueError(
                tr(
                    "Вход на {port}/tcp отсутствует в 3x-ui. Проверьте раздел «Клиенты» и список "
                    "опубликованных портов командой vps-port list. Если порт больше не нужен, закройте его "
                    "командой vps-port remove {port}/tcp.",
                    "No 3x-ui inbound uses {port}/tcp. Check Clients in the panel and run vps-port list to "
                    "see published ports. If the port is no longer needed, run vps-port remove {port}/tcp.",
                ).format(port=port)
            )
        return json.loads(raw)

    def check_config(self, template):
        check_xray_config(self.stack.compose, template, timeout=60)

    def replace_rules(self, template, rules, *, empty_shape=None):
        # The panel only offers a whole-template save. Update this field atomically so
        # a concurrent panel edit cannot be overwritten. Send JSON over psql's stdin.
        def sql_json(value):
            data = base64.b64encode(json.dumps(value).encode()).decode("ascii")
            return f"convert_from(decode('{data}', 'base64'), 'UTF8')::jsonb"

        routing = template.get("routing") or {}
        previous = sql_json(routing["rules"]) if "rules" in routing else "NULL::jsonb"
        settings = "value::jsonb"
        saved_routing = "COALESCE(NULLIF(value::jsonb -> 'routing', 'null'::jsonb), '{}'::jsonb)"
        if empty_shape in ("no-routing", "null-routing", "no-rules") and not rules:
            replacement = f"{settings} #- '{{routing,rules}}'"
            if empty_shape != "no-rules":
                empty = (f"{settings} - 'routing'" if empty_shape == "no-routing"
                         else f"jsonb_set({settings}, '{{routing}}', 'null'::jsonb)")
                # Keep a routing setting added by an administrator during rollback.
                replacement = f"CASE WHEN {saved_routing} - 'rules' = '{{}}'::jsonb THEN {empty} ELSE {replacement} END"
        else:
            target = sql_json(None if empty_shape == "null-rules" and not rules else rules)
            replacement = f"jsonb_set({settings}, '{{routing}}', jsonb_set({saved_routing}, '{{rules}}', {target}))"
        result = self.sql(f"""
            UPDATE settings
            SET value = ({replacement})::text
            WHERE id = (SELECT id FROM settings WHERE key = 'xrayTemplateConfig' ORDER BY id LIMIT 1)
              AND value::jsonb #> '{{routing,rules}}' IS NOT DISTINCT FROM {previous}
              AND (COALESCE(value::jsonb #>> '{{routing,script}}', '') <> '') = {str(bool(routing.get("script"))).upper()}
              AND value::jsonb -> 'outbounds' @> '[{{"tag":"direct","protocol":"freedom"}},
                                                    {{"tag":"blocked","protocol":"blackhole"}}]'::jsonb
            RETURNING 1;
        """)
        if result != "1":
            raise RoutingConflict(
                tr(
                    "Шаблон Xray изменился. Проверьте маршруты в панели и повторите команду.",
                    "The Xray template has changed. Check the routing rules in the panel and repeat the "
                    "command.",
                )
            )

    def routes_active(self, preset=RU_ROUTE):
        # The full running configuration contains credentials. Read only routing and outbound types.
        probe = (
            "import json,pathlib; p=pathlib.Path('/app/bin/config.json'); "
            "c=json.loads(p.read_text()) if p.exists() else {}; "
            "print(json.dumps({'api': {'tag': (c.get('api') or {}).get('tag', 'api')}, "
            "'routing': {'rules': (c.get('routing') or {}).get('rules') or [], "
            "'script': bool((c.get('routing') or {}).get('script'))}, "
            "'outbounds': [{k:o.get(k) for k in ('tag','protocol')} for o in c.get('outbounds', [])]}))"
        )
        config = json.loads(self.stack.compose("exec", "-T", "3xui", "python3", "-c", probe))
        try:
            return required_rules(config, preset) == config["routing"]["rules"]
        except (KeyError, ValueError):
            return False

    def listening(self, port):
        probe = (
            "import pathlib,sys; p=int(sys.argv[1]); "
            "print(any(t[3]=='0A' and int(t[1].split(':')[1],16)==p "
            "for f in pathlib.Path('/proc/net').glob('tcp*') "
            "for t in (s.split() for s in f.read_text().splitlines()[1:])))"
        )
        return self.stack.compose("exec", "-T", "3xui", "python3", "-c", probe, str(port)) == "True"

    def wait_listening(self, port):
        deadline = time.monotonic() + 15
        while not self.listening(port):
            if time.monotonic() >= deadline:
                raise ValueError(tr(
                    "Xray не открыл {port}/tcp.",
                    "Xray did not open {port}/tcp.",
                ).format(port=port))
            time.sleep(0.5)


def panel_template(panel):
    # This POST reads the template. Never retry a settings change or a restart on a different route.
    path = for_version(panel.version, {(3, 1, 0): "panel/xray/", (3, 3, 0): "panel/api/xray/"})
    try:
        settings = panel.request(path, {})
    except HTTPError as error:
        if error.code != 404 or path == "panel/xray/":
            raise
        error.close()
        settings = panel.request("panel/xray/", {})
    return (json.loads(settings) if isinstance(settings, str) else settings)["xraySetting"]


def template_port_ranges(template):
    for row in template.get("inbounds", []):
        yield from port_ranges(row.get("port", ""))


def restore_rules(panel, server, applied, before, insert_at, empty_shape=None, moved_api=()):
    options = {"empty_shape": empty_shape} if empty_shape else {}
    try:
        server.replace_rules(applied, before, **options)
        return
    except RoutingConflict:
        current = panel_template(panel)

    rules = list((current.get("routing") or {}).get("rules") or ())
    if rules == before:
        return
    after = applied["routing"]["rules"]
    origins = [i for i in range(len(before)) if i not in moved_api]
    origins[insert_at:insert_at] = [*moved_api, *([None] * (len(after) - len(before)))]
    # A newly inserted block may be identical to a later, shadowed block. Its
    # occurrence is identifiable if the administrator kept the applied rows in order.
    remaining = iter(rules)
    ordered = all(any(row == expected for row in remaining) for expected in after)
    replacements = []
    conflict = tr("Изменённое правило Xray нельзя однозначно восстановить.",
                  "Could not determine how to restore the modified Xray rule.")
    for index, (rule, origin) in enumerate(zip(after, origins)):
        original = before[origin] if origin is not None else None
        if original == rule and origin not in moved_api:
            continue
        positions = [i for i, row in enumerate(rules) if row == rule]
        if len(positions) != after.count(rule) or len(positions) > 1 and not ordered:
            raise RoutingConflict(conflict)
        replacements.append((positions[after[:index].count(rule)], None if origin in moved_api else original))
    for position, original in sorted(replacements, reverse=True):
        if original is None:
            del rules[position]
        else:
            rules[position] = original
    for index in reversed(moved_api):
        # Reinsert next to the nearest surviving original rule with an unambiguous
        # identity. Conflicting edits leave the journal available for review.
        following = next((r for r in before[index + 1:] if before.count(r) == rules.count(r) == 1), None)
        preceding = next((r for r in reversed(before[:index]) if before.count(r) == rules.count(r) == 1), None)
        if following is not None:
            rules.insert(rules.index(following), before[index])
        elif preceding is not None:
            rules.insert(rules.index(preceding) + 1, before[index])
        else:
            raise RoutingConflict(conflict)
    server.replace_rules(current, rules, **options)


@contextmanager
def apply_routes(panel, server, original, desired, row, already_published, preset=RU_ROUTE):
    original_routing = original.get("routing") or {}
    before = original_routing.get("rules") or []
    after = desired["routing"]["rules"]
    changed = before != after
    path = DATA / ROUTE_JOURNAL
    pending = json.loads(path.read_bytes()) if path.exists() else None
    inbound = [row["id"], row["port"], row["tag"]]
    disable_on_failure = not row["enable"]
    undo = None
    if pending and pending["inbound"] == inbound and not (already_published and row["enable"]):
        # A newer preset can add a priority overlay on top of an older unfinished
        # transaction. Only undo stages actually present in the saved template.
        undo = pending
        while undo and undo["after"] != before:
            undo = undo.get("previous")
        if undo:
            disable_on_failure |= undo["disable_on_failure"]
    if changed:
        insert_at, moved_api = preset_position(before, (original.get("api") or {}).get("tag", "api"))
        empty_shape = None
        if "routing" not in original:
            empty_shape = "no-routing"
        elif original["routing"] is None:
            empty_shape = "null-routing"
        elif "rules" not in original_routing:
            empty_shape = "no-rules"
        elif original_routing["rules"] is None:
            empty_shape = "null-rules"
        record = {
            "inbound": inbound, "disable_on_failure": disable_on_failure,
            "before": before, "after": after, "insert_at": insert_at,
            "empty_shape": empty_shape, "moved_api": moved_api,
        }
        if undo:
            record["previous"] = undo
        atomic(path, json.dumps(record).encode())
        try:
            server.replace_rules(original, after)
        except RoutingConflict:
            if pending:
                atomic(path, json.dumps(pending).encode())
            else:
                finish(path)
            raise
        undo = record
    restart = "panel/api/server/restartXrayService"
    try:
        if changed or not server.routes_active(preset):
            panel.request(restart, {})
            if not server.routes_active(preset):
                raise RuntimeError(tr(
                    "Xray не применил базовые правила маршрутизации.",
                    "Xray did not apply the base routing rules.",
                ))
        yield disable_on_failure
    except InboundRollbackError:
        # The inbound may still accept traffic under this policy. Keep the journal for retry.
        raise
    except (Exception, KeyboardInterrupt) as failure:
        if undo:
            try:
                while undo:
                    applied = {**desired, "routing": {**desired["routing"], "rules": undo["after"]}}
                    # Earlier versions only appended rules.
                    restore_rules(panel, server, applied, undo["before"], undo.get("insert_at", len(undo["before"])),
                                  undo.get("empty_shape"), undo.get("moved_api", ()))
                    undo = undo.get("previous")
                    if undo:
                        atomic(path, json.dumps(undo).encode())
                panel.request(restart, {})
                finish(path)
            except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as rollback:
                raise RuntimeError(
                    tr(
                        "{failure}. Проверьте маршруты в 3x-ui: не удалось подтвердить откат ({rollback}).",
                        "{failure}. Could not verify the rollback ({rollback}). Check routing in 3x-ui.",
                    ).format(failure=failure, rollback=rollback)
                ) from failure
        raise
    else:
        # A successful create on any port now relies on the shared routing policy.
        if path.exists():
            finish(path)


def available_name(base, occupied):
    taken = {name.casefold() for name in occupied}
    candidate = base
    suffix = 2
    while candidate.casefold() in taken:
        candidate = f"{base}{suffix}"
        suffix += 1
    return candidate


def add_named_inbound(panel, server, spec, owner):
    base_email = owner.get("base_email", owner["email"])
    emails = server.occupied_names(base_email, clients=True)
    while True:
        email = available_name(base_email, emails)
        spec["settings"]["clients"][0]["email"] = email
        if email != owner["email"]:
            owner = {**owner, "base_email": base_email, "email": email}
            # Persist the lookup key before the API can commit and the SSH session can drop.
            atomic(DATA / f"trojan-{spec['port']}.json", json.dumps(owner).encode())
        try:
            return panel.request("panel/api/inbounds/add", spec), owner
        except DuplicateClientEmail:
            # The panel can add a client between our SELECT and the add request.
            emails = server.occupied_names(base_email, clients=True)
            if email.casefold() not in {name.casefold() for name in emails}:
                raise


def create(port, owner, panel, server, publish, *, routes=RU_ROUTE.name, allow_resume=True, already_published=False):
    preset = route_preset(routes)
    rows = panel_rows(panel.request("panel/api/inbounds/list/slim"))
    local = [r for r in rows if not r.get("nodeId")]
    collision = [r for r in local if r["port"] == port or r["tag"] == owner["tag"]]
    if collision and (
        not allow_resume
        or len(collision) != 1
        or collision[0]["tag"] != owner["tag"]
        or collision[0]["port"] != port
        or collision[0]["protocol"] != "trojan"
    ):
        raise OperatorError(tr(
            "Порт {port}/tcp или тег подключения уже занят в 3x-ui.",
            "Port {port}/tcp or the inbound tag is already in use in 3x-ui.",
        ).format(port=port))
    template = panel_template(panel)
    if (any(r.get("tag") == owner["tag"] for r in template.get("inbounds", []))
            or any(port in span for span in template_port_ranges(template))):
        raise OperatorError(tr(
            "Порт или тег занят служебным входом шаблона Xray.",
            "An internal inbound in the Xray template already uses this port or tag.",
        ))
    if not collision and server.listening(port):
        raise OperatorError(tr(
            "В контейнере уже слушается {port}/tcp.",
            "The container is already listening on {port}/tcp.",
        ).format(port=port))

    desired = template
    if preset is not None:
        rules = required_rules(template, preset)
        desired = {**template, "routing": {**(template.get("routing") or {}), "rules": rules}}
    # A disabled row bearing this marker can finish naming after an interrupted add.
    pending_remark = "[setup-vps] " + owner["tag"]
    if not collision:
        spec = inbound_spec(port, owner, pending_remark)
        inbound = {
            k: spec[k]
            for k in ("tag", "port", "protocol", "settings", "streamSettings", "sniffing")
        }
        server.check_config({**desired, "inbounds": [*desired.get("inbounds", []), inbound]})
    elif desired != template:
        server.check_config(desired)
    if collision:
        row = collision[0]
    else:
        row, owner = add_named_inbound(panel, server, spec, owner)
        if row["tag"] != owner["tag"] or row["enable"]:
            raise ValueError(tr(
                "3x-ui не подтвердила ожидаемый тег выключенного входа.",
                "3x-ui did not confirm the expected tag for the disabled inbound.",
            ))
    while not row["enable"] and row.get("remark") == pending_remark:
        name = available_name(NAME, server.occupied_names(NAME, clients=False))
        row["remark"] = server.claim_remark(row, name)
    enable_path = f"panel/api/inbounds/setEnable/{int(row['id'])}"
    was_disabled = not row["enable"]
    routing = (apply_routes(panel, server, template, desired, row, already_published, preset)
               if preset is not None else nullcontext(was_disabled))
    with routing as disable_on_failure:
        owner_path = DATA / f"trojan-{port}.json"
        if was_disabled:
            owner = {**owner, "enabling": row["id"]}
            atomic(owner_path, json.dumps(owner).encode())
        pending_enable = owner.get("enabling") == row["id"]
        def finish_enable():
            if pending_enable:
                atomic(owner_path, json.dumps({k: v for k, v in owner.items() if k != "enabling"}).encode())
        try:
            if was_disabled:
                panel.request(enable_path, {"enable": True})
            if not server.listening(port):
                panel.request("panel/api/server/restartXrayService", {})
            server.wait_listening(port)
            link = client_link(server.connection(port, owner), owner)
            publish()
        except (Exception, KeyboardInterrupt) as failure:
            if disable_on_failure or pending_enable and not already_published:
                try:
                    server.disable_owned(row, owner)
                    panel.request("panel/api/server/restartXrayService", {})
                except (OSError, RuntimeError, ValueError, KeyboardInterrupt):
                    raise InboundRollbackError(
                        tr(
                            "{failure}. Не удалось подтвердить отключение входа {port}/tcp. Проверьте его "
                            "в 3x-ui и повторите vps-trojan create {port} --routes {routes}.",
                            "{failure}. Could not confirm that the inbound on {port}/tcp was disabled. "
                            "Check it in 3x-ui and run vps-trojan create {port} --routes {routes} again.",
                        ).format(failure=failure, port=port, routes=routes)
                    ) from failure
                finish_enable()
            raise
    finish_enable()
    return link


def saved_owner(data, port, creating, address=None):
    path = data / f"trojan-{port}.json"
    if path.exists():
        owner = json.loads(path.read_bytes())
        if creating and address and public_ip(address) != owner["address"]:
            raise OperatorError(tr(
                "Для этого порта уже выбран другой публичный IP.",
                "A different public IP was already selected for this port.",
            ))
        return owner
    if not creating:
        raise ValueError(
            tr(
                "Для {port}/tcp ещё нет подключения. Используйте vps-trojan create {port}.",
                "There is no inbound on {port}/tcp yet. Run vps-trojan create {port}.",
            ).format(port=port)
        )
    address = public_ip(address or (data / "public-ip").read_text())
    suffix = secrets.token_hex(8)
    owner = {
        "tag": f"setupvps-trojan-{port}-{suffix}",
        "email": f"trojan-{suffix}",
        "address": address,
    }
    atomic(path, json.dumps(owner).encode())
    return owner


def display(link):
    print(link, flush=True)
    # Never expose the bearer credential through qrencode's process arguments.
    subprocess.run(
        ["qrencode", "-t", "ANSIUTF8", "-m", "4", "-o", "-"], input=link.encode("utf-8"), check=True
    )


def random_trojan_port(stack, server, panel, roles, published):
    unavailable = reserved(roles) | {roles["inbound"]}
    # A manual publication can map one host port to a different port in the panel container.
    for target, protocol, public, _ in stack.config(PROJECT / "compose.yaml", roles, published):
        if protocol == "tcp":
            unavailable.update((target, public))
    rows = panel_rows(panel.request("panel/api/inbounds/list/slim"))
    unavailable.update(row["port"] for row in rows if not row.get("nodeId"))
    for span in template_port_ranges(panel_template(panel)):
        unavailable.update(span)
    # Use the installer's port range. Sample without replacement, before creating any state.
    candidates = [port for port in range(10001, 32000) if port not in unavailable]
    for _ in range(min(256, len(candidates))):
        port = candidates.pop(secrets.randbelow(len(candidates)))
        if (DATA / f"trojan-{port}.json").exists():
            continue
        try:
            stack.free((port, "tcp"))
        except PortInUse:
            continue
        if not server.listening(port):
            return port
    raise OperatorError(tr(
        "Не удалось подобрать свободный TCP-порт для Trojan. Укажите порт вручную.",
        "Could not find a free TCP port for Trojan. Specify the port manually.",
    ))


def default_routes():
    return RU_ROUTE.name if get_language() == "ru" else "none"


def prompt_routes():
    default = default_routes()
    if not sys.stdin.isatty():
        return default
    print(tr("Маршруты для всей панели:", "Routes for the entire panel:"), file=sys.stderr)
    options = {str(index): name for index, name in enumerate(ROUTE_CHOICES)}
    for number, name in options.items():
        title = name if name != "none" else tr("Не добавлять маршруты", "Add no routes")
        print(f"{number} — {title}", file=sys.stderr)
    default_index = tuple(ROUTE_CHOICES).index(default)
    prompt = tr("Введите номер [{index}]: ", "Choose a number [{index}]: ").format(index=default_index)
    while True:
        print(prompt, end="", file=sys.stderr, flush=True)
        try:
            answer = input().strip()
        except EOFError:
            raise OperatorError(tr("Выбор маршрутов прерван.", "Route selection was interrupted.")) from None
        if not answer:
            return default
        if answer in options:
            return options[answer]


def create_connection(stack, port, address, *, panel_password=None, routes=None):
    """Create or resume the inbound while the caller holds the installation lock."""
    if routes is None:
        routes = default_routes()
    route_preset(routes)
    recover_deletions(stack, DATA)
    roles = json.loads((DATA / "ports.json").read_bytes())
    server = Server(stack)
    explicit_port = port is not None
    if not explicit_port:
        port = roles["inbound"]
    choose_random = not explicit_port and server.has_local_inbound(port)
    base = stack.settings(roles)
    if not choose_random and port in reserved(roles):
        raise OperatorError(tr(
            "Порт занят SSH, веб-панелью или подписками.",
            "This port is in use by SSH, the web panel or subscriptions.",
        ))
    published = manage(PROJECT, DATA, stack, "list")
    if not choose_random and (port, "tcp") not in published:
        stack.free((port, "tcp"))
    login = (DATA / "username").read_text().strip()
    interactive = panel_password is None
    if interactive:
        panel_password = getpass.getpass(tr(
            "Пароль 3x-ui для {login}: ",
            "3x-ui password for {login}: ",
        ).format(login=login))
    panel = Panel(f"http://127.0.0.1:{roles['panel']}{base}", login, panel_password, version=stack.panel_version())
    if choose_random:
        port = random_trojan_port(stack, server, panel, roles, published)
        if interactive:
            print(tr(
                "Выбран TCP-порт {port}.",
                "Selected TCP port {port}.",
            ).format(port=port), file=sys.stderr, flush=True)
    owner = saved_owner(DATA, port, True, address)

    def publish():
        return manage(PROJECT, DATA, stack, "add", (port, "tcp"),
                      verify_ready=lambda: server.wait_listening(port))

    try:
        link = create(port, owner, panel, server, publish, routes=routes, allow_resume=explicit_port,
                      already_published=(port, "tcp") in published)
    except (Exception, KeyboardInterrupt) as error:
        if not choose_random or interactive:
            raise
        # The desktop needs the chosen port for recovery. Only operator errors are safe to display.
        reason = str(error) if isinstance(error, OperatorError) else tr(
            "Не удалось подтвердить создание Trojan.",
            "Could not confirm that the Trojan inbound was created.",
        )
        raise OperatorError(tr(
            "{reason} Проверьте вход на {port}/tcp. Для повтора выберите порт {port} и маршруты {routes}.",
            "{reason} Check the inbound on {port}/tcp. To retry, select port {port} and routes {routes}.",
        ).format(reason=reason, port=port, routes=routes)) from error
    return port, link


def main(argv=None):
    parser = ArgumentParser(prog="vps-trojan", description=tr(
        "Подключение Trojan в 3x-ui",
        "Manage a Trojan inbound in 3x-ui",
    ))
    actions = parser.add_subparsers(dest="action", required=True)
    add = actions.add_parser("create", help=tr(
        "создать подключение и показать ссылку и QR-код",
        "create an inbound and display its link and QR code",
    ))
    add.add_argument(
        "port", metavar=tr("ПОРТ", "PORT"), nargs="?",
        help=tr(
            "по умолчанию — первый VPN-порт установщика, при занятом входе — случайный свободный TCP-порт",
            "defaults to the installer's first VPN port, or a random free TCP port if an inbound already "
            "uses it",
        )
    )
    add.add_argument("--public-ip", help=tr(
        "публичный IP, если он отличается от адреса установки",
        "public IP if it differs from the installation address",
    ))
    add.add_argument("--routes", choices=tuple(ROUTE_CHOICES), help=tr(
        "маршруты для всей панели, без запроса выбора",
        "select routes for the entire panel without prompting",
    ))
    show = actions.add_parser("show", help=tr(
        "повторить ссылку и QR-код",
        "display the link and QR code again",
    ))
    show.add_argument("port", metavar=tr("ПОРТ", "PORT"))
    args = parser.parse_args(argv)
    port = None
    if args.port is not None:
        port, protocol = parse_port(args.port)
        if protocol != "tcp":
            raise ValueError(tr("Для входа Trojan нужен TCP-порт.", "A Trojan inbound requires a TCP port."))
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError(tr("На VPS сначала выполните su -.", "Run su - on the VPS first."))
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if not shutil.which("qrencode"):
        raise ValueError(tr(
            "Не найдена программа qrencode. Установите пакет qrencode.",
            "qrencode was not found. Install the qrencode package.",
        ))
    if args.action == "create":
        routes = args.routes or prompt_routes()
    with installation_lock(DATA):
        stack = Stack(PROJECT)
        if args.action == "show":
            owner = saved_owner(DATA, port, False)
            link = client_link(Server(stack).connection(port, owner), owner)
        else:
            _, link = create_connection(stack, port, args.public_ip, routes=routes)
    display(link)


if __name__ == "__main__":
    set_language(os.environ.get("SETUPVPS_LANGUAGE") or system_language())

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(
            tr(
                "Операция прервана. Чтобы продолжить создание, укажите в vps-trojan create номер порта и "
                "ранее выбранный вариант --routes.",
                "Operation interrupted. To continue, run vps-trojan create with the port number and the "
                "same --routes selection.",
            )
        )
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"vps-trojan: {error}")
