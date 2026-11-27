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
from contextlib import contextmanager
from urllib.parse import quote, urlencode

from panel_api import DuplicateClientEmail, Panel, check_xray_config
from setup_i18n import ArgumentParser, set_language, system_language, tr
from vps_ports import (
    DATA, PROJECT, OperatorError, PortInUse, Stack, atomic, finish, installation_lock, manage, parse_port, reserved,
)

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


def required_rules(template):
    outbounds = {(row.get("tag"), row.get("protocol")) for row in template.get("outbounds", [])}
    for tag, protocol in STANDARD_OUTBOUNDS:
        if (tag, protocol) not in outbounds:
            raise ValueError(tr(
                "В 3x-ui отсутствует штатный выход {tag} ({protocol}).",
                "The standard outbound {tag} ({protocol}) is missing from 3x-ui.",
            ).format(tag=tag, protocol=protocol))

    rules = list((template.get("routing") or {}).get("rules") or ())
    for field, required in BLOCK_VALUES.items():
        # A rule with another condition applies only when BOTH conditions match.
        fields = {"domain", "domains"} if field == "domain" else {field}
        matches = [
            (i, rule)
            for i, rule in enumerate(rules)
            if rule.get("type", "field") == "field"
            and rule.get("outboundTag") == "blocked"
            and fields.intersection(rule)
            and rule.keys() <= RULE_METADATA | fields
        ]
        active = []
        for index, rule in matches:
            if rule.get("enabled", True):
                # Xray also accepts "domains" and comma-separated StringList values.
                key = (
                    "domains" if "domains" in fields and rule.get("domains") is not None else field
                )
                values = rule.get(key) or []
                active.append(
                    (index, key, values.split(",") if isinstance(values, str) else values)
                )
        if not active:
            if field == "domain" and not matches:
                # Basic Routing appends this field when it is first filled in the panel.
                rules.append({"type": "field", "outboundTag": "blocked", field: list(required)})
                continue
            raise ValueError(tr(
                "В 3x-ui требуется включённое общее правило {field} → blocked.",
                "Enable a shared {field} → blocked rule in 3x-ui.",
            ).format(field=field))

        present = {value for _, _, values in active for value in values}
        missing = [value for value in required if value not in present]
        if missing:
            index, key, values = active[0]
            rules[index] = {**rules[index], key: [*values, *missing]}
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

    def replace_rules(self, template, rules):
        # The panel only offers a whole-template save. Update this field atomically so
        # a concurrent panel edit cannot be overwritten. Send JSON over psql's stdin.
        def sql_json(value):
            data = base64.b64encode(json.dumps(value).encode()).decode("ascii")
            return f"convert_from(decode('{data}', 'base64'), 'UTF8')::jsonb"

        result = self.sql(f"""
            UPDATE settings
            SET value = jsonb_set(value::jsonb, '{{routing,rules}}', {sql_json(rules)})::text
            WHERE id = (SELECT id FROM settings WHERE key = 'xrayTemplateConfig' ORDER BY id LIMIT 1)
              AND value::jsonb #> '{{routing,rules}}' = {sql_json(template["routing"]["rules"])}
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

    def routes_active(self):
        # The full running configuration contains credentials. Read only routing and outbound types.
        probe = (
            "import json,pathlib; p=pathlib.Path('/app/bin/config.json'); "
            "c=json.loads(p.read_text()) if p.exists() else {}; "
            "print(json.dumps({'routing': {'rules': c.get('routing', {}).get('rules', [])}, "
            "'outbounds': [{k:o.get(k) for k in ('tag','protocol')} for o in c.get('outbounds', [])]}))"
        )
        config = json.loads(self.stack.compose("exec", "-T", "3xui", "python3", "-c", probe))
        try:
            return required_rules(config) == config["routing"]["rules"]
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
    settings = panel.request("panel/api/xray/", {})
    return (json.loads(settings) if isinstance(settings, str) else settings)["xraySetting"]


def template_port_ranges(template):
    for row in template.get("inbounds", []):
        for part in str(row.get("port", "")).split(","):
            match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", part.strip())
            if match:
                yield range(int(match[1]), min(65535, int(match[2] or match[1])) + 1)


def restore_rules(panel, server, applied, before):
    try:
        server.replace_rules(applied, before)
        return
    except RoutingConflict:
        current = panel_template(panel)

    rules = list(current["routing"]["rules"])
    if rules == before:
        return
    # required_rules only extends an existing row or appends a new one. Preserve
    # other edits and the current order; an edited or ambiguous row needs review.
    for index, rule in enumerate(applied["routing"]["rules"]):
        if index < len(before) and before[index] == rule:
            continue
        if rules.count(rule) != 1:
            raise RoutingConflict(tr(
                "Изменённое правило Xray нельзя однозначно восстановить.",
                "Could not determine how to restore the modified Xray rule.",
            ))
        position = rules.index(rule)
        if index < len(before):
            rules[position] = before[index]
        else:
            del rules[position]
    server.replace_rules(current, rules)


@contextmanager
def apply_routes(panel, server, original, desired, row, already_published):
    before, after = original["routing"]["rules"], desired["routing"]["rules"]
    changed = before != after
    path = DATA / ROUTE_JOURNAL
    pending = json.loads(path.read_bytes()) if path.exists() else None
    inbound = [row["id"], row["port"], row["tag"]]
    disable_on_failure = not row["enable"]
    undo = None
    if changed:
        record = {
            "inbound": inbound, "disable_on_failure": disable_on_failure,
            "before": before, "after": after,
        }
        atomic(path, json.dumps(record).encode())
        try:
            server.replace_rules(original, after)
        except RoutingConflict:
            finish(path)
            raise
        undo = before
    elif (
        pending and pending["inbound"] == inbound and pending["after"] == after
        and not (already_published and row["enable"])
    ):
        # Resume the same uncommitted change. A live, published row may already have committed.
        undo = pending["before"]
        disable_on_failure = disable_on_failure or pending["disable_on_failure"]
    restart = "panel/api/server/restartXrayService"
    try:
        if changed or not server.routes_active():
            panel.request(restart, {})
            if not server.routes_active():
                raise RuntimeError(tr(
                    "Xray не применил базовые правила маршрутизации.",
                    "Xray did not apply the base routing rules.",
                ))
        yield disable_on_failure
    except InboundRollbackError:
        # The inbound may still accept traffic under this policy. Keep the journal for retry.
        raise
    except (Exception, KeyboardInterrupt) as failure:
        if undo is not None:
            try:
                restore_rules(panel, server, desired, undo)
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


def create(port, owner, panel, server, publish, *, allow_resume=True, already_published=False):
    rows = panel.request("panel/api/inbounds/list/slim") or []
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

    rules = required_rules(template)
    desired = {**template, "routing": {**template["routing"], "rules": rules}}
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
    with apply_routes(panel, server, template, desired, row, already_published) as disable_on_failure:
        try:
            if was_disabled:
                panel.request(enable_path, {"enable": True})
            if not server.listening(port):
                panel.request("panel/api/server/restartXrayService", {})
            server.wait_listening(port)
            link = client_link(server.connection(port, owner), owner)
            publish()
            return link
        except (Exception, KeyboardInterrupt) as failure:
            if disable_on_failure:
                try:
                    server.disable_owned(row, owner)
                    panel.request("panel/api/server/restartXrayService", {})
                except (OSError, RuntimeError, ValueError, KeyboardInterrupt):
                    raise InboundRollbackError(
                        tr(
                            "{failure}. Не удалось подтвердить отключение входа {port}/tcp. Проверьте его "
                            "в 3x-ui и повторите vps-trojan create {port}.",
                            "{failure}. Could not confirm that the inbound on {port}/tcp was disabled. "
                            "Check it in 3x-ui and run vps-trojan create {port} again.",
                        ).format(failure=failure, port=port)
                    ) from failure
            raise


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
    rows = panel.request("panel/api/inbounds/list/slim") or []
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


def create_connection(stack, port, address, *, panel_password=None):
    """Create or resume the inbound while the caller holds the installation lock."""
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
    panel = Panel(f"http://127.0.0.1:{roles['panel']}{base}", login, panel_password)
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
        link = create(port, owner, panel, server, publish, allow_resume=explicit_port,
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
            "{reason} Проверьте вход на {port}/tcp перед повтором.",
            "{reason} Check the inbound on {port}/tcp before retrying.",
        ).format(reason=reason, port=port)) from error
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
    with installation_lock(DATA):
        stack = Stack(PROJECT)
        if args.action == "show":
            owner = saved_owner(DATA, port, False)
            link = client_link(Server(stack).connection(port, owner), owner)
        else:
            _, link = create_connection(stack, port, args.public_ip)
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
                "Операция прервана. Чтобы продолжить создание, укажите номер порта в vps-trojan create.",
                "Operation interrupted. To continue, run vps-trojan create with the port number.",
            )
        )
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"vps-trojan: {error}")
