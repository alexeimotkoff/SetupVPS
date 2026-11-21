"""Create and display an optional Trojan inbound on a SetupVPS server."""

import argparse
import base64
import getpass
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from urllib.parse import quote, urlencode

from panel_api import DuplicateClientEmail, Panel, check_xray_config
from vps_ports import DATA, PROJECT, Stack, atomic, manage, parse_port, reserved

NAME = "trojan-connection"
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
            raise ValueError(f"В 3x-ui отсутствует штатный выход {tag} ({protocol}).")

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
            raise ValueError(f"В 3x-ui требуется включённое общее правило {field} → blocked.")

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
            "Для клиентской ссылки нужен публичный IPv4 или IPv6. Укажите --public-ip при создании."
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
        raise ValueError("В панели найден другой вход.")
    stream = row["streamSettings"]
    security = stream.get("security", "none")
    if stream.get("network") not in ("tcp", "raw") or security != "none":
        raise ValueError("Транспорт подключения изменён. Получите новую ссылку в панели.")
    clients = [c for c in row["settings"]["clients"] if c["email"] == owner["email"]]
    if (
        not row["enable"]
        or len(clients) != 1
        or not clients[0].get("enable")
        or not clients[0].get("password")
    ):
        raise ValueError("Вход или его первоначальный клиент отключён либо удалён.")
    host = public_ip(owner["address"])
    if ":" in host:
        host = "[" + host + "]"
    params = {"type": "tcp", "security": security}
    password = quote(clients[0]["password"], safe="")
    name = quote(row.get("remark") or NAME, safe="")
    return f"trojan://{password}@{host}:{row['port']}?{urlencode(params)}#{name}"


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
            raise ValueError("3x-ui не подтвердила название созданного подключения.")
        return result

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
                    f"На {port}/tcp есть вход 3x-ui. Проверьте в панели его тег "
                    "и привязку клиента к этому входу."
                )
            raise ValueError(
                f"Вход на {port}/tcp отсутствует в 3x-ui. Проверьте раздел «Клиенты» "
                "и список опубликованных портов командой vps-port list. "
                f"Если порт больше не нужен, закройте его командой vps-port remove {port}/tcp."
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
            raise RuntimeError(
                "Шаблон Xray изменился. Проверьте маршруты в панели и повторите команду."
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
                raise ValueError(f"Xray не открыл {port}/tcp.")
            time.sleep(0.5)


def apply_routes(panel, server, original, desired):
    changed = original["routing"]["rules"] != desired["routing"]["rules"]
    if changed:
        server.replace_rules(original, desired["routing"]["rules"])
    elif server.routes_active():
        return
    restart = "panel/api/server/restartXrayService"
    try:
        panel.request(restart, {})
        if not server.routes_active():
            raise RuntimeError("Xray не применил базовые правила маршрутизации.")
    except (Exception, KeyboardInterrupt) as failure:
        if changed:
            try:
                server.replace_rules(desired, original["routing"]["rules"])
                panel.request(restart, {})
            except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as rollback:
                raise RuntimeError(
                    f"{failure}. Проверьте маршруты в 3x-ui: не удалось подтвердить откат ({rollback})."
                ) from failure
        raise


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


def create(port, owner, panel, server, publish, *, allow_resume=True):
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
        raise ValueError(f"Порт {port}/tcp или тег подключения уже занят в 3x-ui.")
    settings = panel.request("panel/api/xray/", {})
    template = (json.loads(settings) if isinstance(settings, str) else settings)["xraySetting"]
    if any(
        r.get("tag") == owner["tag"] or str(r.get("port")) == str(port)
        for r in template.get("inbounds", [])
    ):
        raise ValueError("Порт или тег занят служебным входом шаблона Xray.")
    if not collision and server.listening(port):
        raise ValueError(f"В контейнере уже слушается {port}/tcp.")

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
    apply_routes(panel, server, template, desired)
    if collision:
        row = collision[0]
    else:
        row, owner = add_named_inbound(panel, server, spec, owner)
        if row["tag"] != owner["tag"] or row["enable"]:
            raise ValueError("3x-ui не подтвердила ожидаемый тег выключенного входа.")
    while not row["enable"] and row.get("remark") == pending_remark:
        name = available_name(NAME, server.occupied_names(NAME, clients=False))
        row["remark"] = server.claim_remark(row, name)
    enable_path = f"panel/api/inbounds/setEnable/{int(row['id'])}"
    was_disabled = not row["enable"]
    try:
        if was_disabled:
            panel.request(enable_path, {"enable": True})
        if not server.listening(port):
            panel.request("panel/api/server/restartXrayService", {})
        server.wait_listening(port)
        link = client_link(server.connection(port, owner), owner)
        publish()
        server.wait_listening(port)
        return link
    except (Exception, KeyboardInterrupt) as failure:
        if was_disabled:
            try:
                panel.request(enable_path, {"enable": False})
            except (OSError, RuntimeError, ValueError, KeyboardInterrupt):
                raise RuntimeError(
                    f"{failure}. Не удалось подтвердить отключение входа {port}/tcp. "
                    "Проверьте его в 3x-ui и повторите создание."
                ) from failure
        raise


def saved_owner(data, port, creating, address=None):
    path = data / f"trojan-{port}.json"
    if path.exists():
        owner = json.loads(path.read_bytes())
        if creating and address and public_ip(address) != owner["address"]:
            raise ValueError("Для этого порта уже выбран другой публичный IP.")
        return owner
    if not creating:
        raise ValueError(
            f"Для {port}/tcp ещё нет подключения. Используйте vps-trojan create {port}."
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
        ["qrencode", "-t", "ANSIUTF8", "-m", "4", "-o", "-"], input=link.encode("ascii"), check=True
    )


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vps-trojan", description="Подключение Trojan в 3x-ui")
    actions = parser.add_subparsers(dest="action", required=True)
    add = actions.add_parser("create", help="создать подключение и показать ссылку и QR-код")
    add.add_argument(
        "port", metavar="PORT", nargs="?", help="по умолчанию — первый VPN-порт установщика"
    )
    add.add_argument("--public-ip", help="публичный IP, если он отличается от адреса установки")
    show = actions.add_parser("show", help="повторить ссылку и QR-код")
    show.add_argument("port", metavar="PORT")
    args = parser.parse_args(argv)
    port = None
    if args.port is not None:
        port, protocol = parse_port(args.port)
        if protocol != "tcp":
            raise ValueError("Для входа Trojan нужен TCP-порт.")
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("На VPS сначала выполните su -.")
    import fcntl

    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if not shutil.which("qrencode"):
        raise ValueError("Не найдена программа qrencode. Установите пакет qrencode.")
    with (DATA / "install.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Сейчас работает установщик или другая команда VPS.") from None
        stack = Stack(PROJECT)
        server = Server(stack)
        if args.action == "show":
            owner = saved_owner(DATA, port, False)
            link = client_link(server.connection(port, owner), owner)
        else:
            roles = json.loads((DATA / "ports.json").read_bytes())
            if port is None:
                port = roles["inbound"]
                if server.has_local_inbound(port):
                    raise ValueError(
                        f"На первом VPN-порту {port}/tcp уже есть подключение 3x-ui. "
                        "Для нового подключения укажите другой порт."
                    )
            base = stack.settings(roles)
            if port in reserved(roles):
                raise ValueError("Порт занят SSH, веб-панелью или подписками.")
            published = manage(PROJECT, DATA, stack, "list")
            if (port, "tcp") not in published:
                stack.free((port, "tcp"))
            login = (DATA / "username").read_text().strip()
            panel = Panel(
                f"http://127.0.0.1:{roles['panel']}{base}",
                login,
                getpass.getpass(f"Пароль 3x-ui для {login}: "),
            )
            owner = saved_owner(DATA, port, True, args.public_ip)
            link = create(
                port,
                owner,
                panel,
                server,
                lambda: manage(PROJECT, DATA, stack, "add", (port, "tcp")),
                allow_resume=args.port is not None,
            )
    display(link)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(
            "Операция прервана. Чтобы продолжить создание, укажите номер порта в vps-trojan create."
        )
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"vps-trojan: {error}")
