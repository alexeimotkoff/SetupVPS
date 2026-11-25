"""Manage clients of existing 3x-ui inbounds through the local panel API."""

import argparse
import base64
import getpass
import ipaddress
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import uuid
from collections import Counter
from http.client import HTTPException
from urllib.parse import parse_qs, quote, unquote, urlsplit

from panel_api import DuplicateClientEmail, Panel, PanelRejected
from vps_ports import DATA, PROJECT, Stack
from vps_trojan import available_name, display

CLIENTS = "panel/api/clients/"
SCHEMES = {
    "trojan": "trojan",
    "vless": "vless",
    "vmess": "vmess",
    "ss": "shadowsocks",
    "hysteria": "hysteria",
    "hysteria2": "hysteria",
    "tuic": "tuic",
    "wireguard": "wireguard",
    "vpn": "amneziawg",
    "tg": "mtproto",
}
PROTOCOLS = set(SCHEMES.values()) | {"masque"}
SS_KEYS = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32}
API_ERRORS = (OSError, HTTPException, RuntimeError, ValueError)


def clean(value):
    return "".join(c if c.isprintable() else "?" for c in str(value))


def client_path(name):
    if (
        not name
        or name in (".", "..")
        or any(ch in "/\\" or ch.isspace() or not ch.isprintable() for ch in name)
    ):
        raise ValueError("В имени клиента укажите печатные символы без пробелов и косых черт.")
    return quote(name, safe="")


def compatible(row):
    return (
        row["enable"]
        and row["protocol"] in PROTOCOLS
        and not (
            row["protocol"] == "shadowsocks"
            and row.get("ssMethod") == "2022-blake3-chacha20-poly1305"
        )
    )


def numbers(text):
    fields = [field.strip() for field in text.split(",")]
    if not all(re.fullmatch("[0-9]+", field) for field in fields):
        raise ValueError("Введите один номер или несколько через запятую, например 1,2.")
    return list(dict.fromkeys(map(int, fields)))


def menu_choices(count, multiple=False):
    if count == 1:
        return [0]
    prompt = "Номера подключений (например 1 или 1,2): " if multiple else "Номер клиента: "
    while True:
        try:
            indexes = numbers(input(prompt))
        except ValueError:
            indexes = []
        if indexes and (multiple or len(indexes) == 1) and all(1 <= i <= count for i in indexes):
            return [i - 1 for i in indexes]
        print(f"Введите {'номера' if multiple else 'один номер'} из списка от 1 до {count}.")


def inbound_label(row):
    name = clean(row.get("remark") or row.get("tag") or "без названия")
    node = f" · узел {row['nodeId']}" if row.get("nodeId") else ""
    state = "" if row["enable"] else " (отключено)"
    return f"{name} · {row['protocol']} · порт {row['port']}{node}{state}"


def select_inbounds(rows, ports, counts):
    if not rows:
        raise ValueError(
            "Нет подходящих включённых подключений. Создайте вход в 3x-ui или выполните vps-trojan create."
        )
    if ports is not None:
        selected = []
        for port in numbers(ports):
            matches = [row for row in rows if row["port"] == port]
            if len(matches) != 1:
                raise ValueError(
                    f"Порт {port} отсутствует или встречается несколько раз. Выберите подключение из списка."
                )
            selected.append(matches[0])
        return selected

    for index, row in enumerate(rows, 1):
        print(f"  {index}. {inbound_label(row)} · клиентов {counts[row['id']]}")
    return [rows[i] for i in menu_choices(len(rows), multiple=True)]


def choose_client(clients, name):
    if not clients:
        raise ValueError("В панели пока нет клиентов. Выполните vps-client add.")
    if name is None:
        choices = sorted(clients, key=str.casefold)
        for i, label in enumerate(choices, 1):
            print(f"  {i}. {clean(label)}")
        (index,) = menu_choices(len(choices))
        name = choices[index]
    elif name not in clients:
        matches = [label for label in clients if name.casefold() == label.casefold()]
        if not matches:
            raise ValueError("Клиент с таким именем не найден. Список клиентов: vps-client show.")
        if len(matches) > 1:
            raise ValueError(
                "Несколько имён различаются только регистром. Выберите клиента из списка."
            )
        name = matches[0]
    client_path(name)
    return name


def ss_key_size(row):
    if row["protocol"] == "shadowsocks":
        return SS_KEYS.get(row.get("ssMethod"))
    return None


def password_size(rows, existing=""):
    sizes = set(map(ss_key_size, rows)) - {None}
    if len(sizes) > 1:
        raise ValueError(
            "Shadowsocks 2022 AES-128 и AES-256 требуют пароли разной длины. Создайте отдельных клиентов."
        )
    if sizes and existing:
        try:
            size = len(base64.b64decode(existing, validate=True))
        except ValueError:
            size = 0
        if size not in sizes:
            raise ValueError(
                "Текущий пароль клиента не подходит для этого Shadowsocks 2022. Создайте отдельного клиента."
            )
    return next(iter(sizes), 32)


def local_address(host):
    if host.strip("[]").rstrip(".").lower() == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return address.is_loopback or address.is_unspecified


def endpoint_link(link, replacement=None):
    """Return the advertised host, port and link, changing only the endpoint if requested."""
    if not isinstance(link, str) or not link.isprintable():
        raise ValueError("Некорректная ссылка панели.")
    scheme, _, data = link.partition("://")
    if scheme not in SCHEMES:
        raise ValueError("Неизвестный формат ссылки панели.")
    authority = f"[{replacement}]" if replacement and ":" in replacement else replacement
    if scheme == "vmess":
        obj = json.loads(
            base64.b64decode(data + "=" * (-len(data) % 4), altchars=b"-_", validate=True)
        )
        host, port = obj["add"], int(obj["port"])
        if replacement:
            obj["add"] = replacement
            packed = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
            link = "vmess://" + base64.b64encode(packed).decode()
    elif scheme == "vpn":
        config = base64.b64decode(
            data + "=" * (-len(data) % 4), altchars=b"-_", validate=True
        ).decode()
        match = re.search(
            r"(?mi)^[ \t]*Endpoint[ \t]*=[ \t]*(\[[^\]]+\]|[^:\s]+):(\d+)[ \t]*\r?$", config
        )
        if not match:
            raise ValueError("В профиле AmneziaWG отсутствует Endpoint.")
        host, port = match[1].strip("[]"), int(match[2])
        if replacement:
            config = config[: match.start(1)] + authority + config[match.end(1) :]
            link = "vpn://" + base64.urlsafe_b64encode(config.encode()).decode().rstrip("=")
    elif scheme == "tg":
        parts = urlsplit(link)
        query = parse_qs(parts.query)
        host, port = query["server"][0], int(query["port"][0])
        if replacement:
            fields = [
                ("server=" + quote(replacement, safe=""))
                if unquote(part.partition("=")[0]) == "server"
                else part
                for part in parts.query.split("&")
            ]
            link = parts._replace(query="&".join(fields)).geturl()
    else:
        parts = urlsplit(link)
        host, port = parts.hostname, parts.port
        if replacement:
            userinfo, sep, _ = parts.netloc.rpartition("@")
            link = parts._replace(netloc=f"{userinfo}{sep}{authority}:{port}").geturl()
    if not isinstance(host, str) or not host or not port:
        raise ValueError("В ссылке панели отсутствует адрес или порт.")
    return host, port, link


def public_link(link, address):
    host, _, _ = endpoint_link(link)
    if not local_address(host):
        return link
    if not address or local_address(address):
        raise ValueError("Для этого подключения задайте внешний адрес в 3x-ui.")
    address = address.strip("[]")
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        address = address.encode("idna").decode()
        if not re.fullmatch(r"[a-zA-Z0-9.-]+", address):
            raise ValueError("Некорректный внешний адрес подключения.") from None
    return endpoint_link(link, address)[2]


def saved_credentials(client):
    fields = ("id", "subId", "uuid", "password", "auth", "secret", "privateKey", "preSharedKey")
    return {key: client[key] for key in fields if client.get(key)}


class ClientAttachPins:
    """Prevent the panel's email-based write from resolving to a different client."""

    def __init__(self, stack):
        self.stack = stack

    def sql(self, query, **values):
        variables = []
        for key, value in values.items():
            variables.extend(("-v", f"{key}={value}"))
        return self.stack.compose(
            "exec", "-T", "postgres", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
            "-U", "xui", "-d", "xui", *variables, data=query.encode(),
        )

    def generation(self):
        info = self.stack.inspect("3xui")
        if not re.fullmatch("[a-f0-9]{64}", info["id"]) or not info["started"]:
            raise RuntimeError("Docker не подтвердил запущенный экземпляр панели 3xui.")
        return info["id"], info["started"]

    def recover(self):
        rows = self.sql(r"""
            SELECT to_regclass('setup_vps.client_attach_pins') IS NOT NULL AS installed \gset
            \if :installed
            SELECT DISTINCT container, started FROM setup_vps.client_attach_pins;
            \endif
        """)
        for row in rows.splitlines():
            container, started = row.split("|")
            if not re.fullmatch("[a-f0-9]{64}", container):
                raise ValueError("Некорректный идентификатор контейнера в защите привязки.")
            # Inspect the recorded container even if Compose now points at a replacement.
            running = self.stack.run(
                ["docker", "ps", "--no-trunc", "-q", "--filter", "id=" + container]
            )
            if running and running != container:
                raise RuntimeError("Docker не подтвердил состояние контейнера 3xui.")
            if running and self.stack.run(
                ["docker", "inspect", "--format", "{{.State.StartedAt}}", container]
            ) == started:
                print(
                    "После обрыва привязки имя клиента защищено до перезапуска контейнера 3xui. "
                    "После перезапуска выполните vps-client show."
                )
                continue
            self.sql(
                "DELETE FROM setup_vps.client_attach_pins "
                "WHERE container = :'container' AND started = :'started';",
                container=container, started=started,
            )

    def acquire(self, client, generation):
        if type(client.get("id")) is not int or client["id"] <= 0:
            raise ValueError("Панель не вернула числовой идентификатор клиента.")
        token = str(uuid.uuid4())
        # The two referenced columns are independently unique in 3x-ui 3.11.0.
        # Take the key lock before inserting either FK and commit it before HTTP.
        result = self.sql(r"""
            BEGIN;
            SET LOCAL lock_timeout = '5s';
            SELECT to_regclass('setup_vps.client_attach_pins') IS NULL AS initialize \gset
            \if :initialize
            CREATE SCHEMA IF NOT EXISTS setup_vps;
            CREATE TABLE setup_vps.client_attach_pins (
                token uuid PRIMARY KEY,
                client_id bigint NOT NULL REFERENCES public.clients(id),
                email text NOT NULL REFERENCES public.clients(email),
                container text NOT NULL, started text NOT NULL
            );
            REVOKE ALL ON SCHEMA setup_vps FROM PUBLIC;
            REVOKE ALL ON setup_vps.client_attach_pins FROM PUBLIC;
            \endif
            INSERT INTO setup_vps.client_attach_pins (token, client_id, email, container, started)
            SELECT :'token'::uuid, id, email, :'container', :'started' FROM public.clients
            WHERE id = :'id'::bigint AND email = :'email' FOR KEY SHARE RETURNING 1;
            COMMIT;
        """, token=token, id=client["id"], email=client["email"],
            container=generation[0], started=generation[1],
        )
        if result != "1":
            raise RuntimeError(f"Запись {client['email']} изменилась во время операции.")
        return token

    def release(self, token):
        # A retry never releases the pin of an earlier request whose reply was lost.
        self.sql(
            "DELETE FROM setup_vps.client_attach_pins WHERE token = :'token'::uuid;", token=token,
        )


def show_links(panel, record, rows, public_address, selected=None):
    name = record["client"]["email"]
    attached = [row for row in rows if row["id"] in (record.get("inboundIds") or [])]
    shown = attached if selected is None else selected
    print(f"Клиент {clean(name)}" + ("" if record["client"].get("enable", True) else " (отключён)"))
    if not shown:
        print("У клиента пока нет подключений.")
        return
    try:
        links = panel.request(CLIENTS + "links/" + client_path(name)) or []
    except API_ERRORS:
        raise RuntimeError(
            f"Не удалось получить ссылки. Повторите {command('show', name)}."
        ) from None
    if links:
        # The links endpoint is keyed by email, which may be reassigned in the web UI.
        verified(panel, name, saved_credentials(record["client"]), (), False)
    shown_ids = {row["id"] for row in shown}
    accounted = set()
    for link in links:
        try:
            host, port, _ = endpoint_link(link)
            protocol = SCHEMES[link.partition(":")[0]]
            candidates = [
                row
                for row in attached
                if row["protocol"] == protocol and row.get("network") != "xdrive"
            ]
            matches = [row for row in candidates if row["port"] == port] or candidates
            if selected is not None:
                ids = {row["id"] for row in matches}
                if not ids.intersection(shown_ids):
                    continue
                if not ids.issubset(shown_ids):
                    print(
                        f"Ссылка подходит нескольким подключениям. Все ссылки: {command('show', name)}."
                    )
                    accounted.update(ids)
                    continue
            if local_address(host):
                # The API flattens links from all inbounds; a proxy may advertise another inbound's port.
                addresses = {
                    row.get("nodeAddress") if row.get("nodeId") else public_address
                    for row in candidates
                }
                link = public_link(link, addresses.pop() if len(addresses) == 1 else None)
            accounted.update(row["id"] for row in matches)
            label = (
                inbound_label(matches[0])
                if len(matches) == 1
                else f"{protocol} · порт ссылки {port}"
            )
            print(f"\n{label}")
            display(link)
        except (ValueError, TypeError, KeyError, IndexError):
            print(
                "Не удалось определить внешний адрес или прочитать формат ссылки. Проверьте профиль в 3x-ui."
            )
        except (OSError, subprocess.SubprocessError):
            print("QR-код недоступен. Скопируйте напечатанную ссылку.")
    for row in shown:
        if row["id"] not in accounted:
            if row["protocol"] == "masque" or row.get("network") == "xdrive":
                print(f"{inbound_label(row)}. Профиль доступен через JSON-подписку 3x-ui.")
            else:
                print(f"{inbound_label(row)}. Проверьте в 3x-ui, доступна ли ссылка для импорта.")


def command(action, name):
    prefix = "-- " if name.startswith("-") else ""
    return f"vps-client {action} {prefix}{shlex.quote(name)}"


def verified(panel, name, identity, targets, failed):
    """Resolve a lost response or partial fan-out by reading the panel, never by replaying add."""
    try:
        record = panel.request(CLIENTS + "get/" + client_path(name))
    except API_ERRORS:
        raise RuntimeError(
            f"Не удалось подтвердить результат для {name}. Проверьте {command('show', name)}."
        ) from None
    client = record["client"]
    if client["email"] != name or any(client.get(k) != v for k, v in identity.items()):
        raise RuntimeError(
            f"Запись {name} изменилась во время операции. Проверьте клиента в панели."
        )
    attached = set(record.get("inboundIds") or [])
    missing = [str(row["port"]) for row in targets if row["id"] not in attached]
    if missing:
        done = [str(row["port"]) for row in targets if row["id"] in attached]
        raise RuntimeError(
            f"Клиент {name}. Подтверждённые порты: {', '.join(done) or 'нет'}. "
            f"Не привязаны: {', '.join(missing)}. Для продолжения: {command('attach', name)}."
        )
    if failed:
        print("Панель вернула ошибку, но при повторном чтении подтвердила выбранные привязки.")
    return record


def add_client(panel, targets, base, occupied):
    client_path(base)
    client = {
        "id": str(uuid.uuid4()),
        "auth": secrets.token_urlsafe(32),
        "password": base64.b64encode(secrets.token_bytes(password_size(targets))).decode(),
        "subId": secrets.token_hex(12),
        "enable": True,
        "totalGB": 0,
        "limitIp": 0,
        "expiryTime": 0,
    }
    ports = ", ".join(str(row["port"]) for row in targets)
    failed = False
    while True:
        name = available_name(base, occupied)
        print(f"Создание клиента {name} для портов {ports}.", flush=True)
        try:
            panel.request(
                CLIENTS + "add",
                {
                    "client": dict(client, email=name),
                    "inboundIds": [row["id"] for row in targets],
                },
            )
        except DuplicateClientEmail:
            occupied.add(name)
            continue
        except API_ERRORS:
            failed = True
        break
    return verified(panel, name, {"subId": client["subId"]}, targets, failed)


def attach_client(panel, record, targets, pins):
    client = record["client"]
    name = client["email"]
    attached = set(record.get("inboundIds") or [])
    pending = [row for row in targets if row["id"] not in attached]
    if not pending:
        print("Клиент уже привязан к выбранным подключениям.")
        return record
    password = client.get("password") or ""
    password_size(pending, password)
    if not password:
        # Let the inbound with the strictest key requirement generate the shared password first.
        pending.sort(key=lambda row: ss_key_size(row) is None)
    path = CLIENTS + client_path(name) + "/attach"
    failed = False
    generation = pins.generation()
    with panel.connection() as request:
        # The authenticated GET identifies the process on this already-open socket.
        current = request(CLIENTS + "get/" + client_path(name))["client"]
        if current.get("email") != name or any(
            current.get(k) != v for k, v in saved_credentials(client).items()
        ):
            raise RuntimeError(f"Запись {name} изменилась во время операции. Проверьте клиента в панели.")
        if generation != pins.generation():
            raise RuntimeError("Контейнер 3xui перезапустился. Повторите привязку.")
        token = pins.acquire(client, generation)
        try:
            for row in pending:
                request(path, {"inboundIds": [row["id"]]})
        except PanelRejected:
            failed = True
        except API_ERRORS:
            failed = True
            token = None
            print(
                f"Ответ панели потерян. Имя {name} защищено от замены до перезапуска "
                "контейнера 3xui. После перезапуска выполните vps-client show."
            )
        if token is not None:
            pins.release(token)
    return verified(panel, name, saved_credentials(client), targets, failed)


def run(panel, public_address, action, name=None, ports=None, *, pins=None):
    options = panel.request("panel/api/inbounds/options") or []
    rows = sorted(options, key=lambda row: (row["port"], row["id"]))
    clients = panel.request(CLIENTS + "list") or []
    listed = {c["email"]: c["id"] for c in clients}
    names = set(listed)
    counts = Counter(i for c in clients for i in (c.get("inboundIds") or []))
    eligible = [row for row in rows if compatible(row)]
    if action == "add":
        targets = select_inbounds(eligible, ports, counts)
        if name is None:
            name = input("Имя нового клиента [client]: ").strip()
        record = add_client(panel, targets, name or "client", names)
    else:
        name = choose_client(names, name)
        record = panel.request(CLIENTS + "get/" + client_path(name))
        if record["client"]["email"] != name or record["client"].get("id") != listed[name]:
            raise RuntimeError(f"Запись {name} изменилась во время выбора. Проверьте клиента в панели.")
        attached = set(record.get("inboundIds") or [])
        if action == "show":
            targets = None
            if ports is not None:
                targets = select_inbounds([r for r in rows if r["id"] in attached], ports, counts)
            return show_links(panel, record, rows, public_address, targets)
        if action != "attach":
            raise ValueError("Неизвестная команда.")
        choices = (
            eligible if ports is not None else [r for r in eligible if r["id"] not in attached]
        )
        if not choices and attached and ports is None:
            print("Других включённых совместимых подключений нет.")
        else:
            targets = select_inbounds(choices, ports, counts)
            record = attach_client(panel, record, targets, pins or ClientAttachPins(Stack(PROJECT)))
    show_links(panel, record, rows, public_address)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="vps-client", description="Клиенты существующих подключений 3x-ui"
    )
    commands = parser.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("add", "создать клиента"),
        ("attach", "привязать существующего клиента"),
        ("show", "показать ссылки и QR-коды"),
    ):
        sub = commands.add_parser(action, help=help_text, description=help_text)
        sub.add_argument("first", nargs="?", metavar="ИМЯ_ИЛИ_ПОРТ")
        sub.add_argument(
            "second", nargs="?", metavar="ИМЯ", help="имя клиента, если первым указан порт"
        )
        sub.add_argument(
            "-p", "--ports", metavar="ПОРТЫ", help="номер порта или несколько через запятую"
        )
    args = parser.parse_args(argv)
    name, ports = args.first, args.ports
    if args.second is not None or (
        args.action == "add" and name and re.fullmatch("[0-9,]+", name) and not ports
    ):
        if ports is not None:
            parser.error("Укажите порты только один раз.")
        ports, name = args.first, args.second
        numbers(ports)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError("На VPS сначала выполните su -.")
    import fcntl

    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    with (DATA / "install.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Сейчас работает установщик или другая команда VPS.") from None
        roles = json.loads((DATA / "ports.json").read_bytes())
        stack = Stack(PROJECT)
        base = stack.settings(roles)
        address = (DATA / "public-ip").read_text().strip()
        login = (DATA / "username").read_text().strip()
        panel = Panel(
            f"http://127.0.0.1:{roles['panel']}{base}",
            login,
            getpass.getpass(f"Пароль 3x-ui для {login}: "),
        )
        pins = ClientAttachPins(stack)
        pins.recover()
        run(panel, address, args.action, name, ports, pins=pins)


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("Операция прервана. Проверьте клиента командой vps-client show.")
    except (
        OSError,
        HTTPException,
        ValueError,
        KeyError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"vps-client: {error}")
