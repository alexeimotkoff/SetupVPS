"""Manage clients of existing 3x-ui inbounds through the local panel API."""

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

if __package__:
    from .panel_api import DuplicateClientEmail, Panel, PanelRejected
    from .setup_i18n import ArgumentParser, set_language, system_language, tr
    from .vps_ports import DATA, PROJECT, Stack, installation_lock, recover_deletions
    from .vps_state import OperatorError, RecordDatabase, client_path, for_version, panel_rows
    from .vps_trojan import available_name, display
else:
    from panel_api import DuplicateClientEmail, Panel, PanelRejected
    from setup_i18n import ArgumentParser, set_language, system_language, tr
    from vps_ports import DATA, PROJECT, Stack, installation_lock, recover_deletions
    from vps_state import OperatorError, RecordDatabase, client_path, for_version, panel_rows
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
        raise ValueError(tr(
            "Введите один номер или несколько через запятую, например 1,2.",
            "Enter one number or a comma-separated list, for example 1,2.",
        ))
    return list(dict.fromkeys(map(int, fields)))


def menu_choices(count, multiple=False):
    if count == 1:
        return [0]
    prompt = tr(
        "Номера подключений (например 1 или 1,2): ",
        "Connection numbers (for example 1 or 1,2): ",
    ) if multiple else tr(
        "Номер клиента: ",
        "Client number: ",
    )
    while True:
        try:
            indexes = numbers(input(prompt))
        except ValueError:
            indexes = []
        if indexes and (multiple or len(indexes) == 1) and all(1 <= i <= count for i in indexes):
            return [i - 1 for i in indexes]
        print(tr(
            "Введите {choice} из списка от 1 до {count}.",
            "Enter {choice} from 1 to {count}.",
        ).format(
            choice=tr("номера", "one or more numbers") if multiple else tr("один номер", "one number"),
            count=count,
        ))


def inbound_label(row):
    name = clean(row.get("remark") or row.get("tag") or tr("без названия", "unnamed"))
    node = tr(
        " · узел {node_id}",
        " · node {node_id}",
    ).format(node_id=row['nodeId']) if row.get("nodeId") else ""
    state = "" if row["enable"] else tr(" (отключено)", " (disabled)")
    return tr(
        "{name} · {protocol} · порт {port}{node}{state}",
        "{name} · {protocol} · port {port}{node}{state}",
    ).format(name=name, protocol=row['protocol'], port=row['port'], node=node, state=state)


def select_inbounds(rows, ports, counts, *, interactive=True, inbound_ids=None):
    if not rows:
        raise OperatorError(
            tr(
                "Нет подходящих включённых подключений. Создайте вход в 3x-ui или выполните vps-trojan "
                "create.",
                "No compatible inbounds are enabled. Create an inbound in 3x-ui or run vps-trojan create.",
            )
        )
    if inbound_ids is not None:
        by_id = {row["id"]: row for row in rows}
        if any(key not in by_id for key in inbound_ids):
            raise OperatorError(tr(
                "Выбранный вход больше недоступен. Обновите список входов.",
                "The selected inbound is no longer available. Refresh the inbound list.",
            ))
        return [by_id[key] for key in inbound_ids]
    if ports is not None:
        selected = []
        selected_ports = numbers(ports) if isinstance(ports, str) else ports
        for port in selected_ports:
            matches = [row for row in rows if row["port"] == port]
            if len(matches) != 1:
                raise OperatorError(
                    tr(
                        "Порт {port} отсутствует или встречается несколько раз. Выберите подключение из "
                        "списка.",
                        "Port {port} is missing or matches several inbounds. Select an inbound from the "
                        "list.",
                    ).format(port=port)
                )
            selected.append(matches[0])
        return selected

    if not interactive:
        if len(rows) != 1:
            raise OperatorError(tr("Выберите один или несколько входов.", "Select one or more inbounds."))
        return rows

    for index, row in enumerate(rows, 1):
        print(tr(
            "  {index}. {inbound} · клиентов {count}",
            "  {index}. {inbound} · clients: {count}",
        ).format(index=index, inbound=inbound_label(row), count=counts[row['id']]))
    return [rows[i] for i in menu_choices(len(rows), multiple=True)]


def choose_client(clients, name, *, interactive=True):
    if not clients:
        raise OperatorError(tr(
            "В панели пока нет клиентов. Выполните vps-client add.",
            "The panel has no clients yet. Run vps-client add.",
        ))
    if name is None and not interactive:
        if len(clients) != 1:
            raise OperatorError(tr("Выберите клиента.", "Select a client."))
        name = next(iter(clients))
    if name is None:
        choices = sorted(clients, key=str.casefold)
        for i, label in enumerate(choices, 1):
            print(f"  {i}. {clean(label)}")
        (index,) = menu_choices(len(choices))
        name = choices[index]
    elif name not in clients:
        matches = [label for label in clients if name.casefold() == label.casefold()]
        if not matches:
            raise OperatorError(tr(
                "Клиент с таким именем не найден. Список клиентов: vps-client show.",
                "No client with this name was found. Run vps-client show to list clients.",
            ))
        if len(matches) > 1:
            raise OperatorError(
                tr(
                    "Несколько имён различаются только регистром. Выберите клиента из списка.",
                    "Several names differ only in capitalization. Select a client from the list.",
                )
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
        raise OperatorError(
            tr(
                "Shadowsocks 2022 AES-128 и AES-256 требуют пароли разной длины. Создайте отдельных "
                "клиентов.",
                "Shadowsocks 2022 AES-128 and AES-256 require different password lengths. Create separate "
                "clients.",
            )
        )
    if sizes and existing:
        try:
            size = len(base64.b64decode(existing, validate=True))
        except ValueError:
            size = 0
        if size not in sizes:
            raise OperatorError(
                tr(
                    "Текущий пароль клиента не подходит для этого Shadowsocks 2022. Создайте отдельного "
                    "клиента.",
                    "The current client password is incompatible with this Shadowsocks 2022 inbound. "
                    "Create a separate client.",
                )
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
        raise ValueError(tr("Некорректная ссылка панели.", "Invalid panel link."))
    scheme, _, data = link.partition("://")
    if scheme not in SCHEMES:
        raise ValueError(tr("Неизвестный формат ссылки панели.", "Unrecognized panel link format."))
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
            raise ValueError(tr(
                "В профиле AmneziaWG отсутствует Endpoint.",
                "The AmneziaWG profile is missing its Endpoint.",
            ))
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
        raise ValueError(tr(
            "В ссылке панели отсутствует адрес или порт.",
            "The panel link is missing its address or port.",
        ))
    return host, port, link


def public_link(link, address):
    host, _, _ = endpoint_link(link)
    if not local_address(host):
        return link
    if not address or local_address(address):
        raise ValueError(tr(
            "Для этого подключения задайте внешний адрес в 3x-ui.",
            "Set an external address for this inbound in 3x-ui.",
        ))
    address = address.strip("[]")
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        address = address.encode("idna").decode()
        if not re.fullmatch(r"[a-zA-Z0-9.-]+", address):
            raise ValueError(tr(
                "Некорректный внешний адрес подключения.",
                "Invalid external address for this inbound.",
            )) from None
    return endpoint_link(link, address)[2]


def saved_credentials(client):
    fields = ("id", "subId", "uuid", "password", "auth", "secret", "privateKey", "preSharedKey")
    return {key: client[key] for key in fields if client.get(key)}


class ClientAttachPins(RecordDatabase):
    """Prevent the panel's email-based write from resolving to a different client."""

    def recover(self, notify=print):
        rows = self.sql(r"""
            SELECT to_regclass('setup_vps.client_attach_pins') IS NOT NULL AS installed \gset
            \if :installed
            SELECT DISTINCT container, started FROM setup_vps.client_attach_pins;
            \endif
        """)
        for row in rows.splitlines():
            container, started = row.split("|")
            if self.generation_alive(container, started):
                notify(
                    tr(
                        "После обрыва привязки имя клиента защищено до перезапуска контейнера 3xui. После "
                        "перезапуска выполните vps-client show.",
                        "After the interrupted assignment, the client name is reserved until the 3xui "
                        "container restarts. Then run vps-client show.",
                    )
                )
                continue
            self.sql(
                "DELETE FROM setup_vps.client_attach_pins "
                "WHERE container = :'container' AND started = :'started';",
                container=container, started=started,
            )

    def acquire(self, client, generation):
        if type(client.get("id")) is not int or client["id"] <= 0:
            raise ValueError(tr(
                "Панель не вернула числовой идентификатор клиента.",
                "The panel did not return a numeric client ID.",
            ))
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
            raise RuntimeError(tr(
                "Запись {email} изменилась во время операции.",
                "The record for {email} changed during the operation.",
            ).format(email=client['email']))
        return token

    def release(self, token):
        # A retry never releases the pin of an earlier request whose reply was lost.
        self.sql(
            "DELETE FROM setup_vps.client_attach_pins WHERE token = :'token'::uuid;", token=token,
        )


def client_links(panel, record, rows, public_address, selected=None):
    name = record["client"]["email"]
    attached = [row for row in rows if row["id"] in (record.get("inboundIds") or [])]
    shown = attached if selected is None else selected
    result = {"name": name, "enabled": record["client"].get("enable", True), "links": [], "notes": []}
    notes = result["notes"]
    if not shown:
        notes.append(tr("У клиента пока нет подключений.", "The client has no connections yet."))
        return result
    try:
        links = panel.request(CLIENTS + "links/" + client_path(name)) or []
    except API_ERRORS:
        raise RuntimeError(
            tr(
                "Не удалось получить ссылки. Повторите {command}.",
                "Could not retrieve the links. Run {command} again.",
            ).format(command=command('show', name))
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
                    notes.append(
                        tr(
                            "Ссылка подходит нескольким подключениям. Все ссылки: {command}.",
                            "This link matches several inbounds. Run {command} to see all links.",
                        ).format(command=command('show', name))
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
                else tr(
                    "{protocol} · порт ссылки {port}",
                    "{protocol} · link port {port}",
                ).format(protocol=protocol, port=port)
            )
            result["links"].append({"label": label, "url": link})
        except (ValueError, TypeError, KeyError, IndexError):
            notes.append(
                tr(
                    "Не удалось определить внешний адрес или прочитать формат ссылки. Проверьте профиль в "
                    "3x-ui.",
                    "Could not determine the external address or read the link format. Check the profile "
                    "in 3x-ui.",
                )
            )
    for row in shown:
        if row["id"] not in accounted:
            if row["protocol"] == "masque" or row.get("network") == "xdrive":
                notes.append(tr(
                    "{inbound}. Профиль доступен через JSON-подписку 3x-ui.",
                    "{inbound}. The profile is available through a 3x-ui JSON subscription.",
                ).format(inbound=inbound_label(row)))
            else:
                notes.append(tr(
                    "{inbound}. Проверьте в 3x-ui, доступна ли ссылка для импорта.",
                    "{inbound}. Check 3x-ui for an import link.",
                ).format(inbound=inbound_label(row)))
    return result


def command(action, name):
    prefix = "-- " if name.startswith("-") else ""
    return f"vps-client {action} {prefix}{shlex.quote(name)}"


def verified(panel, name, identity, targets, failed, notify=print):
    """Resolve a lost response or partial fan-out by reading the panel, never by replaying add."""
    try:
        record = panel.request(CLIENTS + "get/" + client_path(name))
    except API_ERRORS:
        raise RuntimeError(
            tr(
                "Не удалось подтвердить результат для {name}. Проверьте {command}.",
                "Could not confirm the result for {name}. Check with {command}.",
            ).format(name=name, command=command('show', name))
        ) from None
    client = record["client"]
    if client["email"] != name or any(client.get(k) != v for k, v in identity.items()):
        raise RuntimeError(
            tr(
                "Запись {name} изменилась во время операции. Проверьте клиента в панели.",
                "The record for {name} changed during the operation. Check the client in the panel.",
            ).format(name=name)
        )
    attached = set(record.get("inboundIds") or [])
    missing = [str(row["port"]) for row in targets if row["id"] not in attached]
    if missing:
        done = [str(row["port"]) for row in targets if row["id"] in attached]
        raise RuntimeError(
            tr(
                "Клиент {name}. Подтверждённые порты: {confirmed}. Не привязаны: {missing}. Для "
                "продолжения: {command}.",
                "Client {name}. Confirmed ports: {confirmed}. Still unassigned: {missing}. To continue, "
                "run {command}.",
            ).format(
                name=name,
                confirmed=", ".join(done) or tr("нет", "none"),
                missing=', '.join(missing),
                command=command('attach', name),
            )
        )
    if failed:
        notify(tr(
            "Панель вернула ошибку, но при повторном чтении подтвердила выбранные привязки.",
            "The panel reported an error, but a follow-up check confirmed the selected assignments.",
        ))
    return record


def add_client(panel, targets, base, occupied, notify=print):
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
        notify(tr(
            "Создание клиента {name} для портов {ports}.",
            "Creating client {name} for ports {ports}.",
        ).format(name=name, ports=ports))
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
    return verified(panel, name, {"subId": client["subId"]}, targets, failed, notify)


def attach_client(panel, record, targets, pins, notify=print):
    client = record["client"]
    name = client["email"]
    attached = set(record.get("inboundIds") or [])
    pending = [row for row in targets if row["id"] not in attached]
    if not pending:
        notify(tr(
            "Клиент уже привязан к выбранным подключениям.",
            "The client is already assigned to the selected inbounds.",
        ))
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
            raise RuntimeError(tr(
                "Запись {name} изменилась во время операции. Проверьте клиента в панели.",
                "The record for {name} changed during the operation. Check the client in the panel.",
            ).format(name=name))
        if generation != pins.generation():
            raise RuntimeError(tr(
                "Контейнер 3xui перезапустился. Повторите привязку.",
                "The 3xui container restarted. Retry the assignment.",
            ))
        token = pins.acquire(client, generation)
        try:
            for row in pending:
                request(path, {"inboundIds": [row["id"]]})
        except PanelRejected:
            failed = True
        except API_ERRORS:
            failed = True
            token = None
            notify(
                tr(
                    "Ответ панели потерян. Имя {name} защищено от замены до перезапуска контейнера 3xui. "
                    "После перезапуска выполните vps-client show.",
                    "The panel response was lost. The name {name} is reserved until the 3xui container "
                    "restarts. Then run vps-client show.",
                ).format(name=name)
            )
        if token is not None:
            pins.release(token)
    return verified(panel, name, saved_credentials(client), targets, failed, notify)


def slim_options(rows, previous=None):
    """Project the older response without copying settings or client credentials."""
    invalid = tr("Не удалось сверить параметры входов 3x-ui.", "Could not verify the 3x-ui inbound details.")
    if previous is not None:
        # A second read must still describe the same inbounds before a write can follow.
        by_id = {row["id"]: row for row in previous if type(row.get("id")) is int}
        if len(by_id) != len(previous) or len(previous) != len(rows):
            raise OperatorError(invalid)
    options = []
    for row in rows:
        if (type(row.get("id")) is not int or type(row.get("port")) is not int
                or not isinstance(row.get("enable"), bool) or not isinstance(row.get("protocol"), str)):
            raise OperatorError(invalid)
        if previous is not None:
            old = by_id.pop(row["id"], None)
            fields = ("port", "tag", "protocol", "remark", "nodeId")
            if not old or any(old[k] != row.get(k) for k in fields if k in old):
                raise OperatorError(invalid)
        option = {k: row[k] for k in ("id", "port", "protocol", "tag", "remark", "enable", "nodeId", "nodeAddress")
                  if k in row}
        if row["protocol"] == "shadowsocks":
            settings = row.get("settings")
            if not isinstance(settings, dict) or not settings.get("method"):
                raise OperatorError(invalid)
            option["ssMethod"] = settings["method"]
        if isinstance(row.get("streamSettings"), dict):
            option["network"] = row["streamSettings"].get("network")
        options.append(option)
    return options


def inbound_options(request, version):
    # Before 3.5 the short option list omitted enable and sometimes nodeId.
    slim = "panel/api/inbounds/list/slim"
    path = for_version(version, {(3, 1, 0): slim, (3, 5, 0): "panel/api/inbounds/options"})
    rows = panel_rows(request(path))
    if path == slim:
        return slim_options(rows)
    if rows and all("enable" not in row for row in rows):
        return slim_options(panel_rows(request(slim)), previous=rows)
    if not all(isinstance(row.get("enable"), bool) for row in rows):
        raise OperatorError(tr("Некорректный статус входа 3x-ui.", "Invalid 3x-ui inbound status."))
    return rows


def inventory(panel):
    rows = sorted(inbound_options(panel.request, panel.version), key=lambda row: (row["port"], row["id"]))
    clients = panel_rows(panel.request(CLIENTS + "list"))
    return rows, clients


def client_profiles(panel, public_address, action, name, ports, *, pins, interactive, notify,
                    inbound_ids=None, client_id=None):
    rows, clients = inventory(panel)
    listed = {c["email"]: c["id"] for c in clients}
    names = set(listed)
    counts = Counter(i for c in clients for i in (c.get("inboundIds") or []))
    eligible = [row for row in rows if compatible(row)]
    explicit = ports is not None or inbound_ids is not None

    def select(choices):
        return select_inbounds(choices, ports, counts, interactive=interactive, inbound_ids=inbound_ids)

    if action == "add":
        targets = select(eligible)
        if name is None and interactive:
            name = input(tr("Имя нового клиента [client]: ", "New client name [client]: ")).strip()
        record = add_client(panel, targets, name or "client", names, notify)
    else:
        if client_id is not None and name is None:
            name = next((label for label, saved_id in listed.items() if saved_id == client_id), None)
            if name is None:
                raise OperatorError(tr(
                    "Выбранный клиент изменился. Обновите список клиентов.",
                    "The selected client has changed. Refresh the client list.",
                ))
        name = choose_client(names, name, interactive=interactive)
        if client_id is not None and listed[name] != client_id:
            raise OperatorError(tr(
                "Выбранный клиент изменился. Обновите список клиентов.",
                "The selected client has changed. Refresh the client list.",
            ))
        record = panel.request(CLIENTS + "get/" + client_path(name))
        if record["client"]["email"] != name or record["client"].get("id") != listed[name]:
            raise RuntimeError(tr(
                "Запись {name} изменилась во время выбора. Проверьте клиента в панели.",
                "The record for {name} changed during selection. Check the client in the panel.",
            ).format(name=name))
        attached = set(record.get("inboundIds") or [])
        if action == "show":
            targets = select([r for r in rows if r["id"] in attached]) if explicit else None
            return client_links(panel, record, rows, public_address, targets)
        if action != "attach":
            raise ValueError(tr("Неизвестная команда.", "Unknown command."))
        choices = eligible if explicit else [r for r in eligible if r["id"] not in attached]
        if not choices and attached and not explicit:
            notify(tr(
                "Других включённых совместимых подключений нет.",
                "No other compatible inbounds are enabled.",
            ))
        else:
            targets = select(choices)
            record = attach_client(panel, record, targets, pins or ClientAttachPins(Stack(PROJECT)), notify)
    return client_links(panel, record, rows, public_address)


def run(panel, public_address, action, name=None, ports=None, *, pins=None):
    profiles = client_profiles(
        panel, public_address, action, name, ports, pins=pins, interactive=True,
        notify=lambda message: print(message, flush=True),
    )
    print(tr(
        "Клиент {name}",
        "Client {name}",
    ).format(name=clean(profiles['name'])) + ("" if profiles["enabled"] else tr(
        " (отключён)",
        " (disabled)",
    )))
    for link in profiles["links"]:
        print(f"\n{link['label']}")
        try:
            display(link["url"])
        except (OSError, subprocess.SubprocessError):
            print(tr(
                "QR-код недоступен. Скопируйте напечатанную ссылку.",
                "QR code unavailable. Copy the link above.",
            ))
    for note in profiles["notes"]:
        print(note)


def local_panel(stack, data, password=None):
    roles = json.loads((data / "ports.json").read_bytes())
    base = stack.settings(roles)
    login = (data / "username").read_text().strip()
    if password is None:
        password = getpass.getpass(tr(
            "Пароль 3x-ui для {login}: ",
            "3x-ui password for {login}: ",
        ).format(login=login))
    return Panel(f"http://127.0.0.1:{roles['panel']}{base}", login, password, version=stack.panel_version())


def main(argv=None):
    parser = ArgumentParser(
        prog="vps-client", description=tr(
            "Клиенты существующих подключений 3x-ui",
            "Manage clients for existing 3x-ui inbounds",
        )
    )
    commands = parser.add_subparsers(dest="action", required=True)
    for action, help_text in (
        ("add", tr("создать клиента", "create a client")),
        ("attach", tr("привязать существующего клиента", "assign an existing client to inbounds")),
        ("show", tr("показать ссылки и QR-коды", "display links and QR codes")),
    ):
        sub = commands.add_parser(action, help=help_text, description=help_text)
        sub.add_argument("first", nargs="?", metavar=tr("ИМЯ_ИЛИ_ПОРТ", "NAME_OR_PORT"))
        sub.add_argument(
            "second", nargs="?", metavar=tr("ИМЯ", "NAME"), help=tr(
                "имя клиента, если первым указан порт",
                "client name when the first argument is a port",
            )
        )
        sub.add_argument(
            "-p", "--ports", metavar=tr("ПОРТЫ", "PORTS"), help=tr(
                "номер порта или несколько через запятую",
                "one port number or a comma-separated list",
            )
        )
    args = parser.parse_args(argv)
    name, ports = args.first, args.ports
    if args.second is not None or (
        args.action == "add" and name and re.fullmatch("[0-9,]+", name) and not ports
    ):
        if ports is not None:
            parser.error(tr("Укажите порты только один раз.", "Specify ports only once."))
        ports, name = args.first, args.second
        numbers(ports)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError(tr("На VPS сначала выполните su -.", "Run su - on the VPS first."))
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    with installation_lock(DATA):
        stack = Stack(PROJECT)
        recover_deletions(stack, DATA)
        address = (DATA / "public-ip").read_text().strip()
        panel = local_panel(stack, DATA)
        pins = ClientAttachPins(stack)
        pins.recover()
        run(panel, address, args.action, name, ports, pins=pins)


if __name__ == "__main__":
    set_language(os.environ.get("SETUPVPS_LANGUAGE") or system_language())

    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit(tr(
            "Операция прервана. Проверьте клиента командой vps-client show.",
            "Operation interrupted. Run vps-client show to check the client.",
        ))
    except (
        OSError,
        HTTPException,
        ValueError,
        KeyError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"vps-client: {error}")
