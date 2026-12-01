"""One JSON request per SSH session for the SetupVPS desktop application."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import stat
import subprocess
import sys
import uuid
from collections import defaultdict
from pathlib import Path

if __package__:
    from . import vps_client
    from . import vps_delete
    from . import vps_trojan
    from .panel_api import PanelRejected
    from .setup_i18n import set_language, tr
    from .vps_ports import DATA, PROJECT, OperatorError, Stack, installation_lock, manage, parse_port, recover_deletions
else:
    import vps_client
    import vps_delete
    import vps_trojan
    from panel_api import PanelRejected
    from setup_i18n import set_language, tr
    from vps_ports import DATA, PROJECT, OperatorError, Stack, installation_lock, manage, parse_port, recover_deletions


INSTALL_ID_FILE = Path("/etc/setup-vps-install-id")
ACTION_FIELDS = {
    "snapshot": (),
    **vps_delete.FIELDS,
    "client.add": ("name", "ports", "inbound_ids"),
    "client.attach": ("name", "ports", "inbound_ids", "client_id"),
    "client.show": ("name", "ports", "inbound_ids", "client_id"),
    "trojan.create": ("port", "public_ip", "routes"),
    "port.add": ("port", "protocol"),
    "port.remove": ("port", "protocol"),
}


def port_number(value):
    if type(value) is not int:
        raise OperatorError(tr("Номер порта должен быть целым числом.", "The port number must be an integer."))
    return parse_port(str(value))[0]


def read_json_line(stream):
    limit = 1024 * 1024
    raw = stream.readline(limit + 1)
    if len(raw) > limit:
        raise OperatorError(tr("Слишком большой запрос.", "The request is too large."))
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise OperatorError(tr("Ожидалась одна строка JSON.", "Expected a single line of JSON.")) from None


def validate_request(request):
    if not isinstance(request, dict):
        raise OperatorError(tr("Ожидался объект запроса.", "Expected a request object."))
    # Socket requests reach this point only after their signature has been verified.
    # The direct stdin transport is already authenticated by SSH and su.
    language = request.get("language", "ru")
    if language not in ("ru", "en"):
        raise OperatorError(tr("Неизвестный язык. Выберите ru или en.", "Unknown language. Choose ru or en."))
    set_language(language)
    action = request.get("action")
    if not isinstance(action, str) or action not in ACTION_FIELDS:
        raise OperatorError(tr("Неизвестная команда SetupVPS.", "Unknown SetupVPS command."))
    if request.keys() - {"action", "installation", "panel_password", "language", *ACTION_FIELDS[action]}:
        raise OperatorError(tr(
            "У команды есть неизвестные параметры.",
            "The command contains unknown parameters.",
        ))
    try:
        request["installation"] = str(uuid.UUID(request.get("installation", "")))
    except (ValueError, TypeError, AttributeError):
        raise OperatorError(tr("Некорректный идентификатор установки.", "Invalid installation ID.")) from None
    if not isinstance(request.get("panel_password"), str) or not request["panel_password"]:
        raise OperatorError(tr("Требуется пароль панели.", "Enter the panel password."))
    if action in vps_delete.FIELDS:
        vps_delete.validate(action, request)
    elif action.startswith("port."):
        if request.get("protocol") not in ("tcp", "udp"):
            raise OperatorError(tr("Выберите протокол tcp или udp.", "Select tcp or udp."))
        request["port"] = port_number(request.get("port"))
    elif action == "trojan.create":
        routes = request.get("routes", vps_trojan.default_routes())
        vps_trojan.route_preset(routes)
        request["routes"] = routes
        if request.get("port") is not None:
            request["port"] = port_number(request["port"])
        if request.get("public_ip") is not None:
            try:
                request["public_ip"] = vps_trojan.public_ip(request["public_ip"])
            except (ValueError, AttributeError):
                raise OperatorError(tr(
                    "Для ссылки Trojan укажите публичный IPv4 или IPv6.",
                    "Enter a public IPv4 or IPv6 address for the Trojan link.",
                )) from None
    elif action.startswith("client."):
        if "ports" in request and "inbound_ids" in request:
            raise OperatorError(tr("Выберите входы одним способом.", "Use one method to select inbounds."))
        inbound_ids = request.get("inbound_ids")
        if inbound_ids is not None:
            if (not isinstance(inbound_ids, list) or not inbound_ids
                    or any(type(i) is not int or i < 1 for i in inbound_ids)):
                raise OperatorError(tr(
                    "Выберите один или несколько входов из списка.",
                    "Select one or more inbounds from the list.",
                ))
            request["inbound_ids"] = list(dict.fromkeys(inbound_ids))
        client_id = request.get("client_id")
        if client_id is not None and (type(client_id) is not int or client_id < 1):
            raise OperatorError(tr("Выберите клиента из списка.", "Select a client from the list."))
        name = request.get("name")
        if name is not None:
            if not isinstance(name, str):
                raise OperatorError(tr("Имя клиента должно быть строкой.", "The client name must be a string."))
            if name:
                vps_client.client_path(name)
        ports = request.get("ports")
        if ports is not None:
            if not isinstance(ports, list):
                raise OperatorError(tr(
                    "Выберите порты из списка входов.",
                    "Select ports from the list of inbounds.",
                ))
            request["ports"] = list(dict.fromkeys(port_number(p) for p in ports))
    return request


def desktop_proof(key, nonce, request=None):
    if (not isinstance(key, bytes) or len(key) != 32 or not isinstance(nonce, str)
            or not re.fullmatch("[0-9a-f]{64}", nonce)):
        raise ValueError(tr(
            "Некорректные параметры подтверждения доступа.",
            "Invalid access verification parameters.",
        ))
    if request is None:
        message = b"SetupVPS/desktop-server/v1\0" + nonce.encode("ascii")
    else:
        body = json.dumps(request, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
        message = b"SetupVPS/desktop-client/v1\0" + nonce.encode("ascii") + b"\0" + body.encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def read_access_key():
    if getattr(os, "geteuid", lambda: -1)() != 0:
        raise OperatorError(tr(
            "Ключ управления доступен только службе SetupVPS.",
            "Only the SetupVPS service can access the management key.",
        ))
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(DATA / "desktop-access.key", flags), "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode)
                    or (os.name == "posix" and (info.st_uid != 0 or info.st_mode & 0o077))):
                raise ValueError
            raw = handle.read(67)
        if not re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", raw):
            raise ValueError
        return bytes.fromhex(raw.decode("ascii"))
    except (OSError, ValueError):
        raise OperatorError(tr(
            "Не удалось прочитать закрытый ключ управления SetupVPS. Обновите утилиты.",
            "Could not read the private SetupVPS management key. Update the server tools.",
        )) from None


def signed_request(stream):
    key = read_access_key()
    nonce = secrets.token_hex(32)
    print(json.dumps({"nonce": nonce, "proof": desktop_proof(key, nonce)}), flush=True)
    envelope = read_json_line(stream)
    if (not isinstance(envelope, dict) or envelope.keys() != {"request", "proof"}
            or not isinstance(envelope["request"], dict) or not isinstance(envelope["proof"], str)
            or not re.fullmatch("[0-9a-f]{64}", envelope["proof"])):
        raise OperatorError(tr(
            "Не подтверждена подпись запроса управления.",
            "Could not verify the management request signature.",
        ))
    request = envelope["request"]
    expected = desktop_proof(key, nonce, request)
    if not hmac.compare_digest(expected, envelope["proof"]):
        raise OperatorError(tr(
            "Не подтверждена подпись запроса управления.",
            "Could not verify the management request signature.",
        ))
    return validate_request(request), key


def published_ports(entries):
    return [{"port": port, "protocol": protocol} for port, protocol in entries]


def inventory(panel, ports):
    rows, records = vps_client.inventory(panel)
    ports_by_id = {row["id"]: row["port"] for row in rows}
    names_by_id = defaultdict(list)
    clients = []
    for record in sorted(records, key=lambda client: client["email"].casefold()):
        name = record["email"]
        ids = set(record.get("inboundIds") or ())
        for inbound in ids:
            names_by_id[inbound].append(name)
        clients.append({
            "id": record["id"], "name": name, "inbound_ids": sorted(ids),
            "ports": sorted({ports_by_id[i] for i in ids if i in ports_by_id}),
        })
    inbounds = [
        {"id": row["id"], "node": (row.get("nodeAddress") or str(row["nodeId"])) if row.get("nodeId") else "",
         "tag": row.get("tag") or "", "node_id": row.get("nodeId") or 0,
         "port": row["port"], "protocol": row["protocol"], "remark": row.get("remark") or "",
         "enabled": bool(row["enable"]), "compatible": bool(vps_client.compatible(row)),
         "clients": names_by_id[row["id"]]}
        for row in rows
    ]
    return {"inbounds": inbounds, "clients": clients, "ports": published_ports(ports)}


def with_qr(profiles):
    for link in profiles["links"]:
        try:
            png = subprocess.run(
                ["qrencode", "-t", "PNG", "-m", "4", "-o", "-"], input=link["url"].encode("utf8"),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=True,
            ).stdout
            if not png.startswith(b"\x89PNG\r\n\x1a\n"):
                raise ValueError("PNG")
            link["qr"] = base64.b64encode(png).decode("ascii")
        except (OSError, ValueError, subprocess.SubprocessError):
            link["qr"] = ""
            profiles["notes"].append(tr(
                "{label}. QR-код недоступен. Скопируйте ссылку.",
                "{label}. QR code unavailable. Copy the link.",
            ).format(label=link['label']))
    return profiles


def execute(request, *, access_key=None):
    if getattr(os, "geteuid", lambda: -1)() != 0:
        raise OperatorError(tr(
            "Для команды SetupVPS нужны права root.",
            "This SetupVPS command requires root privileges.",
        ))
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    with installation_lock(DATA, mode="r+b"):
        # A privileged tool update can rotate the key between challenge and dispatch.
        if access_key is not None and not hmac.compare_digest(read_access_key(), access_key):
            raise OperatorError(tr(
                "Ключ управления изменился. Повторите подключение.",
                "The management key has changed. Reconnect and try again.",
            ))
        try:
            markers = [(DATA / "installation").read_text().strip(), INSTALL_ID_FILE.read_text().strip()]
        except OSError:
            raise OperatorError(tr(
                "Не удалось подтвердить завершённую установку SetupVPS.",
                "Could not verify the completed SetupVPS installation.",
            )) from None
        if any(marker != request["installation"] for marker in markers):
            raise OperatorError(tr(
                "Идентификатор установки на сервере отличается от сохранённого.",
                "The server installation ID differs from the saved ID.",
            ))

        stack = Stack(PROJECT)
        action = request["action"]
        password = request["panel_password"]
        if action.startswith("port."):
            item = (request["port"], request["protocol"])
            recover_deletions(stack, DATA, keep_port=item if action == "port.add" else None)
            values = manage(PROJECT, DATA, stack, action.split(".")[1], item)
            return {"ports": published_ports(values)}
        if action == "trojan.create":
            port, link = vps_trojan.create_connection(
                stack, request.get("port"), request.get("public_ip"), panel_password=password, routes=request["routes"]
            )
            return with_qr({"links": [{"label": tr(
                "Trojan · порт {port}",
                "Trojan · port {port}",
            ).format(port=port), "url": link}], "notes": []})

        # Port recovery may recreate the panel container. Log in after recovery.
        recover_deletions(stack, DATA)
        if action == "snapshot":
            ports = manage(PROJECT, DATA, stack, "list")
        panel = vps_client.local_panel(stack, DATA, password)
        pins = vps_client.ClientAttachPins(stack)
        if action == "snapshot":
            return inventory(panel, ports)
        notices = []
        pins.recover(notices.append)
        if action in vps_delete.FIELDS:
            target = {field: request[field] for field in vps_delete.FIELDS[action]}
            return vps_delete.remove(panel, DATA, pins, action, target)
        profiles = vps_client.client_profiles(
            panel, (DATA / "public-ip").read_text().strip(), action.split(".")[1],
            request.get("name") or None, request.get("ports") or None,
            pins=pins, interactive=False, notify=notices.append,
            inbound_ids=request.get("inbound_ids"), client_id=request.get("client_id"),
        )
        if not profiles.pop("enabled"):
            notices.append(tr("Клиент отключён в 3x-ui.", "The client is disabled in 3x-ui."))
        profiles["notes"][:0] = notices
        return with_qr(profiles)


def main(stream=None, *, socket_mode=False):
    request = {}
    previous_language = os.environ.get("SETUPVPS_LANGUAGE")
    try:
        stream = sys.stdin.buffer if stream is None else stream
        if socket_mode:
            request, key = signed_request(stream)
            if hasattr(signal, "alarm"):
                signal.alarm(0)
            result = execute(request, access_key=key)
        else:
            request = validate_request(read_json_line(stream))
            result = execute(request)
        reply = {"ok": True, "result": result}
    except OperatorError as error:
        reply = {"ok": False, "error": str(error)}
    except PanelRejected:
        reply = {"ok": False, "error": tr(
            "Панель 3x-ui отклонила запрос. Проверьте пароль и параметры операции.",
            "The 3x-ui panel rejected the request. Check the password and operation parameters.",
        )}
    except (Exception, KeyboardInterrupt):
        # External programs, JSON parsers and OS exceptions may include private data.
        action = request.get("action")
        if action in vps_delete.FIELDS:
            message = tr(
                "Не удалось подтвердить удаление. Обновите списки входов и клиентов перед повтором.",
                "Could not confirm deletion. Refresh inbounds and clients before retrying.",
            )
        elif action in ("client.add", "client.attach"):
            message = tr(
                "Не удалось подтвердить результат. Обновите список клиентов и проверьте привязки.",
                "Could not confirm the result. Refresh the client list and check the assignments.",
            )
        elif action == "trojan.create":
            message = tr(
                "Не удалось подтвердить создание Trojan. Проверьте список входов и порт перед повтором.",
                "Could not confirm that the Trojan inbound was created. Check the inbound list and port "
                "before retrying.",
            )
        elif action in ("port.add", "port.remove"):
            message = tr(
                "Не удалось подтвердить изменение порта. Обновите список публикаций.",
                "Could not confirm the port change. Refresh the list of published ports.",
            )
        else:
            message = tr(
                "Не удалось получить данные установки. Проверьте состояние панели и Docker на VPS.",
                "Could not retrieve installation details. Check the panel and Docker on the VPS.",
            )
        reply = {"ok": False, "error": message}
    finally:
        if previous_language is None:
            os.environ.pop("SETUPVPS_LANGUAGE", None)
        else:
            os.environ["SETUPVPS_LANGUAGE"] = previous_language
    print(json.dumps(reply, ensure_ascii=True, separators=(",", ":")), flush=True)
    return 0 if reply["ok"] else 1


if __name__ == "__main__":
    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupted)
    if sys.argv[1:] == ["--socket"]:
        if hasattr(signal, "SIGALRM"):
            def expired(signum, frame):
                raise OperatorError(tr(
                    "Истекло время подтверждения запроса управления.",
                    "The management request verification timed out.",
                ))

            signal.signal(signal.SIGALRM, expired)
            signal.alarm(15)
        sys.exit(main(socket_mode=True))
    if sys.argv[1:]:
        print(json.dumps({"ok": False, "error": tr(
            "Неизвестный режим vps-desktop.",
            "Unknown vps-desktop mode.",
        )}))
        sys.exit(2)
    sys.exit(main())
