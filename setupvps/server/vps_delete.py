"""Delete one selected 3x-ui record under the installation lock."""

import json
import os
import re
import sys
import uuid

if __package__:
    from . import vps_client
    from . import vps_ports
    from .panel_api import PanelRejected
    from .setup_i18n import ArgumentParser, set_language, system_language, tr
    from .vps_ports import DATA, PROJECT, OperatorError, Stack, atomic, finish, installation_lock
    from .vps_trojan import port_ranges
else:
    import vps_client
    import vps_ports
    from panel_api import PanelRejected
    from setup_i18n import ArgumentParser, set_language, system_language, tr
    from vps_ports import DATA, PROJECT, OperatorError, Stack, atomic, finish, installation_lock
    from vps_trojan import port_ranges


INBOUND = "inbound.delete"
CLIENT = "client.delete"
FIELDS = {
    INBOUND: ("inbound_id", "port", "tag", "protocol", "remark", "node_id"),
    CLIENT: ("client_id", "name"),
}
OPTIONS = "panel/api/inbounds/options"
TRANSPORTS = {"tcp", "udp"}


def inbound_target(row):
    return dict(inbound_id=row["id"], port=row["port"], tag=row.get("tag") or "",
                protocol=row["protocol"], remark=row.get("remark") or "", node_id=row.get("nodeId") or 0)


def inbound_deletion_impact(node_id):
    if node_id:
        return tr("Ссылки через этот вход перестанут работать. Учётные записи клиентов и порты основного VPS сохранятся.",
                  "Links through this inbound will stop working. Client accounts and ports on the main VPS will be kept.")
    return tr("Ссылки через этот вход перестанут работать. Учётные записи клиентов сохранятся. "
              "SetupVPS закроет порт, если его больше не использует другой вход с тем же транспортом (TCP или UDP). "
              "При закрытии порта активные VPN-соединения могут ненадолго прерваться.",
              "Links through this inbound will stop working. Client accounts will be kept. "
              "SetupVPS will close the port if no other inbound uses it over the same transport (TCP or UDP). "
              "Closing the port may briefly interrupt active VPN connections.")


def validate(action, target):
    if action == CLIENT:
        if type(target.get("client_id")) is int and target["client_id"] > 0 and isinstance(target.get("name"), str):
            vps_client.client_path(target["name"])
            return
    elif action == INBOUND:
        if (type(target.get("inbound_id")) is int and target["inbound_id"] > 0
                and type(target.get("port")) is int and 0 <= target["port"] <= 65535
                and type(target.get("node_id")) is int and target["node_id"] >= 0
                and all(isinstance(target.get(k), str) and "\x00" not in target[k] for k in ("protocol", "tag", "remark"))
                and target["protocol"]):
            return
    raise OperatorError(tr("Выберите запись для удаления из списка.", "Select a record to delete from the list."))


def rows_for(send, action):
    rows = send(OPTIONS if action == INBOUND else vps_client.CLIENTS + "list")
    # Both pinned list endpoints return [] when empty. A malformed reply cannot prove removal.
    if not isinstance(rows, list):
        raise ValueError(tr("Некорректный список записей 3x-ui.", "Invalid record list from 3x-ui."))
    return rows


def selected(send, action, target):
    rows = rows_for(send, action)
    if action == CLIENT:
        matches = [r for r in rows if r["id"] == target["client_id"] or r["email"] == target["name"]]
        if not matches:
            return False
        if len(matches) == 1 and matches[0]["id"] == target["client_id"] and matches[0]["email"] == target["name"]:
            return True
    else:
        matches = [r for r in rows if r["id"] == target["inbound_id"]]
        if matches and inbound_target(matches[0]) == target:
            # The pinned service removes routing references by tag, including after the DB delete.
            if not target["tag"] or not any(r["id"] != target["inbound_id"] and r.get("tag") == target["tag"] for r in rows):
                return True
        if not matches and not any(target["tag"] and r.get("tag") == target["tag"] for r in rows):
            return False
    raise OperatorError(tr(
        "Выбранная запись изменилась или совпадает с другой. Обновите список и выберите запись снова.",
        "The selected record changed or conflicts with another record. Refresh the list and select it again.",
    ))


def protect(pins, guard, action, target):
    # CHECK NOT VALID leaves the existing table unscanned. It immediately prevents a new
    # row or rename from taking the selected identity while the panel resolves its POST.
    if action == CLIENT:
        query = r"""
            ALTER TABLE public.clients ADD CONSTRAINT :"guard"
                CHECK ((id = :'client_id'::bigint) = (email IS NOT DISTINCT FROM :'name')) NOT VALID;
            SELECT to_regclass('setup_vps.client_attach_pins') IS NOT NULL AS attach_pins \gset
            \if :attach_pins
            SELECT 'pinned' FROM setup_vps.client_attach_pins
                WHERE client_id = :'client_id'::bigint OR email = :'name' LIMIT 1;
            \endif
        """
    else:
        query = """
            ALTER TABLE public.inbounds ADD CONSTRAINT :"guard" CHECK (
                CASE WHEN id = :'inbound_id'::bigint THEN
                    (port, COALESCE(tag,''), protocol, COALESCE(remark,''), COALESCE(node_id,0))
                    IS NOT DISTINCT FROM (:'port'::integer, :'tag', :'protocol', :'remark', :'node_id'::bigint)
                ELSE :'tag' = '' OR tag IS DISTINCT FROM :'tag' END) NOT VALID;
        """
    # The client fan-out reads its inbound IDs before the final transaction. A new
    # assignment during that interval would otherwise leave a credential in Xray settings.
    key = "client_id" if action == CLIENT else "inbound_id"
    query += f"""
        ALTER TABLE public.client_inbounds ADD CONSTRAINT :"guard"
            CHECK ({key} <> :'{key}'::bigint) NOT VALID;
    """
    if pins.sql("BEGIN; SET LOCAL lock_timeout = '5s';\n" + query + "\nCOMMIT;", guard=guard, **target) == "pinned":
        raise OperatorError(tr(
            "Имя клиента защищено после обрыва привязки. Повторите удаление после перезапуска контейнера 3xui.",
            "An interrupted assignment still reserves this client name. Retry deletion after the 3xui container restarts.",
        ))


def removed(pins, action, target):
    config_check = ""
    if action == CLIENT:
        record = "SELECT 1 FROM public.clients WHERE id = :'client_id'::bigint OR email = :'name'"
        assignment = "client_id = :'client_id'::bigint"
        # 3.11 keeps Xray's inbound settings in addition to the normalized assignments.
        config_check = """ AND NOT EXISTS (SELECT 1 FROM public.inbounds WHERE
            CASE WHEN settings IS JSON OBJECT THEN settings::jsonb @>
                jsonb_build_object('clients', jsonb_build_array(jsonb_build_object('email', :'name'::text)))
            ELSE false END)"""
    else:
        record = "SELECT 1 FROM public.inbounds WHERE id = :'inbound_id'::bigint"
        assignment = "inbound_id = :'inbound_id'::bigint"
    result = pins.sql(f"SELECT NOT EXISTS ({record}) AND NOT EXISTS "
                      f"(SELECT 1 FROM public.client_inbounds WHERE {assignment}){config_check};", **target)
    return result == "t"


def listener_transports(row):
    """Public socket types, distinct from the traffic carried inside a VPN."""
    protocol = row["protocol"]
    network = row.get("network") or "tcp"
    if protocol in ("wireguard", "amneziawg", "hysteria", "hysteria2", "tuic"):
        return {"udp"}
    if protocol in ("shadowsocks", "dokodemo-door", "tunnel"):
        networks = row.get("networks") or "tcp"
        requested = {n.strip().lower() for n in (networks.split(",") if isinstance(networks, str) else networks)}
        sockets = {"udp"} if "udp" in requested else set()
        if "tcp" not in requested:
            return sockets
    elif protocol in ("socks", "mixed"):
        sockets = {"udp"} if row.get("udp") is True else set()
    elif protocol in ("trojan", "vless", "vmess", "http", "mtproto", "masque"):
        sockets = set()
    else:
        return None
    alpn = row.get("alpn") or []
    if network == "masque" or protocol == "masque":
        if "h2" in alpn:
            sockets.add("tcp")
        if "h3" in alpn or "h2" not in alpn:
            sockets.add("udp")
    elif network in ("kcp", "mkcp", "quic", "hysteria", "udp"):
        sockets.add("udp")
    elif network in ("xhttp", "splithttp"):
        sockets.add("udp" if row.get("security") == "tls" and alpn == ["h3"] else "tcp")
    elif network == "xdrive":
        return sockets  # XDRIVE exchanges data through storage instead of a public listener.
    elif network in ("tcp", "raw", "ws", "websocket", "grpc", "http", "h2", "httpupgrade"):
        sockets.add("tcp")
    else:
        return None
    return sockets


def port_listeners(pins, port):
    # /inbounds/options only lists the signed-in user's rows. Include every local
    # account, disabled inbounds and the base Xray template, without reading credentials into Python.
    rows = json.loads(pins.sql("""
        WITH listeners AS (
            SELECT id, to_jsonb(port) AS port, protocol,
                   NULLIF(stream_settings, '')::jsonb AS stream, NULLIF(settings, '')::jsonb AS config
            FROM public.inbounds WHERE port = :'port'::integer AND COALESCE(node_id, 0) = 0
            UNION ALL
            SELECT NULL, item->'port', item->>'protocol', item->'streamSettings', item->'settings'
            FROM (SELECT value::jsonb AS template FROM public.settings
                  WHERE key = 'xrayTemplateConfig' ORDER BY id LIMIT 1) s
            CROSS JOIN LATERAL jsonb_array_elements(template->'inbounds') item
        )
        SELECT COALESCE(json_agg(json_build_object(
            'id', id, 'port', port, 'protocol', protocol, 'network', stream->>'network',
            'security', stream->>'security', 'alpn', stream->'tlsSettings'->'alpn',
            'networks', COALESCE(config->'network', config->'allowedNetwork'), 'udp', config->'udp'
        )), '[]') FROM listeners;
    """, port=port))
    return [r for r in rows if r["id"] is not None or any(port in span for span in port_ranges(r["port"]))]


def deletion_ports(data, pins, target, notes):
    port = target["port"]
    if target["node_id"] or not port:
        return []
    published = vps_ports.manage(pins.stack.project, data, pins.stack, "list")
    mapped = {proto for number, proto in published if number == port}
    if not mapped:
        return []
    for row in port_listeners(pins, port):
        if row["id"] == target["inbound_id"]:
            transports = listener_transports(row)
            if transports is not None:
                return sorted(mapped & transports)
            notes.append(tr("Не удалось определить транспорт входа. Проверьте порт {port} во вкладке «Порты» "
                            "или командой vps-port list.",
                            "Could not identify the inbound transport. Check port {port} under Ports "
                            "or with vps-port list.").format(port=port))
            break
    return []


def close_unused_ports(data, pins, path, pending):
    port = pending["target"]["port"]

    def in_use(proto):
        for row in port_listeners(pins, port):
            transports = listener_transports(row)
            if transports is None or proto in transports:
                return True
        return False

    def verify_unused(proto):
        if in_use(proto):
            raise OperatorError(tr("Другой вход занял порт.", "Another inbound claimed the port."))

    for proto in pending["close_ports"].copy():
        if proto not in TRANSPORTS:
            raise ValueError(tr("Некорректный транспорт в журнале удаления.", "Invalid transport in deletion journal."))
        try:
            if not in_use(proto):
                vps_ports.manage(pins.stack.project, data, pins.stack, "remove", (port, proto),
                                 verify_ready=lambda: verify_unused(proto))
        except Exception as error:
            raise OperatorError(tr(
                "Вход удалён. Закрытие {port}/{proto} не подтверждено. Обновите данные VPS или выполните "
                "vps-port list, чтобы повторить проверку и закрыть свободный порт.",
                "The inbound was deleted. Closure of {port}/{proto} could not be confirmed. Refresh the VPS "
                "or run vps-port list to check again and close the port if it is unused.",
            ).format(port=port, proto=proto)) from error
        pending["close_ports"].remove(proto)
        atomic(path, json.dumps(pending).encode())


def owner_file(data, target):
    return data / f"trojan-{target['port']}.json"


def owns_marker(data, target):
    marker = owner_file(data, target)
    return bool(not target["node_id"] and target["protocol"] == "trojan" and target["tag"] and marker.exists()
                and json.loads(marker.read_bytes()).get("tag") == target["tag"])


def reconcile(data, pins, path, pending, *, keep_port=None):
    action, target = pending["action"], pending["target"]
    validate(action, target)
    guard = path.stem.replace("-", "_")
    if not re.fullmatch(r"setup_vps_delete_[0-9a-f]{32}", guard):
        raise ValueError(tr("Некорректный журнал удаления.", "Invalid deletion journal."))
    if (action == INBOUND and keep_port and target["port"] == keep_port[0]
            and keep_port[1] in pending.get("close_ports", ())):
        # An explicit later port.add takes precedence even if the panel POST is still in flight.
        pending["close_ports"].remove(keep_port[1])
        atomic(path, json.dumps(pending).encode())
    if pending["owner"] and owns_marker(data, target):
        marker_in_use = pins.sql("""SELECT 1 FROM public.inbounds WHERE COALESCE(node_id,0) = 0
                                    AND port = :'port'::integer AND tag = :'tag' LIMIT 1;""", **target)
        if not marker_in_use:
            finish(owner_file(data, target))
    if action == INBOUND and pending.get("close_ports"):
        if removed(pins, action, target):
            close_unused_ports(data, pins, path, pending)
        elif not pins.sql("SELECT 1 FROM public.inbounds WHERE id = :'inbound_id'::bigint;", **target):
            # An orphaned assignment still prevents confirmation. Keep the intent for the next refresh.
            return
    if pending["sending"] and pins.generation_alive(*pending["generation"]):
        # A disconnected request may still be scheduled on this Go process. Keep the
        # identity reserved until even a delayed request cannot reach a replacement.
        return
    table = "public.clients" if action == CLIENT else "public.inbounds"
    pins.sql(f"""BEGIN; SET LOCAL lock_timeout = '5s';
             ALTER TABLE {table} DROP CONSTRAINT IF EXISTS :"guard";
             ALTER TABLE public.client_inbounds DROP CONSTRAINT IF EXISTS :"guard"; COMMIT;""", guard=guard)
    finish(path)


def recover_deletions(stack, data, *, keep_port=None):
    """Finish interrupted deletions before opening a panel session or reusing a port."""
    if (data / vps_ports.JOURNAL).exists():
        vps_ports.manage(stack.project, data, stack, "list")
    for path in sorted(data.glob("setup-vps-delete-*.json")):
        reconcile(data, vps_client.ClientAttachPins(stack), path, json.loads(path.read_bytes()), keep_port=keep_port)


def remove(panel, data, pins, action, target):
    validate(action, target)
    generation = pins.generation()
    notes = []
    with panel.connection() as send:
        present = selected(send, action, target)
        if not present:
            if removed(pins, action, target):
                return {}
            raise OperatorError(tr(
                "В базе осталась запись или привязка. Проверьте входы и клиентов в 3x-ui.",
                "A saved record or assignment remains. Check the inbounds and clients in 3x-ui.",
            ))
        if generation != pins.generation():
            raise OperatorError(tr("Контейнер 3xui перезапустился. Повторите выбор записи.",
                                   "The 3xui container restarted. Select the record again."))
        token = uuid.uuid4().hex
        path = data / f"setup-vps-delete-{token}.json"
        pending = {"action": action, "target": target, "generation": generation, "sending": False, "owner": False}
        atomic(path, json.dumps(pending).encode())
        try:
            protect(pins, "setup_vps_delete_" + token, action, target)
            if selected(send, action, target):
                endpoint = (f"panel/api/inbounds/del/{target['inbound_id']}" if action == INBOUND else
                            vps_client.CLIENTS + "del/" + vps_client.client_path(target["name"]))
                pending["owner"] = action == INBOUND and owns_marker(data, target)
                if action == INBOUND:
                    pending["close_ports"] = deletion_ports(data, pins, target, notes)
                pending["sending"] = True
                atomic(path, json.dumps(pending).encode())
                try:
                    send(endpoint, {})
                except PanelRejected:
                    pending["sending"] = False  # A rejected fan-out can have removed some assignments.
                except vps_client.API_ERRORS:
                    pass  # Keep the guard for this generation and check the database.
                else:
                    pending["sending"] = False
                if not pending["sending"]:
                    atomic(path, json.dumps(pending).encode())
            if selected(panel.request, action, target) or not removed(pins, action, target):
                raise OperatorError(tr(
                    "Удаление не завершено. Обновите список, проверьте оставшиеся привязки и повторите удаление.",
                    "Deletion is incomplete. Refresh the list, check the remaining assignments and retry.",
                ))
        finally:
            reconcile(data, pins, path, pending)
        if pending["sending"] and path.exists():
            notes.append(tr(
                "Удаление подтверждено. После потери ответа выбранные идентификаторы защищены до перезапуска 3xui.",
                "Removal was confirmed. After the lost response, the selected identity is reserved until 3xui restarts.",
            ))
        return {"notes": notes} if notes else {}


def main(argv=None):
    parser = ArgumentParser(prog="vps-delete", description=tr(
        "Удалить выбранный вход или клиента 3x-ui.", "Delete a selected 3x-ui inbound or client."))
    commands = parser.add_subparsers(dest="kind", required=True)
    commands.add_parser("inbound").add_argument("value", type=int, nargs="?", metavar="ID")
    commands.add_parser("client").add_argument("value", nargs="?", metavar=tr("ИМЯ", "NAME"))
    args = parser.parse_args(argv)
    if getattr(os, "geteuid", lambda: -1)() != 0:
        raise OperatorError(tr("На VPS сначала выполните su -.", "Run su - on the VPS first."))
    os.umask(0o077)
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    with installation_lock(DATA):
        stack = Stack(PROJECT)
        recover_deletions(stack, DATA)
        panel = vps_client.local_panel(stack, DATA)
        pins = vps_client.ClientAttachPins(stack)
        pins.recover()
        action = INBOUND if args.kind == "inbound" else CLIENT
        rows = rows_for(panel.request, action)
        if not rows:
            raise OperatorError(tr("Список пуст.", "The list is empty."))
        if args.value is None:
            for i, row in enumerate(rows, 1):
                label = vps_client.inbound_label(row) if action == INBOUND else vps_client.clean(row["email"])
                print(f"{i}. {label} (ID {row['id']})")
            index = input(tr("Номер записи: ", "Record number: ")).strip()
            if not index.isdecimal() or not 1 <= int(index) <= len(rows):
                raise OperatorError(tr("Номер отсутствует в списке.", "The number is outside the list."))
            row = rows[int(index) - 1]
        else:
            key = "id" if action == INBOUND else "email"
            row = next((r for r in rows if r[key] == args.value), None)
            if row is None:
                raise OperatorError(tr("Запись отсутствует.", "Record not found."))
        if action == INBOUND:
            target = inbound_target(row)
            print(tr("Удалить вход {label} (ID {id})?", "Delete inbound {label} (ID {id})?")
                  .format(label=vps_client.inbound_label(row), id=row["id"]))
            print(inbound_deletion_impact(target["node_id"]))
        else:
            target = dict(client_id=row["id"], name=row["email"])
            print(tr("Удалить клиента {name} (ID {id}) и все его привязки ({count})?",
                     "Delete client {name} (ID {id}) and all its assignments ({count})?")
                  .format(name=vps_client.clean(row["email"]), id=row["id"], count=len(row.get("inboundIds") or [])))
        if input(tr("Подтвердить [да/Нет]: ", "Confirm [yes/No]: ")).strip().casefold() not in ("да", "yes"):
            print(tr("Удаление отменено.", "Deletion cancelled."))
            return
        result = remove(panel, DATA, pins, action, target)
        print(tr("Удаление подтверждено.", "Removal confirmed."))
        for note in result.get("notes", ()):
            print(note)


if __name__ == "__main__":
    set_language(os.environ.get("SETUPVPS_LANGUAGE") or system_language())
    try:
        main()
    except OperatorError as error:
        sys.exit(str(error))
    except (Exception, KeyboardInterrupt):
        sys.exit(tr("Не удалось подтвердить результат. Проверьте список в панели 3x-ui.",
                    "Could not confirm the result. Check the list in the 3x-ui panel."))
