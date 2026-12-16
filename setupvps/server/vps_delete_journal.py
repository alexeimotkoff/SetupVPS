"""Reconcile pending 3x-ui deletions without resending the panel request."""

import json
import re

if __package__:
    from .setup_i18n import tr
    from .vps_state import OperatorError, RecordDatabase, atomic, client_path, finish, port_ranges
else:
    from setup_i18n import tr
    from vps_state import OperatorError, RecordDatabase, atomic, client_path, finish, port_ranges

INBOUND = "inbound.delete"
CLIENT = "client.delete"
TRANSPORTS = {"tcp", "udp"}


def validate(action, target):
    if action == CLIENT:
        if type(target.get("client_id")) is int and target["client_id"] > 0 and isinstance(target.get("name"), str):
            client_path(target["name"])
            return
    elif action == INBOUND:
        if (type(target.get("inbound_id")) is int and target["inbound_id"] > 0
                and type(target.get("port")) is int and 0 <= target["port"] <= 65535
                and type(target.get("node_id")) is int and target["node_id"] >= 0
                and all(isinstance(target.get(k), str) and "\x00" not in target[k] for k in ("protocol", "tag", "remark"))
                and target["protocol"]):
            return
    raise OperatorError(tr("Выберите запись для удаления из списка.", "Select a record to delete from the list."))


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


def deletion_ports(data, pins, target, notes, manage_ports):
    port = target["port"]
    if target["node_id"] or not port:
        return []
    published = manage_ports(pins.stack.project, data, pins.stack, "list")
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


def close_unused_ports(data, pins, path, pending, manage_ports):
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
                manage_ports(pins.stack.project, data, pins.stack, "remove", (port, proto),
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


def reconcile(data, pins, path, pending, manage_ports, *, keep_port=None):
    action, target = pending["action"], pending["target"]
    validate(action, target)
    # Older deletion journals had no database identity. Still check isolation before touching guards.
    database = pins.stack.database()["database"]
    if "database" in pending and pending["database"] != database:
        raise OperatorError(tr("База из журнала удаления изменилась.", "Deletion journal database changed."))
    if pending.get("close_ports") and (action != INBOUND or target["node_id"] or not target["port"]):
        raise OperatorError(tr("Некорректный журнал удаления.", "Invalid deletion journal."))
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
            close_unused_ports(data, pins, path, pending, manage_ports)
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


def recover_all(stack, data, manage_ports, *, keep_port=None):
    """Finish deletion journals while the caller holds the installation lock."""
    for path in sorted(data.glob("setup-vps-delete-*.json")):
        reconcile(data, RecordDatabase(stack), path, json.loads(path.read_bytes()), manage_ports, keep_port=keep_port)
