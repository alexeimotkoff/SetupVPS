"""Delete one selected 3x-ui record under the installation lock."""

import json
import os
import sys
import uuid

if __package__:
    from . import vps_client
    from . import vps_ports
    from .panel_api import PanelRejected
    from .setup_i18n import ArgumentParser, set_language, system_language, tr
    from .vps_delete_journal import CLIENT, INBOUND, deletion_ports, owns_marker, reconcile, removed, validate
    from .vps_ports import DATA, PROJECT, Stack, installation_lock, recover_deletions
    from .vps_state import OperatorError, atomic
else:
    import vps_client
    import vps_ports
    from panel_api import PanelRejected
    from setup_i18n import ArgumentParser, set_language, system_language, tr
    from vps_delete_journal import CLIENT, INBOUND, deletion_ports, owns_marker, reconcile, removed, validate
    from vps_ports import DATA, PROJECT, Stack, installation_lock, recover_deletions
    from vps_state import OperatorError, atomic


FIELDS = {
    INBOUND: ("inbound_id", "port", "tag", "protocol", "remark", "node_id"),
    CLIENT: ("client_id", "name"),
}
OPTIONS = "panel/api/inbounds/options"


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
                    pending["close_ports"] = deletion_ports(data, pins, target, notes, vps_ports.manage)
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
            reconcile(data, pins, path, pending, vps_ports.manage)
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
