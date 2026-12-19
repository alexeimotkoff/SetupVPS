"""Logical PostgreSQL 16 data, independent of paths, roles and container IDs.

Only the target's own schema is executable. Never run SQL supplied by a backup.
"""

import base64
import json
import re

if __package__:
    from .. import vps_ports as ports
else:
    import vps_ports as ports


EXCLUDED = {"client_change_logs", "inbound_client_ips", "node_client_ips",
            "xray_traffic_receipts", "tuic_traffic_receipts"}
REQUIRED = {"users", "clients", "client_inbounds", "inbounds", "settings"}
LOCAL_SETTINGS = ("webPort", "webBasePath", "webListen", "webDomain", "secret")
LIMIT = 48 * 1024 * 1024


def check(ok, code="invalid"):
    if not ok:
        raise ValueError(code)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False).encode()


def unique(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs))
    return result


def decode(raw):
    check(0 < len(raw) <= LIMIT)
    return json.loads(raw, object_pairs_hook=unique)


def identifier(name):
    check(re.fullmatch(r"[a-z_][a-z0-9_]{0,62}", name))
    return 'public."' + name + '"'


def sql(container, database, query, *, readonly=False):
    check(re.fullmatch(r"xui|postgres|svps_(old|new)_[a-f0-9]{32}", database))
    options = ["-e", "PGOPTIONS=-c default_transaction_read_only=on"] if readonly else []
    return ports.command(["docker", "exec", "-i", *options, container, "psql", "-XAtq", "-v",
                          "ON_ERROR_STOP=1", "-U", "xui", "-d", database],
                         data=query.encode(), timeout=120)


def layout(container, database="xui"):
    data = decode(sql(container, database, """
        SELECT json_build_object('tables', (
          SELECT json_object_agg(t, cols) FROM (
            SELECT table_name AS t, json_agg(json_build_array(column_name,udt_name) ORDER BY ordinal_position) cols
            FROM information_schema.columns WHERE table_schema='public' GROUP BY table_name
          ) tab), 'sequences', (
            SELECT json_agg(sequencename ORDER BY sequencename)
            FROM pg_sequences WHERE schemaname='public'));
    """, readonly=True))
    for name in EXCLUDED:
        data["tables"].pop(name, None)
    check(REQUIRED <= data["tables"].keys(), "schema")
    for name in [*data["tables"], *data["sequences"]]:
        identifier(name)
    return data


def snapshot(container, database="xui"):
    """Read every application table in one statement, while the panel is quiescent."""
    schema = layout(container, database)
    tables = [f"SELECT '{name}' AS k, coalesce(json_agg(t ORDER BY to_jsonb(t)::text), '[]') AS v "
              f"FROM {identifier(name)} t" for name in schema["tables"]]
    sequences = [f"SELECT '{name}' AS k, json_build_array(last_value,is_called) AS v FROM {identifier(name)}"
                 for name in schema["sequences"]]
    query = "SELECT json_build_object('rows', (SELECT json_object_agg(k,v) FROM (" + " UNION ALL ".join(tables)
    query += ") a), 'counters', (SELECT json_object_agg(k,v) FROM (" + " UNION ALL ".join(sequences) + ") b));"
    data = decode(sql(container, database, query, readonly=True))
    check(layout(container, database) == schema, "changed")
    data["schema"] = schema
    return data


def validate(data):
    schema, rows, counters = data["schema"], data["rows"], data["counters"]
    check(set(data) == {"schema", "rows", "counters"} and set(schema) == {"tables", "sequences"})
    check(REQUIRED <= rows.keys() == schema["tables"].keys() and set(counters) == set(schema["sequences"]))
    for name, items in rows.items():
        identifier(name)
        columns = {col for col, _ in schema["tables"][name]}
        check(isinstance(items, list) and all(row.keys() == columns for row in items))
    for name, (value, used) in counters.items():
        identifier(name)
        check(type(value) is int and value > 0 and type(used) is bool)
    check(rows["users"] and not rows.get("nodes") and not rows.get("node_pending_resets"), "nodes")
    clients = {c["id"] for c in rows["clients"]}
    inbounds = {i["id"] for i in rows["inbounds"]}
    check(all(r["client_id"] in clients and r["inbound_id"] in inbounds for r in rows["client_inbounds"]))


def current_login(container, username):
    # Undo must still work when the new database has grown beyond the backup limit.
    check(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username), "account")
    password, path = decode(sql(container, "xui", f"""
        SELECT json_build_array(
            (SELECT password FROM public.users WHERE username = '{username}'),
            (SELECT value FROM public.settings WHERE key = 'webBasePath'));
    """, readonly=True))
    check(isinstance(password, str) and password and isinstance(path, str) and path, "account")
    return password, path


def login_rows(data, username):
    users = [row for row in data["rows"]["users"] if row["username"] == username]
    paths = [row for row in data["rows"]["settings"] if row["key"] == "webBasePath"]
    check(len(users) == len(paths) == 1, "account")
    return users[0], paths[0]


def write_login(container, database, username, password, path):
    """Only update the inactive rollback database. Pass the stored value via COPY, never argv."""
    check(re.fullmatch("svps_old_[a-f0-9]{32}", database))
    payload = base64.b64encode(encode([username, password, path])).decode()
    sql(container, database, f"""
BEGIN;
SET LOCAL lock_timeout='5s';
CREATE TEMP TABLE transfer(payload text) ON COMMIT DROP;
COPY transfer FROM STDIN;
{payload}
\\.
DO $$
DECLARE login json;
BEGIN
    SELECT convert_from(decode(payload, 'base64'), 'UTF8')::json INTO STRICT login FROM transfer;
    UPDATE public.users SET password = login->>1 WHERE username = login->>0;
    IF NOT FOUND THEN RAISE EXCEPTION 'Missing administrator'; END IF;
    UPDATE public.settings SET value = login->>2 WHERE key = 'webBasePath';
    IF NOT FOUND THEN RAISE EXCEPTION 'Missing panel path'; END IF;
END $$;
COMMIT;
""")


def adapt(data, target, username):
    """Preserve the target's private endpoint, login and local panel identity."""
    check(data["schema"] == target["schema"], "schema")
    rows = data["rows"]
    local = target["rows"]

    def admin(accounts):
        matches = [account for account in accounts if account["username"] == username]
        check(len(matches) == 1, "account")
        return matches[0]

    admin(rows["users"])["password"] = admin(local["users"])["password"]
    for key in LOCAL_SETTINGS:
        original = [row for row in rows["settings"] if row["key"] == key]
        current = [row for row in local["settings"] if row["key"] == key]
        check(len(original) == len(current) <= 1, "schema")
        if original:
            original[0]["value"] = current[0]["value"]

    # Some releases create the panel GUID lazily. Never carry the source's identity
    # onto a new machine or discard an identity that already exists on the target.
    settings = rows["settings"]
    source_guid = [row for row in settings if row["key"] == "panelGuid"]
    target_guid = [row for row in local["settings"] if row["key"] == "panelGuid"]
    check(len(source_guid) <= 1 and len(target_guid) <= 1, "schema")
    if source_guid and not target_guid:
        settings.remove(source_guid[0])
    elif source_guid:
        source_guid[0]["value"] = target_guid[0]["value"]
    elif target_guid:
        counter = data["counters"]["settings_id_seq"]
        ident = max(counter[0], max(row["id"] for row in settings)) + 1
        counter[:] = [ident, True]
        settings.append(dict(target_guid[0], id=ident))
        # The snapshot query orders this table by the text of its JSONB rows, starting with id.
        settings.sort(key=lambda row: str(row["id"]))


def populate(container, database, data):
    """Import only into a fresh clone. Copy data on stdin, never through psql variables."""
    check(re.fullmatch("svps_new_[a-f0-9]{32}", database))
    validate(data)
    schema = layout(container, database)
    check(schema == data["schema"], "schema")
    statements = ["BEGIN;", "SET LOCAL lock_timeout='5s';",
                  "CREATE TEMP TABLE transfer(payload text) ON COMMIT DROP;"]
    names = [identifier(t) for t in schema["tables"]]
    # The target can have empty foreign-key tables for client assignment guards.
    statements.append("TRUNCATE " + ",".join(names) + " CASCADE;")
    # CREATE DATABASE ... TEMPLATE copies the target's log and IP history as well.
    # Keep it only in the retained original, never associate it with restored IDs.
    for name in sorted(EXCLUDED):
        table = identifier(name)
        statements.append(f"DO $$ BEGIN IF to_regclass('{table}') IS NOT NULL THEN "
                          f"TRUNCATE {table}; END IF; END $$;")
    for name in schema["tables"]:
        table = identifier(name)
        if data["rows"][name]:
            payload = base64.b64encode(encode(data["rows"][name])).decode()
            # 3x-ui's revision trigger otherwise assigns new client/inbound revisions on INSERT.
            # Only user triggers in the private clone are suspended. Constraints stay enabled.
            statements.append(f"ALTER TABLE {table} DISABLE TRIGGER USER;")
            statements.extend(["COPY transfer FROM STDIN;", payload, r"\.",
                               f"INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table}, "
                               "(SELECT convert_from(decode(payload,'base64'),'UTF8')::json FROM transfer));",
                               "TRUNCATE transfer;", f"ALTER TABLE {table} ENABLE TRIGGER USER;"])
    for name in schema["sequences"]:
        value, used = data["counters"][name]
        statements.append(f"SELECT setval('{identifier(name)}', {value}, {str(used).lower()});")
    statements.append("COMMIT;")
    sql(container, database, "\n".join(statements) + "\n")
    check(snapshot(container, database) == data, "verify")
