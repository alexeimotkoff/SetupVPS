"""Real, short Docker contract. The KVM drill also checks the host and the PC."""

import uuid

from setupvps.server import panel_api, provision, vps_ports as ports
from setupvps.server.standalone import generation, records, upgrade


def exercise(stack):
    original = stack.database()
    container = original["container"]
    data = records.snapshot(container)
    upgrade.validate(data, upgrade.OLD)
    protected = upgrade.protected(data)
    endpoints = upgrade.listeners(stack, data)
    token = uuid.uuid4().hex
    new, old = "svps_new_" + token, "svps_old_" + token
    ports.command(["docker", "pull", upgrade.TARGET], timeout=180)
    image = upgrade.image_id(upgrade.TARGET)
    records.check(image == upgrade.image_id("ghcr.io/mhsanaei/3x-ui:" + upgrade.NEW), "image")

    def query(statement):
        return records.sql(container, "postgres", statement)

    def verify(version):
        stack.env["PANEL_VERSION"] = version
        stack.up()
        port = int(stack.compose("port", "3xui", "2053").split(":")[1])
        ports.wait_panel(port, "/test/")
        panel_api.verify_login(port, "/test/", "operator", stack.password)
        records.check(stack.panel_version() == version, "version")
        core = stack.compose("exec", "-T", "3xui", "sh", "-ec", "/app/bin/xray-linux-* version")
        records.check(core.split()[1] == upgrade.release(version).XRAY_VERSION, "version")
        result = records.snapshot(container)
        upgrade.validate(result, version, protected)
        records.check(generation.fresh_settings(result["rows"]) and
                      upgrade.listeners(stack, result) == endpoints, "verify")
        return result

    def migrate():
        upgrade.migrate(stack, container, new, image, stack.env["DB_SECRET"], protected)

    query(f"CREATE DATABASE {new} WITH TEMPLATE template0;")
    upgrade.copy_live(container, new)
    upgrade.validate(records.snapshot(container, new), upgrade.OLD, protected)
    migrate()
    query(f"DROP DATABASE {new};")
    for rollback in (True, False):
        stack.compose("stop", "3xui")
        stack.database(original)
        before = records.snapshot(container)
        query(f"CREATE DATABASE {new} WITH TEMPLATE xui;")
        records.check(before == records.snapshot(container, new), "backup")
        migrate()
        query(f"ALTER DATABASE xui RENAME TO {old};")
        query(f"ALTER DATABASE {new} RENAME TO xui;")
        result = verify(provision.VERSION)
        records.check(stack.database()["database"] != original["database"], "changed")
        if rollback:
            stack.compose("stop", "3xui")
            query(f"ALTER DATABASE xui RENAME TO {new};")
            query(f"ALTER DATABASE {old} RENAME TO xui;")
            records.check(before == records.snapshot(container), "backup")
            verify(upgrade.OLD)
            stack.database(original)
            query(f"DROP DATABASE {new};")
            print("Original database, login, Xray and assignments verified after rollback.", flush=True)

    # Reproduce the different physical column order on a clean target.
    query(f"CREATE DATABASE {new} WITH TEMPLATE template0;")
    env = ("XUI_DB_TYPE=postgres\nXUI_DB_DSN=postgres://xui:" + stack.env["DB_SECRET"] +
           "@postgres:5432/" + new + "?sslmode=disable\n")
    stack.run(["docker", "run", "--rm", "--network", stack.name + "_database", "--env-file", "/dev/stdin",
               "--entrypoint", "/app/x-ui", image, "setting", "-show"], data=env.encode(), timeout=120)
    clean = records.snapshot(container, new)
    records.check(generation.digest(records.encode(clean["schema"])) == generation.SCHEMAS[upgrade.NEW])
    generation.align_columns(result, clean, upgrade.NEW)
    records.populate(container, new, result)
    print("Rehearsal, migration, retry and import into a fresh 3.12.0 schema verified.", flush=True)
