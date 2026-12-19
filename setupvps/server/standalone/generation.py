"""Version 1 server generation. Shared by the isolated SSH helper and offline verifier."""

import base64
import hashlib
import os
import re
import shutil
import stat
import time
import uuid
from pathlib import Path

if __package__:
    from .. import ingress, panel_api, vps_ports as ports
    from . import records
else:
    import ingress
    import panel_api
    import vps_ports as ports
    import records

check = records.check
PANEL = "3x-ui"
DATA, PROJECT = ports.DATA, ports.PROJECT
PUBLICATIONS = ports.PUBLISHED.as_posix()
REQUIRED = {"compose.yaml", PUBLICATIONS, "ingress.nft", "postgres.json"}
OWNER = r"trojan-([1-9][0-9]{0,4})\.json"
ACTIVE = "server-restore.json"
PREVIOUS = "server-previous.json"


# SHA-256 of records.encode(records.layout(...)) for the pinned, fresh PostgreSQL 16 schemas.
# The panel contract checks these against each upstream image revision.
SCHEMAS = {
    "3.12.0": "7cad8646e394267fadb867dc2d1f792ed17aab0896cefecda1ad90e526db7374",
    "3.11.0": "4a2e816a71c2960f7291c9e2bc6f199f7ffe07155b8ac8af6bab0b0d4a5541f6",
}


# The supported 3.11.0 migration appends columns to three existing tables.
# A clean 3.12.0 has the same named columns and types in a different order.
MIGRATED_312 = "0f594176b05ecd67d0d5579982fce2e8baca9f19158afc4b647285517e09a8ab"


def known_schema(version, schema):
    actual = digest(records.encode(schema))
    return actual == SCHEMAS.get(version) or (version == "3.12.0" and actual == MIGRATED_312)


def align_columns(source, target, version):
    if source["schema"] == target["schema"]:
        return
    for snapshot in (source, target):
        check(version == "3.12.0" and known_schema(version, snapshot["schema"]), "schema")
    def columns(schema):
        return {name: sorted(values) for name, values in schema["tables"].items()}
    check(columns(source["schema"]) == columns(target["schema"]) and
          source["schema"]["sequences"] == target["schema"]["sequences"], "schema")
    # JSON rows are keyed by column name. populate uses the target record type.
    source["schema"] = target["schema"]


def fresh_settings(rows):
    # records.adapt requires the same target-owned settings on both sides.
    keys = [row["key"] for row in rows["settings"]]
    return (all(isinstance(key, str) for key in keys) and len(keys) == len(set(keys))
            and set(records.LOCAL_SETTINGS) <= set(keys))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def transient(name):
    # 3x-ui rewrites its chart history on shutdown, including during a restore.
    return (name == "db/system_metrics.gob" or name.rsplit("/", 1)[-1].startswith(".vps-port-")
            or re.search(r"\.log(?:\.|$)", name) is not None
            or name.endswith((".tmp", ".lock", ".pid", ".sock", "-shm", "-wal", "~")))


def filename(name):
    check(isinstance(name, str) and len(name) <= 512 and "\\" not in name)
    parts = name.split("/")
    check(len(parts) <= 16 and all(part not in ("", ".", "..") and part.isprintable()
                                   and ":" not in part for part in parts))
    check(name in REQUIRED or re.fullmatch(OWNER, name) or (len(parts) > 1 and parts[0] in ("cert", "db")))
    check(not transient(name), "files")
    return name


def check_certificates(rows, files):
    def require(path):
        if not path:
            return
        for prefix, root in (("/root/cert/", "cert/"), ("/etc/x-ui/", "db/")):
            if path.startswith(prefix):
                check(files.get(filename(root + path[len(prefix):])), "files")
                return
        raise ValueError("files")

    def visit(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("certificateFile", "keyFile"):
                    require(child)
                else:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    for row in rows["settings"]:
        if row["key"] in ("webCertFile", "webKeyFile", "subCertFile", "subKeyFile"):
            require(row["value"])
        if row["key"] == "xrayTemplateConfig" and row["value"]:
            visit(records.decode(row["value"]))
    for row in rows["inbounds"]:
        if row.get("stream_settings"):
            visit(records.decode(row["stream_settings"]))


def manifest(source, user, apps, versions, roles, files):
    index = {name: [len(raw), digest(raw)] for name, raw in files.items()}
    meta = dict(format=1, source=source, username=user, created=int(time.time()), apps=apps,
                versions=versions, roles=roles, files=index)
    raw = records.encode({"manifest": meta, "contents": {name: base64.b64encode(raw).decode()
                                                        for name, raw in files.items()}})
    check(len(raw) <= records.LIMIT, "size")
    return raw


def unpack(raw):
    obj = records.decode(raw)
    check(set(obj) == {"manifest", "contents"})
    meta, payload = obj["manifest"], obj["contents"]
    check(set(meta) == {"format", "source", "username", "created", "apps", "versions", "roles", "files"})
    check(meta["format"] == 1 and str(uuid.UUID(meta["source"])) == meta["source"])
    check(type(meta["created"]) is int and 0 < meta["created"] <= 253402300799 and
          re.fullmatch("[a-z_][a-z0-9_-]{0,31}", meta["username"]))
    roles, versions, apps = meta["roles"], meta["versions"], meta["apps"]
    check(apps.keys() <= {PANEL, "speedtest", "docker"} and all(v == "verified" or (k == "speedtest" and v == "failed")
                                                    for k, v in apps.items()))
    expected = {"speedtest"} if apps.get("speedtest") == "verified" else set()
    if "docker" in apps:
        expected.add("docker")
    panel = PANEL in apps
    if panel:
        expected.update(("postgres", "docker", "xray", PANEL))
        check(versions["postgres"].startswith("16.") and versions[PANEL] in ("3.12.0", "3.11.0"), "version")
    check(versions.keys() == expected and all(re.fullmatch(r"[a-zA-Z0-9.+~:_-]{1,80}", v) for v in versions.values()))
    check(set(roles) == ({"ssh", "panel", "inbound"} if panel else {"ssh"}))
    check(len(set(roles.values())) == len(roles) and all(type(p) is int and 0 < p <= 65535 for p in roles.values()))
    check(meta["files"].keys() == payload.keys() and len(payload) <= 4096)
    files = {}
    for name, value in payload.items():
        data = base64.b64decode(value, validate=True)
        check(meta["files"][name] == [len(data), digest(data)])
        files[filename(name)] = data
    if not panel:
        check(not files)
        return meta, {}, None, set()
    check(REQUIRED <= files.keys())
    managed = set(ports.Block(files["compose.yaml"], roles["inbound"]).ports)
    check(not any(p in ports.reserved(roles) for p, _ in managed))
    check(files[PUBLICATIONS] == ports.port_text(managed).encode())
    check(files["ingress.nft"] in (ingress.nft_rules(roles["ssh"], managed).encode(),
                                   ingress.scoped_rules(roles["ssh"], managed, panel=roles["panel"]).encode()))
    db = records.decode(files.pop("postgres.json"))
    records.validate(db)
    check_certificates(db["rows"], files)
    check(any(row["username"] == meta["username"] for row in db["rows"]["users"]), "account")
    for name in files:
        match = re.fullmatch(OWNER, name)
        if match:
            owner = records.decode(files[name])
            check("enabling" not in owner, "pending")
            check(int(match[1]) <= 65535 and all(isinstance(owner[key], str) for key in ("address", "tag", "email")))
    return meta, files, db, managed


def no_follow(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW)


def read_files():
    files = {}
    size = 0

    def add(name, path):
        nonlocal size
        st = path.lstat()
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "files")
        size += st.st_size
        check(size <= records.LIMIT // 2 and len(files) < 4095, "size")
        with open(path, "rb", opener=no_follow) as stream:
            raw = stream.read(st.st_size + 1)
        check(len(raw) == st.st_size and st.st_mtime_ns == path.lstat().st_mtime_ns, "changed")
        files[filename(name)] = raw

    def walk(root):
        # pathlib.rglob may silently skip a directory on an I/O or permission error.
        for path in root.iterdir():
            check(not path.is_symlink(), "files")
            if path.is_dir():
                walk(path)
            else:
                name = path.relative_to(PROJECT).as_posix()
                if not transient(name):
                    add(name, path)

    for folder in ("cert", "db"):
        root = PROJECT / folder
        check(root.is_dir() and not root.is_symlink(), "files")
        walk(root)
    for path in DATA.glob("trojan-*.json"):
        add(path.name, path)
    add("compose.yaml", PROJECT / "compose.yaml")
    add(PUBLICATIONS, PROJECT / PUBLICATIONS)
    add("ingress.nft", ingress.CONFIG)
    return files


def resources(stack):
    ident = stack.database()
    size = int(records.sql(ident["container"], "xui", "SELECT pg_database_size(current_database());", readonly=True))
    check(size <= 128 * 1024**2, "size")
    for path in (PROJECT, PROJECT / "pgdata", DATA):
        check(shutil.disk_usage(path).free >= 2 * size + 3 * records.LIMIT + 256 * 1024**2, "space")
    return ident


def container_versions(container):
    # These are mandatory checks. Read both binaries from the inspected container
    # without the short, optional Compose discovery probe used for API compatibility.
    panel = ports.command(["docker", "exec", container, "/app/x-ui", "-v"])
    core = ports.command(["docker", "exec", container, "sh", "-ec", "/app/bin/xray-linux-* version"]).split()
    check(len(core) >= 2, "version")
    return panel, core[1]


def docker_version():
    version = ports.command(["docker", "version", "--format", "{{.Server.Version}}"])
    return version if re.fullmatch(r"[a-zA-Z0-9.+~:_-]{1,80}", version) else "unknown"


def speedtest_version():
    # A supported manual installation has no dpkg record.
    try:
        package = ports.command(["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "speedtest"])
    except RuntimeError:
        package = ""
    if package.startswith("installed "):
        return package.split(" ", 1)[1]
    binary = next((name for name in ("/usr/bin/speedtest", "/usr/local/bin/speedtest")
                   if Path(name).is_file()), None)
    check(binary, "version")
    output = ports.command([binary, "--version"], timeout=5)
    match = re.match(r"^Speedtest by Ookla ([0-9]+(?:[.][0-9]+)+)(?: |$)", output.split("\n", 1)[0])
    check(match, "version")
    return match[1]


def components(request):
    check(not any((DATA / path).exists() for path in ("access-rollback/pending.json", "initial-publication",
              "trojan-routes-transaction.json", ports.JOURNAL, ACTIVE)) and
          not any(DATA.glob("setup-vps-delete-*.json")), "pending")
    check((DATA / "installation").read_text().strip() == request["installation"] and
          (DATA / "username").read_text().strip() == request["username"], "changed")
    plan = records.decode((DATA / "applications.json").read_bytes())
    apps = plan["app_status"]
    roles = records.decode((DATA / "ports.json").read_bytes())
    check(set(plan["apps"]) == apps.keys() and roles == request["roles"], "changed")
    # Older installers recorded Speedtest separately from the server application plan.
    requested = request["apps"].get("speedtest")
    if "speedtest" not in apps and requested in ("verified", "failed"):
        apps["speedtest"] = requested
    elif apps.get("speedtest") == "failed":
        if requested is None:
            del apps["speedtest"]
        elif requested == "verified":
            # A CLI retry can verify the binary outside the original app plan.
            # Require the independent version check below before exporting it.
            apps["speedtest"] = requested
    check(apps == request["apps"], "changed")
    versions = {}
    if apps.get("speedtest") == "verified":
        versions["speedtest"] = speedtest_version()
    if PANEL not in apps:
        if "docker" in apps:
            versions["docker"] = docker_version()
        return None, versions
    check(ports.inspect_locked()["status"] == "clean", "pending")
    env = (PROJECT / ".env").read_text()
    check(env.splitlines() == ["POSTGRES_PASSWORD=" + request["db"], "PANEL_PORT=" + str(roles["panel"]),
                               "XRAY_PORT=" + str(roles["inbound"])], "changed")
    stack = ports.Stack(PROJECT)
    versions[PANEL], versions["xray"] = container_versions(stack.inspect("3xui")["id"])
    versions["docker"] = docker_version()
    identity = resources(stack)
    versions["postgres"] = records.sql(identity["container"], "xui", "SHOW server_version;", readonly=True).split()[0]
    check(versions[PANEL] in ("3.12.0", "3.11.0") and versions["postgres"].startswith("16."), "version")
    verify_panel(stack, request)
    return stack, versions


def verify_panel(stack, request):
    roles = request["roles"].copy()
    check(stack.settings(roles).strip("/") == request["path"].strip("/"), "account")
    managed = ports.Block((PROJECT / "compose.yaml").read_bytes(), roles["inbound"]).ports
    stack.app_bindings(stack.config(PROJECT / "compose.yaml", roles, managed))
    ports.wait_panel(roles["panel"], request["path"])
    panel_api.verify_login(roles["panel"], request["path"], request["username"], request["password"])
    for _ in range(20):
        processes = stack.compose("exec", "-T", "3xui", "sh", "-c", "cat /proc/[0-9]*/comm 2>/dev/null || true")
        if any(name.startswith("xray") for name in processes.splitlines()):
            return
        time.sleep(1)
    raise ValueError("verify")


def export(request):
    stack, versions = components(request)
    files = {}
    if stack:
        identity = stack.database()
        app = stack.inspect("3xui")["id"]
        # A detached deadline also covers SIGKILL or loss of the SSH interpreter.
        unit = "setup-vps-start-" + uuid.uuid4().hex
        ports.command(["systemd-run", "--quiet", "--collect", "--on-active=180", "--unit=" + unit,
                       "/usr/bin/docker", "start", app])
        try:
            ports.command(["docker", "stop", "-t", "20", app], timeout=40)
            files = read_files()
            db = records.snapshot(identity["container"])
            check(files == read_files() and ports.command(["docker", "inspect", "-f", "{{.State.Running}}", app])
                  == "false", "changed")
            stack.database(identity)
            files["postgres.json"] = records.encode(db)
        finally:
            ports.command(["docker", "start", app], timeout=60)
            ports.command(["systemctl", "stop", unit + ".timer"])
        verify_panel(stack, request)
        check(ports.inspect_locked()["status"] == "clean", "changed")
    raw = manifest(request["installation"], request["username"], request["apps"], versions, request["roles"], files)
    unpack(raw)
    return raw
