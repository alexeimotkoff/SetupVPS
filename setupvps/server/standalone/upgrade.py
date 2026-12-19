"""One supported transition, using the existing server-restore journal and database swap."""

import base64
import re
import select
import shutil
import signal
import sys
import time
import uuid
from pathlib import Path

if __package__:
    from .. import provision, provision_3xui, vps_ports as ports
    from ..vps_state import atomic
    from . import generation as gen, records, server_data as recovery
else:
    import provision
    import provision_3xui
    import vps_ports as ports
    from vps_state import atomic
    import generation as gen
    import records
    import server_data as recovery

check = records.check
OLD = provision_3xui.PREVIOUS_IMAGE.split(":")[1]
NEW = provision.VERSION
TARGET = "ghcr.io/mhsanaei/3x-ui@sha256:5c7afa4188dcc2220b3f8a19993b0a8c8f9ff1804803259d3dad2595bc7c9ed5"
EARLY = ("preparing", "backup", "rehearsal")
PHASES = (*EARLY, "stopping", "switching", "migrating", "starting", "checking", "confirming",
          "verified", "rollback", "accepted")


def release(version):
    check(version in (OLD, NEW), "version")
    return provision.ProvisionHost(provision_3xui, version)


def resources():
    values = {key: int(count) for key, count in re.findall(
        r"^(MemAvailable|SwapFree):\s+(\d+) kB", Path("/proc/meminfo").read_text(), re.M)}
    ram = values["MemAvailable"]
    check(ram >= 512 * 1024 and ram + values["SwapFree"] >= 1024 * 1024, "memory")
    root = ports.command(["docker", "info", "--format", "{{.DockerRootDir}}"])
    for folder in (Path(root), gen.PROJECT, gen.DATA):
        check(shutil.disk_usage(folder).free >= 2 * 1024**3, "space")


def image_id(ref):
    value = ports.command(["docker", "image", "inspect", "-f", "{{.Id}}", ref])
    check(re.fullmatch("sha256:[0-9a-f]{64}", value), "image")
    return value


def live_versions(stack, version, expected):
    spec = release(version)
    container = stack.inspect("3xui")["id"]
    check(ports.command(["docker", "inspect", "-f", "{{.Image}}", container]) == expected
          and image_id(spec.IMAGE) == expected, "image")
    check(gen.container_versions(container) == (version, spec.XRAY_VERSION), "version")


def stage_release(folder):
    spec = release(NEW)
    try:
        ports.command(["docker", "pull", TARGET], timeout=600)
        image = image_id(TARGET)
        label = '{{index .Config.Labels "org.opencontainers.image.revision"}}'
        check(ports.command(["docker", "image", "inspect", "-f", label, image]) == spec.COMMIT, "image")
        spec.IMAGE = image
        check(spec.panel_image_versions_match(), "image")
        spec.PROJECT = folder
        src = spec.panel_source()
        atomic(folder / "Dockerfile.setup", spec.panel_dockerfile((src / "Dockerfile").read_bytes()))
    except (ValueError, RuntimeError, OSError):
        raise ValueError("image") from None
    return image


def protected(data):
    # 3.12.0 adds columns and intentionally invalidates the old web session
    # signing secret. Compare all existing client, account, assignment, inbound
    # and routing fields. Only live traffic counters may advance during staging.
    rows = data["rows"]
    result = {}
    for table in sorted(records.REQUIRED):
        fields = {name for name, _ in data["schema"]["tables"][table]}
        if table == "clients":
            fields -= {"wg_device_limit", "wg_devices", "sync_orphaned_by", "snapshot_revision"}
        if table == "inbounds":
            fields -= {"preserve_client_traffic", "snapshot_revision"}
        fields -= {"up", "down", "last_traffic_reset_time"}
        result[table] = sorted(gen.digest(records.encode({k: row[k] for k in fields}))
                               for row in rows[table] if table != "settings" or row["key"] != "secret")
    return gen.digest(records.encode(result))


def validate(data, version, before=None):
    records.validate(data)
    check(gen.known_schema(version, data["schema"]), "schema")
    if before is not None:
        check(protected(data) == before, "changed")


def migrate(stack, container, database, image, password, before):
    # Use the release's own schema initialization on a private clone. No
    # published ports, live mounts, default credentials or passwords in argv.
    check(re.fullmatch(r"svps_new_[a-f0-9]{32}", database), "changed")
    networks = stack.inspect("postgres")["networks"]
    check(len(networks) == 1 and re.fullmatch(r"[A-Za-z0-9_.-]+", next(iter(networks))), "changed")
    from urllib.parse import quote
    env = ("XUI_DB_TYPE=postgres\nXUI_DB_DSN=postgres://xui:" + quote(password, safe="") +
           "@postgres:5432/" + database + "?sslmode=disable\n")
    ports.command(["docker", "run", "--rm", "--pull=never", "--network", next(iter(networks)),
                   "--env-file", "/dev/stdin", "--entrypoint", "/app/x-ui", image, "setting", "-show"],
                  data=env.encode(), timeout=180)
    migrated = records.snapshot(container, database)
    validate(migrated, NEW, before)
    check(gen.digest(records.encode(migrated["schema"])) == gen.MIGRATED_312, "schema")


def copy_live(container, destination):
    check(re.fullmatch(r"svps_new_[a-f0-9]{32}", destination), "changed")
    ports.command(["docker", "exec", container, "sh", "-ec",
                   "set -o pipefail; pg_dump -U xui -d xui -Fc | pg_restore -U xui --exit-on-error -d " + destination],
                  timeout=180)


# Collect only protocol and port numbers of sockets owned by the running core.
SOCKETS = """
import os
from pathlib import Path
for proc in Path('/proc').glob('[0-9]*'):
    try:
        if not (proc/'comm').read_text().startswith('xray'):
            continue
        sockets = {os.readlink(fd) for fd in (proc/'fd').iterdir()}
        for name in ('tcp','tcp6','udp','udp6'):
            for line in (proc/'net'/name).read_text().splitlines()[1:]:
                f = line.split()
                if f[3] in ('0A','07') and 'socket:[' + f[9] + ']' in sockets:
                    print(name[:3], int(f[1].split(':')[1],16))
    except FileNotFoundError:
        continue
"""


def listeners(stack, data):
    enabled = {row["port"] for row in data["rows"]["inbounds"] if row["enable"]}
    for _ in range(10):
        raw = stack.compose("exec", "-T", "3xui", "python3", "-c", SOCKETS)
        entries = [line.split() for line in raw.splitlines()]
        actual = sorted({f"{port}/{proto}" for proto, port in entries if int(port) in enabled})
        if enabled == {int(item.split("/")[0]) for item in actual}:
            return actual
        time.sleep(1)
    raise ValueError("verify")


def security(stack):
    stack.compose("exec", "-T", "3xui", "fail2ban-client", "status", "setup-vps-auth")
    ports.command(["systemctl", "is-active", "--quiet", "fail2ban"])
    ports.command(["fail2ban-client", "status", "sshd"])
    for name in ("filter.conf", "jail.local", "action.conf", "firewall.py", "fail2ban.local"):
        item = gen.PROJECT / "vpn_security" / name
        check(item.is_file() and not item.is_symlink() and item.stat().st_size, "files")


def preflight(request, template):
    stack, versions = gen.components(request)
    check(stack is not None, "metadata")
    version = versions["3x-ui"]
    spec = release(version)
    check(versions["xray"] == spec.XRAY_VERSION, "version")
    identity = stack.database()
    image = image_id(spec.IMAGE)
    live_versions(stack, version, image)
    data = records.snapshot(identity["container"])
    validate(data, version)
    files = gen.read_files()
    check(gen.fresh_settings(data["rows"]), "schema")
    gen.check_certificates(data["rows"], files)
    roles = request["roles"]
    base = template.replace(provision.IMAGE, spec.IMAGE).encode()
    recovery.compose_block(files, request, {"compose.yaml": base}, roles, set())
    security(stack)
    endpoints = listeners(stack, data)
    if version == OLD:
        resources()
        for name in ("built", "panel-configured"):
            check((gen.DATA / name).read_text() == spec.COMMIT, "version")
        check((gen.PROJECT / "src/.git").is_dir() and (gen.PROJECT / "Dockerfile.setup").is_file(), "files")
        spec.panel_source()  # Confirm exact upstream commit and clean build context.
    digest = recovery.state_digest(request, files, identity, data)
    token = gen.digest(records.encode([digest, image, versions, endpoints]))
    return dict(phase="ready" if version == OLD else "current", panel=version, xray=versions["xray"],
                token=token), stack, identity, files, data, image, endpoints, versions


def backup(folder, request, versions, files, data):
    raw = gen.manifest(request["installation"], request["username"], request["apps"], versions,
                       request["roles"], dict(files, **{"postgres.json": records.encode(data)}))
    path = folder / "rollback.data"
    atomic(path, raw)
    saved = path.read_bytes()
    check(saved == raw, "backup")
    _, contents, restored, managed = gen.unpack(saved)
    check(restored == data and contents == files, "backup")
    return gen.digest(saved), managed


class Upgrade(recovery.Restore):
    """Reuse the restore OID checks, firewall ordering, file rollback and cleanup."""

    def __init__(self, request, stack, checkpoint, notify):
        super().__init__(request, stack, checkpoint)
        self.notify = notify

    def checkpoint(self, phase):
        super().checkpoint(phase)
        self.notify(phase)

    def clone(self, live):
        check(not self.oid_for(self.new), "changed")
        source = "template0" if live else "xui"
        self.query(f"CREATE DATABASE {self.new} WITH TEMPLATE {source};")
        oid = self.oid_for(self.new)
        check(oid.isdigit() and oid != self.oid, "changed")
        self.record["replacement"] = oid
        self.checkpoint("backup" if live else "switching")
        if live:
            copy_live(self.container, self.new)
        clone = records.snapshot(self.container, self.new)
        validate(clone, OLD, self.record["protected"])
        return clone

    def rehearse(self, versions, files):
        self.checkpoint("preparing")
        recovery.stage_files(self.folder, files)
        self.record["image"] = stage_release(self.folder)
        resources()
        clone = self.clone(True)
        digest, managed = backup(self.folder, self.request, versions, files, clone)
        self.record["archive"] = digest
        self.checkpoint("rehearsal")
        migrate(self.stack, self.container, self.new, self.record["image"], self.request["db"],
                self.record["protected"])
        check(self.oid_for(self.new) == self.record["replacement"] and
              self.oid_for("xui") == self.oid, "changed")
        self.query(f"DROP DATABASE {self.new};")
        self.record.pop("replacement")
        check(gen.digest((self.folder / "rollback.data").read_bytes()) == digest, "backup")
        return managed

    def switch(self, files):
        check(image_id(TARGET) == self.record["image"], "image")
        ports.command(["docker", "tag", self.record["image"], provision.IMAGE])
        for name in ("db", "cert", "src", "Dockerfile.setup"):
            recovery.rename(gen.PROJECT / name, self.folder / ("prior-" + name))
            recovery.rename(self.folder / name, gen.PROJECT / name)
        for name in ("built", "panel-configured"):
            atomic(gen.DATA / name, provision.COMMIT.encode())
        old = provision_3xui.PREVIOUS_IMAGE.encode()
        check(files["compose.yaml"].count(old) == 1, "compose")
        atomic(gen.PROJECT / "compose.yaml", files["compose.yaml"].replace(old, provision.IMAGE.encode()))
        check(self.oid_for("xui") == self.oid and self.oid_for(self.new) == self.record["replacement"], "changed")
        self.query(f"ALTER DATABASE xui RENAME TO {self.old};")
        self.query(f"ALTER DATABASE {self.new} RENAME TO xui;")

    def verify(self, version):
        previous = version == OLD
        expected = self.oid if previous else self.record["replacement"]
        check(self.stack.database()["database"] == self.cluster + "|" + expected, "changed")
        live_versions(self.stack, version, self.record["source"] if previous else self.record["image"])
        gen.verify_panel(self.stack, self.request)
        security(self.stack)
        data = records.snapshot(self.container)
        validate(data, version, self.record["protected"])
        check(gen.fresh_settings(data["rows"]) and listeners(self.stack, data) == self.record["listeners"], "verify")
        files = gen.read_files()
        check(self.record["files"] == stable_files(files), "files")
        gen.check_certificates(data["rows"], files)

    def run(self, identity, files, versions):
        check(not self.oid_for(self.new) and not self.oid_for(self.old), "changed")
        managed = self.rehearse(versions, files)
        self.stack.database(identity)
        live_versions(self.stack, OLD, self.record["source"])
        check(gen.read_files() == files, "changed")
        self.checkpoint("stopping")
        self.stop()
        self.stack.database(identity)
        # Re-copy after stopping. Live writes since the rehearsal must never be
        # lost. The original, including every sequence and log, remains intact.
        final = records.snapshot(self.container)
        validate(final, OLD, self.record["protected"])
        closed = gen.read_files()
        check(stable_files(closed) == self.record["files"] and closed["compose.yaml"] == files["compose.yaml"], "changed")
        self.record["archive"], _ = backup(self.folder, self.request, versions, files, final)
        self.checkpoint("switching")
        check(self.clone(False) == final, "backup")
        self.checkpoint("migrating")
        migrate(self.stack, self.container, self.new, self.record["image"], self.request["db"],
                self.record["protected"])
        self.stack.database(identity)
        self.switch(files)
        self.checkpoint("starting")
        self.stack.up()
        self.checkpoint("checking")
        self.verify(NEW)
        self.checkpoint("confirming")
        # No publication until the PC acknowledges a new SSH session, a panel
        # login through its tunnel and a management service challenge.
        check(self.notify("proof"), "verify")
        self.verify(NEW)
        ports.write_list(gen.PROJECT, managed)
        self.stack.health(self.request["roles"]["panel"], self.request["path"], managed)
        self.stack.ingress("--sync")
        check(ports.inspect_locked()["status"] == "clean", "verify")
        self.checkpoint("verified")
        recovery.rename(recovery.ACTIVE, recovery.PREVIOUS)

    def start(self, managed, expected):
        for name in ("src", "Dockerfile.setup"):
            prior = self.folder / ("prior-" + name)
            if prior.exists():
                if (gen.PROJECT / name).exists():
                    recovery.rename(gen.PROJECT / name, self.folder / ("failed-" + name))
                recovery.rename(prior, gen.PROJECT / name)
        for name in ("built", "panel-configured"):
            atomic(gen.DATA / name, provision_3xui.PREVIOUS_COMMIT.encode())
        super().start(managed, expected)
        self.verify(OLD)

    def check_retained(self):
        # A manual rollback would take a healthy release offline. Check every
        # retained input while it is still possible to decline without downtime.
        check(image_id(provision_3xui.PREVIOUS_IMAGE) == self.record["source"], "image")
        for name in ("db", "cert", "src", "Dockerfile.setup"):
            prior = self.folder / ("prior-" + name)
            check(prior.exists() and not prior.is_symlink(), "backup")
        path = self.folder / "rollback.data"
        check(path.is_file() and not path.is_symlink() and path.stat().st_size <= records.LIMIT, "backup")
        raw = path.read_bytes()
        check(gen.digest(raw) == self.record["archive"], "backup")
        meta, files, data, _ = gen.unpack(raw)
        check(meta["source"] == self.request["installation"] and meta["versions"]["3x-ui"] == OLD and
              files["compose.yaml"] == base64.b64decode(self.record["saved"]["compose.yaml"], validate=True) and
              records.snapshot(self.container, self.old) == data, "backup")
        for name, content in files.items():
            if name.startswith(("db/", "cert/")):
                path = self.folder / ("prior-" + name)
                check(path.is_file() and not path.is_symlink() and path.stat().st_size == len(content)
                      and path.read_bytes() == content, "backup")
        return data

    def expect_login(self, prior):
        self.record["protected"] = protected(prior)

    def undo(self):
        if self.record["phase"] in EARLY:
            check(self.oid_for("xui") == self.oid, "changed")
            self.discard(self.new, recovery.ACTIVE)
            return
        check(image_id(provision_3xui.PREVIOUS_IMAGE) == self.record["source"], "image")
        super().undo()


def stable_files(files):
    return {k: gen.digest(v) for k, v in files.items() if k not in ("compose.yaml", gen.PUBLICATIONS, "ingress.nft")}


def pending(request, notify):
    active = recovery.ACTIVE.exists()
    path = recovery.ACTIVE if active else recovery.PREVIOUS
    check(not path.is_symlink() and not (active and recovery.PREVIOUS.exists()), "pending")
    raw = path.read_bytes()
    record = records.decode(raw)
    check(record.get("kind") == "upgrade", "previous")
    check(record["phase"] in PHASES and record["target"] == request["installation"], "changed")
    check(not (gen.DATA / ports.JOURNAL).exists() and not any(gen.DATA.glob("setup-vps-delete-*.json"))
          and not (gen.DATA / "trojan-routes-transaction.json").exists(), "pending")
    work = Upgrade(request, ports.Stack(gen.PROJECT), record, notify)
    phase = record["phase"]
    current = work.oid_for("xui")
    if phase != "accepted":
        check(work.oid in (current, work.oid_for(work.old)), "changed")
    if current and current != work.oid:
        check(current == record.get("replacement"), "changed")
    token = gen.digest(raw)
    if not active:
        check(phase in ("verified", "accepted") and current == record["replacement"], "changed")
    if request["action"] == "check":
        if active:
            return dict(phase="interrupted", step=phase, token=token)
        try:
            live_versions(work.stack, NEW, record["image"])
        except (OSError, RuntimeError, ValueError) as exc:
            if phase != "verified" or (isinstance(exc, ValueError) and str(exc) != "version"):
                raise
            # A stopped panel or an unreadable version cannot authorize cleanup.
            work.check_retained()
            return dict(phase="interrupted", step="unavailable", token=token)
        return dict(phase="retained" if phase == "verified" else "cleanup", panel=NEW,
                    xray=provision.XRAY_VERSION, token=token)
    check(request.get("expected") == token, "changed")
    if request["action"] == "keep":
        check(not active, "changed")
        live_versions(work.stack, NEW, record["image"])
        gen.verify_panel(work.stack, request)
        check(ports.inspect_locked()["status"] == "clean" and work.notify("proof"), "verify")
        record["phase"] = "accepted"
        atomic(path, records.encode(record))
        work.discard(work.old, path)
        return dict(phase="kept")
    check(request["action"] == "undo" and phase != "accepted", "changed")
    work.manual_undo(path, None if active else work.check_retained())
    return dict(phase="restored")


def execute(request, template, notify):
    with ports.installation_lock(gen.DATA, mode="rb", restoring=True):
        check((gen.DATA / "installation").read_text().strip() == request["installation"] and
              (gen.DATA / "username").read_text().strip() == request["username"], "changed")
        check(not recovery.ACTIVE.is_symlink() and not recovery.PREVIOUS.is_symlink(), "changed")
        if recovery.ACTIVE.exists() or recovery.PREVIOUS.exists():
            return pending(request, notify)
        check(request["action"] in ("check", "apply"), "absent")
        report, stack, identity, files, data, image, endpoints, versions = preflight(request, template)
        if request["action"] == "check" or report["phase"] == "current":
            return report
        check(request["expected"] == report["token"], "changed")
        saved = {"compose.yaml": files["compose.yaml"], **recovery.owners(files)}
        record = dict(kind="upgrade", token=uuid.uuid4().hex, target=request["installation"], source=image,
                      original=identity["database"], protected=protected(data), listeners=endpoints,
                      files=stable_files(files), saved={k: base64.b64encode(v).decode() for k, v in saved.items()})
        work = Upgrade(request, stack, record, notify)
        try:
            work.run(identity, files, versions)
        except Exception as exc:
            if recovery.ACTIVE.exists():
                early = record["phase"] in EARLY
                try:
                    work.undo()
                except Exception:
                    raise ValueError("interrupted") from None
                if not early:
                    raise ValueError("reverted") from None
            raise exc
        return dict(phase="upgraded", panel=NEW, xray=provision.XRAY_VERSION)


def serve(template):
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    def notify(step):
        try:
            print("STEP " + step, flush=True)
            if step == "proof":
                return bool(select.select([sys.stdin.buffer], [], [], 120)[0] and
                            sys.stdin.buffer.readline(16) == b"confirmed\n")
        except OSError:
            return False

    try:
        request = records.decode(sys.stdin.buffer.readline(8192))
        result = execute(request, template, notify)
    except Exception as exc:
        code = str(exc) if type(exc) is ValueError else "unavailable"
        if isinstance(exc, ports.OperatorError):
            code = "pending"
        if code not in ("version", "image", "memory", "changed", "account", "schema", "files", "space", "backup",
                        "nodes", "size", "pending", "previous", "verify", "interrupted", "reverted", "absent"):
            code = "unavailable"
        result = dict(phase="error", code=code)
    print("RESULT " + records.encode(result).decode(), flush=True)
