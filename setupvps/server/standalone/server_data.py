"""Server-side staging and rollback. Invoked only inside a verified SSH channel."""

import base64
import ipaddress
import os
import re
import shutil
import signal
import sys
import uuid

if __package__:
    from .. import vps_ports as ports
    from ..vps_state import atomic, finish, sync_directory
    from . import generation as gen, records
else:
    import vps_ports as ports
    from vps_state import atomic, finish, sync_directory
    import generation as gen
    import records

check = records.check
DATA, PROJECT = ports.DATA, ports.PROJECT
ACTIVE, PREVIOUS = DATA / gen.ACTIVE, DATA / gen.PREVIOUS
PHASES = ("staging", "stopping", "import", "loading", "files", "activate", "verify", "verified")


def state_digest(request, files, identity, data):
    # Discard traffic counters which legitimately advance between preview and stop.
    keys = ("clients", "client_inbounds", "inbounds", "settings", "users")
    rows = {key: [{k: v for k, v in row.items() if k not in ("up", "down", "last_traffic_reset_time")}
                  for row in data["rows"][key]] for key in keys}
    return gen.digest(records.encode([request["installation"], identity, rows,
                                      {k: gen.digest(v) for k, v in files.items()}]))


def compose_block(files, meta, current, roles, managed):
    # The source supplies data only, never a service definition, command or mount.
    old = ports.Block(current["compose.yaml"], roles["inbound"])
    source = ports.Block(files["compose.yaml"], meta["roles"]["inbound"])
    check(old.with_body(b"").replace(b"\r\n", b"\n") == source.with_body(b"").replace(b"\r\n", b"\n"), "version")
    body = b"".join(f'      - "{p}:{p}/{proto}"\n'.encode() for p, proto in sorted(managed))
    return old.with_body(body)


def update_trojan_addresses(files, inbounds):
    # The panel builds links from share_addr. Keep its value in sync with the
    # CLI owner record only for a local inbound that still uses the generated IP.
    managed = owners(files)
    if not managed:
        return
    address = ipaddress.ip_address((DATA / "public-ip").read_text().strip())
    if not address.is_global or address.is_multicast or getattr(address, "scope_id", None):
        return  # A private management IP cannot replace an explicit external address.
    local = {(row["port"], row.get("tag")): row for row in inbounds
             if row.get("protocol") == "trojan" and not row.get("node_id")}
    for name, raw in managed.items():
        owner = records.decode(raw)
        port = int(re.fullmatch(gen.OWNER, name)[1])
        row = local.get((port, owner["tag"]))
        # 3x-ui stores IPv6 literals in URL form, unlike the local owner file.
        old = owner["address"]
        if row and row.get("share_addr_strategy") == "custom" and row.get("share_addr") in (old, f"[{old}]"):
            row["share_addr"] = f"[{address}]" if address.version == 6 else str(address)
        owner["address"] = str(address)
        files[name] = records.encode(owner)


def preflight(request, raw):
    meta, files, data, managed = gen.unpack(raw)
    check(data is not None, "metadata")
    check(not PREVIOUS.exists(), "previous")
    stack, versions = gen.components(request)
    check(stack and all(meta["versions"][k] == versions[k] for k in ("3x-ui", "xray"))
          and request["apps"] == meta["apps"], "version")
    check(meta["username"] == request["username"], "account")
    ident = stack.database()
    roles = request["roles"].copy()
    stack.settings(roles)
    current = gen.read_files()
    original = records.snapshot(ident["container"])
    records.validate(original)
    if "fresh" in request:
        check(request["fresh"] == gen.digest(raw) and meta["source"] != request["installation"]
              and not original["rows"]["clients"] and not original["rows"]["inbounds"], "changed")
    gen.align_columns(data, original, versions["3x-ui"])
    records.adapt(data, original, request["username"])
    files["compose.yaml"] = compose_block(files, meta, current, roles, managed)
    original_ports = set(ports.Block(current["compose.yaml"], roles["inbound"]).ports)
    check(not any(p in ports.reserved(roles) for p, _ in managed), "port")
    check(not any(r["port"] in ports.reserved(roles) for r in data["rows"]["inbounds"]), "port")
    for item in managed - original_ports:
        try:
            stack.free(item)
        except (ValueError, OSError, RuntimeError):
            raise ValueError("port") from None
    if meta["source"] != request["installation"]:
        update_trojan_addresses(files, data["rows"]["inbounds"])
    token = state_digest(request, current, ident, original)
    return stack, ident, token, current, files, data, managed


def rename(source, dest):
    os.replace(source, dest)
    sync_directory(dest.parent)
    if source.parent != dest.parent:
        sync_directory(source.parent)


def owners(files):
    return {name: raw for name, raw in files.items() if re.fullmatch(gen.OWNER, name)}


def replace_owners(files):
    incoming = owners(files)
    for name, raw in incoming.items():
        atomic(DATA / name, raw)
    for path in DATA.glob("trojan-*.json"):
        if re.fullmatch(gen.OWNER, path.name) and path.name not in incoming:
            finish(path)


def stage_files(folder, files):
    folder.mkdir(mode=0o700)
    for name in ("db", "cert"):
        (folder / name).mkdir(mode=0o700)
    for name, raw in files.items():
        if name.startswith(("db/", "cert/")):
            dest = folder / gen.filename(name)
            dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            atomic(dest, raw)
    sync_directory(folder)
    sync_directory(PROJECT)


class Restore:
    def __init__(self, request, stack, checkpoint):
        self.request, self.stack, self.record = request, stack, checkpoint
        token = checkpoint["token"]
        check(re.fullmatch("[a-f0-9]{32}", token) and checkpoint["target"] == request["installation"], "changed")
        self.folder = PROJECT / (".restore-" + token)
        check(not self.folder.is_symlink(), "files")
        self.old = "svps_old_" + token
        self.new = "svps_new_" + token
        self.container = stack.inspect("postgres")["id"]
        self.cluster, self.oid = checkpoint["original"].split("|")
        check(self.cluster == self.query("SELECT system_identifier FROM pg_control_system();"), "changed")

    def query(self, query):
        return records.sql(self.container, "postgres", query)

    def oid_for(self, name):
        return self.query("SELECT oid FROM pg_database WHERE datname='" + name + "';")

    def checkpoint(self, phase):
        self.record["phase"] = phase
        atomic(ACTIVE, records.encode(self.record))

    def stop(self):
        ports.write_list(PROJECT, set())
        self.stack.ingress("--sync")
        self.stack.compose("stop", "-t", "20", "3xui", timeout=50)

    def start(self, managed, expected):
        self.stack.up()
        gen.verify_panel(self.stack, self.request)
        check(self.stack.database()["database"] == self.cluster + "|" + expected, "changed")
        ports.write_list(PROJECT, managed)
        self.stack.health(self.request["roles"]["panel"], self.request["path"], managed)
        self.stack.ingress("--sync")
        check(ports.inspect_locked()["status"] == "clean", "verify")

    def apply(self, ident, before, files, data, managed):
        check(not self.oid_for(self.new) and not self.oid_for(self.old), "changed")
        self.checkpoint("staging")
        stage_files(self.folder, files)
        self.checkpoint("stopping")
        self.stop()
        self.stack.database(ident)
        existing = gen.read_files()
        # The publication list and ingress rules were just closed by this operation.
        for key in (gen.PUBLICATIONS, "ingress.nft"):
            existing[key] = before[key]
        live = records.snapshot(self.container)
        check(state_digest(self.request, existing, ident, live) == self.record["observed"], "changed")
        self.checkpoint("import")
        self.query(f"CREATE DATABASE {self.new} WITH TEMPLATE xui;")
        self.record["replacement"] = self.oid_for(self.new)
        check(self.record["replacement"].isdigit(), "verify")
        self.checkpoint("loading")
        records.populate(self.container, self.new, data)
        self.stack.database(ident)
        self.checkpoint("files")
        for name in ("db", "cert"):
            rename(PROJECT / name, self.folder / ("prior-" + name))
            rename(self.folder / name, PROJECT / name)
        atomic(PROJECT / "compose.yaml", files["compose.yaml"])
        replace_owners(files)
        self.checkpoint("activate")
        self.query(f"ALTER DATABASE xui RENAME TO {self.old};")
        self.query(f"ALTER DATABASE {self.new} RENAME TO xui;")
        self.checkpoint("verify")
        self.start(managed, self.record["replacement"])
        self.checkpoint("verified")
        rename(ACTIVE, PREVIOUS)

    def expect_login(self, prior):
        """Upgrade also verifies a digest of the original application rows after restart."""

    def confirm_login(self):
        try:
            self.stack.inspect("3xui")
        except RuntimeError:
            # A stopped panel cannot answer HTTP. Match the last verified credentials on this VPS.
            plan = records.decode((DATA / "applications.json").read_bytes())
            saved = plan.get("settings_digests", {}).get("3x-ui")
            check(saved and saved == self.request.get("access"), "account")
        else:
            gen.panel_api.verify_login(self.request["roles"]["panel"], self.request["path"],
                                       self.request["username"], self.request["password"])

    def manual_undo(self, path, prior=None):
        # A user can rotate the password or move the panel while retaining a rollback point.
        # Only a completed switch has a trusted new login. Never copy from a failed migration.
        if self.record["phase"] == "verified":
            check(self.oid_for(self.old) == self.oid and self.oid_for("xui") == self.record["replacement"], "changed")
            username = self.request["username"]
            password, route = records.current_login(self.container, username)
            if prior is None:
                prior = records.snapshot(self.container, self.old)
            old_user, old_route = records.login_rows(prior, username)
            check(route.strip("/") == self.request["path"].strip("/"), "account")
            if (password, route) != (old_user["password"], old_route["value"]):
                self.confirm_login()
                old_user["password"], old_route["value"] = password, route
                self.expect_login(prior)
                if path == PREVIOUS:
                    rename(PREVIOUS, ACTIVE)
                    path = ACTIVE
                self.checkpoint("verified")
                records.write_login(self.container, self.old, username, password, route)
                check(records.snapshot(self.container, self.old) == prior, "verify")
        if path == PREVIOUS:
            rename(PREVIOUS, ACTIVE)
        self.undo()

    def undo(self):
        saved = {k: base64.b64decode(v, validate=True) for k, v in self.record["saved"].items()}
        if self.record["phase"] != "staging":
            self.checkpoint("rollback")
            self.stop()
            current = self.oid_for("xui")
            if current != self.oid:
                check(self.oid_for(self.old) == self.oid, "changed")
                if current:
                    check(current == self.record["replacement"] and not self.oid_for(self.new), "changed")
                    self.query(f"ALTER DATABASE xui RENAME TO {self.new};")
                self.query(f"ALTER DATABASE {self.old} RENAME TO xui;")
            for name in ("db", "cert"):
                previous = self.folder / ("prior-" + name)
                if previous.exists():
                    if (PROJECT / name).exists():
                        rename(PROJECT / name, self.folder / ("failed-" + name))
                    rename(previous, PROJECT / name)
            atomic(PROJECT / "compose.yaml", saved["compose.yaml"])
            replace_owners(saved)
            previous = ports.Block(saved["compose.yaml"], self.request["roles"]["inbound"])
            self.start(set(previous.ports), self.oid)
        self.discard(self.new, ACTIVE)

    def discard(self, database, path):
        oid = self.oid_for(database)
        if oid:
            expected = self.oid if database == self.old else self.record.get("replacement")
            check(oid == expected or (database == self.new and expected is None and
                                      self.oid_for("xui") == self.oid), "changed")
            self.query(f"DROP DATABASE {database};")
        if self.folder.exists():
            shutil.rmtree(self.folder)
            sync_directory(PROJECT)
        if database == self.new and self.request["action"] == "undo" and self.request.get("fresh"):
            # Keep proof across a lost SSH reply or failed workstation save, before removing ACTIVE.
            check(self.oid_for("xui") == self.oid, "changed")
            receipt = dict(installation=self.record["target"], original=self.record["original"],
                           archive=self.record["archive"], token=plan_token(self.record))
            atomic(DATA / "last-server-undo.json", records.encode(receipt))
        finish(path)


def plan_token(record):
    return gen.digest(records.encode([record["observed"], record["archive"]]))


def resolve(request):
    """Report only decisions that apply to this generation under the installation lock."""
    action = request["action"]
    check(not (DATA / ports.JOURNAL).exists() and not any(DATA.glob("setup-vps-delete-*.json"))
          and not (DATA / "trojan-routes-transaction.json").exists(), "pending")
    check(not ACTIVE.is_symlink() and not PREVIOUS.is_symlink() and
          not (ACTIVE.exists() and PREVIOUS.exists()), "changed")
    path = ACTIVE if ACTIVE.exists() else PREVIOUS
    if not path.exists() and action == "status":
        receipt = DATA / "last-server-undo.json"
        if request.get("fresh") and request.get("plan") and receipt.is_file() and not receipt.is_symlink():
            saved = records.decode(receipt.read_bytes())
            if (saved["installation"] == request["installation"] and saved["archive"] == request["fresh"]
                    and saved["token"] == request["plan"]):
                check(ports.Stack(PROJECT).database()["database"] == saved["original"], "changed")
                return records.encode(dict(phase="rolled-back", archive=saved["archive"], token=saved["token"]))
        return records.encode({})
    check(path.is_file(), "absent")
    raw = path.read_bytes()
    checkpoint = records.decode(raw)
    check(checkpoint.get("kind") != "upgrade", "upgrade")
    if request.get("fresh"):
        check(checkpoint["archive"] == request["fresh"] and request.get("plan") == plan_token(checkpoint), "changed")
    stack = ports.Stack(PROJECT)
    restore = Restore(request, stack, checkpoint)
    phase = checkpoint["phase"]
    actions = ["undo"]
    if phase in ("activate", "verify", "verified"):
        check(all((restore.folder / name).is_dir() and not (restore.folder / name).is_symlink()
                  for name in ("prior-db", "prior-cert")), "changed")
    if path == PREVIOUS:
        check(phase in ("verified", "accepted"), "changed")
        check(stack.database()["database"] == restore.cluster + "|" + checkpoint["replacement"], "changed")
        if phase == "verified":
            check(restore.oid_for(restore.old) == restore.oid, "changed")
            actions.append("keep")
        else:
            actions = ["keep"]  # An explicit acceptance was interrupted during cleanup.
    else:
        check(phase in (*PHASES, "rollback"), "changed")
        check(restore.oid in (restore.oid_for("xui"), restore.oid_for(restore.old)), "changed")
        # A crash can leave ACTIVE between final verification and publishing PREVIOUS.
        if phase == "verified":
            phase = "verify"
    token = gen.digest(raw)
    if action == "status":
        return records.encode(dict(actions=actions, token=token, archive=checkpoint["archive"], phase=phase))
    check(action in actions and request.get("expected") == token, "changed")
    if action == "keep":
        gen.verify_panel(stack, request)
        check(ports.inspect_locked()["status"] == "clean", "pending")
        checkpoint["phase"] = "accepted"
        atomic(PREVIOUS, records.encode(checkpoint))
        restore.discard(restore.old, PREVIOUS)
        return b"kept"
    restore.manual_undo(path)
    return b"rolled-back"


def execute(request, raw):
    action = request["action"]
    with ports.installation_lock(DATA, mode="rb", restoring=action in ("status", "undo")):
        if action == "export":
            return gen.export(request)
        if action in ("status", "undo", "keep"):
            return resolve(request)

        check(action in ("plan", "apply"))
        stack, ident, observed, current, files, data, managed = preflight(request, raw)
        token = gen.digest(records.encode([observed, gen.digest(raw)]))
        if action == "plan":
            return token.encode()
        check(request["expected"] == token, "changed")
        (DATA / "last-server-undo.json").unlink(missing_ok=True)
        saved = {"compose.yaml": current["compose.yaml"], **owners(current)}
        checkpoint = {"token": uuid.uuid4().hex, "target": request["installation"], "observed": observed,
                      "original": ident["database"], "archive": gen.digest(raw),
                      "saved": {name: base64.b64encode(value).decode() for name, value in saved.items()}}
        restore = Restore(request, stack, checkpoint)
        try:
            restore.apply(ident, current, files, data, managed)
        except Exception:
            if ACTIVE.exists():
                phase = checkpoint.get("phase")
                try:
                    restore.undo()
                except Exception:
                    raise ValueError("interrupted") from None
                raise ValueError("reverted-" + phase if phase in PHASES else "reverted") from None
            raise
        return b"verified"


def serve():
    # Finish a bounded operation even if the SSH client disappears during cutover.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    try:
        stream = sys.stdin.buffer
        request = records.decode(stream.readline(8192))
        length = request.pop("length")
        check(type(length) is int and 0 <= length <= records.LIMIT)
        raw = stream.read(length)
        check(len(raw) == length and gen.digest(raw) == request.pop("digest"), "transfer")
        result = execute(request, raw)
        header = f"OK {len(result)} {gen.digest(result)}\n".encode()
    except Exception as exc:
        # Never pass a database, Docker, panel or parser error to the caller.
        code = str(exc) if type(exc) is ValueError else "unavailable"
        if isinstance(exc, ports.OperatorError):
            code = "pending"
        if code not in ("invalid", "version", "changed", "account", "schema", "port", "previous", "metadata",
                        "interrupted", "reverted", "files", "space", "nodes", "size", "transfer", "absent",
                        "verify", "pending", "upgrade") and code not in {"reverted-" + phase for phase in PHASES}:
            code = "unavailable"
        print("ERROR", code)
        return
    sys.stdout.buffer.write(header + result)
