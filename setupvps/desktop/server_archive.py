"""Encrypted server archives stay separate from the portable SSH profile format."""

import os
import re
import shutil
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .. import applications, installer, profiles, server
from ..server import provision, provision_3xui
from ..server.setup_i18n import tr
from ..server.standalone import generation, records, server_data
from . import archive
from .archive import BackupError, check_cancel
from .backend import server_script

MAGIC = b"SetupVPS-Data\0"
HEADER = struct.Struct(">14sBBBB16s12s")
LIMIT = HEADER.size + records.LIMIT + 16
EXTENSION = ".svbackup"
MODULES = ("panel_api", "standalone/records", "standalone/generation", "standalone/server_data")
ERRORS = {
    "invalid": ("Проверьте пароль, формат и целостность копии.", "Check the password, backup format and integrity."),
    "account": ("Проверьте пользователя и вход в 3x-ui.", "Check the username and 3x-ui login."),
    "space": ("Недостаточно места для безопасной операции.", "Insufficient space to proceed safely."),
    "size": ("Превышен размер данных для формата v1.", "Data exceeds the v1 backup size limit."),
    "port": ("Порт уже занят или защищён.", "A port is already in use or protected."),
    "pending": ("Проверьте блокировки, журналы и состояние VPS в диагностике.",
                "Check locks, journals and VPS state in Diagnostics."),
    "nodes": ("Удалённые узлы не поддерживаются.", "Remote nodes are unsupported."),
    "compose": ("Шаблон Compose не соответствует выпуску SetupVPS. Используйте совместимую установку.",
                "Compose differs from this SetupVPS release. Use a matching installation."),
    "schema": ("Схема базы данных несовместима.", "Database schemas are incompatible."),
    "version": ("Нет проверенной сборки для этих версий. Сверьте 3x-ui, Xray и PostgreSQL с руководством.",
                "No verified build for these versions. Check 3x-ui, Xray and PostgreSQL against the guide."),
    "metadata": ("В архиве только сведения об установке.", "This archive contains installation metadata only."),
    "changed": ("Данные изменились. Повторите проверку.", "Data changed. Verify again."),
    "upgrade": ("Откройте «Обновить 3x-ui и Xray» для завершения обновления.",
                "Open Upgrade 3x-ui and Xray to finish maintenance."),
    "previous": ("Сначала подтвердите или отмените прошлое восстановление.", "Keep or undo the previous restore first."),
    "absent": ("Нет сохранённого состояния для отката.", "No prior state is available."),
    "reverted": ("Ошибка восстановления. Прежние данные возвращены.", "Restore failed. Previous data restored."),
    "reverted-staging": ("Не удалось подготовить файлы. Проверьте место и права доступа.",
                         "File staging failed. Check free space and permissions."),
    "reverted-stopping": ("Не удалось подтвердить остановку и состояние данных. Выполнен откат.",
                          "Could not confirm shutdown and data state. Previous data restored."),
    "reverted-import": ("Не удалось создать вторую базу. Выполнен откат.",
                        "Could not create the staging database. Previous data restored."),
    "reverted-loading": ("Не удалось загрузить и сверить записи. Выполнен откат.",
                         "Database import or comparison failed. Previous data restored."),
    "reverted-files": ("Не удалось заменить файлы. Выполнен откат.",
                       "File replacement failed. Previous data restored."),
    "reverted-activate": ("Не удалось переключить базы. Выполнен откат.",
                          "Database switch failed. Previous data restored."),
    "reverted-verify": ("Не удалось запустить и проверить службы. Выполнен откат.",
                        "Startup or service verification failed. Previous data restored."),
    "reverted-verified": ("Не удалось сохранить результат. Выполнен откат.",
                          "Could not commit the result. Previous data restored."),
    "interrupted": ("Восстановление прервано. Выполните откат.", "Restore interrupted. Run Undo restore."),
    "files": ("Проверьте файлы и права доступа.", "Check files and permissions."),
    "transfer": ("Ответ не подтверждён. Проверьте VPS перед повтором или откатом.",
                 "Unconfirmed transfer. Check the VPS before retrying or undoing."),
    "verify": ("Проверка служб или данных не прошла.", "Service or data verification failed."),
    "unavailable": ("Проверьте доступ SSH, Docker, базу и панель.", "Check SSH access, Docker, database and panel."),
    "connected": ("Сначала отключитесь от выбранного VPS.", "Disconnect from this VPS first."),
}


def failure(code):
    return BackupError(tr(*ERRORS.get(code, ERRORS["unavailable"])))


def decode(raw, password):
    try:
        if not HEADER.size + 16 < len(raw) <= LIMIT:
            raise ValueError
        magic, version, log_n, r, p, salt, nonce = HEADER.unpack_from(raw)
        if (magic, version, log_n, r, p) != (MAGIC, 1, *archive.COST):
            raise ValueError
        payload = archive._cipher(password, salt).decrypt(nonce, raw[HEADER.size:], raw[:HEADER.size])
        try:
            meta, _, db, managed = generation.unpack(payload)
        except ValueError as exc:
            raise failure(str(exc) if str(exc) in ("account", "nodes", "files", "schema", "version", "pending")
                          else "invalid") from None
        summary = dict(source=meta["source"], username=meta["username"], created=meta["created"],
                       roles=meta["roles"], versions=meta["versions"], apps=meta["apps"], archive=generation.digest(payload),
                       ports=sorted(managed), clients=len(db["rows"]["clients"]) if db else 0,
                       inbounds=len(db["rows"]["inbounds"]) if db else 0, digest=generation.digest(raw))
        return payload, summary
    except BackupError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError, IndexError, OverflowError, InvalidTag):
        raise failure("invalid") from None


def read(path, password):
    try:
        profiles.plain_path(path)
        if path.suffix.lower() != EXTENSION or not path.is_file():
            raise ValueError
        with path.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
    except (ValueError, OSError):
        raise failure("files") from None
    return decode(raw, password)


def save(path, password, payload, cancel=None):
    salt, nonce = os.urandom(16), os.urandom(12)
    header = HEADER.pack(MAGIC, 1, *archive.COST, salt, nonce)
    encrypted = header + archive._cipher(password, salt).encrypt(nonce, payload, header)
    if len(encrypted) > LIMIT or shutil.disk_usage(path.parent).free < len(encrypted):
        raise failure("space")
    result = {}

    def verify(staged):
        data, info = decode(staged.read_bytes(), password)
        if data != payload:
            raise failure("invalid")
        check_cancel(cancel)
        result.update(info)

    profiles.atomic(path, encrypted, before_publish=verify)
    return result


def server_request(state, action, expected=None):
    state = applications.normalize_speedtest(state)
    plan = {key: state.get("app_status", {}).get(key, "verified") for key in applications.planned_apps(state)}
    request = dict(installation=state["installation"], username=state["username"], action=action, expected=expected,
                   apps=plan, roles={k: v for k, v in state["ports"].items() if k != "local"},
                   length=0, digest=generation.digest(b""))
    if applications.PANEL_APP in plan:
        request.update(path=installer.saved_panel_path(state), password=installer.panel_password(state), db=state["db"])
        if action == "undo":
            request["access"] = provision_3xui.panel_digest(state, request["path"])
    return request


def exchange(backend, state, action, payload=b"", expected=None, phrase="", cancel=None):
    request = server_request(state, action, expected)
    request.update(length=len(payload), digest=generation.digest(payload))
    if state.get("server_recovery") and action in ("plan", "apply", "status", "undo"):
        request["fresh"] = state["server_recovery"]["archive"]
        request["plan"] = state["server_recovery"].get("target")
    source = server_script("sys.modules['server_data'].serve()", MODULES)
    try:
        with backend.server_task(state, source, "--server-data", 900, cancel, phrase) as proc:
            proc.stdin.write(records.encode(request) + b"\n" + payload)
            proc.stdin.close()
            line = proc.stdout.readline(128).decode().strip()
            if line.startswith("ERROR "):
                raise failure(line[6:])
            match = re.fullmatch(r"OK (\d{1,9}) ([a-f0-9]{64})", line)
            if not match or int(match[1]) > records.LIMIT:
                raise failure("transfer")
            data = proc.stdout.read(int(match[1]))
            if (len(data) != int(match[1]) or generation.digest(data) != match[2] or
                    proc.stdout.read(1) or proc.wait()):
                raise failure("transfer")
            return data
    except BackupError:
        raise
    except (ValueError, OSError):
        raise failure("transfer") from None


def operate(backend, state, action, path, password, phrase, cancel, progress, preview=None):
    path = Path(path)
    check_cancel(cancel)
    if action not in ("verify", "fresh") and backend.is_connected(state["alias"], state["installation"]):
        raise failure("connected")
    if action == "status":
        report = records.decode(exchange(backend, state, action, phrase=phrase, cancel=cancel))
        if not isinstance(report, dict):
            raise failure("transfer")
        if report.get("phase") == "rolled-back":
            saved = state.get("server_recovery", {})
            if (not saved.get("target") or report.get("token") != saved["target"]
                    or report.get("archive") != saved["archive"]):
                raise failure("changed")
            checkpoint(backend, state)
            return report
        if report and (report.get("actions") not in (["undo"], ["keep"], ["undo", "keep"])
                       or not all(re.fullmatch("[a-f0-9]{64}", report.get(key, "")) for key in ("token", "archive"))):
            raise failure("transfer")
        if report and state.get("server_recovery"):
            if report["archive"] != state["server_recovery"]["archive"]:
                raise failure("changed")
            # A fresh installation also needs the workstation's final access checks.
            report["actions"] = [choice for choice in report["actions"] if choice == "undo"]
        return report
    if action in ("keep", "undo"):
        if not preview or action not in preview["actions"] or (action == "keep" and state.get("server_recovery")):
            raise failure("changed")
        result = exchange(backend, state, action, expected=preview["token"], phrase=phrase, cancel=cancel)
        if result != {"keep": b"kept", "undo": b"rolled-back"}[action]:
            raise failure("transfer")
        if state.get("server_recovery"):
            checkpoint(backend, state)
        return {}
    if action == "export":
        profiles.plain_path(path)
        if (path.suffix.lower() != EXTENSION or path.resolve().is_relative_to(backend.sshdir.resolve())
                or not path.parent.is_dir() or (path.exists() and not path.is_file())):
            raise failure("files")
        if shutil.disk_usage(path.parent).free < LIMIT:
            raise failure("space")
        archive._cipher(password, os.urandom(16))
        progress(tr("Проверка VPS и чтение данных…", "Checking VPS and collecting data…"))
        payload = exchange(backend, state, action, phrase=phrase, cancel=cancel)
        check_cancel(cancel)
        meta = generation.unpack(payload)[0]
        if meta["source"] != state["installation"] or meta["username"] != state["username"]:
            raise failure("changed")
        progress(tr("Шифрование и проверка файла…", "Encrypting and verifying the file…"))
        return save(path, password, payload, cancel)
    progress(tr("Проверка архива…", "Verifying archive…"))
    payload, info = read(path, password)
    if action == "fresh":
        deployment(payload)
        return info
    if action == "verify":
        return info
    check_cancel(cancel)
    if "3x-ui" not in info["apps"]:
        raise failure("metadata")
    if action == "plan":
        progress(tr("Проверка целевого VPS…", "Checking target VPS…"))
        token = exchange(backend, state, action, payload, phrase=phrase, cancel=cancel)
        if not re.fullmatch(rb"[0-9a-f]{64}", token):
            raise failure("transfer")
        info["token"] = token.decode()
        info["target"] = state["installation"]
    elif (action == "apply" and preview and info["digest"] == preview["digest"]
          and state["installation"] == preview.get("target")):
        progress(tr("Импорт, запуск и проверка…", "Importing, starting and verifying…"))
        if exchange(backend, state, action, payload, preview["token"], phrase, cancel) != b"verified":
            raise failure("transfer")
    else:
        raise failure("changed")
    return info


def deployment(payload):
    meta, files, db, managed = generation.unpack(payload)
    if db is None:
        raise failure("metadata")
    versions = meta["versions"]
    version = versions["3x-ui"]
    if version not in generation.SCHEMAS or versions["xray"] != provision.ProvisionHost(provision_3xui, version).XRAY_VERSION:
        raise failure("version")
    package = provision.SPEEDTEST_PACKAGE_VERSION
    if versions.get("speedtest", package) not in (package, package.split("-")[0]):
        raise failure("version")
    rows = db["rows"]
    if not generation.known_schema(version, db["schema"]) or not generation.fresh_settings(rows):
        raise failure("schema")
    if sum(row["username"] == meta["username"] for row in rows["users"]) != 1:
        raise failure("account")
    try:
        profiles.validate_username(meta["username"])
    except ValueError:
        raise failure("account") from None
    template = server.recovery_template(version, server.read_assets(["compose.yaml"])["compose.yaml"])
    try:
        server_data.compose_block(files, meta, {"compose.yaml": template.encode()}, meta["roles"], managed)
    except ValueError:
        raise failure("compose") from None
    avoid = [row["port"] for row in db["rows"]["inbounds"]]
    avoid.extend(number for number, _ in managed)
    if any(type(p) is not int or not 1 <= p <= 65535 or p == provision.SUBSCRIPTION_PORT for p in avoid):
        raise failure("port")
    settings = {row["key"]: row["value"] for row in rows["settings"]}
    enabled = str(settings.get("subEnable", "true")).lower()
    if enabled not in ("0", "false", "f"):
        try:
            subscription = int(settings.get("subPort", provision.SUBSCRIPTION_PORT))
        except (ValueError, TypeError, OverflowError):
            raise failure("port") from None
        if enabled not in ("1", "true", "t") or not 1 <= subscription <= 65535 or subscription in avoid:
            raise failure("port")
        avoid.append(subscription)
    # Only checked numeric port data and a release selector cross the bootstrap boundary.
    return dict(version=version, ports=sorted(managed), avoid=sorted(set(avoid)))


def checkpoint(backend, state, **changes):
    """Update the encrypted profile only if it still belongs to the observed operation."""
    alias = state["alias"]
    with profiles.alias_lock(backend.store, alias):
        current = backend.profile(alias, expected_installation=state["installation"])
        if current != state:
            raise failure("changed")
        if changes:
            current["server_recovery"].update(changes)
        else:
            current.pop("server_recovery")
        path = profiles.active_statepath(backend.store, alias)
        profiles.save_state(path, {key: value for key, value in current.items() if key != "alias"})
        return current


@dataclass
class Recovery:
    path: Path
    password: str = field(repr=False)
    info: dict
    rolled_back: bool = field(default=False, init=False)

    def run(self, request, backend, progress, on_phase):
        profile = request.profile
        alias = profile["alias"]
        payload, info = read(self.path, self.password)
        if (info["digest"] != self.info["digest"] or profile["username"] != info["username"]
                or set(applications.planned_apps(profile)) != info["apps"].keys()):
            raise failure("changed")
        plan = deployment(payload)
        del payload
        if any(number == profile["initial_port"] for number, _ in plan["ports"]):
            raise failure("port")
        marker = dict(digest=info["digest"], archive=info["archive"], phase="setup",
                      speedtest=info["apps"].get("speedtest"))
        state = None
        if profile["resume"]:
            state = backend.profile(alias, expected_installation=profile["expected_installation"])
            if (state["host"] != profile["host"] or state.get("server_recovery", {}).get("digest") != info["digest"]
                    or state["installation"] == info["source"]):
                raise failure("changed")

        def phase_changed(phase, checkpoint):
            approved = on_phase(phase, checkpoint)
            if phase == "confirm" and approved and read(self.path, self.password)[1]["digest"] != info["digest"]:
                raise failure("changed")
            return approved

        if not state or not state.get("verified"):
            settings = dict(profile, server_recovery=marker, recovery_plan=plan)
            installed = backend.install(settings, progress, on_phase=phase_changed, guard=request.guard)
            if installed.get("os_reboot_from"):
                return installed
            profile.update(resume=True, expected_installation=installed["installation"])
            profile.pop("bootstrap_password", None)
            profile.pop("bootstrap_key_passphrase", None)
            request.files.clear()
            state = backend.profile(alias, expected_installation=installed["installation"])
        if (not state["verified"] or state["installation"] == info["source"]
                or state["username"] != info["username"] or state["server_recovery"]["archive"] != info["archive"]):
            raise failure("changed")
        if (info["apps"].get("speedtest") == "verified" and
                state["app_status"].get("speedtest") in ("pending", "failed")):
            backend.add_applications(state, [applications.SPEEDTEST_APP], {}, progress, on_phase=on_phase)
            state = backend.profile(alias, expected_installation=state["installation"])
        if state["app_status"] != info["apps"]:
            raise failure("version")

        def operation(action, preview=None):
            return operate(backend, state, action, self.path, self.password, "", None, progress, preview)

        on_phase("import", "import")
        saved = state["server_recovery"]
        observed = operation("status")
        if observed.get("phase") == "rolled-back":
            self.rolled_back = True
            return backend.profile(alias, expected_installation=state["installation"])
        if not observed:
            if saved["phase"] == "verify":
                raise failure("changed")
            preview = operation("plan")
            if preview["digest"] != info["digest"]:
                raise failure("changed")
            # A reboot changes the database start time. A new plan must still pass
            # fresh-target checks and have explicit consent before any import.
            if saved.get("target", preview["token"]) != preview["token"] and not phase_changed("confirm", "import"):
                raise failure("changed")
            state = checkpoint(backend, state, phase="import", target=preview["token"])
            operation("apply", preview)
            observed = operation("status")
        elif saved["phase"] == "setup":
            raise failure("previous")
        if observed.get("archive") != info["archive"]:
            raise failure("previous")
        if observed["phase"] != "verified":
            raise failure("interrupted")
        if saved.get("generation", observed["token"]) != observed["token"]:
            raise failure("changed")
        state = checkpoint(backend, state, phase="verify", generation=observed["token"])
        on_phase("access", "access")
        progress(tr("Проверка SSH, входа через туннель и управления VPS…",
                    "Verifying SSH, panel login through the tunnel and management access…"))
        if backend.verify_connection(state, None) != "panel":
            raise failure("verify")
        try:
            snapshot = backend.connect(alias, progress, expected_installation=state["installation"])
            if not isinstance(snapshot, dict):
                raise failure("verify")
        finally:
            backend.disconnect(alias, state["installation"])
        if operation("status") != observed:
            raise failure("changed")
        return checkpoint(backend, state)
