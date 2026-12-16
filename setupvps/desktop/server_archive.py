"""Encrypted server archives stay separate from the portable SSH profile format."""

import os
import re
import shutil
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .. import applications, installer, profiles
from ..server.setup_i18n import tr
from ..server.standalone import generation, records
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
    "schema": ("Схема базы данных несовместима.", "Database schemas are incompatible."),
    "version": ("Сверьте приложения, версии и шаблон Compose.", "Check applications, versions and Compose template."),
    "metadata": ("В архиве только сведения об установке.", "This archive contains installation metadata only."),
    "changed": ("Данные изменились. Повторите проверку.", "Data changed. Verify again."),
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
        meta, _, db, managed = generation.unpack(payload)
        summary = dict(source=meta["source"], versions=meta["versions"], apps=meta["apps"],
                       ports=sorted(managed), clients=len(db["rows"]["clients"]) if db else 0,
                       inbounds=len(db["rows"]["inbounds"]) if db else 0, digest=generation.digest(raw))
        return payload, summary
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


def exchange(backend, state, action, payload=b"", expected=None, phrase="", cancel=None):
    plan = {key: state.get("app_status", {}).get(key, "verified") for key in applications.planned_apps(state)}
    request = dict(installation=state["installation"], username=state["username"], action=action, expected=expected,
                   apps=plan, roles={k: v for k, v in state["ports"].items() if k != "local"},
                   length=len(payload), digest=generation.digest(payload))
    if applications.PANEL_APP in plan:
        request.update(path=installer.saved_panel_path(state), password=installer.panel_password(state), db=state["db"])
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
    if action != "verify" and backend.is_connected(state["alias"], state["installation"]):
        raise failure("connected")
    if action in ("keep", "undo"):
        result = exchange(backend, state, action, phrase=phrase, cancel=cancel)
        if result != {"keep": b"kept", "undo": b"rolled-back"}[action]:
            raise failure("transfer")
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
    if action == "verify":
        return info
    check_cancel(cancel)
    if action == "plan":
        progress(tr("Проверка целевого VPS…", "Checking target VPS…"))
        token = exchange(backend, state, action, payload, phrase=phrase, cancel=cancel)
        if not re.fullmatch(rb"[0-9a-f]{64}", token):
            raise failure("transfer")
        info["token"] = token.decode()
    elif action == "apply" and info["digest"] == preview["digest"]:
        progress(tr("Импорт, запуск и проверка…", "Importing, starting and verifying…"))
        if exchange(backend, state, action, payload, preview["token"], phrase, cancel) != b"verified":
            raise failure("transfer")
    else:
        raise failure("changed")
    return info
