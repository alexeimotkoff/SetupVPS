"""Prepare and commit one password change under the local alias lock."""

import json
import sys

from .. import applications, installer, profiles
from ..server.standalone.os_password import valid_password
from ..server.provision import desktop_access_key
from ..server.provision_3xui import panel_digest
from ..server.setup_i18n import tr


def validate(state, target, password):
    if target not in ("root", "user_password", "panel_password"):
        raise ValueError(tr("Неизвестная учётная запись.", "Unknown account."))
    if target == "panel_password" and applications.PANEL_APP not in applications.installed_apps(state):
        raise ValueError(tr("Установка 3x-ui не подтверждена.", "3x-ui installation is unverified."))
    if not valid_password(password):
        raise ValueError(tr(
            "Нужно от 12 до 64 печатных символов ASCII без пробелов и двоеточия.",
            "Use 12 to 64 printable ASCII characters without spaces or colons.",
        ))
    if password in (state.get("root"), state.get("user_password"), installer.panel_password(state), state.get("db")):
        raise ValueError(tr("Выберите пароль, который ещё не используется на VPS.",
                            "Choose a password that is not already in use on this VPS."))
    if "password_change" in state and state["password_change"] != {"target": target, "password": password}:
        raise profiles.pending_password_error()


def prepare(state, target, password):
    validate(state, target, password)
    updated = dict(state)
    updated.pop("alias")
    updated.pop("password_change", None)
    if target == "user_password" and applications.panel_requested(state):
        # Legacy profiles implicitly share the OS password with the panel.
        updated.setdefault("panel_password", installer.panel_password(state))
    updated[target] = password
    if target == "panel_password":
        path = installer.saved_panel_path(state)
        request = [state["ports"]["panel"], path, panel_digest(state, path), panel_digest(updated, path)]
        return updated, "panel_api.py", request
    keys = []
    if target == "root":
        keys = [desktop_access_key(s["root"], state["installation"]) for s in (state, updated)]
    request = [target, "password_change" in state, keys]
    if "password_change" in state:
        request.append(state[target])
    return updated, "standalone/os_password.py", request


def send(proc, value):
    proc.stdin.write(json.dumps(value).encode("ascii") + b"\n")
    proc.stdin.flush()


def require_unchanged(file, expected):
    if file.read_bytes() != expected:
        raise ValueError(tr("Профиль изменился. Обновите список VPS.", "The profile changed. Refresh the VPS list."))


def commit(proc, file, before, state, updated, target, password):
    if sys.platform not in ("linux", "win32"):
        raise ValueError(tr("Требуется защищённое хранилище.", "Protected storage is required."))
    # Until a confirmed reply, persist both values in one encrypted record.
    # An older desktop cannot mistake this record for a completed change.
    resuming = "password_change" in state
    checkpoint = before
    if not resuming:
        pending = dict(state, password_change={"target": target, "password": password})
        pending.pop("alias")
        checkpoint = profiles.protected_state(file, pending)
        require_unchanged(file, before)
        profiles.atomic(file, checkpoint)
    try:
        final = profiles.protected_state(file, updated)
        require_unchanged(file, checkpoint)
        send(proc, password)
        status = proc.stdout.readline(128).strip()
        if status == b"saved" and proc.wait() == 0:
            require_unchanged(file, checkpoint)
            profiles.atomic(file, final)
            return
        if status == b"declined" and proc.wait() == 0:
            if resuming:
                # The remote helper has confirmed the original login still works.
                original = {k: v for k, v in state.items() if k not in ("alias", "password_change")}
                before = profiles.protected_state(file, original)
            require_unchanged(file, checkpoint)
            profiles.atomic(file, before)
        else:
            raise ConnectionError
    except (OSError, ValueError):
        raise profiles.pending_password_error() from None
    raise ValueError(tr("Сервер отклонил смену пароля. Проверьте требования к паролю.",
                        "The server declined the change. Check the password requirements."))
