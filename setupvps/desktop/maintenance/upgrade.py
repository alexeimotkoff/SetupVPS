"""One-shot stack maintenance through a pinned, independently verified SSH channel."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

from ... import openssh, server
from ...server.setup_i18n import tr
from ...server.standalone import records
from .. import backend as transport, server_archive
from ..archive import BackupError, check_cancel

SESSION_STEPS = {
    "disconnect": ("Отключение от VPS…", "Disconnecting from the VPS…"),
    "reconnect": ("Восстановление соединения с VPS…", "Reconnecting to the VPS…"),
}
STEPS = {
    "preparing": ("Проверка образа и исходников…", "Checking image and source…"),
    "backup": ("Проверка копии PostgreSQL…", "Verifying PostgreSQL backup…"),
    "rehearsal": ("Пробная миграция копии…", "Testing migration on a copy…"),
    "stopping": ("Остановка панели и Xray…", "Stopping the panel and Xray…"),
    "switching": ("Сохранение окончательной копии…", "Preserving the final copy…"),
    "migrating": ("Миграция и переключение базы…", "Migrating and switching databases…"),
    "starting": ("Запуск новой версии…", "Starting the new release…"),
    "checking": ("Проверка версий, настроек и портов…", "Checking releases, configuration and ports…"),
    "confirming": ("Проверка перед открытием портов…", "Checking before reopening ports…"),
    "proof": ("Новый вход по SSH и проверка туннелей…", "Testing fresh SSH login and tunnels…"),
    "verified": ("Сохранение точки отката…", "Retaining the rollback copy…"),
    "rollback": ("Возврат предыдущей версии и данных…", "Restoring previous release and data…"),
}
ERRORS = {
    "image": ("Проверьте доступ к GitHub, образ Docker и его версию.",
              "Check GitHub access, Docker image and release identity."),
    "backup": ("Нет проверенной копии. Проверьте диск и журнал операции.",
               "Missing or invalid backup. Check disk and operation status."),
    "memory": ("Нужно 512 МиБ доступной ОЗУ и 1 ГиБ с учётом swap.",
               "At least 512 MiB available RAM and 1 GiB including swap are required."),
    "space": ("Освободите не менее 2 ГиБ на дисках VPS и Docker.",
              "Allow at least 2 GiB free on the VPS and Docker volumes."),
    "interrupted": ("Проверьте состояние обновления и выполните откат.",
                    "Check upgrade status and roll back."),
    "reverted": ("Ошибка обновления. Прежняя версия и данные восстановлены. Проверьте доступ.",
                 "Upgrade failed. Previous release and data restored. Verify access."),
    "transfer": ("Ответ не получен. Заново проверьте состояние обновления.",
                 "No confirmed reply. Check upgrade status again."),
}


def script():
    template = server.read_assets(["compose.yaml"])["compose.yaml"]
    return transport.server_script("sys.modules['upgrade'].serve(" + ascii(template) + ")",
                                   (*server_archive.MODULES, "provision", "provision_3xui", "standalone/upgrade"))


def proof(backend, state, phrase, *, temporary_port=False):
    # No snapshot while the operation owns the installation lock. Request
    # only a challenge, using the same authenticated channel as Connect.
    with backend.fresh_login(state, phrase) as (ssh, env):
        if transport._probe_access(ssh, env, state, None, temporary_port=temporary_port) != "panel":
            return False
    session = transport._Session(state)
    try:
        command = transport._identity_check(state) + " && echo READY && exec /bin/cat >/dev/null"
        proc = session.forward_management(backend._connection(state, forwarding=True), command)
        with openssh.ssh_deadline(proc, 35, keep_alive=True):
            if session.handshake(proc.stdout, b"READY") != b"READY":
                return False
        session.request()
        return True
    finally:
        session.close()


def exchange(proc, confirm, progress):
    for _ in range(64):
        line = proc.stdout.readline(4096)
        if not line.endswith(b"\n"):
            break
        if line.startswith(b"SETUPVPS "):
            continue  # Ignore provisioning download events, including any raw diagnostic.
        if line.startswith(b"RESULT "):
            result = records.decode(line[7:])
            if not isinstance(result, dict) or proc.stdout.read(1) or proc.wait():
                break
            return result
        step = line[5:].strip().decode()
        if not line.startswith(b"STEP ") or step not in STEPS:
            break
        progress(tr(*STEPS[step]))
        if step == "proof":
            try:
                accepted = confirm()
            except Exception:
                accepted = False
            proc.stdin.write(b"confirmed\n" if accepted else b"failed\n")
            proc.stdin.flush()
    raise ValueError("transfer")


@dataclass
class Reconnection:
    """Local result, independent of the server's reply or rollback error."""

    attempted: bool = False
    snapshot: dict | None = None
    panel_failed: bool = False

    def message(self, connected):
        if not connected:
            return tr("Не удалось восстановить соединение с VPS. Проверьте профиль и подключитесь вручную.",
                      "Could not reconnect to the VPS. Check the profile and connect manually.")
        if self.panel_failed:
            return tr("Соединение с VPS восстановлено. Откройте панель заново для создания туннеля.",
                      "Reconnected to the VPS. Open the panel again to start its tunnel.")
        return tr("Соединение с VPS восстановлено.", "Reconnected to the VPS.")

    def restore(self, backend, state, panel_port):
        self.attempted = True
        alias, installation = state["alias"], state["installation"]
        try:
            if backend.profile(alias, expected_installation=installation) != state:
                return
            self.snapshot = backend.connect(alias, lambda _: None, expected_installation=installation)
        except Exception:
            # A local transport error must never replace a verified result or rollback error.
            return
        if panel_port:
            try:
                backend.open_panel(alias, restore_port=panel_port)
            except Exception:
                self.panel_failed = True


def operate(backend, state, action, phrase="", cancel=None, progress=lambda _: None, expected=None, *,
            reconnect=None):
    check_cancel(cancel)
    if state.get("server_recovery") or state.get("password_change"):
        raise server_archive.failure("pending")
    alias, installation = state["alias"], state["installation"]
    if action not in ("apply", "undo") or not backend.is_connected(alias, installation):
        return _run(backend, state, action, phrase, cancel, progress, expected)

    try:
        current = backend.profile(alias, expected_installation=installation)
    except (OSError, ValueError):
        raise server_archive.failure("changed") from None
    if current != state:
        raise server_archive.failure("changed")
    panel_port = backend.panel_tunnel_port(alias, installation)
    progress(tr(*SESSION_STEPS["disconnect"]))
    try:
        backend.disconnect(alias, installation)
        return _run(backend, state, action, phrase, cancel, progress, expected)
    finally:
        # Both server_task and the fresh-login probe must release the alias lock first.
        progress(tr(*SESSION_STEPS["reconnect"]))
        (reconnect or Reconnection()).restore(backend, state, panel_port)


def _run(backend, state, action, phrase, cancel, progress, expected):
    try:
        # Retiring a copy can prove fresh access alongside a live panel tunnel.
        temporary = action == "keep" and bool(backend.panel_tunnel_port(state["alias"], state["installation"]))
        if action in ("apply", "keep") and backend.verify_connection(
                state, cancel, phrase, temporary_port=temporary) != "panel":
            raise server_archive.failure("verify")
        request = server_archive.server_request(state, action, expected)
        with backend.server_task(state, script(), "--upgrade", 1800, cancel, phrase) as proc:
            proc.stdin.write(records.encode(request) + b"\n")
            proc.stdin.flush()
            result = exchange(proc, lambda: proof(backend, state, phrase, temporary_port=temporary), progress)
        phase = result["phase"]
        if phase == "error":
            code = result.get("code")
            if code in ERRORS:
                raise BackupError(tr(*ERRORS[code]))
            raise server_archive.failure(code)
        allowed = {"check": ("ready", "current", "interrupted", "retained", "cleanup"),
                   "apply": ("upgraded", "current"), "keep": ("kept",), "undo": ("restored",)}
        if phase not in allowed[action]:
            raise ValueError
        if action == "check" and not re.fullmatch("[a-f0-9]{64}", result["token"]):
            raise ValueError
        if phase not in ("interrupted", "kept", "restored"):
            for name in ("panel", "xray"):
                if not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}", result[name]):
                    raise ValueError
        return result
    except BackupError:
        raise
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        raise BackupError(tr(*ERRORS["transfer"])) from None
