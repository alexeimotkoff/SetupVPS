"""Workstation reboot consent, persisted checkpoints and verification after reconnecting."""

import json
import subprocess
import sys
import time
import uuid

from . import availability, openssh, profiles
from .applications import APPLICATIONS, planned_apps
from .server.setup_i18n import tr


def updated_boot(lines, installation):
    if len(lines) < 2 or lines[0] != installation:
        raise ValueError(tr(
            "После обновления не подтверждён идентификатор VPS",
            "Could not verify the VPS installation ID after the update",
        ))
    current = str(uuid.UUID(lines[1]))
    if len(lines) == 2:
        return None
    if len(lines) < 4 or lines[2] != installation:
        raise ValueError(tr(
            "VPS не подтвердил запись об обновлении ОС",
            "The VPS did not confirm the OS update record",
        ))
    return current if current != str(uuid.UUID(lines[3])) else None


def record_updated_boot(statepath, state, current):
    current = str(uuid.UUID(current))
    if current == state.get("os_reboot_from"):
        raise ValueError(tr(
            "VPS всё ещё работает с прежним идентификатором загрузки",
            "The VPS is still running with its previous boot ID",
        ))
    state["os_update_boot"] = current
    state.pop("os_reboot_from", None)
    profiles.save_state(statepath, state)


def reboot_notice(host, state):
    remaining = tr("проверить SSH, загрузку ОС и доступ", "check SSH, the new boot and access")
    if not state.get("verified"):
        remaining += tr(", настроить базовые службы", ", configure base services")
        if planned_apps(state):
            remaining += ", " + ", ".join(APPLICATIONS[k].name for k in planned_apps(state))
    if state.get("server_recovery"):
        remaining += tr(", восстановить данные", ", restore server data")
    return tr(
        "VPS {} · После обновления ОС нужна перезагрузка. SSH и сервисы будут временно недоступны. "
        "Осталось выполнить — {}.",
        "VPS {} needs a reboot after the OS update. SSH and services will be temporarily unavailable. "
        "Remaining steps include {}.",
    ).format(host, remaining)


def prompt_reboot(timeout=180):
    print(tr("1 — Перезагрузить сейчас, Enter — Отложить перезагрузку",
             "1 — Reboot now, Enter — Defer reboot"), flush=True)
    try:
        if sys.platform == "win32":
            import msvcrt
            deadline = time.monotonic() + timeout
            answer = ""
            while time.monotonic() < deadline:
                if not msvcrt.kbhit():
                    time.sleep(0.1)
                    continue
                key = msvcrt.getwch()
                if key == "\r":
                    return answer == "1"
                if key != "1" or answer:
                    return False
                answer = key
            return False
        import select
        return bool(select.select([sys.stdin], [], [], timeout)[0]) and sys.stdin.readline().strip() == "1"
    except (EOFError, OSError, KeyboardInterrupt):
        return False


def decide_reboot(process, host, state, statepath, before, choice, log):
    previous = state.get("os_reboot_from")
    if previous and previous != before:
        raise ValueError(tr("Изменился идентификатор загрузки VPS.", "The VPS boot ID changed."))
    state["os_reboot_from"] = before
    profiles.save_state(statepath, state)
    process.stdin.write(b"STATE SAVED\n")
    process.stdin.flush()
    notice = reboot_notice(host, state)
    log.note(notice)
    # Resuming an unfinished installation is still initial setup, even after SSH cutover.
    if choice is None and not state.get("verified"):
        now = True
    elif callable(choice):
        now = choice(notice) is True
    elif choice is None and sys.stdin is not None and sys.stdin.isatty():
        now = prompt_reboot()
    else:
        now = choice == "now"
    monitor = availability.CURRENT.get()
    if now and monitor:
        monitor.check()
        with monitor.lock:
            if monitor.error:
                raise monitor.error
            monitor.rebooting = True
    process.stdin.write(b"REBOOT NOW\n" if now else b"DEFER\n")
    process.stdin.flush()
    return now


def authenticate_update(process, installation, state):
    marker = ("SETUPVPS-SU " + installation).encode("ascii")
    if not any(raw.strip() == marker for raw in process.stdout):
        raise ValueError(tr(
            "Не удалось подтвердить установку VPS перед входом под root.",
            "Could not verify the VPS installation before switching to root.",
        ))
    process.stdin.write(state["root"].encode("ascii") + b"\n")
    process.stdin.flush()
    if not any(raw.strip() == b"SETUPVPS-ROOT-READY" for raw in process.stdout):
        raise ValueError(tr(
            "VPS не подтвердил вход через su под root.",
            "The VPS did not confirm root access through su.",
        ))


def verify_configured_boot(ssh, state, current, log, stage):
    """Run only read-only verification under the same lock as the update."""
    installation = state["installation"]
    with log.ssh_stderr() as errors, \
            stage(ssh, state["username"], installation, errors,
                  unattended=True, verify_boot=current) as command, \
            subprocess.Popen([ssh[0], "-T", *ssh[1:], command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=errors, creationflags=openssh.NO_WINDOW) as process, \
            openssh.ssh_deadline(process, 210):
        authenticate_update(process, installation, state)
        confirmed = False
        for line in process.stdout:
            if line.startswith(b"SETUPVPS "):
                item = json.loads(line[len("SETUPVPS "):])
                if "error" in item:
                    raise ValueError(item["error"])
                if item.get("checked_boot") == current:
                    confirmed = True
        if process.wait() or not confirmed:
            raise ValueError(tr("Не подтверждены службы после перезагрузки. Повторите проверку.",
                                "Post-reboot service checks failed. Retry verification."))
