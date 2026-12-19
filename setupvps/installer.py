"""Set up one fresh VPS from the workstation using its OpenSSH client."""

import base64
import contextlib
import gzip
import hashlib
import io
import ipaddress
import json
import re
import secrets
import shlex
import socket
import string
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

from . import applications as catalog
from . import availability, openssh, profiles, server
from .applications import (
    APPLICATIONS, DEFAULT_APPS, PANEL_APP, SPEEDTEST_APP, app_forwards, installed_apps, parse_app_ids, planned_apps,
)
from .server.panel_api import check_panel_token
from .server.provision_3xui import panel_password
from .server.provision import (
    APT_DAILY_READY,
    APT_DAILY_READY_EN,
    APT_DAILY_WAIT,
    APT_DAILY_WAIT_EN,
    APT_FETCH_SH,
    BASE_ASSETS,
    BULLSEYE_ARCHIVE_SH,
    BULLSEYE_MIRROR_404,
    DEBCONF_WAIT,
    FIRSTBOOT_WAIT_SH,
    RESOLVED_SH,
    SERVER_ASSETS,
    SPEEDTEST_VERSION,
    SUBSCRIPTION_PORT,
    TOOL_COMMANDS,
    TOOL_FILES,
    UBUNTU_APT_MIRROR_SH,
    desktop_access_key,
    normalize_panel_path,
    saved_panel_path,
    tool_hashes,
    valid_server_ports,
)
from .log import INSTALL_CHECK
from .server.setup_i18n import get_language, tr

# OpenSSH uses -1 when the peer closes without an exit status: 8 bits on POSIX, 32 on Windows.
SSH_DISCONNECT_CODES = (255, 0xFFFFFFFF)
TUNNEL_CHECK_TIMEOUT = 60
# Read only the first line and require a successful exit. Never run an actual speed test.
SPEEDTEST_PROBE = (
    'bin=/usr/bin/speedtest; if ! test -f "$bin"; then bin=/usr/local/bin/speedtest; fi; '
    'if test -x "$bin" && version=$(/usr/bin/timeout --signal=KILL 5 "$bin" --version 2>/dev/null); '
    'then printf \'%s\\n\' "$version" | /usr/bin/head -n1; fi'
)
SPEEDTEST_WARNING = "Не удалось установить или проверить Ookla Speedtest. Повторите через «Добавить приложения»."
MISSING_PANEL_PATH = (
    "URL 3x-ui не сохранён. Скопируйте из прежнего полного URL путь после номера порта "
    "и повторите команду установки с --panel-path и этим путём."
)


def missing_panel_path():
    return tr(MISSING_PANEL_PATH, "The 3x-ui URL was not saved. Copy the path after the port number from the "
              "previous full URL and run the installation command again with --panel-path and that path.")


def speedtest_warning():
    return tr(SPEEDTEST_WARNING, "Could not install or verify Ookla Speedtest. Retry via Add applications.")


def direct_ssh_command(host, key, state):
    ports = state["ports"]
    trust = profiles.trust_option(key, state)
    options = ()
    if profiles.uses_reference_options(state):
        options = (
            *profiles.alias_ssh_options(state),
            "BatchMode=yes",
            f"UserKnownHostsFile={trust}",
            "UpdateHostKeys=no",
        )
    elif trust:
        options = (f"UserKnownHostsFile={trust}", "StrictHostKeyChecking=yes")
    command = ["ssh", "-p", str(ports["ssh"]), "-i", f"~/.ssh/{key}", *profiles.ssh_options(options)]
    for local, remote in app_forwards(ports, profiles.connection_apps(state)):
        command.extend(("-L", f"127.0.0.1:{local}:127.0.0.1:{remote}"))
    return " ".join([*command, f"{state['username']}@{host}"])


def port_notice(change):
    role, old, new = change
    return tr("Порт {} занят Docker. {} · {} → {}/tcp",
              "Docker already publishes port {}. {} · {} → {}/tcp").format(
                  old, "VPN" if role == "inbound" else "3x-ui", old, new)


def verify_port_changes(state, ports, request, changes, log):
    history = state.get("port_changes", [])
    saved = state.get("ports", {})
    expected = {key: value for key, value in saved.items() if key != "local"}
    if request["vpn_port"] is not None:
        expected.setdefault("inbound", request["vpn_port"])
    if changes:
        if (not isinstance(changes, list) or changes[:len(history)] != history or len(changes) > 16
                or request.get("recovery") or PANEL_APP not in request["app_modules"]):
            raise ValueError(tr("Неожиданная замена портов.", "Unexpected port reassignment."))
        for change in changes[len(history):]:
            if (not isinstance(change, list) or len(change) != 3 or change[0] not in ("inbound", "panel")
                    or state.get("app_status", {}).get(PANEL_APP) != "pending"
                    or type(change[1]) is not int or type(change[2]) is not int
                    or not 1 <= change[1] <= 65535 or not 10001 <= change[2] <= 31999
                    or expected.get(change[0]) != change[1] or change[2] in expected.values()
                    or change[2] == saved.get("local")):
                raise ValueError(tr("Не подтверждена причина замены порта Docker.",
                                    "Could not verify the Docker port change."))
            expected[change[0]] = change[2]
    if any(ports.get(k) != v for k, v in expected.items()):
        raise ValueError(tr("Порты сервера отличаются от сохранённых при установке",
                            "Remote ports differ from the saved setup"))
    if changes:
        for change in changes[len(history):]:
            log.note(port_notice(change))
        state["port_changes"] = changes


def receipt(alias, host, key, state, *, sshdir=None):
    ports = state.get("ports")
    verified = state.get("verified", False)
    has_panel = PANEL_APP in profiles.connection_apps(state)
    if state.get("os_reboot_from"):
        status = tr("Ожидает перезагрузки", "Reboot pending")
    elif verified:
        status = tr("Установка завершена", "Installation complete")
    else:
        status = tr("Установка прервана · данные для восстановления", "Installation interrupted · recovery details")
    sections = [tr("SetupVPS · {}\nСервер    {} · {}", "SetupVPS · {}\nServer    {} · {}").format(status, alias, host)]

    sections.extend(port_notice(change) for change in state.get("port_changes", []))
    if verified and "docker" in installed_apps(state):
        sections.append(tr("Docker Engine и CLI проверены", "Docker Engine and CLI verified"))
    if verified:
        sections.append(tr("1. Подключитесь к VPS из терминала\n   ssh {}",
                           "1. Connect to the VPS from a terminal\n   ssh {}").format(alias))
    else:
        sections.append(tr(
            "Чтобы продолжить, запустите мастер с теми же IP и алиасом.\n"
            "Мастер мог ещё не применить сохранённые данные на VPS.",
            "To resume, run the wizard with the same IP address and alias.\n"
            "The wizard may still need to apply the saved settings to the VPS.",
        ))
    if has_panel and ports and "panel_path" in state:
        if verified:
            heading = tr("2. Оставьте окно SSH открытым и откройте панель в браузере",
                         "2. Keep the SSH window open and open the panel in your browser")
        else:
            heading = tr("Сохранённый адрес панели (доступ ещё не подтверждён)",
                         "Saved panel address (access has yet to be verified)")
        sections.append(f"{heading}\n   http://127.0.0.1:{ports['local']}{saved_panel_path(state)}")
    elif has_panel and ports:
        sections.append(missing_panel_path())

    details = tr(
        "Данные для входа\n"
        "   Логин ОС (SSH)               {username}\n"
        "   Пароль ОС                    {user_password}\n"
        "   Пароль root для su -         {root}",
        "Login details\n"
        "   OS username (SSH)            {username}\n"
        "   OS password                  {user_password}\n"
        "   Root password for su -       {root}",
    ).format(**state)
    if has_panel:
        details += tr(
            "\n   Логин 3x-ui                  {}\n   Пароль 3x-ui                 {}",
            "\n   3x-ui username               {}\n   3x-ui password               {}",
        ).format(state["username"], panel_password(state))
    sections.append(details)
    if ports:
        roles = tr(
            "Порты сервера\n"
            "   SSH                          {ssh}/tcp\n"
            "   Первое VPN-подключение       {inbound}/tcp",
            "Server ports\n"
            "   SSH                          {ssh}/tcp\n"
            "   First VPN connection         {inbound}/tcp",
        ) if has_panel else tr("Порты сервера\n   SSH                          {ssh}/tcp",
                              "Server ports\n   SSH                          {ssh}/tcp")
        sections.append(roles.format(**ports))
        try:
            identity = key or profiles.identity_relative(alias, state, sshdir=sshdir)
        except (OSError, ValueError) as error:
            if state.get("layout") != 3:
                raise
            sections.append(str(error))
        else:
            direct = direct_ssh_command(host, identity, state)
            heading = (tr("Подключение по IP с туннелем к панели", "Connect by IP with a tunnel to the panel")
                       if has_panel else tr("Подключение по IP", "Connect by IP"))
            sections.append(f"{heading}\n   {direct}")
    else:
        sections.append(tr("Порты ещё не сохранены.", "No ports have been saved yet."))
    if sys.platform.startswith("linux") and getattr(sys, "frozen", False):
        sections.append(tr("Чтобы снова показать данные для входа, откройте профиль {} в SetupVPS.",
                           "To see the login details again, open the {} profile in SetupVPS.").format(alias))
    else:
        launcher = ".\\setup.cmd" if sys.platform == "win32" else shlex.join([sys.executable, "setup_vps.py"])
        sections.append(tr("Снова показать данные для входа из папки SetupVPS\n   {}",
                           "Show login details again from the SetupVPS folder\n   {}").format(
                               f"{launcher} --credentials-by-alias {alias}"))
    header = tr(" ДАННЫЕ ДЛЯ ВХОДА ", " LOGIN DETAILS ").center(60, "=")
    footer = "=" * len(header)
    return "\n\n".join([f"\n{header}", *sections, f"{footer}\n"])


def saved_receipt(alias, state, *, sshdir=None):
    return receipt(alias, state["host"], None, state, sshdir=sshdir)


def print_installation_result(credentials, state):
    print(credentials)
    if state.get("speedtest_status") == "failed":
        print(speedtest_warning())


def wire_script(source):
    return str(len(source)).encode("ascii") + b"\n" + source


def remote_command(*args):
    # SSH, sudo and login shells each start a new environment.
    return shlex.join(["/usr/bin/env", "SETUPVPS_LANGUAGE=" + get_language(), *args])


def local_port(config_bytes, avoid, config_path=None):
    busy = set(avoid)
    for kind, words in profiles.ssh_directives(config_path, config_bytes.decode("utf8")):
        if kind in ("localforward", "dynamicforward") and words:
            port = words[0].rsplit(":", 1)[-1]
            if port.isdecimal():
                busy.add(int(port))
    for _ in range(256):
        candidate = 10001 + secrets.randbelow(21999)
        if candidate in busy:
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", candidate))
            return candidate
        except OSError:
            continue
    raise ValueError(tr(
        "Нет свободного локального TCP-порта для SSH-туннеля",
        "No free local TCP port for the SSH tunnel",
    ))


def verify_tunnel(alias, ports, base_path, stderr=None, check_binding=False, *,
                  timeout=TUNNEL_CHECK_TIMEOUT, pinfile=None, connection=None):
    remote = "echo SETUPVPS_TUNNEL_READY && cat >/dev/null"
    if check_binding:
        source = (server.DIRECTORY / "panel_api.py").read_text(encoding="utf8")
        remote = remote_command("python3", "-IB", "-c", source, str(int(ports["panel"]))) + " && " + remote
    cmd = [
        "ssh",
        "-T",
        "-o",
        "ConnectTimeout=12",
        "-o",
        "ControlPath=none",
        "-o",
        "BatchMode=yes",
        alias,
        remote,
    ]
    if connection is not None:
        forward = f"127.0.0.1:{ports['local']}:127.0.0.1:{ports['panel']}"
        cmd = [*connection[:-1], "-o", "ExitOnForwardFailure=yes", "-L", forward, connection[-1], remote]
    elif pinfile is not None:
        cmd[1:1] = profiles.ssh_options(["StrictHostKeyChecking=yes", "ForwardAgent=no", "HostKeyAlgorithms=ssh-ed25519",
                                "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
                                "UserKnownHostsFile=" + profiles.ssh_file_value(pinfile)])
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                          creationflags=openssh.NO_WINDOW) as session, \
            openssh.ssh_deadline(session, timeout):
        if check_binding:
            answer = session.stdout.readline().strip()
            if answer.startswith(b"SETUPVPS_BIND_ERROR "):
                raise ValueError(
                    answer[len(b"SETUPVPS_BIND_ERROR ") :].decode("utf8", errors="replace")
                )
            if answer != b"SETUPVPS_BIND_OK":
                raise ValueError(
                    tr(
                        "VPS не подтвердил изоляцию порта панели. Подробности SSH в журнале.",
                        "The VPS did not confirm that the panel port is isolated. See the SSH log for details.",
                    )
                )
        if session.stdout.readline().strip() != b"SETUPVPS_TUNNEL_READY":
            raise ValueError(
                tr(
                    "Туннель не открылся. Проверьте, свободен ли порт {} на ПК.",
                    "The tunnel did not open. Check that port {} is free on this PC.",
                ).format(ports['local'])
            )
        check_panel_token(ports["local"], base_path)
        session.stdin.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            session.wait(timeout=5)


def probe_public_panel(host, port, authority, base_path):
    try:
        connection = socket.create_connection((host, port), timeout=4)
    except ConnectionRefusedError:
        return None
    except (TimeoutError, socket.timeout):  # noqa: UP041 -- separate exceptions on Python 3.9
        return tr(
            "Истекло время подключения к порту панели по публичному IP.",
            "The connection to the panel port on the public IP timed out.",
        )
    with connection:
        request = f"GET {base_path}csrf-token HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        try:
            connection.settimeout(7)
            connection.sendall(request.encode("ascii"))
            reply = connection.recv(128)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            return tr(
                "Публичное TCP-соединение сброшено до получения ответа.",
                "The public TCP connection was reset before a response arrived.",
            )
        except (TimeoutError, socket.timeout):  # noqa: UP041 -- separate exceptions on Python 3.9
            return tr(
                "Публичное TCP-соединение установлено, но ответ на запрос панели не поступил.",
                "The public TCP connection opened, but the panel did not respond.",
            )
        if not reply:
            return tr(
                "Публичное TCP-соединение закрыто до получения ответа.",
                "The public TCP connection closed before a response arrived.",
            )
        status = re.match(rb"HTTP/1\.[01] (\d{3})", reply)
        detail = " HTTP " + status[1].decode("ascii") if status else ""
        raise ValueError(
            tr(
                "От {}:{} получен ответ{} по публичной сети. Проверьте публикацию порта панели.",
                "{}:{} returned a response{} over the public network. Check how the panel port is published.",
            ).format(host, port, detail)
        )


def check_private_panel(host, port, local_port, base_path):
    """A silent TCP accept needs host-side confirmation. Any public reply is an error."""
    tunnel_host = f"127.0.0.1:{local_port or port}"
    unclear = probe_public_panel(host, port, tunnel_host, base_path)
    if unclear:
        public_host = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        if tunnel_host != public_host:
            probe_public_panel(host, port, public_host, base_path)
    return unclear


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


def set_speedtest_status(state, status):
    state["speedtest"] = True
    state.setdefault("app_status", {})[SPEEDTEST_APP] = status
    if status == "verified":
        state.pop("speedtest_status", None)
    else:
        state["speedtest_status"] = status


def record_speedtest_result(statepath, state, log, result):
    version = re.match(SPEEDTEST_VERSION, result.get("version") or "")
    if version and "error" not in result:
        log.note(version.group().strip())
        set_speedtest_status(state, "verified")
    else:
        error = result.get("error") or tr("VPS не подтвердил версию.", "The VPS did not report the version.")
        log.write(tr("ПРЕДУПРЕЖДЕНИЕ", "WARNING"), f"{speedtest_warning()} {error}")
        set_speedtest_status(state, "failed")
    profiles.save_state(statepath, state)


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


def wait_for_su(stream):
    # PAM's password prompt has no newline. The native SSH terminal handles input.
    prompt = bytearray()
    while char := stream.read(1):
        prompt.extend(char)
        if char not in (b":", b"\n"):
            continue
        message = prompt.decode(errors="replace").strip()
        prompt.clear()
        if message == "SETUPVPS-ROOT-READY":
            return
        if message:
            print(message, end=" " if char == b":" else "\n", file=sys.stderr, flush=True)
    raise ValueError(tr(
        "su не подтвердил вход под root. Повторите запуск мастера.",
        "su did not confirm root access. Run the wizard again.",
    ))


STAGE_UPDATE_SOURCE = """import os, sys, tempfile
size = int(sys.argv[1])
source = sys.stdin.buffer.read(size + 1)
if len(source) != size:
    raise SystemExit("Incomplete SetupVPS upload" if os.environ.get("SETUPVPS_LANGUAGE") == "en"
                     else "Файл обновления SetupVPS передан не полностью")
fd, path = tempfile.mkstemp(dir="/tmp", prefix="setup-vps-update-")
try:
    with os.fdopen(fd, "wb") as staged:
        staged.write(source)
    print(path, flush=True)
except BaseException:
    os.unlink(path)
    raise
"""

STAGED_UPDATE_LOADER = """import hashlib, os, stat, sys
path, size, digest, installation, *options = sys.argv[1:]
size = int(size)
english = os.environ.get("SETUPVPS_LANGUAGE") == "en"
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, "rb") as staged:
    info = os.fstat(staged.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_size != size:
        raise SystemExit("Invalid SetupVPS update file" if english else "Недопустимый файл обновления SetupVPS")
    source = staged.read(size + 1)
if len(source) != size or hashlib.sha256(source).hexdigest() != digest:
    raise SystemExit("SetupVPS update checksum mismatch" if english else "Не совпала контрольная сумма обновления SetupVPS")
os.unlink(path)
sys.argv = ["provision.py", "--update-installed", installation, *options]
exec(compile(source, "provision.py", "exec"), {"__name__": "__main__", "__file__": "provision.py"})
"""


@contextlib.contextmanager
def staged_system_update(ssh, username, installation, errors, *, unattended=False, speedtest=True,
                         apt_security_mirror=None):
    source = (server.DIRECTORY / "provision.py").read_bytes()
    upload = remote_command("/usr/bin/python3", "-IB", "-c", STAGE_UPDATE_SOURCE, str(len(source)))
    guard = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {shlex.quote(installation)} && '
    )
    batch = [ssh[0], "-T", *ssh[1:]]
    result = subprocess.run(
        [*batch, guard + "exec " + upload], input=source, stdout=subprocess.PIPE, stderr=errors,
        timeout=60, check=False, creationflags=openssh.NO_WINDOW,
    )
    path = result.stdout.strip()
    if result.returncode or not re.fullmatch(rb"/tmp/setup-vps-update-[A-Za-z0-9_-]{6,64}", path):
        raise ValueError(tr(
            "VPS не подтвердил получение файла обновления ОС.",
            "The VPS did not acknowledge receipt of the OS update file.",
        ))
    path = path.decode("ascii")
    loader_args = [
        "/usr/bin/python3", "-IuB", "-c", STAGED_UPDATE_LOADER, path, str(len(source)),
        hashlib.sha256(source).hexdigest(), installation,
    ]
    if availability.CURRENT.get():
        loader_args.append("--check-services")
    if not speedtest:
        loader_args.append("--no-speedtest")
    if apt_security_mirror is not None:
        loader_args.append("--apt-security-mirror" if apt_security_mirror else "--no-apt-security-mirror")
    loader = remote_command(*loader_args)
    cleanup = f"/bin/rm -f -- {path}"
    try:
        # The login shell owns the temporary file and cleans it if su rejects the password.
        signal = f"printf 'SETUPVPS-SU {installation}\\n' && " if unattended else ""
        yield guard + f"trap {shlex.quote(cleanup)} 0 && " + signal + "LC_ALL=C su - -c " + shlex.quote(loader)
    except BaseException:
        # The PTY session may have failed before the login shell installed its cleanup trap.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                [*batch, guard + cleanup], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=errors, timeout=12, check=False, creationflags=openssh.NO_WINDOW,
            )
        raise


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
    if callable(choice):
        now = choice(notice) is True
    elif choice is None and sys.stdin is not None and sys.stdin.isatty():
        try:
            now = input(tr("1 — Перезагрузить сейчас, Enter — Отложить перезагрузку: ",
                           "1 — Reboot now, Enter — Defer reboot: ")).strip() == "1"
        except (EOFError, KeyboardInterrupt):
            now = False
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


def update_configured_system(host, identity, trust, state, statepath, log, *, unattended=False, reboot=None):
    installation = str(uuid.UUID(state["installation"]))
    username = state["username"]
    # The update protocol needs an authenticated bidirectional pipe for the decision.
    unattended = unattended or "root" in state
    options = [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "ControlPath=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ConnectTimeout=6",
    ]
    if unattended:
        trust = profiles.ssh_file_value(profiles.installed_known_hosts(trust))
    if trust:
        options.append("UserKnownHostsFile=" + trust)
    ssh = [
        "ssh",
        *profiles.ssh_options(options),
        "-i",
        str(identity),
        "-p",
        str(state["ports"]["ssh"]),
        f"{username}@{host}",
    ]
    if unattended:
        ssh[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    speedtest = state.get("speedtest", SPEEDTEST_APP in planned_apps(state))
    record = "/etc/setup-vps-os-update-v1"

    last_boot = None

    def check():
        nonlocal last_boot
        last_boot = None
        version_cmd = ""
        if speedtest:
            version_cmd = "; " + SPEEDTEST_PROBE
        status = (
            "set -e; cat /etc/setup-vps-install-id /proc/sys/kernel/random/boot_id; "
            f"if test -f {record}; then cat {record}{version_cmd}; fi"
        )
        try:
            r = subprocess.run(
                [*ssh, status],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=14,
                check=False,
                creationflags=openssh.NO_WINDOW,
            )
        except subprocess.TimeoutExpired:
            return None, None
        if r.returncode in SSH_DISCONNECT_CODES:
            return None, None
        if r.returncode:
            raise ValueError(tr(
                "Не удалось проверить состояние обновления на настроенном VPS",
                "Could not check the update status on the configured VPS",
            ))
        lines = r.stdout.decode("utf-8", errors="replace").strip().splitlines()
        current = updated_boot(lines, installation)
        if len(lines) >= 4:
            last_boot = str(uuid.UUID(lines[1]))
        version = lines[4] if len(lines) > 4 and re.match(SPEEDTEST_VERSION, lines[4]) else None
        return current, version

    current, version = check()
    if current is None or (speedtest and not version and not state.get("os_reboot_from")):
        log.step(tr(
            "VPS · Обновление существующей установки через {} и su -",
            "VPS · Updating the existing installation as {} using su -",
        ).format(username), phase="update", checkpoint="configured_update")
        if not unattended:
            log.note(tr(
                "Введите пароль root в запросе su в этом терминале.",
                "Enter the root password at the su prompt in this terminal.",
            ))
        with log.ssh_stderr() as errors, \
                staged_system_update(ssh, username, installation, errors,
                                     unattended=unattended, speedtest=speedtest,
                                     apt_security_mirror=saved_apt_mirror(state)) as command, \
                subprocess.Popen(
                    [ssh[0], "-T" if unattended else "-tt", *ssh[1:], command],
                    stdout=subprocess.PIPE,
                    stderr=errors,
                    stdin=subprocess.PIPE if unattended else None,
                    creationflags=openssh.NO_WINDOW if unattended else 0,
                ) as process:
            if unattended:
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
            else:
                wait_for_su(process.stdout)
            requested = False
            # A remote PTY uses carriage returns for APT redraws and CRLF for protocol events.
            for raw in io.TextIOWrapper(process.stdout, encoding="utf-8", errors="replace"):
                line = raw.strip()
                if not line.startswith("SETUPVPS "):
                    log.write("VPS", line)
                    continue
                item = json.loads(line[len("SETUPVPS ") :])
                if item.get("check_services") is True:
                    availability.respond(process)
                elif "progress" in item:
                    phase = item.get("phase")
                    checkpoint = "configured_" + phase if phase in ("update", "reboot") else None
                    log.step("VPS · " + item["progress"], phase=phase, checkpoint=checkpoint)
                elif "info" in item:
                    log.note(item["info"])
                elif "speedtest" in item:
                    record_speedtest_result(statepath, state, log, item["speedtest"])
                    if "error" in item["speedtest"]:
                        speedtest = False
                elif "reboot" in item:
                    before = str(uuid.UUID(item["reboot"]))
                    if not unattended:
                        raise ValueError(tr("Для продолжения восстановите профиль root.", "Restore the root profile to resume."))
                    # A second pinned login must still see this installation and the just-saved OS record.
                    current, _ = check()
                    if current or last_boot != before:
                        raise ValueError(tr("Не подтверждён новый вход SSH перед перезагрузкой.",
                                            "Fresh SSH login before reboot was not verified."))
                    requested = decide_reboot(process, host, state, statepath, before, reboot, log)
                elif item.get("deferred") is True and not requested and state.get("os_reboot_from"):
                    if process.wait(timeout=30):
                        raise ValueError(tr("Ошибка завершения обновления.", "Could not finish the update session."))
                    return
                elif "error" in item:
                    raise ValueError(item["error"])
            code = process.wait()
            if code and not (requested and code in SSH_DISCONNECT_CODES):
                raise ValueError(tr(
                    "Обновление под root завершилось с кодом {}",
                    "The update running as root exited with code {}",
                ).format(code))
        log.step(tr(
            "ПК · Ожидание новой загрузки VPS и входа по ключу {}",
            "PC · Waiting for the VPS to reboot and accept the SSH key for {}",
        ).format(username), phase="reboot", checkpoint="configured_reboot")
        deadline = time.monotonic() + 480
        while time.monotonic() < deadline:
            current, version = check()
            if current:
                break
            time.sleep(4)
        if not current:
            raise TimeoutError(
                tr(
                    "За 8 минут VPS не подтвердил новую загрузку после обновления ОС. Повторите запуск.",
                    "The VPS did not confirm a new boot within 8 minutes of the OS update. Run the wizard again.",
                )
            )
    if speedtest and not version:
        record_speedtest_result(statepath, state, log, {"error": tr(
            "VPS не подтвердил версию после обновления ОС.",
            "The VPS did not report the Speedtest version after the OS update.",
        )})
    elif speedtest and SPEEDTEST_APP not in installed_apps(state):
        record_speedtest_result(statepath, state, log, {"version": version})
    record_updated_boot(statepath, state, current)
    log.note(tr(
        "Новая загрузка VPS и вход по ключу подтверждены.",
        "Confirmed the VPS reboot and SSH key login.",
    ))


def verify_legacy_panel(host, identity, trust, state, base_path, errors, *, strict=False):
    installation = str(uuid.UUID(state["installation"]))
    username = profiles.validate_username(state["username"])
    port = int(state["ports"]["panel"])
    source = (server.DIRECTORY / "panel_api.py").read_text(encoding="utf8")
    probe = remote_command("/usr/bin/python3", "-IuB", "-c", source, "--legacy-path", str(port))
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '\\n{authenticated}\\n' && exec su --login -c " + shlex.quote("exec " + probe)
    )
    ssh = (openssh.pinned_connection(host, identity, profiles.installed_known_hosts(trust), state)
           if strict else openssh.resume_connection(host, identity, trust, state))
    with subprocess.Popen(
        [*ssh, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, creationflags=openssh.NO_WINDOW,
    ) as session, openssh.ssh_deadline(session, 45):
        if not any(line.strip() == authenticated.encode("ascii") for line in session.stdout):
            raise ValueError(tr(
                "Не удалось подтвердить исходную установку VPS по SSH.",
                "Could not verify the original VPS installation over SSH.",
            ))
        session.stdin.write((state["root"] + "\n").encode("ascii"))
        session.stdin.flush()
        if not any(line.strip() == b"SETUPVPS-PANEL-READY" for line in session.stdout):
            raise ValueError(tr(
                "VPS не подтвердил вход через su под root.",
                "The VPS did not confirm root access through su.",
            ))
        result, _ = session.communicate((base_path + "\n").encode("ascii"))
    if session.returncode or b"SETUPVPS-PANEL-OK" not in result.splitlines():
        raise ValueError(tr(
            "VPS не подтвердил прежний путь работающей панели. Проверьте --panel-path.",
            "The VPS did not confirm the previous path of the running panel. Check --panel-path.",
        ))


def ask_description(current):
    on_enter = tr("сохранить «{}»", "keep “{}”").format(current) if current else tr("пропустить", "skip")
    prompt = tr(
        "Описание на этом ПК, до {} символов [Enter — {}]: ",
        "Description on this PC, up to {} characters [Enter to {}]: ",
    ).format(profiles.MAX_DESCRIPTION_LENGTH, on_enter)
    while True:
        answer = input(prompt)
        try:
            return profiles.normalize_description(answer) or None
        except ValueError as exc:
            print(exc, file=sys.stderr)


def saved_apt_mirror(state, *, adding=False):
    # Older profiles saved the wizard checkbox even when the operator left it at its default.
    # Only an explicit CLI override persists now.
    key = "add_apps_apt_security_mirror" if adding else "apt_security_mirror"
    return {"regional": True, "configured": False}.get(state.get(key))


def saved_install_checkpoint(state, needs_system_update):
    if state.get("os_reboot_from"):
        return "configured_reboot" if state.get("verified") else "reboot"
    if state.get("verified"):
        return "configured_update" if needs_system_update else "alias"
    if state.get("os_update_boot"):
        return "packages"
    if state.get("ssh_secured"):
        return "update"
    if state.get("cutover"):
        return "ssh"
    return "profile"


@contextlib.contextmanager
def installation_profile(private, alias, guard):
    """Keep the caller's identity checks and all profile writes under the same lock."""
    with profiles.alias_lock(private, alias):
        statepath = profiles.active_statepath(private, alias)
        state = {}
        with guard(statepath, state) if guard else contextlib.nullcontext():
            yield statepath, state


def install(args, log, *, guard=None):
    desktop = getattr(args, "desktop", None)
    log.step(tr(*INSTALL_CHECK), phase="profile")
    host = profiles.normalize_ip(args.host)
    alias = args.alias
    if not profiles.SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    description = getattr(args, "description", None)
    if description is not None:
        description = profiles.normalize_description(description)
    speedtest = getattr(args, "speedtest", None)
    requested_apps = getattr(args, "apps", None)
    if requested_apps is not None:
        requested_apps = parse_app_ids(requested_apps)
        if speedtest is None:
            speedtest = SPEEDTEST_APP in requested_apps
    sshdir = Path.home() / ".ssh"
    sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    private = sshdir / "vps-setup"
    private.mkdir(mode=0o700, exist_ok=True)
    config = sshdir / "config"
    with installation_profile(private, alias, guard) as (statepath, state):
        alias = args.alias = statepath.stem
        if desktop is not None:
            if args.resume and not statepath.is_file():
                raise ValueError(tr(
                    "Для продолжения установки {} нет сохранённых данных.",
                    "No saved data to resume installation for {}.",
                ).format(alias))
            if not args.resume and statepath.exists():
                raise ValueError(tr(
                    "Профиль {} уже существует. Откройте его в списке VPS.",
                    "The profile {} already exists. Open it in the VPS list.",
                ).format(alias))
        effective = openssh.ssh_config(alias).get("hostname", [alias])[0]
        if (effective.casefold() not in (alias.casefold(), host)
                or (effective == host and not statepath.exists())):
            raise ValueError(tr(
                "SSH-алиас {} уже используется. Выберите другое имя.",
                "SSH alias {} is already in use. Choose another name.",
            ).format(alias))
        if statepath.exists():
            state.update(profiles.read_state(statepath, protect_legacy=True, expected_host=host,
                                             expected_installation=getattr(args, "expected_installation", None)))
            # A legacy Speedtest preference can change on resume. Other apps own fixed ports and credentials.
            if requested_apps is not None and (
                set(requested_apps) ^ set(planned_apps(state))
            ) - {SPEEDTEST_APP}:
                raise ValueError(tr(
                    "Эта установка использует сохранённый список приложений. Для расширения готового VPS "
                    "используйте --add-apps.",
                    "This installation uses its saved application plan. Use --add-apps to extend a configured VPS.",
                ))
            settings = requested_app_settings(args, requested_apps if requested_apps is not None else planned_apps(state),
                                              initial_port=args.initial_port)
            if args.username is not None and args.username != state["username"]:
                raise ValueError(tr(
                    "За этой установкой закреплён логин {}.",
                    "This installation uses the username {}.",
                ).format(state['username']))
            if profiles.backup_directory(private, alias, state).exists():
                raise ValueError(
                    tr(
                        "Локальный откат прерван. Завершите его командой --rollback-local для этого алиаса.",
                        "Local rollback was interrupted. Complete it with --rollback-local for this alias.",
                    )
                )
        else:
            app_ids = DEFAULT_APPS if requested_apps is None else requested_apps
            settings = requested_app_settings(args, app_ids, initial_port=args.initial_port)
            aliases = profiles.configured_aliases(config)
            if alias.casefold() in aliases:
                raise ValueError(tr(
                    "SSH-алиас {} уже есть в конфиге. Выберите другое имя.",
                    "SSH alias {} already exists in your configuration. Choose another name.",
                ).format(alias))
            for name in aliases.values():
                destination = openssh.ssh_config(name).get("hostname", [name])[0]
                try:
                    address = ipaddress.ip_address(destination)
                except ValueError:
                    continue
                if str(address) == host:
                    raise ValueError(tr(
                        "Адрес {} уже настроен в SSH-конфиге под алиасом {}.",
                        "The address {} is already configured in SSH under the alias {}.",
                    ).format(host, name))
            username = args.username
            if username is None:
                username = input(tr(
                    "Как назвать нового пользователя ОС? ",
                    "What username should the new OS account use? ",
                )).strip()
            profiles.validate_username(username)
            if username == args.bootstrap_user:
                raise ValueError(tr(
                    "Укажите имя нового пользователя, отличное от логина провайдера.",
                    "Choose a new username different from the provider’s login.",
                ))
            state.update({
                "host": host,
                "description": "",
                "root": profiles.password(),
                "username": username,
                "user_password": profiles.password(),
                "installation": str(uuid.uuid4()),
                "layout": 4,
                "apps": list(app_ids),
                "app_status": dict.fromkeys(app_ids, "pending"),
                "base_verified": False,
            })
            for app_id in app_ids:
                prepare_app_credentials(state, app_id, settings.get(app_id, {}))
            state["strict_ssh"] = True
        recovery = getattr(args, "server_recovery", None)
        if statepath.exists() and state.get("server_recovery") != recovery:
            raise ValueError(tr("Продолжите восстановление с исходной копией сервера.",
                                "Resume with the original server backup."))
        if recovery:
            state["server_recovery"] = recovery
        panel_settings = settings.get(PANEL_APP, {})
        requested_path = panel_settings.get("panel_path")
        has_panel = PANEL_APP in profiles.connection_apps(state)
        recovering_path = has_panel and "panel_path" not in state
        if recovering_path:
            if not requested_path:
                raise ValueError(missing_panel_path())
            if not state.get("ports"):
                raise ValueError(tr(
                    "Порты исходного VPS не сохранены. Проверить прежний путь панели невозможно.",
                    "No ports were saved for the original VPS. The previous panel path cannot be verified.",
                ))
            base_path = requested_path
        elif has_panel:
            base_path = saved_panel_path(state)
        else:
            base_path = None
        if requested_path and has_panel and requested_path != base_path:
            raise ValueError(tr(
                "Для этой установки уже сохранён другой путь панели 3x-ui.",
                "A different 3x-ui panel path was saved for this installation.",
            ))
        vpn_port = panel_settings.get("vpn_port")
        if vpn_port is not None:
            assigned = state.get("ports", {}).get("inbound")
            if any(role == "inbound" and old == vpn_port for role, old, _ in state.get("port_changes", [])):
                vpn_port = assigned
            if assigned is not None and assigned != vpn_port:
                raise ValueError(tr(
                    "Для этой установки уже назначен порт VPN {}/tcp.",
                    "VPN port {}/tcp is already assigned to this installation.",
                ).format(assigned))
            state["vpn_port"] = vpn_port
        apt_security_mirror = getattr(args, "apt_security_mirror", None)
        if getattr(args, "interactive", False):
            description = ask_description(state.get("description", ""))
        if apt_security_mirror is not None:
            state["apt_security_mirror"] = "regional" if apt_security_mirror else "configured"
        if description is not None:
            state["description"] = description
        planned = planned_apps(state)
        if speedtest is False:
            state["speedtest"] = False
            if SPEEDTEST_APP not in installed_apps(state):
                state.pop("speedtest_status", None)
                state.get("app_status", {}).pop(SPEEDTEST_APP, None)
                if "apps" in state:
                    state["apps"] = [app for app in planned if app != SPEEDTEST_APP]
        elif speedtest or state.get("speedtest", SPEEDTEST_APP in planned):
            state["speedtest"] = True
            if "apps" in state:
                state["apps"] = list(planned_apps(state))
            if SPEEDTEST_APP not in installed_apps(state) and (speedtest or not state.get("verified")):
                set_speedtest_status(state, "pending")
        else:
            state["speedtest"] = False
        if desktop is not None:
            state["desktop"] = desktop.profile(state)
            state["desktop"]["alias"] = alias
        if not recovering_path and (
            desktop is not None or description is not None or vpn_port is not None or speedtest is not None
            or apt_security_mirror is not None or not statepath.exists()
        ):
            profiles.save_state(statepath, state)
        username = state["username"]
        log.hide(
            state["root"], state["user_password"], state.get("db"), state.get("panel_password"),
            base_path if base_path != "/" else None
        )
        if (
            not recovering_path and state.get("layout") == 3
            and not state.get("key") and "config_existed" not in state
        ):
            # This interrupted legacy setup never registered a key or wrote an alias.
            state["layout"] = 4
            profiles.save_state(statepath, state)
        key = profiles.identity_relative(alias, state)
        identity = sshdir / key
        shared = state.get("layout") == 3
        trust = profiles.trust_option(key, state)
        needs_system_update = (not state.get("os_update_boot") or bool(state.get("os_reboot_from"))
                               or state.get("speedtest_status") == "pending")
        checkpoint = saved_install_checkpoint(state, needs_system_update)
        log.step(tr("ПК · Подготовка ключа SSH", "PC · Preparing the SSH key"),
                 phase="profile", checkpoint=checkpoint)
        if trust:
            pinfile = profiles.local_known_hosts(sshdir, trust)
            profiles.plain_path(pinfile.parent.parent)
            profiles.plain_path(pinfile.parent)
            pinfile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            for path in (identity, Path(str(identity) + ".pub"), pinfile):
                profiles.plain_path(path)
        if (recovering_path or state.get("key")) and not identity.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ {}",
                "Restore the original SSH key {}",
            ).format(identity))
        guard = profiles.lock_file(private / "shared-key.lock") if shared else contextlib.nullcontext()
        with guard, log.ssh_stderr() as errors:
            pub = openssh.public_key(identity, errors, desktop=desktop)
        if state.get("key") not in (None, pub):
            raise ValueError(tr(
                "Локальный ключ отличается от исходного ключа установки",
                "The local key differs from the original installation key",
            ))
        state["key"] = pub
        if not recovering_path:
            profiles.save_state(statepath, state)
        finished = False
        updated_existing = False
        if state.get("os_reboot_from"):
            port = (
                state["ports"]["ssh"]
                if recovering_path or state.get("cutover") or state.get("verified")
                else args.initial_port
            )
            log.step(tr(
                "ПК · Ожидание доступности SSH после предыдущего запуска",
                "PC · Waiting for SSH to become available after the previous run",
            ), phase="reboot")
            openssh.wait_ssh_banner(host, port)
        if recovering_path:
            log.step(tr(
                "ПК · Сверка прежнего пути с работающей панелью исходного VPS",
                "PC · Verifying the previous path against the running panel on the original VPS",
            ), phase="panel", checkpoint=checkpoint)
            with log.ssh_stderr() as errors:
                verify_legacy_panel(host, identity, trust, state, base_path, errors, strict=desktop is not None)
            finished = True
        elif state.get("cutover") or state.get("verified"):
            log.step(tr(
                "ПК · Проверка ранее настроенного входа {}",
                "PC · Checking the existing SSH login for {}",
            ).format(username), phase="ssh")
            with log.ssh_stderr() as errors:
                finished = openssh.check_key(
                    host,
                    state["ports"]["ssh"],
                    identity,
                    state["installation"],
                    trust,
                    errors,
                    log,
                    state=state,
                    strict=desktop is not None,
                )
            if not finished and state.get("verified"):
                raise ValueError(
                    tr(
                        "Не удалось подтвердить доступность VPS с завершённой установкой и её идентификатор",
                        "The completed VPS is unavailable or its installation identity differs",
                    )
                )
        if not finished:
            with log.ssh_stderr() as errors, availability.ServiceChecks(host, getattr(args, "check_tcp", None), log):
                secured = state.get("cutover") and openssh.check_key(
                    host,
                    state["ports"]["ssh"],
                    identity,
                    state["installation"],
                    trust,
                    errors,
                    state=state,
                    secured=True,
                    strict=desktop is not None,
                )
                if not secured:
                    if state.get("ssh_secured"):
                        raise ValueError(
                            tr(
                                "Не удалось подтвердить сохранённый SSH-доступ по ключу на новом порту",
                                "Could not verify the saved SSH key on the new port",
                            )
                        )
                    log.step(
                        tr(
                            "SSH · Первичный вход {}@{} и проверка нового ключа",
                            "SSH · Signing in as {}@{} for the first time and verifying the new key",
                        ).format(args.bootstrap_user, host), phase="preflight"
                    )
                    provision(
                        args, host, identity, pub, state, statepath, config, key, trust, log, errors
                    )
                log.step(tr(
                    "SSH · Продолжение по ключу пользователя {}",
                    "SSH · Resuming with the key for {}",
                ).format(username), phase="ssh")
                reboot = provision(
                    args,
                    host,
                    identity,
                    pub,
                    state,
                    statepath,
                    config,
                    key,
                    trust,
                    log,
                    errors,
                    resume=True,
                )
                if reboot:
                    log.step(tr(
                        "ПК · Ожидание перезагрузки и повторного входа по ключу {}",
                        "PC · Waiting for the VPS to reboot and accept the SSH key for {}",
                    ).format(username), phase="reboot")
                    openssh.wait_ssh_banner(host, state["ports"]["ssh"], just_rebooted=True)
                    provision(
                        args,
                        host,
                        identity,
                        pub,
                        state,
                        statepath,
                        config,
                        key,
                        trust,
                        log,
                        errors,
                        expect_new_boot=reboot, resume=True,
                    )
        elif needs_system_update:
            unattended = {"unattended": True} if desktop is not None else {}
            with availability.ServiceChecks(host, getattr(args, "check_tcp", None), log):
                update_configured_system(host, identity, trust, state, statepath, log,
                                         reboot=getattr(args, "reboot", None), **unattended)
            updated_existing = True
        if state.get("os_reboot_from"):
            log.note(tr("Ожидает перезагрузки. Перезагрузите VPS вручную и продолжите с тем же IP и алиасом.",
                        "Reboot pending. Reboot the VPS manually and resume with the same IP and alias."))
            return state
        if not state.get("os_update_boot"):
            raise ValueError(tr(
                "VPS не подтвердил загрузку после обновления ОС",
                "The VPS did not confirm a new boot after the OS update",
            ))
        ports = state["ports"]
        log.step(tr("ПК · Запись и проверка SSH-алиаса", "PC · Saving and verifying the SSH alias"), phase="alias")
        with profiles.lock_file(private / "ssh-config.lock"):
            if "config_existed" not in state and state.get("layout") in (2, 3, 4):
                state["config_existed"] = config.exists()
                profiles.save_state(statepath, state)
            profiles.add_alias(config, alias, host, key, ports, state)
        verify_alias_config(alias, state, profiles.connection_apps(state))
        if has_panel:
            verify_panel_access(
                alias, host, ports, base_path, log, retry=updated_existing,
                retry_timeouts=not state.get("verified"),
                pinfile=profiles.installed_known_hosts(trust) if desktop is not None else None,
            )
        else:
            with log.ssh_stderr() as errors:
                verify_alias_login(alias, state, errors, require_updated_boot=not state.get("verified"))
        if recovering_path:
            state["panel_path"] = base_path
        state["base_verified"] = True
        if "apps" in state and not state.get("verified"):
            for app in planned_apps(state):
                if app != SPEEDTEST_APP:
                    state.setdefault("app_status", {})[app] = "verified"
        if state.get("speedtest_status") == "pending" and not state.get("verified"):
            record_speedtest_result(statepath, state, log, {})
        state["verified"] = True
        state.pop("apt_security_mirror", None)
        profiles.save_state(statepath, state)
        log.note(tr("Установка и проверка доступа завершены", "Installation and access checks complete"))
        if desktop is None:
            print_installation_result(receipt(alias, host, key, state), state)
        return state


BOOTSTRAP_SH = (
    """set -eu
message() { if [ "${SETUPVPS_LANGUAGE:-ru}" = en ]; then printf '%s\\n' "$2"; else printf '%s\\n' "$1"; fi; }
fail() { printf 'SETUPVPS-ERROR '; message "$@"; exit 1; }
if [ -r /etc/os-release ]; then . /etc/os-release
elif [ -r /usr/lib/os-release ]; then . /usr/lib/os-release
else fail 'Не удалось определить ОС: отсутствует файл os-release.' 'OS detection failed: os-release is missing.'; fi
case "${ID:-unknown}" in
    ubuntu|debian) ;;
    *) fail "Неподдерживаемая ОС: ${ID:-unknown} ${VERSION_ID:-}. Выберите Ubuntu или Debian с APT и systemd." \
            "Unsupported OS: ${ID:-unknown} ${VERSION_ID:-}. Select Ubuntu or Debian with APT and systemd." ;;
esac
python_ready() {
    [ -x /usr/bin/python3 ] && /usr/bin/python3 -I -c 'import secrets, shutil, ssl, sys, urllib.request, uuid; sys.exit(sys.version_info < (3, 8))'
}
if ! python_ready 2>/dev/null; then
    if [ "$ID" = debian ] && { [ "${VERSION_ID:-}" = 10 ] || [ "${VERSION_CODENAME:-}" = buster ]; }; then
        fail 'В Debian 10 доступны Python 3.7 и Docker ниже 28. Выберите Debian 11 или новее либо Ubuntu с Python 3.8+ и Docker 28+.' \
             'Debian 10 ships Python 3.7 and Docker below 28. Select Debian 11 or newer, or Ubuntu with Python 3.8+ and Docker 28+.'
    fi
    [ -d /run/systemd/system ] && command -v apt-get >/dev/null || fail "Отсутствует systemd или APT в $ID ${VERSION_ID:-}" "Missing systemd or APT on $ID ${VERSION_ID:-}"
    sh -ec RESOLVED_CHECK >&2 || fail 'Не удалось подготовить DNS для установки Python. Проверьте systemd-resolved и /etc/resolv.conf.' \
                                      'Could not prepare DNS for Python installation. Check systemd-resolved and /etc/resolv.conf.'
    message "Подготовка Python 3 в $ID ${VERSION_ID:-}" "Preparing Python 3 on $ID ${VERSION_ID:-}" >&2
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    APT_FETCH_FUNCTION
    recover_bullseye() {
        [ "$ID" = debian ] && [ "${VERSION_CODENAME:-}" = bullseye ] || return 1
        printf '%s\\n' "$result" | grep -Eq 'BULLSEYE_404_PATTERN' || return 1
        message 'Проверка подписанного архива Debian для bullseye-security' 'Checking the signed Debian archive for bullseye-security' >&2
        BULLSEYE_ARCHIVE_SCRIPT
    }
    sh -ec FIRSTBOOT_CHECK >&2 || fail 'Не удалось проверить очередь первичной настройки VPS.' 'Could not check the first-boot setup queue on the VPS.'
    debconf_wait=DEBCONF_CHECK
    sh -ec "$debconf_wait" >&2 || fail 'Не удалось проверить блокировку debconf.' 'Could not check the debconf lock.'
    eval "$(apt-config shell StateDir Dir::State/d)"
    (
        if ! flock -xn 9; then
            message 'SETUP_APT_WAIT_RU' 'SETUP_APT_WAIT_EN'
            flock -x 9 || exit 1
            message 'SETUP_APT_READY_RU' 'SETUP_APT_READY_EN'
        fi
        (
            UBUNTU_MIRROR_OPTIONS
            if apt_fetch "$@" -q update -o APT::Update::Error-Mode=any; then
                printf '%s\\n' "$result"
            else
                printf '%s\\n' "$result"
                recover_bullseye || exit 1
            fi
            set -- "$@" -o DPkg::Lock::Timeout=-1 -yq --no-remove
            if ! apt_fetch "$@" --download-only install python3; then
                printf '%s\\n' "$result"
                recover_bullseye "$@" --download-only install python3 || exit 1
            fi
            bootstrap_apt_get "$@" -o "DPkg::Pre-Invoke::=$debconf_wait" --no-download install python3
        ) 9>&-
    ) 9>>"${StateDir}/daily_lock" </dev/null >&2 || fail 'APT не удалось установить python3. Подробности в журнале SSH.' 'APT could not install python3. See the SSH log.'
fi
python_ready || fail "В $ID ${VERSION_ID:-} требуется полный системный Python 3.8+" "Full system Python 3.8+ required on $ID ${VERSION_ID:-}"
printf 'SETUPVPS-READY\\n'
exec /usr/bin/python3 -u -B -c "$1"
"""
    .replace("SETUP_APT_WAIT_RU", APT_DAILY_WAIT)
    .replace("SETUP_APT_WAIT_EN", APT_DAILY_WAIT_EN)
    .replace("SETUP_APT_READY_RU", APT_DAILY_READY)
    .replace("SETUP_APT_READY_EN", APT_DAILY_READY_EN)
    .replace("APT_FETCH_FUNCTION", APT_FETCH_SH)
    .replace("FIRSTBOOT_CHECK", shlex.quote(FIRSTBOOT_WAIT_SH))
    .replace("DEBCONF_CHECK", shlex.quote(DEBCONF_WAIT))
    .replace("RESOLVED_CHECK", shlex.quote(RESOLVED_SH))
    .replace("BULLSEYE_404_PATTERN", BULLSEYE_MIRROR_404)
    .replace("BULLSEYE_ARCHIVE_SCRIPT", BULLSEYE_ARCHIVE_SH)
    .replace("UBUNTU_MIRROR_OPTIONS", UBUNTU_APT_MIRROR_SH)
)


def bootstrap_command(loader, apt_security_mirror):
    # Keep ssh.exe and the nested su command under the Windows command-line limit.
    # Decode separately from stdin, which carries authentication and the installer upload.
    script = base64.b64encode(gzip.compress(BOOTSTRAP_SH.encode("utf8"), mtime=0)).decode("ascii")
    unpack = ('export SETUPVPS_APT_SECURITY_MIRROR="$3"; '
              'script=$(printf %s "$1" | base64 -d | gzip -dc) && exec sh -c "$script" setup-vps "$2"')
    mode = {None: "auto", True: "1", False: "0"}[apt_security_mirror]
    return remote_command("sh", "-c", unpack, "setup-vps", script, loader, mode)


def send_tool_update(ssh, state, assets, log, errors, *, timeout=120, spawn=None, observed=None, install_socket=True):
    installation = str(uuid.UUID(state["installation"]))
    username = profiles.validate_username(state["username"])
    loader = """import json, sys
r = sys.stdin.buffer
ns = {"__name__": "provision"}
exec(compile(r.read(int(r.readline())), "provision.py", "exec"), ns)
try:
    ns["update_server_tools"](json.loads(r.readline()))
except Exception as exc:
    ns["event"](error=str(exc))
    sys.exit(1)
"""
    run_as_root = "printf 'SETUPVPS-TOOLS-READY\\n' && exec " + remote_command("/usr/bin/python3", "-IuB", "-c", loader)
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(/usr/bin/id -un)" = {shlex.quote(username)} && '
        f'test "$(/bin/cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '{authenticated}\\n' && exec /bin/su --login -c " + shlex.quote(run_as_root)
    )
    request = {"installation": installation, "username": username, "tools": assets}
    if observed is not None:
        request["observed"] = observed
    if install_socket:
        request["desktop_access_key"] = desktop_access_key(state["root"], installation)
    upload = wire_script((server.DIRECTORY / "provision.py").read_bytes()) + json.dumps(request).encode() + b"\n"
    start = spawn or subprocess.Popen
    with start([*ssh, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
               creationflags=openssh.NO_WINDOW) as proc, \
            openssh.ssh_deadline(proc, timeout):
        if not any(line.strip() == authenticated.encode("ascii") for line in proc.stdout):
            raise ValueError(tr(
                "VPS не подтвердил пользователя и идентификатор завершённой установки",
                "The VPS did not confirm the username and ID of the completed installation",
            ))
        proc.stdin.write(state["root"].encode("ascii") + b"\n")
        proc.stdin.flush()
        if not any(line.strip() == b"SETUPVPS-TOOLS-READY" for line in proc.stdout):
            raise ValueError(tr(
                "VPS не подтвердил вход через su под root",
                "The VPS did not confirm root access through su",
            ))
        output, _ = proc.communicate(upload)
    expected = tool_hashes({name: body.encode("utf8") for name, body in assets.items()})
    labels = {module: name for name, module in TOOL_COMMANDS.items()}
    reported_before = False
    confirmed = False
    for line in output.splitlines():
        if not line.startswith(b"SETUPVPS "):
            continue
        item = json.loads(line[len(b"SETUPVPS "):])
        if "error" in item:
            raise ValueError(item["error"])
        for key, title in (("tools_before", tr("До обновления", "Before update")),
                           ("tools_after", tr("После обновления", "After update"))):
            if key not in item:
                continue
            versions = item[key]
            if set(versions) != set(expected) or any(
                value is not None and not re.fullmatch(r"[0-9a-f]{64}", value)
                for value in versions.values()
            ):
                raise ValueError(tr(
                    "VPS вернул некорректные версии файлов",
                    "The VPS returned invalid file versions",
                ))
            if key == "tools_before":
                reported_before = True
            else:
                if not reported_before:
                    raise ValueError(tr(
                        "VPS не сообщил версии утилит до обновления",
                        "The VPS did not report tool versions before the update",
                    ))
                if versions != expected:
                    raise ValueError(tr(
                        "Установленные версии утилит отличаются от файлов на ПК",
                        "The installed tool versions differ from the files on this PC",
                    ))
                confirmed = True
            log.note(title + tr(
                " (SHA-256, первые 12 знаков)\n",
                " (SHA-256, first 12 characters)\n",
            ) + "\n".join(
                f"  {labels.get(name, name):14} {versions[name][:12] if versions[name] else tr('отсутствует', 'missing')}"
                for name in TOOL_FILES
            ))
    if proc.returncode or not confirmed:
        raise ValueError(tr(
            "VPS не подтвердил обновление утилит. Код SSH {}.",
            "The VPS did not confirm the tool update. SSH exit code: {}.",
        ).format(proc.returncode))


def update_tools(alias, supplied_host, log, *, unlock=None):
    if not profiles.SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    with profiles.alias_lock(private, alias):
        statepath = profiles.active_statepath(private, alias)
        if not statepath.is_file():
            raise ValueError(tr(
                "Для алиаса {} нет сохранённых данных установки",
                "No saved installation data for alias {}",
            ).format(alias))
        alias = statepath.stem
        state = profiles.read_state(statepath, protect_legacy=True, expected_host=supplied_host)
        if state.get("verified") is not True:
            raise ValueError(tr(
                "Для обновления утилит сначала завершите установку VPS",
                "Complete the VPS installation before updating its tools",
            ))
        host = profiles.normalize_ip(state["host"])
        if profiles.backup_directory(private, alias, state).exists():
            raise ValueError(tr(
                "Для этого алиаса прерван локальный откат",
                "Local rollback was interrupted for this alias",
            ))
        base_path = state.get("panel_path")
        log.hide(state["root"], state.get("user_password"), state.get("db"), state.get("panel_password"),
                 base_path if base_path != "/" else None)
        key = profiles.identity_relative(alias, state)
        identity = sshdir / key
        trust = profiles.trust_option(key, state) or "~/.ssh/known_hosts"
        pinfile = profiles.local_known_hosts(sshdir, trust)
        if not identity.is_file() or not pinfile.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ и файл known_hosts этой установки",
                "Restore the original SSH key and known_hosts file for this installation",
            ))
        with log.ssh_stderr() as errors:
            if unlock is not None:
                unlock(state, identity)
            elif openssh.usable_public_key(identity, errors).decode("ascii") != state.get("key"):
                raise ValueError(tr(
                    "SSH-ключ отличается от ключа этой установки",
                    "The SSH key differs from the installation key",
                ))
            if PANEL_APP not in installed_apps(state):
                if not openssh.check_key(host, state["ports"]["ssh"], identity, state["installation"], trust, errors,
                                 state=state, strict=True):
                    raise ValueError(tr("Не удалось подтвердить идентификатор VPS.",
                                        "Could not confirm the VPS installation ID."))
                log.note(tr("SSH проверен. Приложений с установленными серверными утилитами нет.",
                            "SSH verified. No applications with server tools are installed."))
                return
            ssh = openssh.pinned_connection(host, identity, pinfile, state)
            log.step(tr(
                "VPS · Обновление серверных утилит для {}",
                "VPS · Updating server tools for {}",
            ).format(alias))
            send_tool_update(ssh, state, server.read_assets(TOOL_FILES), log, errors)


def provision(
    args,
    host,
    identity,
    pub,
    state,
    statepath,
    config,
    key,
    trust,
    log,
    errors,
    expect_new_boot=None,
    resume=False,
    add_apps=None,
):
    desktop = getattr(args, "desktop", None)
    source = (server.DIRECTORY / "provision.py").read_bytes()
    app_ids = planned_apps(state)
    # Legacy OS updates can verify Speedtest without adding it to the VPS application record.
    deployment = app_ids if add_apps is None else parse_app_ids([
        *(set(installed_apps(state)) - {SPEEDTEST_APP}), *add_apps,
    ])
    payload_ids = app_ids if add_apps is None else add_apps
    asset_names = dict.fromkeys((*BASE_ASSETS, *(
        name for app_id in payload_ids for name in APPLICATIONS[app_id].server_assets if name in SERVER_ASSETS
    )))
    app_assets = {
        app_id: server.read_assets(name for name in APPLICATIONS[app_id].server_assets if name not in asset_names)
        for app_id in payload_ids
    }
    loader = "import sys; r=sys.stdin.buffer; n=int(r.readline()); BOOTSTRAP_SOURCE=r.read(n); exec(compile(BOOTSTRAP_SOURCE,'provision.py','exec'))"
    # Authenticate the provider's freshly installed host before sending the bootstrap profiles.password.
    options = (
        "ForwardAgent=no",
        "ControlPath=none",
        "StrictHostKeyChecking=accept-new" if desktop is not None else "StrictHostKeyChecking=ask",
        "ServerAliveInterval=20",
        "ServerAliveCountMax=6",
    )
    remote = [
        "ssh",
        "-T",
        *profiles.ssh_options(options),
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "BatchMode=yes" if desktop is not None and args.bootstrap_key
        and not desktop.settings["bootstrap_key_passphrase"] else "BatchMode=no",
        "-o",
        "ConnectTimeout=15",
        "-p",
        str(args.initial_port),
    ]
    if desktop is not None and not resume:
        remote[1:1] = ["-F", "none", *profiles.ssh_options(desktop.bootstrap_options())]
        if args.bootstrap_key:
            remote.extend(["-i", str(args.bootstrap_key)])
    elif profiles.uses_reference_options(state) or args.bootstrap_key:
        remote.extend(["-o", "IdentitiesOnly=yes", "-i", str(args.bootstrap_key or identity)])
    first_trust = profiles.ssh_file_value(profiles.installed_known_hosts(trust)) if desktop is not None else trust
    if first_trust:
        remote.extend(["-o", "UserKnownHostsFile=" + first_trust, "-o", "UpdateHostKeys=no"])
    elevate = (
        "" if args.bootstrap_user == "root" else 'sudo -n -- env SSH_CONNECTION="$SSH_CONNECTION" '
    )
    apt_security_mirror = saved_apt_mirror(state, adding=add_apps is not None)
    if add_apps is not None:
        installation = str(uuid.UUID(state["installation"]))
        username = profiles.validate_username(state["username"])
        authenticated = f"SETUPVPS-SU {installation}"
        bootstrap = "printf 'SETUPVPS-READY\\n' && exec " + remote_command(
            "/usr/bin/python3", "-IuB", "-c", loader
        )
        remote = openssh.pinned_connection(host, identity, profiles.installed_known_hosts(trust), state)
        remote.append(
            f'test "$(/usr/bin/id -un)" = {shlex.quote(username)} && '
            f'test "$(/bin/cat /etc/setup-vps-install-id)" = {installation} && '
            f"printf '{authenticated}\\n' && exec /bin/su --login -c " + shlex.quote(bootstrap)
        )
    elif resume:
        authenticated = "SETUPVPS-SU"
        bootstrap = bootstrap_command(loader, apt_security_mirror)
        remote = (openssh.pinned_connection(host, identity, profiles.installed_known_hosts(trust), state)
                  if desktop is not None else openssh.resume_connection(host, identity, trust, state))
        remote.append(
            "printf 'SETUPVPS-SU\\n' && exec su --whitelist-environment=SSH_CONNECTION --login -c "
            + shlex.quote(bootstrap)
        )
    else:
        authenticated = None
        bootstrap = bootstrap_command(loader, apt_security_mirror)
        remote.extend([args.bootstrap_user + "@" + host, elevate + bootstrap])
    requested_port = state.get("vpn_port")
    if add_apps is not None:
        requested_port = getattr(args, "vpn_port", None) or requested_port
    fields = ("installation", "username", "apps", "app_status", "base_verified", "ports", "speedtest")
    if add_apps is None or PANEL_APP in payload_ids:
        fields += ("root", "user_password", "panel_password", "db", "panel_path", "app_settings")
    request = {
        "state": {k: state[k] for k in fields if k in state},
        "pub": pub,
        "public_ip": host,
        "server_assets": server.read_assets(asset_names),
        "initial_port": args.initial_port,
        "vpn_port": (
            state.get("ports", {}).get("inbound", requested_port) if PANEL_APP in payload_ids else None
        ),
        "speedtest": SPEEDTEST_APP in payload_ids and not getattr(args, "skip_speedtest", False),
        "apt_security_mirror": apt_security_mirror,
        "bootstrap_user": args.bootstrap_user,
        "check_services": bool(availability.CURRENT.get()),
        "expect_new_boot": expect_new_boot,
        "resume": resume,
        "application_source": Path(catalog.__file__).read_text(encoding="utf8"),
        "application_assets": app_assets,
        "app_modules": {
            app_id: (server.DIRECTORY / (APPLICATIONS[app_id].server_module + ".py")).read_text(encoding="utf8")
            for app_id in payload_ids if APPLICATIONS[app_id].server_module
        },
    }
    if PANEL_APP in payload_ids:
        request["compose_yaml"] = app_assets[PANEL_APP]["compose.yaml"]
        plan = getattr(args, "recovery_plan", None)
        if plan:
            request["recovery"] = plan
            request["compose_yaml"] = server.recovery_template(plan["version"], request["compose_yaml"])
            if state["server_recovery"].get("speedtest") == "failed":
                request["speedtest"] = False
    if add_apps is not None:
        request.update(operation="add_apps", app_ids=list(add_apps))
    auth = desktop.bootstrap_environment() if desktop is not None and not resume else contextlib.nullcontext(None)
    process = None
    try:
        with auth as env:
            process = subprocess.Popen(remote, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                       env=env, creationflags=openssh.NO_WINDOW if desktop is not None or resume else 0)
            sent_password = False
            for line in process.stdout:
                if authenticated and line.rstrip() == authenticated.encode("ascii") and not sent_password:
                    process.stdin.write(state["root"].encode("ascii") + b"\n")
                    process.stdin.flush()
                    sent_password = True
                if line.rstrip() == b"SETUPVPS-READY":
                    if add_apps is not None and not sent_password:
                        raise ValueError(tr(
                            "VPS не подтвердил пользователя и идентификатор установки.",
                            "The VPS did not confirm the configured username and installation ID.",
                        ))
                    break
                if line.startswith(b"SETUPVPS-ERROR "):
                    raise ValueError(line[len(b"SETUPVPS-ERROR ") :].decode(errors="replace").strip())
            else:
                raise ValueError(
                    tr(
                        "VPS не подтвердил готовность к установке. Код SSH {}. Подробности входа в журнале.",
                        "The VPS did not confirm it is ready for installation. SSH exit code: {}. See the log for connection details.",
                    ).format(process.wait())
                )
        process.stdin.write(
            wire_script(source) + json.dumps(request, ensure_ascii=True).encode() + b"\n"
        )
        process.stdin.flush()
        completed = False
        reboot = None
        key_failure = None
        for line in process.stdout:
            if not line.startswith(b"SETUPVPS "):
                continue
            event = json.loads(line[len(b"SETUPVPS ") :])
            if event.get("check_services") is True:
                availability.respond(process)
            elif "progress" in event:
                log.step("VPS · " + event["progress"], phase=event.get("phase"))
            elif "info" in event:
                log.note(event["info"])
            elif "speedtest" in event:
                record_speedtest_result(statepath, state, log, event["speedtest"])
                args.skip_speedtest = "error" in event["speedtest"]
            elif "reboot" in event:
                reboot = str(uuid.UUID(event["reboot"]))
                if expect_new_boot or add_apps is not None:
                    raise ValueError(
                        tr(
                            "VPS повторно запросил перезагрузку вместо подтверждения нового boot_id",
                            "The VPS requested another reboot instead of confirming a new boot ID",
                        )
                    )
                if not decide_reboot(process, host, state, statepath, reboot, getattr(args, "reboot", None), log):
                    reboot = None
            elif event.get("deferred") is True and state.get("os_reboot_from") and not reboot:
                completed = True
            elif "system_ready" in event:
                record_updated_boot(statepath, state, event["system_ready"])
                log.note(tr(
                    "Обновление ОС и перезагрузка подтверждены.",
                    "Verified the OS update and reboot.",
                ))
            elif "port_rejected" in event:
                rejected = event["port_rejected"]
                if (rejected == {"app": PANEL_APP, "role": "inbound", "port": request["vpn_port"]}
                        and request["vpn_port"] is not None and "inbound" not in state.get("ports", {})):
                    state.pop("vpn_port", None)
                    state.get("app_settings", {}).get(PANEL_APP, {}).pop("vpn_port", None)
                    profiles.save_state(statepath, state)
            elif "ports" in event:
                ports = event["ports"]
                if add_apps is not None and "apps" in event:
                    reported = parse_app_ids(event["apps"])
                    if not set(deployment) <= set(reported) <= set(app_ids):
                        raise ValueError(tr("VPS вернул неожиданный список приложений.",
                                            "The VPS returned an unexpected application plan."))
                    deployment = reported
                if not valid_server_ports(ports, args.initial_port if add_apps is None else None, apps=deployment):
                    raise ValueError(tr(
                        "Сеанс установки вернул недопустимые порты",
                        "Invalid ports from bootstrap session",
                    ))
                verify_port_changes(state, ports, request, event.get("port_changes"), log)
                original = config.read_bytes() if config.exists() else b""
                saved = state.get("ports", {})
                allocated = {**saved, **ports}
                for app_id in deployment:
                    for local, remote_role in APPLICATIONS[app_id].forwards:
                        if remote_role in ports and local not in allocated:
                            allocated[local] = local_port(original, set(allocated.values()), config)
                if saved != allocated:
                    state["ports"] = allocated
                    if request["vpn_port"] is not None or event.get("port_changes"):
                        request["vpn_port"] = ports["inbound"]
                        if "desktop" in state:
                            state["desktop"]["vpn_port"] = ports["inbound"]
                        state["vpn_port"] = ports["inbound"]
                        state.setdefault("app_settings", {}).setdefault(PANEL_APP, {})["vpn_port"] = ports["inbound"]
                    profiles.save_state(statepath, state)
                description = f"VPS {host}, SSH {ports['ssh']}"
                if PANEL_APP in deployment:
                    description += f", 3x-ui {ports['panel']}, Xray TCP {ports['inbound']}"
                log.note(description)
                if add_apps is None:
                    profiles.merged_config(original, args.alias, host, key, state["ports"], state, config)
                elif any(APPLICATIONS[app].forwards for app in add_apps):
                    profiles.merge_application_forwards(original, args.alias, state, deployment)
                process.stdin.write(b"PORTS OK\n")
                process.stdin.flush()
            elif event.get("recovery_ready") is True:
                if not request.get("recovery") or resume or not args.confirm_recovery():
                    raise ValueError(tr("Установка не подтверждена. Доступ провайдера сохранён.",
                                        "Setup was not confirmed. Provider access is unchanged."))
                process.stdin.write(b"RECOVERY OK\n")
                process.stdin.flush()
            elif "check_port" in event:
                port = event["check_port"]
                if port != state["ports"]["ssh"]:
                    raise ValueError(tr("Недопустимый порт для проверки SSH", "Invalid SSH check port"))
                with profiles.lock_file(statepath.parent / "known-hosts.lock"):
                    trust_dir = (
                        profiles.local_known_hosts(Path.home() / ".ssh", trust).parent
                        if trust
                        else identity.parent
                    )
                    openssh.remember_host(trust_dir, host, port, event["host_key"])
                check = (tr("Итоговая проверка ключа", "Final key check") if event.get("final")
                         else tr("Предварительная проверка ключа", "Preliminary key check"))
                log.step(tr("SSH · {} {} на порту {}", "SSH · {} for {} on port {}").format(check, state["username"], port))
                try:
                    ok = openssh.check_key(
                        host, port, identity, trust=trust, stderr=errors, log=log, state=state,
                        secured=True, strict=desktop is not None,
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    ok = False
                    log.write("SSH", str(exc))
                if ok and event.get("final") is True:
                    state["cutover"] = True
                    profiles.save_state(statepath, state)
                process.stdin.write(b"OK\n" if ok else b"FAIL\n")
                process.stdin.flush()
                if not ok:
                    key_failure = tr(
                        "VPS не подтвердил выполнение команды от {} на порту {}. Сообщения SSH приведены в журнале.",
                        "The VPS did not confirm the command ran as {} on port {}. See the log for SSH messages.",
                    ).format(state['username'], port)
                    log.note(key_failure)
            elif event.get("handoff") is True and not resume:
                # The server can revert to the provider login until the next connection confirms UFW.
                completed = True
            elif event.get("secured") is True:
                state["ssh_secured"] = True
                profiles.save_state(statepath, state)
                if not resume:
                    completed = True
            elif (resume or add_apps is not None) and event.get("applied") is True:
                completed = True
            elif "error" in event:
                if event.get("location"):
                    log.write(tr("КОД VPS", "VPS CODE"), event["location"])
                raise ValueError((key_failure + "\n" if key_failure else "") + event["error"])
        code = process.wait()
        if reboot and (code == 0 or code in SSH_DISCONNECT_CODES):
            return reboot
        if key_failure:
            raise ValueError(key_failure)
        if code != 0 or not completed:
            raise ValueError(
                tr(
                    "SSH завершился с кодом {}. VPS не подтвердил окончание установки.",
                    "SSH exited with code {}. The VPS did not confirm that installation finished.",
                ).format(code)
            )
    except BrokenPipeError as exc:
        if process is None:
            raise
        code = process.wait(timeout=10)
        raise ValueError(tr(
            "Связь с установщиком VPS прервалась. Код SSH {}.",
            "Lost the connection to the VPS installer. SSH exit code: {}.",
        ).format(code)) from exc
    finally:
        if process is not None:
            with contextlib.suppress(BrokenPipeError, OSError):
                process.stdin.close()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            process.stdout.close()


def application_settings(app_ids, settings, *, initial_port=None):
    """Validate supplied settings without generating or changing a saved plan."""
    result = {}
    for app_id, values in (settings or {}).items():
        if app_id not in app_ids:
            raise ValueError(tr("Параметры требуют выбора {}.", "These settings require selecting {}.").format(app_id))
        fields = {setting.key: setting for setting in APPLICATIONS[app_id].settings}
        selected = result.setdefault(app_id, {})
        for key, value in values.items():
            field = fields.get(key)
            if field is None:
                raise ValueError(tr("Неизвестный параметр {}.", "Unknown setting {}.").format(key))
            if value is None or value == "":
                continue
            if field.kind == "port":
                if isinstance(value, str) and value.isascii() and value.isdecimal():
                    value = int(value)
                if (type(value) is not int or not 1 <= value <= 65535 or value == initial_port
                        or (app_id == PANEL_APP and value == SUBSCRIPTION_PORT)):
                    raise ValueError(tr(
                        "Выберите свободный TCP-порт от 1 до 65535.",
                        "Choose an available TCP port from 1 to 65535.",
                    ))
            if app_id == PANEL_APP and key == "panel_path":
                value = normalize_panel_path(value)
            selected[key] = value
    return result


def requested_app_settings(args, app_ids, *, initial_port=None):
    settings = {app_id: dict(values) for app_id, values in (getattr(args, "app_settings", None) or {}).items()}
    for key in ("panel_path", "vpn_port"):
        value = getattr(args, key, None)
        if value not in (None, ""):
            settings.setdefault(PANEL_APP, {})[key] = value
    return application_settings(app_ids, settings, initial_port=initial_port)


def prepare_app_credentials(state, app_id, settings):
    settings = dict(settings)
    if app_id == PANEL_APP:
        if "panel_path" not in settings:
            segment = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
            settings["panel_path"] = f"/{segment}/"
        state["panel_path"] = settings["panel_path"]
        state["db"] = secrets.token_hex(26)
        state["panel_password"] = profiles.password()
        if "vpn_port" in settings:
            state["vpn_port"] = settings["vpn_port"]
    state.setdefault("app_settings", {})[app_id] = settings


class LocalForwardConflict(ValueError):
    def __init__(self, port):
        self.port = port
        super().__init__(tr("Локальный порт {} уже используется другим перенаправлением SSH.",
                            "Another SSH forward uses local port {}.").format(port))


def overlaps_loopback(bind, addresses):
    if bind.lower() in addresses:
        return True
    try:
        resolved = socket.getaddrinfo(bind, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return False
    return any(sockaddr[0] in addresses for _, _, _, _, sockaddr in resolved)


def verify_alias_config(alias, state, app_ids, *, candidate=None):
    effective = openssh.ssh_config(alias) if candidate is None else openssh.ssh_config(alias, candidate)
    ports = state["ports"]
    expected = {"hostname": state["host"], "user": state["username"], "port": str(ports["ssh"])}
    forwards = {item.replace("[", "").replace("]", "") for item in effective.get("localforward", [])}
    required = app_forwards(ports, app_ids)
    if (any(effective.get(key, [None])[0] != value for key, value in expected.items())
            or any(profiles.forward_directive(state, local, remote) not in forwards
                   for local, remote in required)):
        raise ValueError(tr(
            "Неожиданные параметры SSH на ПК. Проверьте ssh -G ",
            "Unexpected effective local SSH config. Check ssh -G ",
        ) + alias)
    dynamic = set(effective.get("dynamicforward", ()))
    if candidate is not None and required:
        # ssh -F omits the system config. Existing listeners still apply after this additive edit.
        current = openssh.ssh_config(alias)
        forwards.update(item.replace("[", "").replace("]", "") for item in current.get("localforward", ()))
        dynamic.update(current.get("dynamicforward", ()))
    listeners = [entry.split(maxsplit=1) for entry in forwards]
    listeners.extend((entry.replace("[", "").replace("]", ""), None) for entry in dynamic)
    bind_addresses = {"", "*", "localhost", "0.0.0.0", "127.0.0.1"}
    if profiles.uses_reference_options(state):
        bind_addresses.update(("::", "::1"))
    for local, remote in required:
        for source, target in listeners:
            address, _, port = source.rpartition(":")
            if port == str(local) and target != f"127.0.0.1:{remote}" and overlaps_loopback(address, bind_addresses):
                raise LocalForwardConflict(local)


def verify_alias_login(alias, state, errors, *, require_updated_boot=False):
    options = ("BatchMode=yes", "StrictHostKeyChecking=yes", "ControlPath=none",
               "ForwardAgent=no", "ClearAllForwardings=yes", "ConnectTimeout=12")
    status = "id -un && cat /etc/setup-vps-install-id /proc/sys/kernel/random/boot_id"
    if require_updated_boot:
        status += " /etc/setup-vps-os-update-v1"
    result = subprocess.run(
        ["ssh", "-T", *profiles.ssh_options(options), alias, status],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
        timeout=30, check=False, creationflags=openssh.NO_WINDOW,
    )
    lines = result.stdout.decode("utf8", errors="replace").splitlines()
    if result.returncode or len(lines) < 3 or lines[:2] != [state["username"], state["installation"]]:
        raise ValueError(tr(
            "SSH-алиас не подтвердил пользователя, установку и загрузку VPS.",
            "The SSH alias did not confirm the VPS user, installation and boot.",
        ))
    if require_updated_boot and not updated_boot(lines[1:], state["installation"]):
        raise ValueError(tr(
            "VPS не подтвердил перезагрузку после обновления ОС.",
            "The VPS did not confirm it rebooted after the OS update.",
        ))


def verify_panel_access(alias, host, ports, base_path, log, *, retry=False, retry_timeouts=False, pinfile=None,
                        connection=None):
    log.step(tr(
        "ПК · Проверка ответа порта панели по публичному адресу VPS",
        "PC · Checking the panel port on the public VPS address",
    ))
    unclear = check_private_panel(host, ports["panel"], ports["local"], base_path)
    if unclear:
        log.note(
            unclear
            + tr(
                " Проверяю слушающие сокеты и доступность порта на сетевых интерфейсах самого VPS.",
                " Checking listening sockets and port access on the VPS network interfaces.",
            )
        )
    log.step(tr("ПК · Проверка панели через SSH-туннель", "PC · Checking the panel through the SSH tunnel"),
             phase="tunnel")
    with log.ssh_stderr() as errors:
        deadline = time.monotonic() + 150
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(tr(
                    "Истекло время проверки панели через SSH-туннель",
                    "The panel check through the SSH tunnel timed out",
                ))
            try:
                verify_tunnel(
                    alias, ports, base_path, stderr=errors, check_binding=bool(unclear),
                    timeout=min(TUNNEL_CHECK_TIMEOUT, remaining),
                    pinfile=pinfile,
                    **({"connection": connection} if connection is not None else {}),
                )
                break
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                first_install_timeout = retry_timeouts and isinstance(
                    exc, (TimeoutError, socket.timeout, subprocess.TimeoutExpired)
                )
                if not (retry or first_install_timeout) or time.monotonic() + 4 >= deadline:
                    raise
                time.sleep(4)
    if unclear:
        log.note(
            tr(
                "VPS подтвердил изоляцию порта панели. Через SSH-туннель получен ответ HTTP 200.",
                "The VPS confirmed that the panel port is isolated. The panel returned HTTP 200 through the SSH tunnel.",
            )
        )


def saved_app_settings(state, app_id):
    saved = state.get("app_settings", {}).get(app_id, {}).copy()
    if app_id == PANEL_APP:
        saved["panel_path"] = state.get("panel_path")
        saved["vpn_port"] = state.get("ports", {}).get("inbound", state.get("vpn_port"))
    return saved


def check_saved_app_settings(state, app_id, settings):
    saved = saved_app_settings(state, app_id)
    if app_id == PANEL_APP and any(role == "inbound" and old == settings.get("vpn_port")
                                   for role, old, _ in state.get("port_changes", [])):
        settings = dict(settings, vpn_port=saved.get("vpn_port"))
    if any(saved.get(key) != value for key, value in settings.items()
           if not (app_id == PANEL_APP and key == "vpn_port" and saved.get(key) is None
                   and state.get("app_status", {}).get(app_id) == "pending")):
        raise ValueError(tr(
            "Для {} уже сохранены другие параметры. Повторите команду с прежними параметрами.",
            "Different settings were saved for {}. Rerun with the saved settings.",
        ).format(APPLICATIONS[app_id].name))


def add_applications(alias, requested, log, *, app_settings=None, unlock=None, expected_installation=None,
                     apt_security_mirror=None, guard=None, expected_host=None, check_tcp=None):
    """Extend a verified profile and finish any pending checks for the requested apps."""
    if not profiles.SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    requested = parse_app_ids(requested)
    sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    config = sshdir / "config"
    with installation_profile(private, alias, guard) as (statepath, state):
        if not statepath.is_file():
            raise ValueError(tr("Не найден профиль {}.", "No profile found for {}.").format(alias))
        alias = statepath.stem
        state.update(profiles.read_state(statepath, protect_legacy=True, expected_installation=expected_installation,
                                         expected_host=expected_host))
        if not state.get("verified") or state.get("os_reboot_from"):
            raise ValueError(tr("Сначала завершите настройку VPS.", "Complete VPS setup first."))
        if profiles.backup_directory(private, alias, state).exists():
            raise ValueError(tr("Для этого алиаса прерван локальный откат.",
                                "Local rollback was interrupted for this alias."))
        settings = application_settings(requested, app_settings, initial_port=state["ports"]["ssh"])
        saved = planned_apps(state)
        present = installed_apps(state)
        for app_id in requested:
            if app_id in saved:
                check_saved_app_settings(state, app_id, settings.get(app_id, {}))
        # A CLI can be removed or installed manually between runs. Recheck it on explicit requests.
        additions = tuple(app_id for app_id in requested if app_id not in present or app_id in (SPEEDTEST_APP, catalog.DOCKER_APP))
        if not additions:
            return state

        host = profiles.normalize_ip(state["host"])
        key = profiles.identity_relative(alias, state)
        identity = sshdir / key
        trust = profiles.trust_option(key, state)
        pinfile = profiles.local_known_hosts(sshdir, trust or "~/.ssh/known_hosts")
        for path in (identity, pinfile):
            profiles.plain_path(path)
        if not identity.is_file() or not pinfile.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ и файл known_hosts этой установки",
                "Restore the original SSH key and known_hosts file for this installation",
            ))
        log.step(tr("ПК · Проверка сохранённого SSH-профиля", "PC · Checking the saved SSH profile"),
                 phase="profile")
        with log.ssh_stderr() as errors:
            if unlock is not None:
                unlock(state, identity)
            elif openssh.usable_public_key(identity, errors).decode("ascii") != state.get("key"):
                raise ValueError(tr("SSH-ключ отличается от ключа этой установки",
                                    "The SSH key differs from the installation key"))
            verify_alias_config(alias, state, present)
            verify_alias_login(alias, state, errors)
            status = state.setdefault("app_status", {})
            status.update(dict.fromkeys(present, "verified"))
            state["apps"] = list(parse_app_ids((*saved, *additions)))
            if apt_security_mirror is not None:
                state["add_apps_apt_security_mirror"] = "regional" if apt_security_mirror else "configured"
            state["base_verified"] = True
            if SPEEDTEST_APP in additions:
                set_speedtest_status(state, "pending")
            for app_id in additions:
                if app_id not in saved:
                    prepare_app_credentials(state, app_id, settings.get(app_id, {}))
                status.setdefault(app_id, "pending")
            path = state.get("panel_path")
            log.hide(state["root"], state.get("user_password"), state.get("db"), state.get("panel_password"),
                     path if path != "/" else None)
            profiles.save_state(statepath, state)
            args = SimpleNamespace(alias=alias, initial_port=22, bootstrap_key=None, bootstrap_user="root",
                                   vpn_port=settings.get(PANEL_APP, {}).get("vpn_port"))
            with availability.ServiceChecks(host, check_tcp, log):
                provision(args, host, identity, state["key"], state, statepath, config, key, trust, log, errors,
                          resume=True, add_apps=additions)

        # Only the version event can verify Speedtest. An applied base or panel is not proof.
        if SPEEDTEST_APP in additions:
            if state.get("speedtest_status") == "pending":
                record_speedtest_result(statepath, state, log, {})
            additions = tuple(app for app in additions if app != SPEEDTEST_APP)
            if not additions:
                if "add_apps_apt_security_mirror" in state and installed_apps(state) == planned_apps(state):
                    state.pop("add_apps_apt_security_mirror")
                    profiles.save_state(statepath, state)
                return state
        status.update(dict.fromkeys(additions, "installed"))
        profiles.save_state(statepath, state)
        active = parse_app_ids((*present, *additions))
        log.step(tr("ПК · Проверка перенаправлений SSH", "PC · Checking SSH forwarding"), phase="alias")
        probed_local = None
        reassigned = False
        while True:
            with profiles.lock_file(private / "ssh-config.lock"):
                original = config.read_bytes()
                updated = profiles.merge_application_forwards(original, alias, state, active)
                try:
                    if updated == original:
                        verify_alias_config(alias, state, active)
                    else:
                        with tempfile.TemporaryDirectory(prefix="setupvps-config-", dir=config.parent) as staging:
                            candidate = Path(staging) / "config"
                            profiles.atomic(candidate, updated)
                            verify_alias_config(alias, state, active, candidate=candidate)
                except LocalForwardConflict as conflict:
                    ports = state["ports"]
                    if PANEL_APP not in additions or conflict.port != ports["local"] or reassigned:
                        raise
                    ports["local"] = local_port(original, set(ports.values()), config)
                    profiles.save_state(statepath, state)
                    reassigned = True
                    continue
                if PANEL_APP not in additions or probed_local == state["ports"]["local"]:
                    if updated != original:
                        profiles.atomic(config, updated)
                    status.update(dict.fromkeys(additions, "verified"))
                    if all(status.get(app_id) == "verified" for app_id in planned_apps(state)):
                        state.pop("add_apps_apt_security_mirror", None)
                    profiles.save_state(statepath, state)
                    break
            # The network probe can take minutes. Check the latest config again before publishing.
            connection = openssh.pinned_connection(host, identity, pinfile, state, forwarding=True)
            verify_panel_access(alias, host, state["ports"], saved_panel_path(state), log, connection=connection)
            probed_local = state["ports"]["local"]
        if state.get("speedtest_status") != "failed":
            log.note(tr("Приложения установлены и проверены.", "Applications installed and verified."))
        return state
