"""Set up one fresh VPS from the workstation using its OpenSSH client."""

import argparse
import base64
import contextlib
import ctypes
import glob
import hashlib
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import stat
import string
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path
from panel_probe import check_panel_token

from provision import (
    APT_DAILY_READY,
    APT_DAILY_WAIT,
    BULLSEYE_ARCHIVE_SH,
    BULLSEYE_MIRROR_404,
    SERVER_ASSETS,
    TOOL_COMMANDS,
    TOOL_FILES,
    normalize_panel_path,
    saved_panel_path,
    tool_hashes,
    valid_server_ports,
)
from setup_log import RunLog

HERE = Path(__file__).resolve().parent
# OpenSSH uses -1 when the peer closes without an exit status: 8 bits on POSIX, 32 on Windows.
SSH_DISCONNECT_CODES = (255, 0xFFFFFFFF)
TUNNEL_CHECK_TIMEOUT = 60
ALIAS_SSH_OPTIONS = (
    "StrictHostKeyChecking=no",
    "ForwardAgent=yes",
    "IdentitiesOnly=yes",
    "AddKeysToAgent=yes",
    "ServerAliveInterval=60",
    "ServerAliveCountMax=1200",
)
ALIAS_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,55}(?<!\.)"
SAFE_ALIAS = re.compile(ALIAS_PATTERN + r"\Z")
INSTANCE_KEY = re.compile(r"vps-setup/instances/[0-9a-f-]{36}/ssh_" + ALIAS_PATTERN + r"\Z")
LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,65}\Z")
MISSING_PANEL_PATH = (
    "URL 3x-ui не сохранён. Скопируйте из прежнего полного URL путь после номера порта "
    "и повторите команду установки с --panel-path и этим путём."
)


def validate_username(name):
    if not isinstance(name, str) or not LOGIN.fullmatch(name) or name == "root":
        raise ValueError(
            "Имя пользователя ОС и 3x-ui: до 32 символов a–z, 0–9, _ и -, первый символ — буква или _. Имя root зарезервировано."
        )
    return name


def identity_relative(alias, state):
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError("Недопустимый SSH-алиас")
    if "layout" not in state:
        return "ssh_" + alias
    if state["layout"] == 3:
        sshdir = Path.home() / ".ssh"
        config = sshdir / "config"
        if config.is_file():
            _, owned = split_managed_block(config.read_bytes(), alias, state)
            match = re.search(rb"(?mi)^\s*IdentityFile[ \t]+~/\.ssh/([\w.-]+)[ \t]*\r?$", owned)
            if match and KEY_NAME.fullmatch(match[1].decode("ascii")):
                return match[1].decode("ascii")
        expected = state.get("key", "").encode("ascii").split()[:2]
        matches = [
            p.stem
            for p in sshdir.glob("*.pub")
            if KEY_NAME.fullmatch(p.stem)
            and len(expected) == 2
            and p.read_bytes().split()[:2] == expected
        ]
        if len(matches) == 1:
            return matches[0]
        raise ValueError(
            "Восстановите блок SSH-алиаса с IdentityFile или публичную часть исходного общего ключа в ~/.ssh."
        )
    if state["layout"] not in (2, 4):
        raise ValueError("Неизвестный формат локального состояния SetupVPS")
    instance = str(uuid.UUID(state["installation"]))
    return f"vps-setup/instances/{instance}/ssh_{alias}"


def trust_option(key, state=None):
    if state and state.get("layout") == 3:
        instance = uuid.UUID(state["installation"])
        return f"~/.ssh/vps-setup/instances/{instance}/known_hosts"
    if INSTANCE_KEY.fullmatch(key):
        folder = key.rsplit("/", 1)[0]
        return f"~/.ssh/{folder}/known_hosts"
    return None


def local_known_hosts(sshdir, trust):
    return sshdir / Path(trust).relative_to("~/.ssh")


def uses_reference_options(state):
    return state is not None and state.get("layout") in (3, 4)


def password():
    groups = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@%+,-._="]
    chars = [secrets.choice(g) for g in groups]
    chars.extend(secrets.choice("".join(groups)) for _ in range(36 - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def atomic(path, data, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + "-")
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name != "nt":
                os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def dpapi(data, encrypt):
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    buf = ctypes.create_string_buffer(data)
    src = Blob(len(data), ctypes.cast(buf, ctypes.c_void_p))
    dst = Blob()
    fn = (
        ctypes.windll.crypt32.CryptProtectData
        if encrypt
        else ctypes.windll.crypt32.CryptUnprotectData
    )
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(dst.data, dst.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(dst.data))


def save_state(path, data):
    raw = json.dumps(data).encode()
    atomic(path, b"DPAPI\n" + dpapi(raw, True) if os.name == "nt" else raw)


def read_state(path):
    raw = path.read_bytes()
    if os.name == "nt":
        if not raw.startswith(b"DPAPI\n"):
            raise ValueError("Unexpected credentials file format")
        raw = dpapi(raw[6:], False)
    state = json.loads(raw)
    if "username" not in state and "installation" in state and "root" in state:
        # Older versions used the actual OS login as the field name for its password.
        fields = {
            "host",
            "root",
            "db",
            "installation",
            "layout",
            "ports",
            "key",
            "verified",
            "cutover",
            "config_existed",
            "os_update_boot",
            "os_reboot_from",
        }
        names = [
            name
            for name in state.keys() - fields
            if LOGIN.fullmatch(name)
            and isinstance(state[name], str)
            and re.fullmatch(r"[A-Za-z0-9!@%+,._=-]{36}", state[name])
        ]
        if len(names) != 1:
            raise ValueError("Не удалось определить сохранённый логин из старого файла установки.")
        state["username"] = names[0]
        state["user_password"] = state.pop(names[0])
    if "username" in state:
        validate_username(state["username"])
    return state


@contextlib.contextmanager
def lock_file(path):
    with path.open("a+b") as handle:
        if os.name == "nt":
            import msvcrt

            if not handle.tell():
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def alias_lock(private, alias):
    name = alias.lower()
    # Keep the existing locks for ordinary aliases and reserve the two shared locks.
    if name in ("ssh-config", "known-hosts"):
        name = "." + name
    return lock_file(private / (name + ".lock"))


def ssh_options(options):
    return [arg for option in options for arg in ("-o", option)]


def alias_block(alias, host, key, ports, state):
    if not SAFE_ALIAS.fullmatch(alias) or not (
        KEY_NAME.fullmatch(key) or INSTANCE_KEY.fullmatch(key)
    ):
        raise ValueError("Invalid SSH alias or key name")
    ipaddress.ip_address(host)
    username = validate_username(state["username"])
    trust = trust_option(key, state)
    pin = f"    UserKnownHostsFile {trust}\n    UpdateHostKeys no\n" if trust else ""
    if uses_reference_options(state):
        options = "".join(
            "    " + option.replace("=", " ", 1) + "\n" for option in ALIAS_SSH_OPTIONS
        )
        return (
            f"# SetupVPS {alias}\nHost {alias}\n    HostName {host}\n    User {username}\n"
            f"    Port {ports['ssh']}\n    IdentityFile ~/.ssh/{key}\n"
            f"{options}{pin}    BatchMode yes\n    GatewayPorts no\n    ExitOnForwardFailure yes\n"
            f"    LocalForward {ports['local']} 127.0.0.1:{ports['panel']}\nHost *\n# End SetupVPS {alias}\n"
        )
    return (
        f"# SetupVPS {alias}\nHost {alias}\n    HostName {host}\n    User {username}\n"
        f"    Port {ports['ssh']}\n    IdentityFile ~/.ssh/{key}\n    IdentitiesOnly yes\n"
        "    PreferredAuthentications publickey\n    ForwardAgent no\n    StrictHostKeyChecking yes\n"
        f"{pin}"
        f"    LocalForward 127.0.0.1:{ports['local']} 127.0.0.1:{ports['panel']}\n"
        "    ExitOnForwardFailure yes\n    ServerAliveInterval 60\n"
        + ("Host *\n" if trust else "")
        + f"# End SetupVPS {alias}\n"
    )


def merged_config(original, alias, host, key, ports, state, config_path=None):
    if original.startswith(b"\xef\xbb\xbf"):
        raise ValueError("SSH config has a UTF-8 BOM; OpenSSH expects plain UTF-8")
    raw = original.decode("utf8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    block = alias_block(alias, host, key, ports, state)
    if block in text:
        return original
    if alias.casefold() in configured_aliases(config_path, text):
        raise ValueError(f"SSH alias {alias} already exists")
    # Prepend to win scalar options over wildcard defaults; reset context for old global directives.
    return (
        block.replace("\n", newline)
        + ("Host *" + newline if original and not trust_option(key, state) else "")
    ).encode() + original


def ssh_path(word):
    home = Path.home()
    expanded = os.path.expandvars(word.replace("%d", str(home)))
    if expanded.startswith(("~/", "~\\")):
        return home / expanded[2:]
    return Path(os.path.expanduser(expanded))


def ssh_directives(path, text=None):
    """Read declarations, resolving relative user Includes from ~/.ssh, also when nested."""
    sshdir = path.parent if path is not None else None
    seen = set()

    def read_file(file, config=None):
        if file is not None:
            resolved = file.resolve()
            if resolved in seen or (config is None and not file.is_file()):
                return
            seen.add(resolved)
            if config is None:
                config = file.read_text(encoding="utf-8")
        for line in config.splitlines():
            match = re.match(
                r"^\s*(Host|Include|IdentityFile|LocalForward)(?:\s*=\s*|\s+)(.*)$",
                line,
                re.IGNORECASE,
            )
            if not match:
                continue
            lexer = shlex.shlex(match[2], posix=True)
            lexer.whitespace_split = True
            lexer.escape = ""  # Keep backslashes in Windows Include paths.
            words = list(lexer)
            keyword = match[1].lower()
            if keyword != "include":
                yield keyword, words
            elif sshdir is not None:
                for word in words:
                    for found in sorted(glob.glob(str(sshdir / ssh_path(word)))):
                        yield from read_file(Path(found))

    yield from read_file(path, text)


def configured_aliases(path, text=None):
    """Return the concrete names declared by Host, preserving their original spelling."""
    aliases = {}
    for keyword, words in ssh_directives(path, text):
        if keyword != "host":
            continue
        exclusions = [
            re.escape(word[1:]).replace(r"\*", ".*").replace(r"\?", ".")
            for word in words
            if word.startswith("!")
        ]
        for name in words:
            if (
                name
                and not name.startswith(("!", "-"))
                and not any(c in name for c in "*?")
                and not any(re.fullmatch(pattern, name, re.IGNORECASE) for pattern in exclusions)
            ):
                aliases.setdefault(name.casefold(), name)
    return aliases


def add_alias(path, alias, host, key, ports, state):
    old = path.read_bytes() if path.exists() else b""
    new = merged_config(old, alias, host, key, ports, state, path)
    if new != old:
        atomic(path, new)


def backup_directory(private, alias, state):
    return private / "rollback" / f"{alias}-{uuid.UUID(state['installation'])}"


def active_statepath(private, alias):
    matches = [p for p in private.glob("*.state") if p.stem.casefold() == alias.casefold()]
    if len(matches) > 1:
        raise ValueError("Найдено несколько состояний с одинаковым SSH-алиасом")
    return matches[0] if matches else private / (alias + ".state")


def plain_path(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"Проверьте путь {path}: это ссылка или точка перенаправления")


def split_managed_block(raw, alias, state):
    lines = raw.splitlines(keepends=True)
    start = f"# SetupVPS {alias}".encode()
    end = f"# End SetupVPS {alias}".encode()
    starts = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") == start]
    ends = [i for i, line in enumerate(lines) if line.rstrip(b"\r\n") == end]
    if not starts and not ends:
        return raw, b""
    if len(starts) != 1 or len(ends) != 1 or starts[0] >= ends[0]:
        raise ValueError(
            f"В .ssh/config повреждены границы блока SetupVPS {alias}. Проверьте обе строки-маркера."
        )
    first, last = starts[0], ends[0] + 1
    section = b"".join(lines[first:last])
    # Refuse to move unrelated Host, Match or Include directives into the archive.
    scopes = [
        line.strip().lower()
        for line in lines[first + 1 : last - 1]
        if re.match(rb"\s*(?:host|match|include)(?:\s|=)", line, re.IGNORECASE)
    ]
    owned_scopes = [b"host " + alias.encode().lower()]
    if state.get("layout") in (2, 3, 4):
        owned_scopes.append(b"host *")
    if scopes != owned_scopes:
        raise ValueError(
            f"В блоке SetupVPS {alias} изменены границы настроек Host. Проверьте .ssh/config."
        )
    return b"".join(lines[:first] + lines[last:]), section


def verify_legacy_key(key, archived, state, log):
    expected = state.get("key", "").split()[:2]
    pub = Path(str(key) + ".pub")
    private_copy = key if key.exists() else archived / key.name
    public_copy = pub if pub.exists() else archived / pub.name
    if not private_copy.exists() and not public_copy.exists():
        return
    if len(expected) != 2:
        raise ValueError(
            "В старом состоянии отсутствует публичный ключ для сверки. Выполните откат без --archive-legacy-key."
        )
    if public_copy.exists() and public_copy.read_text().split()[:2] != expected:
        raise ValueError(
            f"Публичный ключ {public_copy} отличается от сохранённого. Откат с переносом ключа остановлен."
        )
    if private_copy.exists():
        with log.ssh_stderr() as errors:
            derived = usable_public_key(private_copy, errors).decode("ascii")
        if derived.split()[:2] != expected:
            raise ValueError(
                f"Закрытый ключ {private_copy} не соответствует сохранённому публичному ключу."
            )


def rollback_local(alias, host, log, archive_legacy_key=False):
    sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    log.step(f"ПК · Откат локальной установки {alias}")
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError("Недопустимый алиас для отката")
    with alias_lock(private, alias):
        active = active_statepath(private, alias)
        alias = active.stem
        plain_path(active)
        if not active.exists():
            if alias.casefold() in configured_aliases(sshdir / "config"):
                log.note(
                    f"Алиас {alias} задан в SSH-конфиге. Для него нет локальной установки SetupVPS для отката."
                )
            else:
                log.note(f"Для {alias} активная установка отсутствует. Можно начать новую.")
            return
        state = read_state(active)
        if host and str(ipaddress.ip_address(host)) != state["host"]:
            raise ValueError("Указанный IP отличается от сохранённого для этого алиаса")
        archive = backup_directory(private, alias, state)
        shared = state.get("layout") == 3
        relative = "" if shared else identity_relative(alias, state)
        key = sshdir / relative if relative else None
        pub = Path(str(key) + ".pub") if key else None
        config = sshdir / "config"
        include_legacy = archive / "include-legacy-key"
        for path in (archive.parent, archive, archive / "ssh", include_legacy, config):
            plain_path(path)
        managed = state.get("layout") in (2, 3, 4)
        trust = trust_option(relative, state)
        known_hosts = local_known_hosts(sshdir, trust) if trust else None
        archive_legacy_key = not shared and (archive_legacy_key or include_legacy.is_file())
        if managed:
            for path in (known_hosts.parent.parent, known_hosts.parent, known_hosts):
                plain_path(path)
            if not shared:
                plain_path(key)
                plain_path(pub)
        elif archive_legacy_key:
            for path in (
                key,
                pub,
                archive / "ssh" / key.name,
                archive / "ssh" / pub.name,
            ):
                plain_path(path)
        with lock_file(private / "ssh-config.lock"):
            old = config.read_bytes() if config.exists() else b""
            rest, block = split_managed_block(old, alias, state)
            if block and managed and "config_existed" not in state:
                raise ValueError(
                    f"Установка ещё не записывала Host {alias}. Проверьте найденный блок в {config}."
                )
            if not block and alias.casefold() in configured_aliases(config, old.decode("utf8")):
                raise ValueError(
                    f"Имя {alias} занято пользовательским блоком в {config}. Чтобы освободить имя, переименуйте этот блок и повторите откат."
                )
            if archive_legacy_key and not managed:
                for kind, names in ssh_directives(config, rest.decode("utf8")):
                    if (
                        kind == "identityfile"
                        and names
                        and ssh_path(names[0]).resolve() == key.resolve()
                    ):
                        log.note(
                            f"Общий ключ {key} используется другими настройками SSH и остаётся на месте."
                        )
                        archive_legacy_key = False
                        break
                if archive_legacy_key:
                    verify_legacy_key(key, archive / "ssh", state, log)
            archive.mkdir(mode=0o700, parents=True, exist_ok=True)
            if archive_legacy_key and not managed and not include_legacy.exists():
                atomic(include_legacy, state["installation"].encode())
            if block:
                saved = archive / "ssh-config-block"
                if saved.exists() and saved.read_bytes() != block:
                    raise ValueError(
                        f"Содержимое блока изменилось после начала отката. Сверьте {saved}"
                    )
                atomic(saved, block)
                if not config.is_file() or config.read_bytes() != old:
                    raise ValueError(f"Во время отката изменился {config}. Повторите команду.")
                if rest or state.get("config_existed", True):
                    atomic(config, rest)
                else:
                    config.unlink()
        if managed or archive_legacy_key:
            saved_keys = archive / "ssh"
            saved_keys.mkdir(mode=0o700, exist_ok=True)
            items = [] if shared else [key, pub]
            if managed:
                items.append(known_hosts)
            for item in items:
                dest = saved_keys / item.name
                if item.exists():
                    if dest.exists():
                        raise ValueError(
                            f"Обнаружены две копии {item.name}. Сверьте {item} и {dest}"
                        )
                    item.rename(dest)
            if managed and known_hosts.parent.is_dir() and not any(known_hosts.parent.iterdir()):
                known_hosts.parent.rmdir()
        else:
            log.note(
                f"Ранняя версия не записывала происхождение {key} и записей общего known_hosts. Эти файлы сохранены."
            )
        dest = archive / active.name
        if dest.exists():
            raise ValueError(f"Архив состояния уже занят: {dest}")
        if state.get("layout") == 4 and state.get("key"):
            forget_agent_key(state["key"], log)
        active.rename(dest)
        log.note(f"Локальный откат завершён. Архив {archive}")


def direct_ssh_command(host, key, state):
    ports = state["ports"]
    trust = trust_option(key, state)
    options = ()
    if uses_reference_options(state):
        options = (
            *ALIAS_SSH_OPTIONS,
            "BatchMode=yes",
            f"UserKnownHostsFile={trust}",
            "UpdateHostKeys=no",
        )
    elif trust:
        options = (f"UserKnownHostsFile={trust}", "StrictHostKeyChecking=yes")
    command = ["ssh", "-p", str(ports["ssh"]), "-i", f"~/.ssh/{key}", *ssh_options(options)]
    tunnel = f"127.0.0.1:{ports['local']}:127.0.0.1:{ports['panel']}"
    return " ".join([*command, "-L", tunnel, f"{state['username']}@{host}"])


def receipt(alias, host, key, state):
    ports = state.get("ports")
    verified = state.get("verified", False)
    status = (
        "Установка завершена" if verified else "Установка прервана · данные для восстановления"
    )
    sections = [f"SetupVPS · {status}\nСервер    {alias} · {host}"]

    if verified:
        sections.append(f"1. Подключитесь к VPS из PowerShell\n   ssh {alias}")
    else:
        sections.append(
            "Чтобы продолжить, запустите мастер с теми же IP и алиасом.\n"
            "Мастер мог ещё не применить сохранённые данные на VPS."
        )
    if ports and "panel_path" in state:
        heading = (
            "2. Оставьте окно SSH открытым и откройте панель в браузере"
            if verified
            else "Сохранённый адрес панели (доступ ещё не подтверждён)"
        )
        sections.append(f"{heading}\n   http://127.0.0.1:{ports['local']}{saved_panel_path(state)}")
    elif ports:
        sections.append(MISSING_PANEL_PATH)

    sections.append(
        "Данные для входа\n"
        f"   Логин SSH и 3x-ui            {state['username']}\n"
        f"   Пароль пользователя и 3x-ui  {state['user_password']}\n"
        f"   Пароль root для su -         {state['root']}"
    )
    if ports:
        sections.append(
            "Порты сервера\n"
            f"   SSH                          {ports['ssh']}/tcp\n"
            f"   Первое VPN-подключение       {ports['inbound']}/tcp"
        )
        direct = direct_ssh_command(host, key, state)
        sections.append(f"Подключение по IP с туннелем к панели\n   {direct}")
    else:
        sections.append("Порты ещё не сохранены.")
    sections.append(
        f"Снова показать данные для входа из папки SetupVPS\n   .\\setup.cmd --credentials-by-alias {alias}"
    )
    header = " ДАННЫЕ ДЛЯ ВХОДА ".center(60, "=")
    footer = "=" * len(header)
    return "\n\n".join([f"\n{header}", *sections, f"{footer}\n"])


def wire_script(source):
    return str(len(source)).encode("ascii") + b"\n" + source


def key_tool(*args):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=False
    )


def forget_agent_key(public, log):
    entry = public.encode("ascii")
    try:
        loaded = key_tool("ssh-add", "-L")
        if loaded.returncode or not any(
            b" ".join(line.split()[:2]) == entry for line in loaded.stdout.splitlines()
        ):
            return
        removed = subprocess.run(
            ["ssh-add", "-d", "-"],
            input=entry + b"\n",
            capture_output=True,
            timeout=12,
            check=False,
        )
        if removed.returncode not in (0, 2):
            log.note("ssh-agent отклонил выгрузку ключа этой установки.")
    except FileNotFoundError:
        pass  # OpenSSH may be installed without ssh-add.
    except (OSError, subprocess.TimeoutExpired):
        log.note("Не удалось проверить выгрузку ключа из ssh-agent.")


def ensure_agent():
    # ssh-add returns 1 for an available, empty agent and 2 when it cannot connect.
    try:
        status = key_tool("ssh-add", "-l").returncode
    except (OSError, subprocess.TimeoutExpired):
        return False
    if status in (0, 1):
        return True
    if os.name != "nt":
        return False
    print(
        "Для хранения разблокированного ключа Windows может запросить разрешение включить службу ssh-agent.",
        file=sys.stderr,
        flush=True,
    )
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = """
$ErrorActionPreference = 'Stop'
$null = Get-Service -Name ssh-agent
$action = { $ErrorActionPreference = 'Stop'; Set-Service -Name ssh-agent -StartupType Automatic; Start-Service -Name ssh-agent }
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { & $action; exit 0 }
$arguments = '-NoProfile -NonInteractive -Command "' + $action.ToString() + '"'
$child = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList $arguments
exit $child.ExitCode
"""
    try:
        started = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return started.returncode == 0 and key_tool("ssh-add", "-l").returncode in (0, 1)


def key_fingerprint(blob):
    return b"SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=")


def private_fingerprint(path):
    # ssh-keygen -lf prefers a sibling .pub, even if it belongs to a different key.
    # The openssh-key-v1 header contains the public blob ahead of the encrypted data.
    with path.open("rb") as keyfile:
        if keyfile.readline().strip() == b"-----BEGIN OPENSSH PRIVATE KEY-----":
            lines = keyfile.read().splitlines()
            header = io.BytesIO(base64.b64decode(b"".join(lines[:-1]), validate=True))

            def field():
                size = int.from_bytes(header.read(4), "big")
                value = header.read(size)
                if len(value) != size:
                    raise ValueError(f"Повреждён заголовок SSH-ключа {path}")
                return value

            if header.read(15) != b"openssh-key-v1\0":
                raise ValueError(f"Некорректный формат SSH-ключа {path}")
            for _ in range(3):
                field()  # cipher name, KDF name and KDF options
            if int.from_bytes(header.read(4), "big") != 1:
                raise ValueError(f"Ожидается один закрытый SSH-ключ в {path}")
            return key_fingerprint(field())
    # Legacy PEM keys can provide their public identity through OpenSSH.
    info = key_tool("ssh-keygen", "-l", "-E", "sha256", "-f", str(path))
    if info.returncode or len(info.stdout.split()) < 2:
        raise ValueError(f"OpenSSH не может прочитать ключ {path}. Проверьте файл и права доступа.")
    return info.stdout.split()[1]


def agent_identity(fingerprint):
    result = key_tool("ssh-add", "-L")
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            kind, encoded, *_ = line.split()
            if fingerprint == key_fingerprint(base64.b64decode(encoded, validate=True)):
                return b" ".join((kind, encoded))
    return None


def usable_public_key(path, stderr=None):
    result = key_tool("ssh-keygen", "-y", "-P", "", "-f", str(path))
    if result.returncode == 0:
        return b" ".join(result.stdout.split()[:2])
    fingerprint = private_fingerprint(path)
    if not ensure_agent():
        raise ValueError(f"Для защищённого ключа {path} нужен доступный ssh-agent. Ключ сохранён.")
    identity = agent_identity(fingerprint)
    if identity is None:
        print(f"Однократно разблокируйте {path.name} для ssh-agent.", file=sys.stderr, flush=True)
        subprocess.run(["ssh-add", str(path)], stderr=stderr, check=True)
        identity = agent_identity(fingerprint)
        if identity is None:
            raise ValueError(f"ssh-agent не подтвердил загрузку {path}")
    return identity


def publish_new_key_file(source, target):
    # Windows rename and POSIX link both fail if another process already owns target.
    if os.name == "nt":
        source.rename(target)
    else:
        os.link(source, target)


def public_key(path, stderr=None):
    pub = Path(str(path) + ".pub")
    if not path.is_file():
        print(
            f"Создание SSH-ключа {path}. Для ключа без кодовой фразы дважды нажмите Enter. "
            "Для защищённого ключа введите и подтвердите фразу.",
            file=sys.stderr,
            flush=True,
        )
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / path.name
            subprocess.run(
                [
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-f",
                    str(staged),
                    "-C",
                    path.name,
                ],
                check=True,
                stderr=stderr,
            )
            # Publish only a complete key. Never replace a private key created by another program.
            if pub.exists():
                saved = pub.with_name(pub.name + ".previous-" + uuid.uuid4().hex)
                pub.rename(saved)
                print(
                    f"Прежняя публичная часть без закрытого ключа сохранена в {saved}",
                    file=sys.stderr,
                    flush=True,
                )
            publish_new_key_file(staged, path)
            publish_new_key_file(Path(str(staged) + ".pub"), pub)
    derived = usable_public_key(path, stderr)
    if not pub.exists():
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / "public"
            staged.write_bytes(derived + b"\n")
            try:
                publish_new_key_file(staged, pub)
            except FileExistsError:
                pass
    if pub.read_bytes().split()[:2] != derived.split():
        raise ValueError(f"Публичный ключ {pub} не совпадает с {path}")
    return derived.decode("ascii")


def remember_host(ssh_dir, host, port, public):
    fields = public.split()
    if (
        len(fields) < 2
        or fields[0] != "ssh-ed25519"
        or not re.fullmatch(r"[A-Za-z0-9+/=]+", fields[1])
    ):
        raise ValueError("Server returned an invalid SSH host public key")
    label = f"[{host}]:{port}" if port != 22 else host
    file = ssh_dir / "known_hosts"
    old = file.read_bytes() if file.exists() else b""
    found = (
        subprocess.run(
            ["ssh-keygen", "-F", label, "-f", str(file)],
            capture_output=True,
            text=True,
            check=False,
        )
        if old
        else None
    )
    if found and found.returncode not in (0, 1):
        raise ValueError("Cannot read known_hosts")
    matches = [
        l.split()
        for l in (found.stdout if found else "").splitlines()
        if l and not l.startswith("#")
    ]
    ed = [m for m in matches if len(m) >= 3 and m[1] == "ssh-ed25519"]
    if ed:
        if any(m[2] != fields[1] for m in ed):
            raise ValueError("Stored SSH host key differs for " + label)
        return
    line = f"{label} {fields[0]} {fields[1]}\n".encode()
    atomic(file, old + (b"\n" if old and not old.endswith(b"\n") else b"") + line)


def check_key(host, port, identity, installation=None, trust=None, stderr=None, log=None, *, state, secured=False):
    username = state["username"]
    options = (
        ALIAS_SSH_OPTIONS
        if uses_reference_options(state) and not secured
        else ("StrictHostKeyChecking=yes", "ForwardAgent=no", "IdentitiesOnly=yes")
    )
    args = [
        "ssh",
        "-T",
        *ssh_options(options),
        "-o",
        "ControlPath=none",
        "-o",
        "BatchMode=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=10",
        "-i",
        str(identity),
        "-p",
        str(port),
        f"{username}@{host}",
    ]
    if trust:
        args[1:1] = ["-o", "UserKnownHostsFile=" + trust, "-o", "UpdateHostKeys=no"]
    marker = "/etc/setup-vps-ssh-id" if secured else "/etc/setup-vps-install-id"
    args.append("id -un && cat " + marker if installation else "id -un")
    p = subprocess.run(
        args,
        stdout=subprocess.PIPE,
        stderr=stderr,
        encoding="utf8",
        errors="replace",
        timeout=90,
        check=False,
    )
    expected = [username, installation] if installation else [username]
    ok = p.returncode == 0 and p.stdout.strip().splitlines() == expected
    if not ok and log is not None:
        log.note(
            f"Проверочная команда SSH для {username} на порту {port} вернула код {p.returncode}."
        )
        if p.stdout.strip():
            log.write("SSH", "Ответ проверочной команды: " + p.stdout.strip()[:600])
    return ok


def local_port(config_bytes, avoid, config_path=None):
    busy = set(avoid)
    for kind, words in ssh_directives(config_path, config_bytes.decode("utf8")):
        if kind == "localforward" and words:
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
    raise ValueError("No free local TCP port for the SSH tunnel")


def verify_tunnel(alias, ports, base_path, stderr=None, check_binding=False, *, timeout=TUNNEL_CHECK_TIMEOUT):
    remote = "echo SETUPVPS_TUNNEL_READY && cat >/dev/null"
    if check_binding:
        source = (HERE / "panel_probe.py").read_text(encoding="utf8")
        remote = f"python3 -IB -c {shlex.quote(source)} {int(ports['panel'])} && " + remote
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
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr) as session, \
            ssh_deadline(session, timeout):
        if check_binding:
            answer = session.stdout.readline().strip()
            if answer.startswith(b"SETUPVPS_BIND_ERROR "):
                raise ValueError(
                    answer[len(b"SETUPVPS_BIND_ERROR ") :].decode("utf8", errors="replace")
                )
            if answer != b"SETUPVPS_BIND_OK":
                raise ValueError(
                    "VPS не подтвердил изоляцию порта панели. Подробности SSH в журнале."
                )
        if session.stdout.readline().strip() != b"SETUPVPS_TUNNEL_READY":
            raise ValueError(
                f"Туннель не открылся. Проверьте, свободен ли порт {ports['local']} на ПК."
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
        return "Истекло время подключения к порту панели по публичному IP."
    with connection:
        request = f"GET {base_path}csrf-token HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        try:
            connection.settimeout(7)
            connection.sendall(request.encode("ascii"))
            reply = connection.recv(128)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            return "Публичное TCP-соединение сброшено до получения ответа."
        except (TimeoutError, socket.timeout):  # noqa: UP041 -- separate exceptions on Python 3.9
            return "Публичное TCP-соединение установлено, но ответ на запрос панели не поступил."
        if not reply:
            return "Публичное TCP-соединение закрыто до получения ответа."
        status = re.match(rb"HTTP/1\.[01] (\d{3})", reply)
        detail = " HTTP " + status[1].decode("ascii") if status else ""
        raise ValueError(
            f"От {host}:{port} получен ответ{detail} по публичной сети. Проверьте публикацию порта панели."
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


def ssh_config(alias):
    p = subprocess.run(["ssh", "-G", "--", alias], capture_output=True, text=True, check=True)
    values = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        values.setdefault(k, []).append(v)
    return values


def wait_ssh_banner(host, port, just_rebooted=False):
    start = time.monotonic()
    unavailable = False
    while time.monotonic() - start < 480:
        try:
            with socket.create_connection((host, port), timeout=4) as sock:
                banner = sock.recv(255)
            # A quick reboot may finish between probes. The authenticated session checks boot_id.
            if b"SSH-" in banner and (
                not just_rebooted or unavailable or time.monotonic() - start >= 25
            ):
                return
        except OSError:
            unavailable = True
        time.sleep(3)
    raise TimeoutError(
        f"VPS не вернулся по SSH на {host}:{port} за 8 минут. Повторите запуск с тем же алиасом."
    )


def updated_boot(output, installation):
    lines = output.strip().splitlines()
    if len(lines) < 2 or lines[0] != installation:
        raise ValueError("После обновления не подтверждён идентификатор VPS")
    current = str(uuid.UUID(lines[1]))
    if len(lines) == 2:
        return None
    if len(lines) < 5 or lines[2] != installation or "Speedtest by Ookla" not in lines[4]:
        raise ValueError("VPS не подтвердил запись об обновлении ОС и версию Ookla Speedtest")
    return current if current != str(uuid.UUID(lines[3])) else None


def record_updated_boot(statepath, state, current):
    current = str(uuid.UUID(current))
    if current == state.get("os_reboot_from"):
        raise ValueError("VPS всё ещё работает с прежним идентификатором загрузки")
    state["os_update_boot"] = current
    state.pop("os_reboot_from", None)
    save_state(statepath, state)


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
    raise ValueError("su не подтвердил вход под root. Повторите запуск мастера.")


STAGE_UPDATE_SOURCE = """import os, sys, tempfile
size = int(sys.argv[1])
source = sys.stdin.buffer.read(size + 1)
if len(source) != size:
    raise SystemExit("Incomplete setup-vps upload")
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
path, size, digest, installation = sys.argv[1:]
size = int(size)
fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, "rb") as staged:
    info = os.fstat(staged.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_size != size:
        raise SystemExit("Invalid setup-vps update file")
    source = staged.read(size + 1)
if len(source) != size or hashlib.sha256(source).hexdigest() != digest:
    raise SystemExit("SetupVPS update checksum mismatch")
os.unlink(path)
sys.argv = ["provision.py", "--update-installed", installation]
exec(compile(source, "provision.py", "exec"), {"__name__": "__main__", "__file__": "provision.py"})
"""


@contextlib.contextmanager
def staged_system_update(ssh, username, installation, errors):
    source = (HERE / "provision.py").read_bytes()
    upload = shlex.join(["/usr/bin/python3", "-IB", "-c", STAGE_UPDATE_SOURCE, str(len(source))])
    guard = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {shlex.quote(installation)} && '
    )
    batch = [ssh[0], "-T", *ssh[1:]]
    result = subprocess.run(
        [*batch, guard + "exec " + upload], input=source, stdout=subprocess.PIPE, stderr=errors,
        timeout=60, check=False,
    )
    path = result.stdout.strip()
    if result.returncode or not re.fullmatch(rb"/tmp/setup-vps-update-[A-Za-z0-9_-]{6,64}", path):
        raise ValueError("VPS не подтвердил получение файла обновления ОС.")
    path = path.decode("ascii")
    loader = shlex.join([
        "/usr/bin/python3", "-IuB", "-c", STAGED_UPDATE_LOADER, path, str(len(source)),
        hashlib.sha256(source).hexdigest(), installation,
    ])
    cleanup = f"/bin/rm -f -- {path}"
    try:
        # The login shell owns the temporary file and cleans it if su rejects the password.
        yield guard + f"trap {shlex.quote(cleanup)} 0 && LC_ALL=C su - -c " + shlex.quote(loader)
    except BaseException:
        # The PTY session may have failed before the login shell installed its cleanup trap.
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                [*batch, guard + cleanup], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=errors, timeout=12, check=False,
            )
        raise


def update_configured_system(host, identity, trust, state, statepath, log):
    installation = str(uuid.UUID(state["installation"]))
    username = state["username"]
    options = [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "ControlPath=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ConnectTimeout=6",
    ]
    if trust:
        options.append("UserKnownHostsFile=" + trust)
    ssh = [
        "ssh",
        *ssh_options(options),
        "-i",
        str(identity),
        "-p",
        str(state["ports"]["ssh"]),
        f"{username}@{host}",
    ]
    status = (
        "set -e; cat /etc/setup-vps-install-id /proc/sys/kernel/random/boot_id; "
        "if test -f /etc/setup-vps-os-update-v1; then cat /etc/setup-vps-os-update-v1; /usr/bin/speedtest --version; fi"
    )

    def check():
        try:
            r = subprocess.run(
                [*ssh, status],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=14,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return None
        if r.returncode in SSH_DISCONNECT_CODES:
            return None
        if r.returncode:
            raise ValueError("Не удалось проверить состояние ОС и Speedtest на настроенном VPS")
        return updated_boot(r.stdout.decode("utf-8"), installation)

    current = check()
    if current is None:
        log.step(f"VPS · Обновление существующей установки через {username} и su -")
        log.note("Введите пароль root в запросе su в этом терминале.")
        with log.ssh_stderr() as errors, \
                staged_system_update(ssh, username, installation, errors) as command, \
                subprocess.Popen(
                    [ssh[0], "-tt", *ssh[1:], command],
                    stdout=subprocess.PIPE,
                    stderr=errors,
                ) as process:
            wait_for_su(process.stdout)
            requested = False
            # A remote PTY uses carriage returns for APT redraws and CRLF for protocol events.
            for raw in io.TextIOWrapper(process.stdout, encoding="utf-8", errors="replace"):
                line = raw.strip()
                if not line.startswith("SETUPVPS "):
                    log.write("VPS", line)
                    continue
                item = json.loads(line[len("SETUPVPS ") :])
                if "progress" in item:
                    log.step("VPS · " + item["progress"])
                elif "info" in item:
                    log.note(item["info"])
                elif "reboot" in item:
                    state["os_reboot_from"] = str(uuid.UUID(item["reboot"]))
                    save_state(statepath, state)
                    requested = True
                elif "error" in item:
                    raise ValueError(item["error"])
            code = process.wait()
            if code and not (requested and code in SSH_DISCONNECT_CODES):
                raise ValueError(f"Обновление под root завершилось с кодом {code}")
        log.step(f"ПК · Ожидание новой загрузки VPS и входа по ключу {username}")
        deadline = time.monotonic() + 480
        while time.monotonic() < deadline:
            current = check()
            if current:
                break
            time.sleep(4)
        if not current:
            raise TimeoutError(
                "За 8 минут VPS не подтвердил новую загрузку и наличие Speedtest. Повторите запуск."
            )
    record_updated_boot(statepath, state, current)
    log.note("Подтверждены новый boot_id, вход по ключу и Ookla Speedtest.")


def verify_legacy_panel(host, identity, trust, state, base_path, errors):
    installation = str(uuid.UUID(state["installation"]))
    username = validate_username(state["username"])
    port = int(state["ports"]["panel"])
    source = (HERE / "panel_probe.py").read_text(encoding="utf8")
    probe = shlex.join(["/usr/bin/python3", "-IuB", "-c", source, "--legacy-path", str(port)])
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '\\n{authenticated}\\n' && exec su --login -c " + shlex.quote("exec " + probe)
    )
    with subprocess.Popen(
        [*resume_connection(host, identity, trust, state), remote],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
    ) as session, ssh_deadline(session, 45):
        if not any(line.strip() == authenticated.encode("ascii") for line in session.stdout):
            raise ValueError("Не удалось подтвердить исходную установку VPS по SSH.")
        session.stdin.write((state["root"] + "\n").encode("ascii"))
        session.stdin.flush()
        if not any(line.strip() == b"SETUPVPS-PANEL-READY" for line in session.stdout):
            raise ValueError("VPS не подтвердил вход через su под root.")
        result, _ = session.communicate((base_path + "\n").encode("ascii"))
    if session.returncode or b"SETUPVPS-PANEL-OK" not in result.splitlines():
        raise ValueError("VPS не подтвердил прежний путь работающей панели. Проверьте --panel-path.")


def install(args, log):
    log.step("ПК · Проверка адреса, алиаса и локального состояния")
    host = str(ipaddress.ip_address(args.host))
    alias = args.alias
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError("Недопустимый SSH-алиас")
    requested_path = getattr(args, "panel_path", None)
    if requested_path:
        requested_path = normalize_panel_path(requested_path)
    sshdir = Path.home() / ".ssh"
    sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    private = sshdir / "vps-setup"
    private.mkdir(mode=0o700, exist_ok=True)
    config = sshdir / "config"
    with alias_lock(private, alias):
        statepath = active_statepath(private, alias)
        alias = args.alias = statepath.stem
        effective = ssh_config(alias).get("hostname", [alias])[0]
        if (effective.casefold() not in (alias.casefold(), host)
                or (effective == host and not statepath.exists())):
            raise ValueError(f"SSH-алиас {alias} уже используется. Выберите другое имя.")
        if statepath.exists():
            state = read_state(statepath)
            if state["host"] != host:
                raise ValueError("Alias previously used for another VPS")
            if args.username is not None and args.username != state["username"]:
                raise ValueError(f"За этой установкой закреплён логин {state['username']}.")
            if backup_directory(private, alias, state).exists():
                raise ValueError(
                    "Локальный откат прерван. Завершите его командой --rollback-local для этого алиаса."
                )
        else:
            aliases = configured_aliases(config)
            if alias.casefold() in aliases:
                raise ValueError(f"SSH-алиас {alias} уже есть в конфиге. Выберите другое имя.")
            for name in aliases.values():
                destination = ssh_config(name).get("hostname", [name])[0]
                try:
                    address = ipaddress.ip_address(destination)
                except ValueError:
                    continue
                if str(address) == host:
                    raise ValueError(f"Адрес {host} уже настроен в SSH-конфиге под алиасом {name}.")
            username = args.username
            if username is None:
                username = input("Как назвать нового пользователя ОС и 3x-ui? ").strip()
            validate_username(username)
            if username == args.bootstrap_user:
                raise ValueError("Укажите имя нового пользователя, отличное от логина провайдера.")
            base_path = requested_path
            if not base_path:
                panel_segment = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
                base_path = f"/{panel_segment}/"
            state = {
                "host": host,
                "root": password(),
                "username": username,
                "user_password": password(),
                "panel_path": base_path,
                "db": secrets.token_hex(26),
                "installation": str(uuid.uuid4()),
                "layout": 4,
            }
        recovering_path = "panel_path" not in state
        if recovering_path:
            if not requested_path:
                raise ValueError(MISSING_PANEL_PATH)
            if not state.get("ports"):
                raise ValueError("Порты исходного VPS не сохранены. Проверить прежний путь панели невозможно.")
            base_path = requested_path
        else:
            base_path = saved_panel_path(state)
        if requested_path and requested_path != base_path:
            raise ValueError("Для этой установки уже сохранён другой путь панели 3x-ui.")
        vpn_port = getattr(args, "vpn_port", None)
        if vpn_port is not None:
            assigned = state.get("ports", {}).get("inbound")
            if assigned is not None and assigned != vpn_port:
                raise ValueError(f"Для этой установки уже назначен порт VPN {assigned}/tcp.")
            state["vpn_port"] = vpn_port
        if not recovering_path and (vpn_port is not None or not statepath.exists()):
            save_state(statepath, state)
        username = state["username"]
        log.hide(
            state["root"], state["user_password"], state["db"], base_path if base_path != "/" else None
        )
        if (
            not recovering_path and state.get("layout") == 3
            and not state.get("key") and "config_existed" not in state
        ):
            # This interrupted legacy setup never registered a key or wrote an alias.
            state["layout"] = 4
            save_state(statepath, state)
        key = identity_relative(alias, state)
        identity = sshdir / key
        shared = state.get("layout") == 3
        trust = trust_option(key, state)
        log.step("ПК · Подготовка ключа SSH")
        if trust:
            pinfile = local_known_hosts(sshdir, trust)
            plain_path(pinfile.parent.parent)
            plain_path(pinfile.parent)
            pinfile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            for path in (identity, Path(str(identity) + ".pub"), pinfile):
                plain_path(path)
        if (recovering_path or state.get("key")) and not identity.is_file():
            raise ValueError(f"Восстановите исходный SSH-ключ {identity}")
        guard = lock_file(private / "shared-key.lock") if shared else contextlib.nullcontext()
        with guard, log.ssh_stderr() as errors:
            pub = public_key(identity, errors)
        if state.get("key") not in (None, pub):
            raise ValueError("The local key differs from the original installation key")
        state["key"] = pub
        if not recovering_path:
            save_state(statepath, state)
        finished = False
        updated_existing = False
        if state.get("os_reboot_from"):
            port = (
                state["ports"]["ssh"]
                if recovering_path or state.get("cutover") or state.get("verified")
                else args.initial_port
            )
            log.step("ПК · Ожидание доступности SSH после предыдущего запуска")
            wait_ssh_banner(host, port)
        if recovering_path:
            log.step("ПК · Сверка прежнего пути с работающей панелью исходного VPS")
            with log.ssh_stderr() as errors:
                verify_legacy_panel(host, identity, trust, state, base_path, errors)
            finished = True
        elif state.get("cutover") or state.get("verified"):
            log.step(f"ПК · Проверка ранее настроенного входа {username}")
            with log.ssh_stderr() as errors:
                finished = check_key(
                    host,
                    state["ports"]["ssh"],
                    identity,
                    state["installation"],
                    trust,
                    errors,
                    log,
                    state=state,
                )
            if not finished and state.get("verified"):
                raise ValueError(
                    "The completed VPS is unavailable or its installation identity differs"
                )
        if not finished:
            with log.ssh_stderr() as errors:
                secured = state.get("cutover") and check_key(
                    host,
                    state["ports"]["ssh"],
                    identity,
                    state["installation"],
                    trust,
                    errors,
                    state=state,
                    secured=True,
                )
                if not secured:
                    if state.get("ssh_secured"):
                        raise ValueError(
                            "Не удалось подтвердить сохранённый SSH-доступ по ключу на новом порту"
                        )
                    log.step(
                        f"SSH · Первичный вход {args.bootstrap_user}@{host} и проверка нового ключа"
                    )
                    provision(
                        args, host, identity, pub, state, statepath, config, key, trust, log, errors
                    )
                log.step(f"SSH · Продолжение по ключу пользователя {username}")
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
                    log.step(f"ПК · Ожидание перезагрузки и повторного входа по ключу {username}")
                    wait_ssh_banner(host, state["ports"]["ssh"], just_rebooted=True)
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
        elif not state.get("os_update_boot"):
            update_configured_system(host, identity, trust, state, statepath, log)
            updated_existing = True
        if not state.get("os_update_boot") or state.get("os_reboot_from"):
            raise ValueError("VPS не подтвердил загрузку после обновления ОС")
        ports = state["ports"]
        log.step("ПК · Запись и проверка SSH-алиаса")
        with lock_file(private / "ssh-config.lock"):
            if "config_existed" not in state and state.get("layout") in (2, 3, 4):
                state["config_existed"] = config.exists()
                save_state(statepath, state)
            add_alias(config, alias, host, key, ports, state)
        effective = ssh_config(alias)
        local_bind = (
            str(ports["local"]) if uses_reference_options(state) else f"127.0.0.1:{ports['local']}"
        )
        if (
            effective["hostname"][0] != host
            or effective["user"][0] != username
            or effective["port"][0] != str(ports["ssh"])
            or not any(
                x.replace("[", "").replace("]", "") == f"{local_bind} 127.0.0.1:{ports['panel']}"
                for x in effective.get("localforward", [])
            )
        ):
            raise ValueError("Unexpected effective local SSH config. Check ssh -G " + alias)
        log.step("ПК · Проверка ответа порта панели по публичному адресу VPS")
        unclear = check_private_panel(host, ports["panel"], ports["local"], base_path)
        if unclear:
            log.note(
                unclear
                + " Проверяю слушающие сокеты и доступность порта на сетевых интерфейсах самого VPS."
            )
        log.step("ПК · Проверка панели через SSH-туннель")
        with log.ssh_stderr() as errors:
            deadline = time.monotonic() + 150
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Истекло время проверки панели через SSH-туннель")
                try:
                    verify_tunnel(
                        alias, ports, base_path, stderr=errors, check_binding=bool(unclear),
                        timeout=min(TUNNEL_CHECK_TIMEOUT, remaining),
                    )
                    break
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    first_install_timeout = not state.get("verified") and isinstance(
                        exc, (TimeoutError, socket.timeout, subprocess.TimeoutExpired)
                    )
                    if not (updated_existing or first_install_timeout) or time.monotonic() + 4 >= deadline:
                        raise
                    time.sleep(4)
        if unclear:
            log.note(
                "VPS подтвердил изоляцию порта панели. Через SSH-туннель получен ответ HTTP 200."
            )
        if recovering_path:
            state["panel_path"] = base_path
        state["verified"] = True
        save_state(statepath, state)
        log.note("Установка и проверка доступа завершены")
        print(receipt(alias, host, key, state))


BOOTSTRAP_SH = (
    """set -eu
fail() { printf 'SETUPVPS-ERROR %s\\n' "$1"; exit 1; }
if [ -r /etc/os-release ]; then . /etc/os-release
elif [ -r /usr/lib/os-release ]; then . /usr/lib/os-release
else fail 'OS detection failed: os-release is missing'; fi
case "${ID:-unknown}" in
    ubuntu|debian) ;;
    *) fail "Unsupported OS: ${ID:-unknown} ${VERSION_ID:-}. Select Ubuntu or Debian with APT and systemd." ;;
esac
python_ready() {
    [ -x /usr/bin/python3 ] && /usr/bin/python3 -I -c 'import secrets, shutil, ssl, sys, urllib.request, uuid; sys.exit(sys.version_info < (3, 8))'
}
if ! python_ready 2>/dev/null; then
    if [ "$ID" = debian ] && { [ "${VERSION_ID:-}" = 10 ] || [ "${VERSION_CODENAME:-}" = buster ]; }; then
        fail 'Debian 10 ships Python 3.7 and Docker below 28. Select Debian 11 or newer, or Ubuntu with Python 3.8+ and Docker 28+.'
    fi
    [ -d /run/systemd/system ] && command -v apt-get >/dev/null || fail "Missing systemd or APT on $ID ${VERSION_ID:-}"
    printf 'Preparing Python 3 on %s %s\\n' "$ID" "${VERSION_ID:-}" >&2
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    recover_bullseye() {
        [ "$ID" = debian ] && [ "${VERSION_CODENAME:-}" = bullseye ] || return 1
        printf '%s\\n' "$result" | grep -Eq 'BULLSEYE_404_PATTERN' || return 1
        echo 'Checking the signed Debian archive for bullseye-security' >&2
        BULLSEYE_ARCHIVE_SCRIPT
    }
    eval "$(apt-config shell StateDir Dir::State/d)"
    (
        if ! flock -xn 9; then
            echo 'SETUP_APT_DAILY_WAIT'
            flock -x 9 || exit 1
            echo 'SETUP_APT_DAILY_READY'
        fi
        (
            waiting=
            until result=$(apt-get -q update -o APT::Update::Error-Mode=any 2>&1); do
                case "$result" in
                    *'Could not get lock '*'held by process'*|*'Could not get lock '*'Resource temporarily unavailable'*)
                        if [ -z "$waiting" ]; then
                            echo 'Waiting for cache lock: another APT process is updating package lists'
                            waiting=yes
                        fi
                        sleep 2 ;;
                    *) printf '%s\\n' "$result"; recover_bullseye || exit 1; break ;;
                esac
            done
            printf '%s\\n' "$result"
            set -- -o DPkg::Lock::Timeout=-1 -yq --no-remove
            if ! result=$(apt-get "$@" --download-only install python3 2>&1); then
                printf '%s\\n' "$result"
                recover_bullseye "$@" --download-only install python3 || exit 1
            fi
            apt-get "$@" --no-download install python3
        ) 9>&-
    ) 9>>"${StateDir}/daily_lock" </dev/null >&2 || fail 'APT could not install python3; see SSH log'
fi
python_ready || fail "Full system Python 3.8+ required on $ID ${VERSION_ID:-}"
printf 'SETUPVPS-READY\\n'
exec /usr/bin/python3 -u -B -c "$1"
"""
    .replace("SETUP_APT_DAILY_WAIT", APT_DAILY_WAIT)
    .replace("SETUP_APT_DAILY_READY", APT_DAILY_READY)
    .replace("BULLSEYE_404_PATTERN", BULLSEYE_MIRROR_404)
    .replace("BULLSEYE_ARCHIVE_SCRIPT", BULLSEYE_ARCHIVE_SH)
)


def resume_connection(host, identity, trust, state):
    options = [
        "StrictHostKeyChecking=yes",
        "ControlPath=none",
        "ForwardAgent=no",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "ClearAllForwardings=yes",
        "PreferredAuthentications=publickey",
        "ServerAliveInterval=20",
        "ServerAliveCountMax=6",
        "ConnectTimeout=15",
    ]
    if trust:
        options.extend(["UserKnownHostsFile=" + trust, "UpdateHostKeys=no"])
    return [
        "ssh",
        "-T",
        *ssh_options(options),
        "-i",
        str(identity),
        "-p",
        str(state["ports"]["ssh"]),
        state["username"] + "@" + host,
    ]


@contextlib.contextmanager
def ssh_deadline(proc, timeout):
    expired = threading.Event()

    def expire():
        if proc.poll() is None:
            expired.set()
            with contextlib.suppress(OSError):
                proc.kill()

    deadline = threading.Timer(timeout, expire)
    deadline.start()
    try:
        yield
    finally:
        deadline.cancel()
        deadline.join()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        if expired.is_set():
            raise TimeoutError("Истекло время ожидания ответа SSH")


def send_tool_update(ssh, state, assets, log, errors, *, timeout=120):
    installation = str(uuid.UUID(state["installation"]))
    username = validate_username(state["username"])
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
    run_as_root = "printf 'SETUPVPS-TOOLS-READY\\n' && exec /usr/bin/python3 -IuB -c " + shlex.quote(loader)
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '{authenticated}\\n' && exec su --login -c " + shlex.quote(run_as_root)
    )
    request = {"installation": installation, "username": username, "tools": assets}
    upload = wire_script((HERE / "provision.py").read_bytes()) + json.dumps(request).encode() + b"\n"
    with subprocess.Popen([*ssh, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors) as proc, \
            ssh_deadline(proc, timeout):
        if not any(line.strip() == authenticated.encode("ascii") for line in proc.stdout):
            raise ValueError("VPS не подтвердил пользователя и идентификатор завершённой установки")
        proc.stdin.write(state["root"].encode("ascii") + b"\n")
        proc.stdin.flush()
        if not any(line.strip() == b"SETUPVPS-TOOLS-READY" for line in proc.stdout):
            raise ValueError("VPS не подтвердил вход через su под root")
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
        for key, title in (("tools_before", "До обновления"), ("tools_after", "После обновления")):
            if key not in item:
                continue
            versions = item[key]
            if set(versions) != set(expected) or any(
                value is not None and not re.fullmatch(r"[0-9a-f]{64}", value)
                for value in versions.values()
            ):
                raise ValueError("VPS вернул некорректные версии файлов")
            if key == "tools_before":
                reported_before = True
            else:
                if not reported_before:
                    raise ValueError("VPS не сообщил версии утилит до обновления")
                if versions != expected:
                    raise ValueError("Установленные версии утилит отличаются от файлов на ПК")
                confirmed = True
            log.note(title + " (SHA-256, первые 12 знаков)\n" + "\n".join(
                f"  {labels.get(name, name):14} {versions[name][:12] if versions[name] else 'отсутствует'}"
                for name in TOOL_FILES
            ))
    if proc.returncode or not confirmed:
        raise ValueError(f"VPS не подтвердил обновление утилит. Код SSH {proc.returncode}.")


def update_tools(alias, supplied_host, log):
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError("Недопустимый SSH-алиас")
    sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    with alias_lock(private, alias):
        statepath = active_statepath(private, alias)
        if not statepath.is_file():
            raise ValueError(f"Для алиаса {alias} нет сохранённых данных установки")
        alias = statepath.stem
        state = read_state(statepath)
        if state.get("verified") is not True:
            raise ValueError("Для обновления утилит сначала завершите установку VPS")
        host = str(ipaddress.ip_address(state["host"]))
        if supplied_host and str(ipaddress.ip_address(supplied_host)) != host:
            raise ValueError("Указанный IP отличается от сохранённого для этого алиаса")
        if backup_directory(private, alias, state).exists():
            raise ValueError("Для этого алиаса прерван локальный откат")
        base_path = state.get("panel_path")
        log.hide(state["root"], state.get("user_password"), state.get("db"), base_path if base_path != "/" else None)
        key = identity_relative(alias, state)
        identity = sshdir / key
        trust = trust_option(key, state) or "~/.ssh/known_hosts"
        pinfile = local_known_hosts(sshdir, trust)
        if not identity.is_file() or not pinfile.is_file():
            raise ValueError("Восстановите исходный SSH-ключ и файл known_hosts этой установки")
        assets = {name: (HERE / name).read_text(encoding="utf8") for name in TOOL_FILES}
        with log.ssh_stderr() as errors:
            if usable_public_key(identity, errors).decode("ascii") != state.get("key"):
                raise ValueError("SSH-ключ отличается от ключа этой установки")
            # Pass the exact file we checked, including Windows profile paths with spaces.
            pinned = pinfile.as_posix().replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
            ssh = resume_connection(host, identity, f'"{pinned}"', state)
            ssh[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
            log.step(f"VPS · Обновление серверных утилит для {alias}")
            send_tool_update(ssh, state, assets, log, errors)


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
):
    source = (HERE / "provision.py").read_bytes()
    template = (HERE / "compose.yaml").read_text(encoding="utf8")
    loader = "import sys; r=sys.stdin.buffer; n=int(r.readline()); BOOTSTRAP_SOURCE=r.read(n); exec(compile(BOOTSTRAP_SOURCE,'provision.py','exec'))"
    # Authenticate the provider's freshly installed host before sending the bootstrap password.
    options = (
        "ForwardAgent=no",
        "ControlPath=none",
        "StrictHostKeyChecking=ask",
        "ServerAliveInterval=20",
        "ServerAliveCountMax=6",
    )
    remote = [
        "ssh",
        "-T",
        *ssh_options(options),
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "BatchMode=no",
        "-o",
        "ConnectTimeout=15",
        "-p",
        str(args.initial_port),
    ]
    if uses_reference_options(state) or args.bootstrap_key:
        remote.extend(["-o", "IdentitiesOnly=yes", "-i", str(args.bootstrap_key or identity)])
    if trust:
        remote.extend(["-o", "UserKnownHostsFile=" + trust, "-o", "UpdateHostKeys=no"])
    elevate = (
        "" if args.bootstrap_user == "root" else 'sudo -n -- env SSH_CONNECTION="$SSH_CONNECTION" '
    )
    bootstrap = "sh -c " + shlex.quote(BOOTSTRAP_SH) + " setup-vps " + shlex.quote(loader)
    if resume:
        remote = resume_connection(host, identity, trust, state)
        remote.append(
            "printf 'SETUPVPS-SU\\n' && exec su --whitelist-environment=SSH_CONNECTION --login -c "
            + shlex.quote(bootstrap)
        )
    else:
        remote.extend([args.bootstrap_user + "@" + host, elevate + bootstrap])
    request = {
        "state": {
            k: state[k]
            for k in ("installation", "root", "username", "user_password", "db", "panel_path")
        },
        "pub": pub,
        "compose_yaml": template,
        "public_ip": host,
        "server_assets": {name: (HERE / name).read_text(encoding="utf8") for name in SERVER_ASSETS},
        "initial_port": args.initial_port,
        "vpn_port": state.get("ports", {}).get("inbound", state.get("vpn_port")),
        "bootstrap_user": args.bootstrap_user,
        "expect_new_boot": expect_new_boot,
        "resume": resume,
    }
    process = subprocess.Popen(remote, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors)
    try:
        sent_password = False
        for line in process.stdout:
            if line.rstrip() == b"SETUPVPS-SU" and resume and not sent_password:
                process.stdin.write(state["root"].encode("ascii") + b"\n")
                process.stdin.flush()
                sent_password = True
            if line.rstrip() == b"SETUPVPS-READY":
                break
            if line.startswith(b"SETUPVPS-ERROR "):
                raise ValueError(line[len(b"SETUPVPS-ERROR ") :].decode(errors="replace").strip())
        else:
            raise ValueError(
                f"VPS не подтвердил готовность к установке. Код SSH {process.wait()}. Подробности входа в журнале."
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
            if "progress" in event:
                log.step("VPS · " + event["progress"])
            elif "info" in event:
                log.note(event["info"])
            elif "reboot" in event:
                reboot = str(uuid.UUID(event["reboot"]))
                if expect_new_boot:
                    raise ValueError(
                        "VPS повторно запросил перезагрузку вместо подтверждения нового boot_id"
                    )
                state["os_reboot_from"] = reboot
                save_state(statepath, state)
                process.stdin.write(b"REBOOT OK\n")
                process.stdin.flush()
            elif "system_ready" in event:
                record_updated_boot(statepath, state, event["system_ready"])
                log.note("Обновление ОС и перезагрузка подтверждены до установки Docker.")
            elif "ports" in event:
                ports = event["ports"]
                if not valid_server_ports(ports, args.initial_port):
                    raise ValueError("Invalid ports from bootstrap session")
                if request["vpn_port"] is not None and ports["inbound"] != request["vpn_port"]:
                    raise ValueError(
                        f"VPS вернул порт VPN {ports['inbound']} вместо {request['vpn_port']}."
                    )
                if "ports" in state:
                    if any(state["ports"][k] != v for k, v in ports.items()):
                        raise ValueError("Remote ports differ from the saved setup")
                else:
                    original = config.read_bytes() if config.exists() else b""
                    ports["local"] = local_port(original, set(ports.values()), config)
                    state["ports"] = ports
                    save_state(statepath, state)
                log.note(
                    f"VPS {host}, SSH {ports['ssh']}, 3x-ui {ports['panel']}, Xray TCP {ports['inbound']}"
                )
                original = config.read_bytes() if config.exists() else b""
                merged_config(original, args.alias, host, key, state["ports"], state, config)
                process.stdin.write(b"PORTS OK\n")
                process.stdin.flush()
            elif "check_port" in event:
                port = event["check_port"]
                if port != state["ports"]["ssh"]:
                    raise ValueError("Invalid SSH check port")
                with lock_file(statepath.parent / "known-hosts.lock"):
                    trust_dir = (
                        local_known_hosts(Path.home() / ".ssh", trust).parent
                        if trust
                        else identity.parent
                    )
                    remember_host(trust_dir, host, port, event["host_key"])
                log.step(
                    f"SSH · {'Итоговая' if event.get('final') else 'Предварительная'} проверка ключа {state['username']} на порту {port}"
                )
                try:
                    ok = check_key(
                        host, port, identity, trust=trust, stderr=errors, log=log, state=state, secured=True
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    ok = False
                    log.write("SSH", str(exc))
                if ok and event.get("final") is True:
                    state["cutover"] = True
                    save_state(statepath, state)
                process.stdin.write(b"OK\n" if ok else b"FAIL\n")
                process.stdin.flush()
                if not ok:
                    key_failure = f"VPS не подтвердил выполнение команды от {state['username']} на порту {port}. Сообщения SSH приведены в журнале."
                    log.note(key_failure)
            elif event.get("handoff") is True and not resume:
                # The server can revert to the provider login until the next connection confirms UFW.
                completed = True
            elif event.get("secured") is True:
                state["ssh_secured"] = True
                save_state(statepath, state)
                if not resume:
                    completed = True
            elif resume and event.get("applied") is True:
                completed = True
            elif "error" in event:
                if event.get("location"):
                    log.write("КОД VPS", event["location"])
                raise ValueError((key_failure + "\n" if key_failure else "") + event["error"])
        code = process.wait()
        if reboot and (code == 0 or code in SSH_DISCONNECT_CODES):
            return reboot
        if key_failure:
            raise ValueError(key_failure)
        if code != 0 or not completed:
            raise ValueError(
                f"SSH завершился с кодом {code}. VPS не подтвердил окончание установки."
            )
    except BrokenPipeError as exc:
        code = process.wait(timeout=10)
        raise ValueError(f"Связь с установщиком VPS прервалась. Код SSH {code}.") from exc
    finally:
        with contextlib.suppress(BrokenPipeError, OSError):
            process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()


def main():
    p = argparse.ArgumentParser(
        description="Set up a new Ubuntu or Debian VPS from your workstation."
    )
    p.add_argument(
        "host", nargs="?", help="IP нового VPS. Для команд с сохранённым алиасом IP можно пропустить."
    )
    p.add_argument("--alias", help="Имя SSH-алиаса на этом ПК")
    p.add_argument("--username", help="Имя нового пользователя ОС и администратора 3x-ui")
    p.add_argument(
        "--vpn-port", type=int, help="TCP-порт первого VPN-подключения (по умолчанию случайный)"
    )
    p.add_argument(
        "--panel-path", metavar="PATH", help="Путь панели 3x-ui, по умолчанию 20 случайных букв"
    )
    p.add_argument(
        "--initial-port", default=22, type=int, help="Current root SSH port (default 22)"
    )
    p.add_argument(
        "--bootstrap-key", type=Path, help="Optional private key for the first SSH login"
    )
    p.add_argument(
        "--bootstrap-user",
        default="root",
        help="Initial provider login, e.g. root, ubuntu, debian or admin; non-root requires passwordless sudo",
    )
    action = p.add_mutually_exclusive_group()
    action.add_argument(
        "--list-aliases", action="store_true", help="Показать алиасы из SSH-конфига этого ПК"
    )
    action.add_argument(
        "--credentials", action="store_true", help="Показать сохранённый отчёт для --alias"
    )
    action.add_argument(
        "--credentials-by-alias", metavar="ALIAS", help="Показать локальный отчёт по SSH-алиасу"
    )
    action.add_argument(
        "--update-tools", action="store_true", help="Обновить серверные утилиты завершённой установки по --alias"
    )
    action.add_argument(
        "--rollback-local",
        action="store_true",
        help="Archive this installation's local SSH files and release its alias without connecting",
    )
    p.add_argument(
        "--archive-legacy-key",
        action="store_true",
        help="With --rollback-local, also archive the verified key pair from the previous installer",
    )
    argv = sys.argv[1:]
    try:
        if not argv:
            host = input("IP нового VPS: ").strip()
            alias = input("Новый SSH-алиас на этом ПК: ").strip()
            initial = input("Текущий SSH-порт провайдера [22]: ").strip() or "22"
            user = input("Логин SSH, выданный провайдером [root]: ").strip() or "root"
            argv = [host, "--alias", alias, "--initial-port", initial, "--bootstrap-user", user]
            vpn_port = input("TCP-порт VPN [Enter — случайный для нового VPS]: ").strip()
            if vpn_port:
                argv.extend(["--vpn-port", vpn_port])
            while True:
                path = input("Путь панели 3x-ui [Enter — случайный для нового VPS]: ")
                if not path:
                    break
                try:
                    base_path = normalize_panel_path(path)
                except ValueError as exc:
                    print(exc, file=sys.stderr)
                    continue
                argv.extend(["--panel-path", base_path])
                break
        args = p.parse_args(argv)
        if args.list_aliases:
            names = configured_aliases(Path.home() / ".ssh" / "config")
            for key in sorted(names):
                print(names[key])
            return 0
        if args.credentials_by_alias is not None:
            if (
                args.alias is not None
                and args.alias.casefold() != args.credentials_by_alias.casefold()
            ):
                p.error("Указаны разные алиасы в --alias и --credentials-by-alias")
            args.alias = args.credentials_by_alias
            args.credentials = True
        if not args.alias:
            p.error("Укажите --alias или посмотрите имена командой --list-aliases")
        if not LOGIN.fullmatch(args.bootstrap_user):
            raise ValueError("Недопустимый логин провайдера")
        if not SAFE_ALIAS.fullmatch(args.alias) or not 1 <= args.initial_port <= 65535:
            raise ValueError("Invalid alias or port")
        if not args.host and not (args.credentials or args.rollback_local or args.update_tools):
            p.error("Укажите IP нового VPS")
        if args.archive_legacy_key and not args.rollback_local:
            p.error("--archive-legacy-key используется вместе с --rollback-local")
        if args.credentials:
            statepath = active_statepath(Path.home() / ".ssh" / "vps-setup", args.alias)
            if not statepath.is_file():
                raise ValueError(f"Для алиаса {args.alias} нет сохранённых данных установки.")
            args.alias = statepath.stem
            state = read_state(statepath)
            if args.host is not None and str(ipaddress.ip_address(args.host)) != state["host"]:
                raise ValueError("Указанный IP отличается от сохранённого для этого алиаса.")
            key = identity_relative(args.alias, state) if state.get("ports") else None
            print(receipt(args.alias, state["host"], key, state))
        else:
            sshdir = Path.home() / ".ssh"
            sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            private = sshdir / "vps-setup"
            private.mkdir(mode=0o700, exist_ok=True)
            with RunLog(private, args.alias) as log:
                launcher = "& '" + str(HERE / "setup.cmd").replace("'", "''") + "'"
                reset = f"{launcher} --rollback-local --alias {args.alias}"
                try:
                    if args.rollback_local:
                        rollback_local(args.alias, args.host, log, args.archive_legacy_key)
                    elif args.update_tools:
                        update_tools(args.alias, args.host, log)
                    else:
                        install(args, log)
                except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 -- top-level diagnostic boundary
                    log.failed(exc)
                    if args.update_tools:
                        log.note(f"Чтобы повторить обновление утилит: {launcher} --update-tools --alias {args.alias}")
                        return 130 if isinstance(exc, KeyboardInterrupt) else 1
                    if not args.rollback_local:
                        log.note(
                            "Для продолжения на том же VPS повторите исходную команду с тем же IP и алиасом."
                        )
                    log.note(f"Локальный откат для этого алиаса: {reset}")
                    return 130 if isinstance(exc, KeyboardInterrupt) else 1
    except (OSError, ValueError, subprocess.SubprocessError, EOFError, KeyboardInterrupt) as exc:
        print("SetupVPS:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
