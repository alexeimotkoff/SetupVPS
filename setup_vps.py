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
import unicodedata
import uuid
from pathlib import Path
from panel_probe import check_panel_token

from provision import (
    APT_DAILY_READY,
    APT_DAILY_READY_EN,
    APT_DAILY_WAIT,
    APT_DAILY_WAIT_EN,
    APT_FETCH_SH,
    BULLSEYE_ARCHIVE_SH,
    BULLSEYE_MIRROR_404,
    DEBCONF_WAIT,
    FIRSTBOOT_WAIT_SH,
    RESOLVED_SH,
    SERVER_ASSETS,
    TOOL_COMMANDS,
    TOOL_FILES,
    desktop_access_key,
    normalize_panel_path,
    saved_panel_path,
    tool_hashes,
    valid_server_ports,
)
from setup_log import INSTALL_CHECK, RunLog
from setup_i18n import ArgumentParser, get_language, set_language, system_language, tr

HERE = Path(__file__).resolve().parent
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
# OpenSSH uses -1 when the peer closes without an exit status: 8 bits on POSIX, 32 on Windows.
SSH_DISCONNECT_CODES = (255, 0xFFFFFFFF)
TUNNEL_CHECK_TIMEOUT = 60
SPEEDTEST_WARNING = "Не удалось установить или проверить Ookla Speedtest."
MAX_DESCRIPTION_LENGTH = 20
ALIAS_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,55}(?<!\.)"
SAFE_ALIAS = re.compile(ALIAS_PATTERN + r"\Z")
INSTANCE_KEY = re.compile(r"vps-setup/instances/[0-9a-f-]{36}/ssh_" + ALIAS_PATTERN + r"\Z")
LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,65}\Z")
MISSING_PANEL_PATH = (
    "URL 3x-ui не сохранён. Скопируйте из прежнего полного URL путь после номера порта "
    "и повторите команду установки с --panel-path и этим путём."
)


def missing_panel_path():
    return tr(MISSING_PANEL_PATH, "The 3x-ui URL was not saved. Copy the path after the port number from the "
              "previous full URL and run the installation command again with --panel-path and that path.")


def speedtest_warning():
    return tr(SPEEDTEST_WARNING, "Could not install or verify Ookla Speedtest.")


def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(tr("Недопустимый IP-адрес: {}", "Invalid IP address: {}").format(value)) from exc


def validate_username(name):
    if not isinstance(name, str) or not LOGIN.fullmatch(name) or name == "root":
        raise ValueError(
            tr(
                "Имя пользователя ОС и 3x-ui: до 32 символов a–z, 0–9, _ и -, первый символ — буква или _. Имя root зарезервировано.",
                "Use up to 32 characters for the OS and 3x-ui username: a–z, 0–9, _ or -. Start with a letter or _. The name root is reserved.",
            )
        )
    return name


def normalize_description(value):
    if not isinstance(value, str) or any(
        unicodedata.category(char) in ("Cc", "Cs", "Zl", "Zp") for char in value
    ):
        raise ValueError(tr(
            "Описание должно занимать одну строку без управляющих символов.",
            "Enter a single-line description without control characters.",
        ))
    value = value.strip()
    if len(value) > MAX_DESCRIPTION_LENGTH:
        raise ValueError(tr(
            "Описание должно содержать не более {} символов.",
            "The description can contain up to {} characters.",
        ).format(MAX_DESCRIPTION_LENGTH))
    return value


def identity_relative(alias, state, *, sshdir=None):
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    if "layout" not in state:
        return "ssh_" + alias
    if state["layout"] == 3:
        if sshdir is None:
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
            tr(
                "Восстановите блок SSH-алиаса с IdentityFile или публичную часть исходного общего ключа в ~/.ssh.",
                "Restore the SSH alias section with its IdentityFile or the original shared public key in ~/.ssh.",
            )
        )
    if state["layout"] not in (2, 4):
        raise ValueError(tr(
            "Неизвестный формат локального состояния SetupVPS",
            "Unknown local SetupVPS state format",
        ))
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


def ssh_file_value(path):
    escaped = path.as_posix().replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def installed_known_hosts(trust):
    return local_known_hosts(Path.home() / ".ssh", trust or "~/.ssh/known_hosts")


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
            raise ValueError(tr(
                "Неизвестный формат файла учётных данных",
                "Unexpected credentials file format",
            ))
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
            raise ValueError(tr(
                "Не удалось определить сохранённый логин из старого файла установки.",
                "Could not determine the saved username from the old installation file.",
            ))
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


def alias_ssh_options(state):
    if state.get("strict_ssh") is True:
        trust = ("StrictHostKeyChecking=yes", "ForwardAgent=no", "GlobalKnownHostsFile=none",
                 "HostKeyAlgorithms=ssh-ed25519")
    else:
        trust = ("StrictHostKeyChecking=no", "ForwardAgent=yes")
    return (*trust, "IdentitiesOnly=yes", "AddKeysToAgent=yes", "ServerAliveInterval=60", "ServerAliveCountMax=1200")


def alias_block(alias, host, key, ports, state):
    if not SAFE_ALIAS.fullmatch(alias) or not (
        KEY_NAME.fullmatch(key) or INSTANCE_KEY.fullmatch(key)
    ):
        raise ValueError(tr("Недопустимое имя SSH-алиаса или ключа", "Invalid SSH alias or key name"))
    normalize_ip(host)
    username = validate_username(state["username"])
    trust = trust_option(key, state)
    pin = f"    UserKnownHostsFile {trust}\n    UpdateHostKeys no\n" if trust else ""
    if uses_reference_options(state):
        options = "".join(
            "    " + option.replace("=", " ", 1) + "\n" for option in alias_ssh_options(state)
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
        raise ValueError(tr(
            "В начале SSH-конфига обнаружен BOM. OpenSSH ожидает UTF-8 без BOM",
            "SSH config has a UTF-8 BOM; OpenSSH expects plain UTF-8",
        ))
    raw = original.decode("utf8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    text = raw.replace("\r\n", "\n")
    block = alias_block(alias, host, key, ports, state)
    if block in text:
        return original
    if alias.casefold() in configured_aliases(config_path, text):
        raise ValueError(tr("SSH-алиас {} уже существует", "SSH alias {} already exists").format(alias))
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
        raise ValueError(tr(
            "Найдено несколько состояний с одинаковым SSH-алиасом",
            "Multiple saved installations use the same SSH alias",
        ))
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
        raise ValueError(tr(
            "Проверьте путь {}: это ссылка или точка перенаправления",
            "Check the path {}: it is a link or a reparse point",
        ).format(path))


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
            tr(
                "В .ssh/config повреждены границы блока SetupVPS {}. Проверьте обе строки-маркера.",
                "The SetupVPS section for {} in .ssh/config has damaged boundaries. Check both marker lines.",
            ).format(alias)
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
            tr(
                "В блоке SetupVPS {} изменены границы настроек Host. Проверьте .ssh/config.",
                "The Host boundaries in the SetupVPS section for {} have changed. Check .ssh/config.",
            ).format(alias)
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
            tr(
                "В старом состоянии отсутствует публичный ключ для сверки. Выполните откат без --archive-legacy-key.",
                "The old installation has no saved public key to verify. Run the rollback without --archive-legacy-key.",
            )
        )
    if public_copy.exists() and public_copy.read_text().split()[:2] != expected:
        raise ValueError(
            tr(
                "Публичный ключ {} отличается от сохранённого. Откат с переносом ключа остановлен.",
                "The public key {} differs from the saved key. Rollback stopped before archiving the key.",
            ).format(public_copy)
        )
    if private_copy.exists():
        with log.ssh_stderr() as errors:
            derived = usable_public_key(private_copy, errors).decode("ascii")
        if derived.split()[:2] != expected:
            raise ValueError(
                tr(
                    "Закрытый ключ {} не соответствует сохранённому публичному ключу.",
                    "The private key {} does not match the saved public key.",
                ).format(private_copy)
            )


def rollback_local(alias, host, log, archive_legacy_key=False, *, sshdir=None, expected_installation=None):
    if sshdir is None:
        sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    log.step(tr(
        "ПК · Откат локальной установки {}",
        "PC · Rolling back the local installation for {}",
    ).format(alias))
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый алиас для отката", "Invalid alias for rollback"))
    with alias_lock(private, alias):
        active = active_statepath(private, alias)
        alias = active.stem
        plain_path(active)
        if not active.exists():
            if alias.casefold() in configured_aliases(sshdir / "config"):
                log.note(
                    tr(
                        "Алиас {} задан в SSH-конфиге. Для него нет локальной установки SetupVPS для отката.",
                        "The SSH configuration defines the alias {}, but there is no local SetupVPS installation to roll back.",
                    ).format(alias)
                )
            else:
                log.note(tr(
                    "Для {} активная установка отсутствует. Можно начать новую.",
                    "There is no active installation for {}. You can start a new one.",
                ).format(alias))
            return
        state = read_state(active)
        if expected_installation is not None and state["installation"] != expected_installation:
            raise ValueError(tr(
                "За этим алиасом уже другая установка. Проверьте выбранный профиль VPS.",
                "This alias now belongs to another installation. Check the selected VPS profile.",
            ))
        if host and normalize_ip(host) != state["host"]:
            raise ValueError(tr(
                "Указанный IP отличается от сохранённого для этого алиаса",
                "The IP address differs from the one saved for this alias",
            ))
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
                    tr(
                        "Установка ещё не записывала Host {}. Проверьте найденный блок в {}.",
                        "The installer has not written a Host section for {}. Check the section in {}.",
                    ).format(alias, config)
                )
            if not block and alias.casefold() in configured_aliases(config, old.decode("utf8")):
                raise ValueError(
                    tr(
                        "Имя {} занято пользовательским блоком в {}. Чтобы освободить имя, переименуйте этот блок и повторите откат.",
                        "A user-defined section for {} exists in {}. Rename the section and run the rollback again.",
                    ).format(alias, config)
                )
            if archive_legacy_key and not managed:
                for kind, names in ssh_directives(config, rest.decode("utf8")):
                    if (
                        kind == "identityfile"
                        and names
                        and ssh_path(names[0]).resolve() == key.resolve()
                    ):
                        log.note(
                            tr(
                                "Общий ключ {} используется другими настройками SSH и остаётся на месте.",
                                "Other SSH settings use the shared key {}. The file was kept.",
                            ).format(key)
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
                        tr(
                            "Содержимое блока изменилось после начала отката. Сверьте {}",
                            "The section has changed since rollback started. Compare it with {}",
                        ).format(saved)
                    )
                atomic(saved, block)
                if not config.is_file() or config.read_bytes() != old:
                    raise ValueError(tr(
                        "Во время отката изменился {}. Повторите команду.",
                        "{} changed during rollback. Run the command again.",
                    ).format(config))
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
                            tr(
                                "Обнаружены две копии {}. Сверьте {} и {}",
                                "Found two copies of {}. Compare {} and {}",
                            ).format(item.name, item, dest)
                        )
                    item.rename(dest)
            if managed and known_hosts.parent.is_dir() and not any(known_hosts.parent.iterdir()):
                known_hosts.parent.rmdir()
        else:
            log.note(
                tr(
                    "Ранняя версия не записывала происхождение {} и записей общего known_hosts. Эти файлы сохранены.",
                    "An earlier version did not track the origin of {} or the shared known_hosts entries. Those files were kept.",
                ).format(key)
            )
        dest = archive / active.name
        if dest.exists():
            raise ValueError(tr(
                "Архив состояния уже занят: {}",
                "The state archive already exists: {}",
            ).format(dest))
        if state.get("layout") == 4 and state.get("key"):
            forget_agent_key(state["key"], log)
        active.rename(dest)
        log.note(tr(
            "Локальный откат завершён. Архив {}",
            "Local rollback complete. Archive: {}",
        ).format(archive))
        return archive


def direct_ssh_command(host, key, state):
    ports = state["ports"]
    trust = trust_option(key, state)
    options = ()
    if uses_reference_options(state):
        options = (
            *alias_ssh_options(state),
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
    if verified:
        status = tr("Установка завершена", "Installation complete")
    else:
        status = tr("Установка прервана · данные для восстановления", "Installation interrupted · recovery details")
    sections = [tr("SetupVPS · {}\nСервер    {} · {}", "SetupVPS · {}\nServer    {} · {}").format(status, alias, host)]

    if verified:
        sections.append(tr("1. Подключитесь к VPS из PowerShell\n   ssh {}",
                           "1. Connect to the VPS from PowerShell\n   ssh {}").format(alias))
    else:
        sections.append(tr(
            "Чтобы продолжить, запустите мастер с теми же IP и алиасом.\n"
            "Мастер мог ещё не применить сохранённые данные на VPS.",
            "To resume, run the wizard with the same IP address and alias.\n"
            "The wizard may still need to apply the saved settings to the VPS.",
        ))
    if ports and "panel_path" in state:
        if verified:
            heading = tr("2. Оставьте окно SSH открытым и откройте панель в браузере",
                         "2. Keep the SSH window open and open the panel in your browser")
        else:
            heading = tr("Сохранённый адрес панели (доступ ещё не подтверждён)",
                         "Saved panel address (access has yet to be verified)")
        sections.append(f"{heading}\n   http://127.0.0.1:{ports['local']}{saved_panel_path(state)}")
    elif ports:
        sections.append(missing_panel_path())

    sections.append(tr(
        "Данные для входа\n"
        "   Логин SSH и 3x-ui            {username}\n"
        "   Пароль пользователя и 3x-ui  {user_password}\n"
        "   Пароль root для su -         {root}",
        "Login details\n"
        "   SSH and 3x-ui username       {username}\n"
        "   User and 3x-ui password      {user_password}\n"
        "   Root password for su -       {root}",
    ).format(**state))
    if ports:
        sections.append(tr(
            "Порты сервера\n"
            "   SSH                          {ssh}/tcp\n"
            "   Первое VPN-подключение       {inbound}/tcp",
            "Server ports\n"
            "   SSH                          {ssh}/tcp\n"
            "   First VPN connection         {inbound}/tcp",
        ).format(**ports))
        direct = direct_ssh_command(host, key, state)
        sections.append(tr("Подключение по IP с туннелем к панели\n   {}",
                           "Connect by IP with a tunnel to the panel\n   {}").format(direct))
    else:
        sections.append(tr("Порты ещё не сохранены.", "No ports have been saved yet."))
    command = f".\\setup.cmd --credentials-by-alias {alias}"
    sections.append(tr("Снова показать данные для входа из папки SetupVPS\n   {}",
                       "Show login details again from the SetupVPS folder\n   {}").format(command))
    header = tr(" ДАННЫЕ ДЛЯ ВХОДА ", " LOGIN DETAILS ").center(60, "=")
    footer = "=" * len(header)
    return "\n\n".join([f"\n{header}", *sections, f"{footer}\n"])


def saved_receipt(alias, state, *, sshdir=None):
    key = identity_relative(alias, state, sshdir=sshdir) if state.get("ports") else None
    return receipt(alias, state["host"], key, state)


def print_installation_result(credentials, state):
    print(credentials)
    if state.get("speedtest_status") == "failed":
        print(speedtest_warning())


def wire_script(source):
    return str(len(source)).encode("ascii") + b"\n" + source


def remote_command(*args):
    # SSH, sudo and login shells each start a new environment.
    return shlex.join(["/usr/bin/env", "SETUPVPS_LANGUAGE=" + get_language(), *args])


def key_tool(*args):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=False, creationflags=NO_WINDOW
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
            log.note(tr(
                "ssh-agent отклонил выгрузку ключа этой установки.",
                "ssh-agent declined to unload this installation’s key.",
            ))
    except FileNotFoundError:
        pass  # OpenSSH may be installed without ssh-add.
    except (OSError, subprocess.TimeoutExpired):
        log.note(tr(
            "Не удалось проверить выгрузку ключа из ssh-agent.",
            "Could not verify that ssh-agent unloaded the key.",
        ))


def ensure_agent(notify=None):
    # ssh-add returns 1 for an available, empty agent and 2 when it cannot connect.
    try:
        status = key_tool("ssh-add", "-l").returncode
    except (OSError, subprocess.TimeoutExpired):
        return False
    if status in (0, 1):
        return True
    if os.name != "nt":
        return False
    message = tr(
        "Для хранения разблокированного ключа Windows может запросить разрешение включить службу ssh-agent.",
        "Windows may ask for permission to enable the ssh-agent service to store your unlocked key.",
    )
    if notify is None:
        print(message, file=sys.stderr, flush=True)
    else:
        notify(message)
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
            creationflags=NO_WINDOW,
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
                    raise ValueError(tr(
                        "Повреждён заголовок SSH-ключа {}",
                        "Damaged SSH key header in {}",
                    ).format(path))
                return value

            if header.read(15) != b"openssh-key-v1\0":
                raise ValueError(tr(
                    "Некорректный формат SSH-ключа {}",
                    "Invalid SSH key format in {}",
                ).format(path))
            for _ in range(3):
                field()  # cipher name, KDF name and KDF options
            if int.from_bytes(header.read(4), "big") != 1:
                raise ValueError(tr(
                    "Ожидается один закрытый SSH-ключ в {}",
                    "Expected one private SSH key in {}",
                ).format(path))
            return key_fingerprint(field())
    # Legacy PEM keys can provide their public identity through OpenSSH.
    info = key_tool("ssh-keygen", "-l", "-E", "sha256", "-f", str(path))
    if info.returncode or len(info.stdout.split()) < 2:
        raise ValueError(tr(
            "OpenSSH не может прочитать ключ {}. Проверьте файл и права доступа.",
            "OpenSSH could not read the key {}. Check the file and its permissions.",
        ).format(path))
    return info.stdout.split()[1]


def agent_identity(fingerprint):
    result = key_tool("ssh-add", "-L")
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            kind, encoded, *_ = line.split()
            if fingerprint == key_fingerprint(base64.b64decode(encoded, validate=True)):
                return b" ".join((kind, encoded))
    return None


def usable_public_key(path, stderr=None, *, desktop=None):
    result = key_tool("ssh-keygen", "-y", "-P", "", "-f", str(path))
    if result.returncode == 0:
        return b" ".join(result.stdout.split()[:2])
    fingerprint = private_fingerprint(path)
    if desktop is not None:
        return desktop.unlock(path, fingerprint)
    if not ensure_agent():
        raise ValueError(tr(
            "Для защищённого ключа {} нужен доступный ssh-agent. Ключ сохранён.",
            "The protected key {} requires a running ssh-agent. The key is still on disk.",
        ).format(path))
    identity = agent_identity(fingerprint)
    if identity is None:
        print(tr(
            "Однократно разблокируйте {} для ssh-agent.",
            "Unlock {} once for ssh-agent.",
        ).format(path.name), file=sys.stderr, flush=True)
        subprocess.run(["ssh-add", str(path)], stderr=stderr, check=True)
        identity = agent_identity(fingerprint)
        if identity is None:
            raise ValueError(tr(
                "ssh-agent не подтвердил загрузку {}",
                "ssh-agent did not confirm that it loaded {}",
            ).format(path))
    return identity


def publish_new_key_file(source, target):
    # Windows rename and POSIX link both fail if another process already owns target.
    if os.name == "nt":
        source.rename(target)
    else:
        os.link(source, target)


def public_key(path, stderr=None, *, desktop=None):
    pub = Path(str(path) + ".pub")
    if not path.is_file():
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / path.name
            if desktop is None:
                print(
                    tr(
                        "Создание SSH-ключа {}. Для ключа без кодовой фразы дважды нажмите Enter. Для защищённого ключа введите и подтвердите фразу.",
                        "Creating SSH key {}. To leave it without a passphrase, press Enter twice. To protect it, enter and confirm a passphrase.",
                    ).format(path),
                    file=sys.stderr,
                    flush=True,
                )
                subprocess.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-f", str(staged), "-C", path.name],
                    check=True, stderr=stderr,
                )
            else:
                desktop.generate(staged)
            # Publish only a complete key. Never replace a private key created by another program.
            if pub.exists():
                saved = pub.with_name(pub.name + ".previous-" + uuid.uuid4().hex)
                pub.rename(saved)
                message = tr(
                    "Прежняя публичная часть без закрытого ключа сохранена в {}",
                    "Saved the previous public key with no matching private key in {}",
                ).format(saved)
                if desktop is None:
                    print(message, file=sys.stderr, flush=True)
                else:
                    desktop.note(message)
            publish_new_key_file(staged, path)
            publish_new_key_file(Path(str(staged) + ".pub"), pub)
    derived = usable_public_key(path, stderr, desktop=desktop)
    if not pub.exists():
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / "public"
            staged.write_bytes(derived + b"\n")
            try:
                publish_new_key_file(staged, pub)
            except FileExistsError:
                pass
    if pub.read_bytes().split()[:2] != derived.split():
        raise ValueError(tr(
            "Публичный ключ {} не совпадает с {}",
            "The public key {} does not match {}",
        ).format(pub, path))
    return derived.decode("ascii")


def remember_host(ssh_dir, host, port, public):
    fields = public.split()
    if (
        len(fields) < 2
        or fields[0] != "ssh-ed25519"
        or not re.fullmatch(r"[A-Za-z0-9+/=]+", fields[1])
    ):
        raise ValueError(tr(
            "Сервер вернул недопустимый открытый ключ узла SSH",
            "Server returned an invalid SSH host public key",
        ))
    label = f"[{host}]:{port}" if port != 22 else host
    file = ssh_dir / "known_hosts"
    old = file.read_bytes() if file.exists() else b""
    found = (
        subprocess.run(
            ["ssh-keygen", "-F", label, "-f", str(file)],
            capture_output=True,
            text=True,
            check=False,
            creationflags=NO_WINDOW,
        )
        if old
        else None
    )
    if found and found.returncode not in (0, 1):
        raise ValueError(tr("Не удалось прочитать known_hosts", "Cannot read known_hosts"))
    matches = [
        l.split()
        for l in (found.stdout if found else "").splitlines()
        if l and not l.startswith("#")
    ]
    ed = [m for m in matches if len(m) >= 3 and m[1] == "ssh-ed25519"]
    if ed:
        if any(m[2] != fields[1] for m in ed):
            raise ValueError(tr(
                "Сохранённый ключ SSH-сервера отличается для ",
                "Stored SSH host key differs for ",
            ) + label)
        return
    line = f"{label} {fields[0]} {fields[1]}\n".encode()
    atomic(file, old + (b"\n" if old and not old.endswith(b"\n") else b"") + line)


def check_key(host, port, identity, installation=None, trust=None, stderr=None, log=None, *,
              state, secured=False, strict=False):
    username = state["username"]
    options = (
        alias_ssh_options(state)
        if uses_reference_options(state) and not secured and not strict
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
    if strict:
        trust = ssh_file_value(installed_known_hosts(trust))
        args[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    if trust:
        args[1:1] = ["-o", "UserKnownHostsFile=" + trust, "-o", "UpdateHostKeys=no"]
    marker = "/etc/setup-vps-ssh-id" if secured else "/etc/setup-vps-install-id"
    args.append("id -un && cat " + marker if installation else "id -un")
    p = subprocess.run(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=stderr,
        encoding="utf8",
        errors="replace",
        timeout=90,
        check=False,
        creationflags=NO_WINDOW,
    )
    expected = [username, installation] if installation else [username]
    ok = p.returncode == 0 and p.stdout.strip().splitlines() == expected
    if not ok and log is not None:
        log.note(
            tr(
                "Проверочная команда SSH для {} на порту {} вернула код {}.",
                "The SSH check for {} on port {} returned exit code {}.",
            ).format(username, port, p.returncode)
        )
        if p.stdout.strip():
            log.write("SSH", tr("Ответ проверочной команды: ", "SSH check output: ") + p.stdout.strip()[:600])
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
    raise ValueError(tr(
        "Нет свободного локального TCP-порта для SSH-туннеля",
        "No free local TCP port for the SSH tunnel",
    ))


def verify_tunnel(alias, ports, base_path, stderr=None, check_binding=False, *,
                  timeout=TUNNEL_CHECK_TIMEOUT, pinfile=None):
    remote = "echo SETUPVPS_TUNNEL_READY && cat >/dev/null"
    if check_binding:
        source = (HERE / "panel_probe.py").read_text(encoding="utf8")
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
    if pinfile is not None:
        cmd[1:1] = ssh_options(["StrictHostKeyChecking=yes", "ForwardAgent=no", "HostKeyAlgorithms=ssh-ed25519",
                                "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
                                "UserKnownHostsFile=" + ssh_file_value(pinfile)])
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                          creationflags=NO_WINDOW) as session, \
            ssh_deadline(session, timeout):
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


def ssh_config(alias):
    p = subprocess.run(["ssh", "-G", "--", alias], capture_output=True, text=True, check=True,
                       creationflags=NO_WINDOW)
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
        tr(
            "VPS не вернулся по SSH на {}:{} за 8 минут. Повторите запуск с тем же алиасом.",
            "SSH on {}:{} did not become available within 8 minutes. Run the wizard again with the same alias.",
        ).format(host, port)
    )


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


def record_speedtest_result(statepath, state, log, result):
    if "error" in result:
        log.write(tr("ПРЕДУПРЕЖДЕНИЕ", "WARNING"), f"{speedtest_warning()} {result['error']}")
        state["speedtest_status"] = "failed"
    else:
        log.note(result["version"])
        if state.pop("speedtest_status", None) is None:
            return
    save_state(statepath, state)


def record_updated_boot(statepath, state, current):
    current = str(uuid.UUID(current))
    if current == state.get("os_reboot_from"):
        raise ValueError(tr(
            "VPS всё ещё работает с прежним идентификатором загрузки",
            "The VPS is still running with its previous boot ID",
        ))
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
def staged_system_update(ssh, username, installation, errors, *, unattended=False, speedtest=True):
    source = (HERE / "provision.py").read_bytes()
    upload = remote_command("/usr/bin/python3", "-IB", "-c", STAGE_UPDATE_SOURCE, str(len(source)))
    guard = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {shlex.quote(installation)} && '
    )
    batch = [ssh[0], "-T", *ssh[1:]]
    result = subprocess.run(
        [*batch, guard + "exec " + upload], input=source, stdout=subprocess.PIPE, stderr=errors,
        timeout=60, check=False, creationflags=NO_WINDOW,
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
    if not speedtest:
        loader_args.append("--no-speedtest")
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
                stderr=errors, timeout=12, check=False, creationflags=NO_WINDOW,
            )
        raise


def update_configured_system(host, identity, trust, state, statepath, log, *, unattended=False):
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
    if unattended:
        trust = ssh_file_value(installed_known_hosts(trust))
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
    if unattended:
        ssh[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    speedtest = state.get("speedtest", True)
    record = "/etc/setup-vps-os-update-v1"

    def check():
        version_cmd = ""
        if speedtest:
            version_cmd = (
                "; if version=$(/usr/bin/timeout --signal=KILL 5 /usr/bin/speedtest --version 2>/dev/null); "
                "then printf '%s\\n' \"$version\"; fi"
            )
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
                creationflags=NO_WINDOW,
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
        version = lines[4] if len(lines) > 4 and "Speedtest by Ookla" in lines[4] else None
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
                                     unattended=unattended, speedtest=speedtest) as command, \
                subprocess.Popen(
                    [ssh[0], "-T" if unattended else "-tt", *ssh[1:], command],
                    stdout=subprocess.PIPE,
                    stderr=errors,
                    stdin=subprocess.PIPE if unattended else None,
                    creationflags=NO_WINDOW if unattended else 0,
                ) as process:
            if unattended:
                marker = ("SETUPVPS-SU " + installation).encode("ascii")
                if not any(raw.strip() == marker for raw in process.stdout):
                    raise ValueError(tr(
                        "Не удалось подтвердить установку VPS перед входом под root.",
                        "Could not verify the VPS installation before switching to root.",
                    ))
                process.stdin.write(state["root"].encode("ascii") + b"\n")
                process.stdin.close()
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
                if "progress" in item:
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
                    state["os_reboot_from"] = str(uuid.UUID(item["reboot"]))
                    save_state(statepath, state)
                    requested = True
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
    elif speedtest and state.get("speedtest_status"):
        record_speedtest_result(statepath, state, log, {"version": version})
    record_updated_boot(statepath, state, current)
    log.note(tr(
        "Новая загрузка VPS и вход по ключу подтверждены.",
        "Confirmed the VPS reboot and SSH key login.",
    ))


def verify_legacy_panel(host, identity, trust, state, base_path, errors, *, strict=False):
    installation = str(uuid.UUID(state["installation"]))
    username = validate_username(state["username"])
    port = int(state["ports"]["panel"])
    source = (HERE / "panel_probe.py").read_text(encoding="utf8")
    probe = remote_command("/usr/bin/python3", "-IuB", "-c", source, "--legacy-path", str(port))
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(id -un)" = {shlex.quote(username)} && '
        f'test "$(cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '\\n{authenticated}\\n' && exec su --login -c " + shlex.quote("exec " + probe)
    )
    ssh = (pinned_connection(host, identity, installed_known_hosts(trust), state)
           if strict else resume_connection(host, identity, trust, state))
    with subprocess.Popen(
        [*ssh, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors, creationflags=NO_WINDOW,
    ) as session, ssh_deadline(session, 45):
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
    ).format(MAX_DESCRIPTION_LENGTH, on_enter)
    while True:
        answer = input(prompt)
        try:
            return normalize_description(answer) or None
        except ValueError as exc:
            print(exc, file=sys.stderr)


def ask_speedtest(default):
    default_answer = tr("да", "yes") if default else tr("нет", "no")
    prompt = tr(
        "Установить Ookla Speedtest для проверки скорости VPS?\n"
        "Введите «да», чтобы установить, или «нет», чтобы пропустить.\n"
        "Enter без ввода — «{}».\n> ",
        "Install Ookla Speedtest to check the VPS network speed?\n"
        "Enter yes to install or no to skip.\nPress Enter to use the default ({}).\n> ",
    ).format(default_answer)
    while True:
        answer = input(prompt).strip().casefold()
        if not answer:
            return default
        if answer in ("да", "д", "yes", "y"):
            return True
        if answer in ("нет", "н", "no", "n"):
            return False
        print(tr("Введите «да» или «нет».", "Enter yes or no."), file=sys.stderr)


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


def install(args, log):
    desktop = getattr(args, "desktop", None)
    log.step(tr(*INSTALL_CHECK), phase="profile")
    host = normalize_ip(args.host)
    alias = args.alias
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    description = getattr(args, "description", None)
    if description is not None:
        description = normalize_description(description)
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
        effective = ssh_config(alias).get("hostname", [alias])[0]
        if (effective.casefold() not in (alias.casefold(), host)
                or (effective == host and not statepath.exists())):
            raise ValueError(tr(
                "SSH-алиас {} уже используется. Выберите другое имя.",
                "SSH alias {} is already in use. Choose another name.",
            ).format(alias))
        if statepath.exists():
            state = read_state(statepath)
            if state["host"] != host:
                raise ValueError(tr(
                    "Этот алиас уже использовался для другого VPS",
                    "Alias previously used for another VPS",
                ))
            if args.username is not None and args.username != state["username"]:
                raise ValueError(tr(
                    "За этой установкой закреплён логин {}.",
                    "This installation uses the username {}.",
                ).format(state['username']))
            if backup_directory(private, alias, state).exists():
                raise ValueError(
                    tr(
                        "Локальный откат прерван. Завершите его командой --rollback-local для этого алиаса.",
                        "Local rollback was interrupted. Complete it with --rollback-local for this alias.",
                    )
                )
        else:
            aliases = configured_aliases(config)
            if alias.casefold() in aliases:
                raise ValueError(tr(
                    "SSH-алиас {} уже есть в конфиге. Выберите другое имя.",
                    "SSH alias {} already exists in your configuration. Choose another name.",
                ).format(alias))
            for name in aliases.values():
                destination = ssh_config(name).get("hostname", [name])[0]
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
                    "Как назвать нового пользователя ОС и 3x-ui? ",
                    "What username should the new OS account and 3x-ui administrator use? ",
                )).strip()
            validate_username(username)
            if username == args.bootstrap_user:
                raise ValueError(tr(
                    "Укажите имя нового пользователя, отличное от логина провайдера.",
                    "Choose a new username different from the provider’s login.",
                ))
            base_path = requested_path
            if not base_path:
                panel_segment = "".join(secrets.choice(string.ascii_letters) for _ in range(20))
                base_path = f"/{panel_segment}/"
            state = {
                "host": host,
                "description": "",
                "root": password(),
                "username": username,
                "user_password": password(),
                "panel_path": base_path,
                "db": secrets.token_hex(26),
                "installation": str(uuid.uuid4()),
                "layout": 4,
            }
            if desktop is not None:
                state["strict_ssh"] = True
        recovering_path = "panel_path" not in state
        if recovering_path:
            if not requested_path:
                raise ValueError(missing_panel_path())
            if not state.get("ports"):
                raise ValueError(tr(
                    "Порты исходного VPS не сохранены. Проверить прежний путь панели невозможно.",
                    "No ports were saved for the original VPS. The previous panel path cannot be verified.",
                ))
            base_path = requested_path
        else:
            base_path = saved_panel_path(state)
        if requested_path and requested_path != base_path:
            raise ValueError(tr(
                "Для этой установки уже сохранён другой путь панели 3x-ui.",
                "A different 3x-ui panel path was saved for this installation.",
            ))
        vpn_port = getattr(args, "vpn_port", None)
        if vpn_port is not None:
            assigned = state.get("ports", {}).get("inbound")
            if assigned is not None and assigned != vpn_port:
                raise ValueError(tr(
                    "Для этой установки уже назначен порт VPN {}/tcp.",
                    "VPN port {}/tcp is already assigned to this installation.",
                ).format(assigned))
            state["vpn_port"] = vpn_port
        saved_speedtest = state.get("speedtest", False)
        speedtest = getattr(args, "speedtest", None)
        if getattr(args, "interactive", False):
            description = ask_description(state.get("description", ""))
            speedtest = ask_speedtest(saved_speedtest)
        if description is not None:
            state["description"] = description
        if speedtest and not saved_speedtest:
            state["speedtest_status"] = "pending"
        state["speedtest"] = saved_speedtest if speedtest is None else speedtest
        if not state["speedtest"]:
            state.pop("speedtest_status", None)
        if desktop is not None:
            state["desktop"] = desktop.profile(state)
            state["desktop"]["alias"] = alias
        if not recovering_path and (
            desktop is not None or description is not None or vpn_port is not None or speedtest is not None
            or not statepath.exists()
        ):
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
        needs_system_update = (not state.get("os_update_boot") or state.get("speedtest_status") == "pending"
                               or (speedtest is True and state.get("speedtest_status") == "failed"))
        checkpoint = saved_install_checkpoint(state, needs_system_update)
        log.step(tr("ПК · Подготовка ключа SSH", "PC · Preparing the SSH key"),
                 phase="profile", checkpoint=checkpoint)
        if trust:
            pinfile = local_known_hosts(sshdir, trust)
            plain_path(pinfile.parent.parent)
            plain_path(pinfile.parent)
            pinfile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            for path in (identity, Path(str(identity) + ".pub"), pinfile):
                plain_path(path)
        if (recovering_path or state.get("key")) and not identity.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ {}",
                "Restore the original SSH key {}",
            ).format(identity))
        guard = lock_file(private / "shared-key.lock") if shared else contextlib.nullcontext()
        with guard, log.ssh_stderr() as errors:
            pub = public_key(identity, errors, desktop=desktop)
        if state.get("key") not in (None, pub):
            raise ValueError(tr(
                "Локальный ключ отличается от исходного ключа установки",
                "The local key differs from the original installation key",
            ))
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
            log.step(tr(
                "ПК · Ожидание доступности SSH после предыдущего запуска",
                "PC · Waiting for SSH to become available after the previous run",
            ), phase="reboot")
            wait_ssh_banner(host, port)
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
                finished = check_key(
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
        elif needs_system_update:
            unattended = {"unattended": True} if desktop is not None else {}
            update_configured_system(host, identity, trust, state, statepath, log, **unattended)
            updated_existing = True
        if not state.get("os_update_boot") or state.get("os_reboot_from"):
            raise ValueError(tr(
                "VPS не подтвердил загрузку после обновления ОС",
                "The VPS did not confirm a new boot after the OS update",
            ))
        ports = state["ports"]
        log.step(tr("ПК · Запись и проверка SSH-алиаса", "PC · Saving and verifying the SSH alias"), phase="alias")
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
            raise ValueError(tr(
                "Неожиданные параметры SSH на ПК. Проверьте ssh -G ",
                "Unexpected effective local SSH config. Check ssh -G ",
            ) + alias)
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
                        pinfile=installed_known_hosts(trust) if desktop is not None else None,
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
                tr(
                    "VPS подтвердил изоляцию порта панели. Через SSH-туннель получен ответ HTTP 200.",
                    "The VPS confirmed that the panel port is isolated. The panel returned HTTP 200 through the SSH tunnel.",
                )
            )
        if recovering_path:
            state["panel_path"] = base_path
        state["verified"] = True
        save_state(statepath, state)
        log.note(tr("Установка и проверка доступа завершены", "Installation and access checks complete"))
        if desktop is None:
            print_installation_result(receipt(alias, host, key, state), state)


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
            if apt_fetch -q update -o APT::Update::Error-Mode=any; then
                printf '%s\\n' "$result"
            else
                printf '%s\\n' "$result"
                recover_bullseye || exit 1
            fi
            set -- -o DPkg::Lock::Timeout=-1 -yq --no-remove
            if ! apt_fetch "$@" --download-only install python3; then
                printf '%s\\n' "$result"
                recover_bullseye "$@" --download-only install python3 || exit 1
            fi
            apt-get "$@" -o "DPkg::Pre-Invoke::=$debconf_wait" --no-download install python3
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
)


def resume_connection(host, identity, trust, state, *, forwarding=False, terminal=False):
    options = [
        "StrictHostKeyChecking=yes",
        "ControlPath=none",
        "ForwardAgent=no",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "ClearAllForwardings=no" if forwarding else "ClearAllForwardings=yes",
        "PreferredAuthentications=publickey",
        "ServerAliveInterval=20",
        "ServerAliveCountMax=6",
        "ConnectTimeout=15",
    ]
    if trust:
        options.extend(["UserKnownHostsFile=" + trust, "UpdateHostKeys=no"])
    return [
        "ssh",
        "-t" if terminal else "-T",
        *ssh_options(options),
        "-i",
        str(identity),
        "-p",
        str(state["ports"]["ssh"]),
        state["username"] + "@" + host,
    ]


def pinned_connection(host, identity, pinfile, state, *, forwarding=False, terminal=False):
    ssh = resume_connection(host, identity, ssh_file_value(pinfile), state, forwarding=forwarding, terminal=terminal)
    ssh[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    return ssh


@contextlib.contextmanager
def ssh_deadline(proc, timeout, *, keep_alive=False):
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
        if not keep_alive or expired.is_set():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        if expired.is_set():
            raise TimeoutError(tr("Истекло время ожидания ответа SSH", "Timed out waiting for an SSH response"))


def send_tool_update(ssh, state, assets, log, errors, *, timeout=120, spawn=None):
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
    run_as_root = "printf 'SETUPVPS-TOOLS-READY\\n' && exec " + remote_command("/usr/bin/python3", "-IuB", "-c", loader)
    authenticated = "SETUPVPS-SU " + installation
    remote = (
        f'test "$(/usr/bin/id -un)" = {shlex.quote(username)} && '
        f'test "$(/bin/cat /etc/setup-vps-install-id)" = {installation} && '
        f"printf '{authenticated}\\n' && exec /bin/su --login -c " + shlex.quote(run_as_root)
    )
    request = {"installation": installation, "username": username, "tools": assets,
               "desktop_access_key": desktop_access_key(state["root"], installation)}
    upload = wire_script((HERE / "provision.py").read_bytes()) + json.dumps(request).encode() + b"\n"
    start = spawn or subprocess.Popen
    with start([*ssh, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
               creationflags=NO_WINDOW) as proc, \
            ssh_deadline(proc, timeout):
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
    if not SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас", "Invalid SSH alias"))
    sshdir = Path.home() / ".ssh"
    private = sshdir / "vps-setup"
    with alias_lock(private, alias):
        statepath = active_statepath(private, alias)
        if not statepath.is_file():
            raise ValueError(tr(
                "Для алиаса {} нет сохранённых данных установки",
                "No saved installation data for alias {}",
            ).format(alias))
        alias = statepath.stem
        state = read_state(statepath)
        if state.get("verified") is not True:
            raise ValueError(tr(
                "Для обновления утилит сначала завершите установку VPS",
                "Complete the VPS installation before updating its tools",
            ))
        host = normalize_ip(state["host"])
        if supplied_host and normalize_ip(supplied_host) != host:
            raise ValueError(tr(
                "Указанный IP отличается от сохранённого для этого алиаса",
                "The IP address differs from the one saved for this alias",
            ))
        if backup_directory(private, alias, state).exists():
            raise ValueError(tr(
                "Для этого алиаса прерван локальный откат",
                "Local rollback was interrupted for this alias",
            ))
        base_path = state.get("panel_path")
        log.hide(state["root"], state.get("user_password"), state.get("db"), base_path if base_path != "/" else None)
        key = identity_relative(alias, state)
        identity = sshdir / key
        trust = trust_option(key, state) or "~/.ssh/known_hosts"
        pinfile = local_known_hosts(sshdir, trust)
        if not identity.is_file() or not pinfile.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ и файл known_hosts этой установки",
                "Restore the original SSH key and known_hosts file for this installation",
            ))
        assets = {name: (HERE / name).read_text(encoding="utf8") for name in TOOL_FILES}
        with log.ssh_stderr() as errors:
            if unlock is not None:
                unlock(state, identity)
            elif usable_public_key(identity, errors).decode("ascii") != state.get("key"):
                raise ValueError(tr(
                    "SSH-ключ отличается от ключа этой установки",
                    "The SSH key differs from the installation key",
                ))
            ssh = pinned_connection(host, identity, pinfile, state)
            log.step(tr(
                "VPS · Обновление серверных утилит для {}",
                "VPS · Updating server tools for {}",
            ).format(alias))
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
    desktop = getattr(args, "desktop", None)
    source = (HERE / "provision.py").read_bytes()
    template = (HERE / "compose.yaml").read_text(encoding="utf8")
    loader = "import sys; r=sys.stdin.buffer; n=int(r.readline()); BOOTSTRAP_SOURCE=r.read(n); exec(compile(BOOTSTRAP_SOURCE,'provision.py','exec'))"
    # Authenticate the provider's freshly installed host before sending the bootstrap password.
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
        *ssh_options(options),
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
        remote[1:1] = ["-F", "none", *ssh_options(desktop.bootstrap_options())]
        if args.bootstrap_key:
            remote.extend(["-i", str(args.bootstrap_key)])
    elif uses_reference_options(state) or args.bootstrap_key:
        remote.extend(["-o", "IdentitiesOnly=yes", "-i", str(args.bootstrap_key or identity)])
    first_trust = ssh_file_value(installed_known_hosts(trust)) if desktop is not None else trust
    if first_trust:
        remote.extend(["-o", "UserKnownHostsFile=" + first_trust, "-o", "UpdateHostKeys=no"])
    elevate = (
        "" if args.bootstrap_user == "root" else 'sudo -n -- env SSH_CONNECTION="$SSH_CONNECTION" '
    )
    bootstrap = remote_command("sh", "-c", BOOTSTRAP_SH, "setup-vps", loader)
    if resume:
        remote = (pinned_connection(host, identity, installed_known_hosts(trust), state)
                  if desktop is not None else resume_connection(host, identity, trust, state))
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
        "speedtest": state.get("speedtest", True) and not getattr(args, "skip_speedtest", False),
        "bootstrap_user": args.bootstrap_user,
        "expect_new_boot": expect_new_boot,
        "resume": resume,
    }
    auth = desktop.bootstrap_environment() if desktop is not None and not resume else contextlib.nullcontext(None)
    with auth as env:
        process = subprocess.Popen(remote, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                                   env=env, creationflags=NO_WINDOW if desktop is not None or resume else 0)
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
            if "progress" in event:
                log.step("VPS · " + event["progress"], phase=event.get("phase"))
            elif "info" in event:
                log.note(event["info"])
            elif "speedtest" in event:
                record_speedtest_result(statepath, state, log, event["speedtest"])
                args.skip_speedtest = "error" in event["speedtest"]
            elif "reboot" in event:
                reboot = str(uuid.UUID(event["reboot"]))
                if expect_new_boot:
                    raise ValueError(
                        tr(
                            "VPS повторно запросил перезагрузку вместо подтверждения нового boot_id",
                            "The VPS requested another reboot instead of confirming a new boot ID",
                        )
                    )
                state["os_reboot_from"] = reboot
                save_state(statepath, state)
                process.stdin.write(b"REBOOT OK\n")
                process.stdin.flush()
            elif "system_ready" in event:
                record_updated_boot(statepath, state, event["system_ready"])
                log.note(tr(
                    "Обновление ОС и перезагрузка подтверждены до установки Docker.",
                    "Verified the OS update and reboot before installing Docker.",
                ))
            elif "ports" in event:
                ports = event["ports"]
                if not valid_server_ports(ports, args.initial_port):
                    raise ValueError(tr(
                        "Сеанс установки вернул недопустимые порты",
                        "Invalid ports from bootstrap session",
                    ))
                if request["vpn_port"] is not None and ports["inbound"] != request["vpn_port"]:
                    raise ValueError(
                        tr(
                            "VPS вернул порт VPN {} вместо {}.",
                            "The VPS returned VPN port {} instead of {}.",
                        ).format(ports['inbound'], request['vpn_port'])
                    )
                if "ports" in state:
                    if any(state["ports"][k] != v for k, v in ports.items()):
                        raise ValueError(tr(
                            "Порты сервера отличаются от сохранённых при установке",
                            "Remote ports differ from the saved setup",
                        ))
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
                    raise ValueError(tr("Недопустимый порт для проверки SSH", "Invalid SSH check port"))
                with lock_file(statepath.parent / "known-hosts.lock"):
                    trust_dir = (
                        local_known_hosts(Path.home() / ".ssh", trust).parent
                        if trust
                        else identity.parent
                    )
                    remember_host(trust_dir, host, port, event["host_key"])
                check = (tr("Итоговая проверка ключа", "Final key check") if event.get("final")
                         else tr("Предварительная проверка ключа", "Preliminary key check"))
                log.step(tr("SSH · {} {} на порту {}", "SSH · {} for {} on port {}").format(check, state["username"], port))
                try:
                    ok = check_key(
                        host, port, identity, trust=trust, stderr=errors, log=log, state=state,
                        secured=True, strict=desktop is not None,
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
                save_state(statepath, state)
                if not resume:
                    completed = True
            elif resume and event.get("applied") is True:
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
        code = process.wait(timeout=10)
        raise ValueError(tr(
            "Связь с установщиком VPS прервалась. Код SSH {}.",
            "Lost the connection to the VPS installer. SSH exit code: {}.",
        ).format(code)) from exc
    finally:
        with contextlib.suppress(BrokenPipeError, OSError):
            process.stdin.close()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()


def ask_language(default):
    prompt = f"Выберите язык / Choose a language: 1. Русский (ru), 2. English (en) [{default}]: "
    while True:
        try:
            choice = input(prompt).strip().casefold()
        except EOFError:
            return default
        if not choice:
            return default
        if choice in ("1", "ru", "русский"):
            return "ru"
        if choice in ("2", "en", "english"):
            return "en"
        print("Введите 1 или 2 / Enter 1 or 2.", file=sys.stderr)


def main():
    default = system_language()
    set_language(default)
    language_parser = ArgumentParser(add_help=False, allow_abbrev=False)
    language_parser.add_argument("--lang", choices=("ru", "en"))
    language, argv = language_parser.parse_known_args()
    wizard = not argv
    terminal = all(stream is not None and stream.isatty() for stream in (sys.stdin, sys.stdout, sys.stderr))
    if language.lang:
        set_language(language.lang)
    elif wizard or (terminal and "-h" not in argv and "--help" not in argv):
        try:
            set_language(ask_language(default))
        except KeyboardInterrupt:
            return 130
    p = ArgumentParser(
        description=tr(
            "Настройка нового VPS с Ubuntu или Debian с этого ПК.",
            "Set up a new Ubuntu or Debian VPS from your workstation.",
        )
    )
    p.add_argument("--lang", choices=("ru", "en"), help=tr("Язык мастера", "Wizard language"))
    p.add_argument(
        "host", nargs="?", help=tr(
            "IP нового VPS. Для команд с сохранённым алиасом IP можно пропустить.",
            "IP address of the new VPS. Optional for commands using a saved alias.",
        )
    )
    p.add_argument("--alias", help=tr("Имя SSH-алиаса на этом ПК", "SSH alias on this PC"))
    p.add_argument(
        "--description", help=tr(
            "Необязательное описание VPS на этом ПК, до {} символов",
            "Optional description on this PC, up to {} characters",
        ).format(MAX_DESCRIPTION_LENGTH)
    )
    p.add_argument("--username", help=tr(
        "Имя нового пользователя ОС и администратора 3x-ui",
        "Username for the new OS account and 3x-ui administrator",
    ))
    p.add_argument("--speedtest", action=argparse.BooleanOptionalAction,
                   help=tr(
                       "Установить Ookla Speedtest на VPS (по умолчанию выключено)",
                       "Install Ookla Speedtest on the VPS (disabled by default)",
                   ))
    p.add_argument(
        "--vpn-port", type=int, help=tr(
            "TCP-порт первого VPN-подключения (по умолчанию случайный)",
            "TCP port for the first VPN connection (random by default)",
        )
    )
    p.add_argument(
        "--panel-path", metavar="PATH", help=tr(
            "Путь панели 3x-ui, по умолчанию 20 случайных букв",
            "3x-ui panel path (20 random letters by default)",
        )
    )
    p.add_argument(
        "--initial-port", default=22, type=int, help=tr(
            "Текущий порт SSH для входа на VPS (по умолчанию 22)",
            "Initial SSH port provided by your host (default 22)",
        )
    )
    p.add_argument(
        "--bootstrap-key", type=Path, help=tr(
            "Закрытый ключ для первого входа по SSH (необязательно)",
            "Optional private key for the first SSH login",
        )
    )
    p.add_argument(
        "--bootstrap-user",
        default="root",
        help=tr(
            "Исходный логин провайдера, например root, ubuntu, debian или admin. Для входа без root нужен sudo без пароля",
            "Initial provider login, e.g. root, ubuntu, debian or admin. Non-root accounts require passwordless sudo",
        ),
    )
    action = p.add_mutually_exclusive_group()
    action.add_argument(
        "--list-aliases", action="store_true", help=tr(
            "Показать алиасы из SSH-конфига этого ПК",
            "List aliases from this PC’s SSH configuration",
        )
    )
    action.add_argument(
        "--credentials", action="store_true", help=tr(
            "Показать сохранённый отчёт для --alias",
            "Show the saved login details for --alias",
        )
    )
    action.add_argument(
        "--credentials-by-alias", metavar="ALIAS", help=tr(
            "Показать локальный отчёт по SSH-алиасу",
            "Show locally saved login details for an SSH alias",
        )
    )
    action.add_argument(
        "--update-tools", action="store_true", help=tr(
            "Обновить серверные утилиты завершённой установки по --alias",
            "Update server tools for the completed installation identified by --alias",
        )
    )
    action.add_argument(
        "--rollback-local",
        action="store_true",
        help=tr(
            "Архивировать локальные файлы SSH этой установки и освободить алиас без подключения к VPS",
            "Archive this installation's local SSH files and release its alias without connecting",
        ),
    )
    p.add_argument(
        "--archive-legacy-key",
        action="store_true",
        help=tr(
            "С --rollback-local также архивировать проверенную пару ключей прежней версии установщика",
            "With --rollback-local, also archive the verified key pair from the previous installer",
        ),
    )
    try:
        if wizard:
            host = input(tr("IP нового VPS: ", "IP address of the new VPS: ")).strip()
            alias = input(tr("Новый SSH-алиас на этом ПК: ", "New SSH alias on this PC: ")).strip()
            initial = input(tr(
                "Текущий SSH-порт провайдера [22]: ",
                "Current SSH port provided by your host [22]: ",
            )).strip() or "22"
            user = input(tr(
                "Логин SSH, выданный провайдером [root]: ",
                "SSH username provided by your host [root]: ",
            )).strip() or "root"
            argv = [host, "--alias", alias, "--initial-port", initial, "--bootstrap-user", user]
            vpn_port = input(tr(
                "TCP-порт VPN [Enter — случайный для нового VPS]: ",
                "VPN TCP port [Enter for a random port on a new VPS]: ",
            )).strip()
            if vpn_port:
                argv.extend(["--vpn-port", vpn_port])
            while True:
                path = input(tr(
                    "Путь панели 3x-ui [Enter — случайный для нового VPS]: ",
                    "3x-ui panel path [Enter for a random path on a new VPS]: ",
                ))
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
        args.interactive = wizard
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
                p.error(tr(
                    "Указаны разные алиасы в --alias и --credentials-by-alias",
                    "--alias and --credentials-by-alias specify different aliases",
                ))
            args.alias = args.credentials_by_alias
            args.credentials = True
        if not args.alias:
            p.error(tr(
                "Укажите --alias или посмотрите имена командой --list-aliases",
                "Specify --alias or list saved names with --list-aliases",
            ))
        if not LOGIN.fullmatch(args.bootstrap_user):
            raise ValueError(tr(
                "Недопустимый логин провайдера",
                "Invalid SSH username for the provider account",
            ))
        if not SAFE_ALIAS.fullmatch(args.alias) or not 1 <= args.initial_port <= 65535:
            raise ValueError(tr("Недопустимый алиас или порт", "Invalid alias or port"))
        if not args.host and not (args.credentials or args.rollback_local or args.update_tools):
            p.error(tr("Укажите IP нового VPS", "Specify the IP address of the new VPS"))
        if args.archive_legacy_key and not args.rollback_local:
            p.error(tr(
                "--archive-legacy-key используется вместе с --rollback-local",
                "--archive-legacy-key requires --rollback-local",
            ))
        if args.credentials:
            statepath = active_statepath(Path.home() / ".ssh" / "vps-setup", args.alias)
            if not statepath.is_file():
                raise ValueError(tr(
                    "Для алиаса {} нет сохранённых данных установки.",
                    "No saved installation data for alias {}.",
                ).format(args.alias))
            args.alias = statepath.stem
            state = read_state(statepath)
            if args.host is not None and normalize_ip(args.host) != state["host"]:
                raise ValueError(tr(
                    "Указанный IP отличается от сохранённого для этого алиаса.",
                    "The IP address differs from the one saved for this alias.",
                ))
            print_installation_result(saved_receipt(args.alias, state), state)
        else:
            sshdir = Path.home() / ".ssh"
            sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            private = sshdir / "vps-setup"
            private.mkdir(mode=0o700, exist_ok=True)
            with RunLog(private, args.alias, installation=not (args.rollback_local or args.update_tools)) as log:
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
                        log.note(tr(
                            "Чтобы повторить обновление утилит: {} --update-tools --alias {}",
                            "To retry the tool update: {} --update-tools --alias {}",
                        ).format(launcher, args.alias))
                        return 130 if isinstance(exc, KeyboardInterrupt) else 1
                    if not args.rollback_local:
                        log.note(
                            tr(
                                "Для продолжения на том же VPS повторите исходную команду с тем же IP и алиасом.",
                                "To resume on the same VPS, repeat the original command with the same IP address and alias.",
                            )
                        )
                    log.note(tr(
                        "Локальный откат для этого алиаса: {}",
                        "Local rollback for this alias: {}",
                    ).format(reset))
                    return 130 if isinstance(exc, KeyboardInterrupt) else 1
    except EOFError:
        print(tr("SetupVPS: Ввод завершён.", "SetupVPS: Input closed."), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(tr("SetupVPS: Остановлено пользователем (Ctrl+C).", "SetupVPS: Stopped by the user (Ctrl+C)."), file=sys.stderr)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("SetupVPS:", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
