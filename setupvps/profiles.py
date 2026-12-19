"""Workstation profiles, encrypted credentials and managed OpenSSH configuration."""

import contextlib
import ctypes
import glob
import ipaddress
import json
import os
import re
import secrets
import shlex
import stat
import string
import subprocess
import sys
import unicodedata
import uuid
from pathlib import Path

from .applications import app_forwards, installed_apps, planned_apps
from .server.setup_i18n import tr


MAX_DESCRIPTION_LENGTH = 20
ALIAS_PATTERN = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,55}(?<!\.)"
SAFE_ALIAS = re.compile(ALIAS_PATTERN + r"\Z")
INSTANCE_KEY = re.compile(r"vps-setup/instances/[0-9a-f-]{36}/ssh_" + ALIAS_PATTERN + r"\Z")
LOGIN = re.compile(r"[a-z_][a-z0-9_-]{0,31}\Z")
KEY_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,65}\Z")


def normalize_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError as exc:
        raise ValueError(tr("Недопустимый IP-адрес: {}", "Invalid IP address: {}").format(value)) from exc


def validate_username(name):
    if not isinstance(name, str) or not LOGIN.fullmatch(name) or name == "root":
        raise ValueError(
            tr(
                "Имя пользователя ОС: до 32 символов a–z, 0–9, _ и -, первый символ — буква или _. Имя root зарезервировано.",
                "Use up to 32 characters for the OS username: a–z, 0–9, _ or -. Start with a letter or _. The name root is reserved.",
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
    name = alias
    if "key_slot" in state:
        name = uuid.UUID(state["key_slot"]).hex
    return f"vps-setup/instances/{instance}/ssh_{name}"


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


def atomic(path, data, mode=0o600, *, before_publish=None, publish=None):
    # On Windows mkstemp can mistake an ACL denial for a name collision and
    # retry up to TMP_MAX times. Only retry an actual existing filename.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    for _ in range(8):
        tmp = path.with_name(f".{path.name}-{secrets.token_urlsafe(6)}")
        try:
            fd = os.open(tmp, flags, 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise FileExistsError(tr("Не удалось создать временный файл.", "Could not reserve a temporary file."))
    try:
        with os.fdopen(fd, "wb") as stream:
            if os.name != "nt":
                os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if before_publish is not None:
            before_publish(tmp)
        (publish or os.replace)(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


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


# Inside the encrypted envelope. Older clients must fail before treating the OS
# password as a panel credential or resuming an interrupted addition.
SPLIT_PROFILE = b"SETUPVPS-2\n"
PENDING_PROFILE = b"SETUPVPS-PASSWORD-CHANGE\n"
LINUX_PROFILE_HEADER = b"SETUPVPS-FERNET-1\n"


def pending_password_error():
    return ValueError(tr(
        "Завершите смену пароля в разделе «Данные для входа».",
        "Finish the password change under Login details.",
    ))


def _secret_tool(key_id, key=None):
    attributes = ["application", "SetupVPS", "profile-key", key_id]
    operation = ["lookup"] if key is None else ["store", "--label=SetupVPS profile key"]
    try:
        result = subprocess.run(
            ["secret-tool", *operation, *attributes], input=key or b"", capture_output=True, timeout=30
        )
        if result.returncode == 0 and (key is not None or result.stdout.strip()):
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    raise ValueError(tr(
        "Не удалось получить доступ к ключу профиля в Secret Service. Установите libsecret-tools, "
        "разблокируйте связку ключей вашего сеанса и при необходимости восстановите исходный ключ из копии.",
        "Could not access the profile key in Secret Service. Install libsecret-tools, unlock your session "
        "keyring and, if the key is missing, restore the original key from backup.",
    ))


def _damaged_profile():
    return ValueError(tr(
        "Файл профиля повреждён или имеет неизвестный формат. Восстановите файл и его ключ из резервной копии.",
        "The profile is damaged or has an unknown format. Restore the file and its key from backup.",
    ))


def _profile_cipher(key_id):
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        raise ValueError(tr(
            "Для шифрования профиля установите пакет Python cryptography.",
            "Install the Python cryptography package to encrypt or decrypt profiles.",
        )) from None

    if key_id is None:
        # Never replace a key. An archive or a concurrent writer can still refer to it.
        key_id = uuid.uuid4().hex
        _secret_tool(key_id, Fernet.generate_key())
    key = _secret_tool(key_id)
    try:
        return key_id, Fernet(key)
    except ValueError:
        raise _damaged_profile() from None


def _open_linux_profile(raw):
    key_id, separator, token = raw[len(LINUX_PROFILE_HEADER):].partition(b"\n")
    # Older Fernet implementations ignore non-base64 bytes when decoding the token.
    if not separator or not re.fullmatch(rb"[0-9a-f]{32}", key_id) or not re.fullmatch(rb"[A-Za-z0-9_-]+={0,2}", token):
        raise _damaged_profile()
    key_id, cipher = _profile_cipher(key_id.decode("ascii"))
    from cryptography.fernet import InvalidToken

    try:
        return key_id, cipher, cipher.decrypt(token)
    except InvalidToken:
        raise _damaged_profile() from None


def _profile_json(raw):
    try:
        state = json.loads(raw)
    except ValueError:
        raise _damaged_profile() from None
    if not isinstance(state, dict):
        raise _damaged_profile()
    return state


def save_state(path, data):
    atomic(path, protected_state(path, data))


def protected_state(path, data):
    raw = json.dumps(data).encode()
    if "panel_password" in data and "username" in data:
        raw = SPLIT_PROFILE + raw
    if "password_change" in data and "username" in data:
        raw = PENDING_PROFILE + raw
    if os.name == "nt":
        raw = b"DPAPI\n" + dpapi(raw, True)
    elif sys.platform == "linux":
        try:
            previous = path.read_bytes()
        except FileNotFoundError:
            previous = None
        if previous is not None and previous.startswith(LINUX_PROFILE_HEADER):
            key_id, cipher, _ = _open_linux_profile(previous)
        else:
            if previous is not None:
                _profile_json(previous)
            key_id, cipher = _profile_cipher(None)
        raw = LINUX_PROFILE_HEADER + key_id.encode("ascii") + b"\n" + cipher.encrypt(raw)
    return raw


def read_state(path, *, protect_legacy=False, expected_installation=None, expected_host=None, allow_pending=False):
    """Callers migrating plaintext must hold the alias lock for the entire read and save."""
    raw = path.read_bytes()
    legacy_linux = False
    if os.name == "nt":
        if not raw.startswith(b"DPAPI\n"):
            raise ValueError(tr(
                "Неизвестный формат файла учётных данных",
                "Unexpected credentials file format",
            ))
        raw = dpapi(raw[6:], False)
    elif sys.platform == "linux":
        if raw.startswith(LINUX_PROFILE_HEADER):
            _, _, raw = _open_linux_profile(raw)
        else:
            legacy_linux = True
    pending = raw.startswith(PENDING_PROFILE)
    if pending:
        if not allow_pending:
            raise pending_password_error()
        raw = raw[len(PENDING_PROFILE):]
    split = raw.startswith(SPLIT_PROFILE)
    state = _profile_json(raw[len(SPLIT_PROFILE):] if split else raw)
    if split and (not isinstance(state.get("panel_password"), str) or not state["panel_password"]):
        raise _damaged_profile()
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
        # "panel_password" itself was also a valid legacy OS login.
        if len(names) == 2 and "panel_password" in names:
            names.remove("panel_password")
        if len(names) != 1:
            raise ValueError(tr(
                "Не удалось определить сохранённый логин из старого файла установки.",
                "Could not determine the saved username from the old installation file.",
            ))
        state["username"] = names[0]
        state["user_password"] = state.pop(names[0])
    if pending != ("password_change" in state):
        raise _damaged_profile()
    if pending:
        change = state["password_change"]
        if (not isinstance(change, dict) or change.get("target") not in ("root", "user_password", "panel_password")
                or not isinstance(change.get("password"), str) or not change["password"]):
            raise _damaged_profile()
    if "username" in state:
        validate_username(state["username"])
    if expected_installation is not None and state.get("installation") != expected_installation:
        raise ValueError(tr(
            "Для этого алиаса уже сохранена другая установка.",
            "Another installation is already saved under this alias.",
        ))
    if expected_host and normalize_ip(expected_host) != normalize_ip(state["host"]):
        raise ValueError(tr(
            "Указанный IP отличается от сохранённого для этого алиаса.",
            "The IP address differs from the one saved for this alias.",
        ))
    if legacy_linux and protect_legacy:
        save_state(path, state)
    return state


@contextlib.contextmanager
def lock_file(path, *, existing=False):
    with path.open("r+b" if existing else "a+b") as handle:
        if os.name == "nt":
            import msvcrt

            if not existing and not handle.tell():
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def alias_lock_path(private, alias):
    name = alias.lower()
    # Keep the existing locks for ordinary aliases and reserve the two shared locks.
    if name in ("ssh-config", "known-hosts"):
        name = "." + name
    return private / (name + ".lock")


def rotation_path(private, alias):
    return private / ("." + alias.lower() + ".rotate")


@contextlib.contextmanager
def alias_lock(private, alias, *, rotating=False):
    with lock_file(alias_lock_path(private, alias)):
        if not rotating and rotation_path(private, alias).exists():
            raise ValueError(tr("Завершите замену SSH-ключа в разделе «Данные для входа».",
                                "Finish rotating the SSH key under Login details."))
        yield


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
    forwards = "".join(
        f"    LocalForward {forward_directive(state, local, remote)}\n"
        for local, remote in app_forwards(ports, connection_apps(state))
    )
    if uses_reference_options(state):
        options = "".join(
            "    " + option.replace("=", " ", 1) + "\n" for option in alias_ssh_options(state)
        )
        return (
            f"# SetupVPS {alias}\nHost {alias}\n    HostName {host}\n    User {username}\n"
            f"    Port {ports['ssh']}\n    IdentityFile ~/.ssh/{key}\n"
            f"{options}{pin}    BatchMode yes\n    GatewayPorts no\n    ExitOnForwardFailure yes\n"
            f"{forwards}Host *\n# End SetupVPS {alias}\n"
        )
    if trust and state.get("strict_ssh") is True:
        pin += "    GlobalKnownHostsFile none\n    HostKeyAlgorithms ssh-ed25519\n"
    return (
        f"# SetupVPS {alias}\nHost {alias}\n    HostName {host}\n    User {username}\n"
        f"    Port {ports['ssh']}\n    IdentityFile ~/.ssh/{key}\n    IdentitiesOnly yes\n"
        "    PreferredAuthentications publickey\n    ForwardAgent no\n    StrictHostKeyChecking yes\n"
        f"{pin}"
        f"{forwards}"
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
                r"^\s*(Host|HostName|Include|IdentityFile|UserKnownHostsFile|LocalForward|DynamicForward)(?:\s*=\s*|\s+)(.*)$",
                line,
                re.IGNORECASE,
            )
            if not match:
                continue
            # Only an unquoted # at the start of a word introduces a comment.
            value = re.sub(r"""("[^"]*"|'[^']*')|(?<!\S)#.*""", r"\1", match[2])
            lexer = shlex.shlex(value, posix=True)
            lexer.whitespace_split = True
            lexer.escape = ""  # Keep backslashes in Windows Include paths.
            lexer.commenters = ""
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


def forward_directive(state, local, remote):
    bind = str(local) if uses_reference_options(state) else f"127.0.0.1:{local}"
    return f"{bind} 127.0.0.1:{remote}"


def connection_apps(state):
    return installed_apps(state) if state.get("base_verified") else planned_apps(state)


def merge_application_forwards(original, alias, state, app_ids):
    _, section = split_managed_block(original, alias, state)
    if not section:
        raise ValueError(tr("В SSH-конфиге нет управляемого блока {}.",
                            "The SSH config has no managed section for {}.").format(alias))
    lines = section.splitlines(keepends=True)
    boundary = b"host *" if uses_reference_options(state) else b"exitonforwardfailure yes"
    index = next((i for i, line in enumerate(lines) if line.strip().lower() == boundary), len(lines) - 1)
    newline = b"\r\n" if lines[index].endswith(b"\r\n") else b"\n"
    forwards = []
    for local, remote in app_forwards(state["ports"], app_ids):
        directive = forward_directive(state, local, remote)
        line = f"LocalForward {directive}".encode()
        if not any(item.strip() == line for item in lines):
            forwards.append(b"    " + line + newline)
    if not forwards:
        return original
    updated = b"".join([*lines[:index], *forwards, *lines[index:]])
    return original.replace(section, updated, 1)
