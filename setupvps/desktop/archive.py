"""One offline profile. No archive paths, remote commands or workstation encryption keys."""

import base64
import fnmatch
import hashlib
import hmac
import io
import json
import os
import struct
import uuid
from pathlib import Path, PureWindowsPath

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .. import applications, installer, profiles
from ..server.setup_i18n import tr

# v1 fixes the entire suite, including scrypt cost. Authenticate the exact header.
MAGIC = b"SetupVPS\0"
HEADER = struct.Struct(">9sBBBB16s12s")
COST = (16, 8, 2)
LIMIT = 256 * 1024
OPTIONAL = ("bootstrap_password", "bootstrap_key_passphrase", "key_passphrase")
FLAGS = {"verified", "strict_ssh", "base_verified", "speedtest", "cutover", "ssh_secured", "config_existed"}
FIELDS = FLAGS | {
    "installation", "username", "description", "host", "root", "user_password", "panel_password", "db",
    "layout", "ports", "key", "os_update_boot", "os_reboot_from", "panel_path", "vpn_port", "desktop",
    "apps", "app_status", "app_settings", "speedtest_status", "apt_security_mirror", "add_apps_apt_security_mirror",
    "password_change", "port_changes",
}
DESKTOP = {"alias", "host", "username", "initial_port", "bootstrap_user", "auth", "remember",
           "vpn_port", "panel_path", *OPTIONAL}


class BackupError(ValueError):
    """Only these localized errors are safe to display."""


class PassphraseRequired(BackupError):
    pass


def require(condition):
    if not condition:
        raise ValueError


def check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise BackupError(tr("Операция отменена.", "Operation cancelled."))


def read_file(path, limit=LIMIT):
    profiles.plain_path(path)
    require(path.is_file() and path.stat().st_size <= limit)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit)
    return data


def _cipher(password, salt):
    if not 12 <= len(password) <= 1024 or not password.strip():
        raise BackupError(tr("Введите от 12 до 1024 символов для пароля копии.",
                             "Use 12 to 1024 characters for the backup password."))
    log_n, r, p = COST
    return AESGCM(Scrypt(salt=salt, length=32, n=1 << log_n, r=r, p=p).derive(password.encode()))


def _seal(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    header = HEADER.pack(MAGIC, 1, *COST, salt, nonce)
    body = json.dumps(data, allow_nan=False).encode()
    require(len(body) + HEADER.size + 16 <= LIMIT)
    return header + _cipher(password, salt).encrypt(nonce, body, header)


def _unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result))
    return result


def _open(raw, password):
    require(HEADER.size + 16 < len(raw) <= LIMIT)
    head = raw[:HEADER.size]
    magic, version, log_n, r, p, salt, nonce = HEADER.unpack(head)
    require(magic == MAGIC)
    if version != 1:
        raise BackupError(tr("Версия резервной копии не поддерживается.", "Unsupported backup version."))
    require((log_n, r, p) == COST)
    try:
        body = _cipher(password, salt).decrypt(nonce, raw[HEADER.size:], head)
    except InvalidTag:
        raise BackupError(tr("Неверный пароль или файл повреждён.", "Wrong password or damaged file.")) from None
    return json.loads(body.decode(), object_pairs_hook=_unique)


def _public(key):
    require(isinstance(key, str) and key.startswith("ssh-ed25519 ") and len(key) < 128)
    parsed = serialization.load_ssh_public_key(key.encode())
    require(isinstance(parsed, Ed25519PublicKey) and _encoded(parsed) == key)


def _encoded(public):
    return public.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


def check_key(raw, expected, phrase):
    # Bound bcrypt work *before* handing the private key to the OpenSSH decoder.
    encrypted = False
    try:
        # OpenSSH rejects CRLF armor and an unterminated final line even when
        # the cryptography decoder can recover the private key.
        require(len(raw) <= 16384 and raw.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----\n")
                and raw.endswith(b"-----END OPENSSH PRIVATE KEY-----\n") and b"\r" not in raw)
        lines = raw.splitlines()
        stream = io.BytesIO(base64.b64decode(b"".join(lines[1:-1]), validate=True))

        def field():
            size = int.from_bytes(stream.read(4), "big")
            value = stream.read(size)
            require(len(value) == size)
            return value

        require(stream.read(15) == b"openssh-key-v1\0")
        cipher, kdf, options = field(), field(), field()
        require(stream.read(4) == b"\0\0\0\1" and field() == base64.b64decode(expected.split()[1], validate=True))
        encrypted = kdf == b"bcrypt"
        if encrypted:
            require(cipher in (b"aes256-ctr", b"aes256-cbc") and len(options) == 24
                    and options[:4] == b"\0\0\0\x10" and 1 <= int.from_bytes(options[-4:], "big") <= 512)
            if not phrase:
                raise PassphraseRequired(tr("Введите кодовую фразу SSH-ключа VPS.",
                                            "Enter the VPS SSH key passphrase."))
        else:
            require((cipher, kdf, options) == (b"none", b"none", b""))
        key = serialization.load_ssh_private_key(raw, phrase.encode() if encrypted else None)
        require(isinstance(key, Ed25519PrivateKey) and _encoded(key.public_key()) == expected)
        return encrypted
    except PassphraseRequired:
        raise
    except (ValueError, TypeError, IndexError, UnsupportedAlgorithm, OverflowError):
        if not encrypted:
            raise BackupError(tr("Проверьте формат и соответствие пары SSH-ключей.",
                                 "Check the SSH key format and matching key pair.")) from None
        raise PassphraseRequired(tr("Проверьте исходную пару SSH-ключей и кодовую фразу.",
                                    "Check the original SSH key pair and passphrase.")) from None


def _port(value):
    return type(value) is int and 1 <= value <= 65535


def _check_apps(state):
    planned = applications.planned_apps(state)
    if "apps" in state:
        require(isinstance(state["apps"], list) and list(planned) == state["apps"])
    status = state.get("app_status", {})
    require(isinstance(status, dict) and set(status) <= set(planned)
            and all(value in ("pending", "installed", "verified", "failed") for value in status.values()))
    if "apps" in state:
        require(set(status) == set(planned) and state.get("base_verified") == state.get("verified", False))
        require(status.get("3x-ui") != "verified" or state.get("verified"))
        require(status.get("3x-ui") != "failed")
    if "speedtest_status" in state:
        require(state["speedtest_status"] in ("pending", "failed") and "speedtest" in planned
                and status.get("speedtest", state["speedtest_status"]) == state["speedtest_status"])
    settings = state.get("app_settings", {})
    require(isinstance(settings, dict) and installer.application_settings(planned, settings) == settings)
    ports = state.get("ports", {})
    require(isinstance(ports, dict) and all(map(_port, ports.values()))
            and len(ports) == len(set(ports.values())))
    if "port_changes" in state:
        history = state["port_changes"]
        require(isinstance(history, list) and 1 <= len(history) <= 16)
        current = {}
        for change in history:
            require(isinstance(change, list) and len(change) == 3 and change[0] in ("inbound", "panel")
                    and _port(change[1]) and _port(change[2]) and 10001 <= change[2] <= 31999
                    and change[1] != change[2] and current.get(change[0], change[1]) == change[1])
            current[change[0]] = change[2]
        require(all(ports.get(role) == value for role, value in current.items()))
    if state.get("ssh_secured"):
        require(state.get("cutover"))
    if ports or state.get("verified") or state.get("cutover") or "config_existed" in state:
        require("ssh" in ports)
    panel = "3x-ui" in planned
    panel_ports = {"local", "panel", "inbound"}
    if panel:
        require(isinstance(state["db"], str) and bool(state["db"]))
        if "apps" in state and not state.get("verified"):
            require("panel_path" in state)
        if "panel_path" in state:
            require(installer.normalize_panel_path(state["panel_path"]) == state["panel_path"])
        if "vpn_port" in state:
            require(_port(state["vpn_port"]) and ports.get("inbound", state["vpn_port"]) == state["vpn_port"])
        for name, value in settings.get("3x-ui", {}).items():
            require(state.get(name) == value)
    else:
        require(not {"db", "panel_password", "panel_path", "vpn_port"}.intersection(state))
    initial_alias = "config_existed" in state and not state.get("verified")
    if panel and ("3x-ui" in applications.installed_apps(state) or status.get("3x-ui") == "installed"
                  or panel_ports.intersection(ports) or initial_alias):
        require(set(ports) == {"ssh", *panel_ports} and ports["inbound"] != installer.SUBSCRIPTION_PORT)
    else:
        require(set(ports) <= {"ssh"})


def check_profile(alias, state):
    require(profiles.SAFE_ALIAS.fullmatch(alias) and not PureWindowsPath(alias).is_reserved())
    require(isinstance(state, dict) and set(state) <= FIELDS)
    require(state.get("layout", 2) in (2, 3, 4) and type(state.get("layout", 2)) is int)
    require(all(type(state[k]) is bool for k in FLAGS.intersection(state)))
    require(isinstance(state["host"], str) and "%" not in state["host"]
            and profiles.normalize_ip(state["host"]) == state["host"])
    profiles.validate_username(state["username"])
    profiles.normalize_description(state.get("description", ""))
    for name in {"installation", "os_update_boot", "os_reboot_from"}.intersection(state):
        require(str(uuid.UUID(state[name])) == state[name] and uuid.UUID(state[name]).int)
    for name in ("apt_security_mirror", "add_apps_apt_security_mirror"):
        require(state.get(name, "configured") in ("configured", "regional"))
    for name in ("root", "user_password", "panel_password", "db"):
        if name in ("root", "user_password") or name in state:
            value = state[name]
            require(isinstance(value, str) and 0 < len(value.encode()) <= 1022
                    and not set("\0\r\n").intersection(value))
    _public(state["key"])
    _check_apps(state)
    if "password_change" in state:
        from .passwords import validate
        change = state["password_change"]
        require(state.get("verified") and isinstance(change, dict) and set(change) == {"target", "password"})
        validate(state, change["target"], change["password"])
    desktop = state.get("desktop", {})
    require(isinstance(desktop, dict) and set(desktop) <= DESKTOP and desktop.get("alias", alias) == alias)
    require(all(desktop.get(name, state[name]) == state[name] for name in ("username", "host")))
    require(_port(desktop.get("initial_port", 22)) and profiles.LOGIN.fullmatch(desktop.get("bootstrap_user", "root"))
            and desktop.get("auth", "password") in ("key", "password") and type(desktop.get("remember", False)) is bool)
    if "vpn_port" in desktop:
        require(_port(desktop["vpn_port"]))
    if "panel_path" in desktop:
        installer.normalize_panel_path(desktop["panel_path"])
    for name in OPTIONAL:
        if name in desktop:
            value = desktop[name]
            require(desktop.get("remember") and isinstance(value, str)
                    and len(value.encode()) <= 1022 and not set("\0\r\n").intersection(value))


def pin_labels(state):
    host = state["host"]
    port = state.get("ports", {}).get("ssh")
    initial = state.get("desktop", {}).get("initial_port", 22)
    ports = [port] if port else []
    if not state.get("verified") and not state.get("ssh_secured") and initial not in ports:
        ports.append(initial)
    return [host if p == 22 else f"[{host}]:{p}" for p in ports]


def check_pins(state, pins):
    labels = pin_labels(state)
    require(isinstance(pins, dict) and pins and set(pins) <= set(labels))
    # The installer saves port assignments before it receives the managed
    # host key. Only the original provider pin may exist at that checkpoint.
    if state.get("verified") or state.get("cutover"):
        require(labels[0] in pins)
    for key in pins.values():
        _public(key)


def _matches(word, label, revoked):
    if not word.startswith("|1|"):
        # Never turn broad patterns into new host pins. Respect revocations
        # even when the file uses a wildcard, including for [ip]:port.
        if revoked:
            return fnmatch.fnmatchcase(label, word.replace("[", "[[]"))
        return word == label
    _, _, salt, digest = word.split("|")
    # OpenSSH's hashed known_hosts index, independent of archive encryption.
    actual = hmac.digest(base64.b64decode(salt, validate=True), label.encode(), hashlib.sha1)
    return hmac.compare_digest(actual, base64.b64decode(digest, validate=True))


def _pins(path, state, *, expected=None):
    labels = pin_labels(state)
    pins, revoked = {}, set()
    for line in read_file(path, 4 * 1024 * 1024).splitlines():
        words = line.split()
        deny = words[:1] == [b"@revoked"]
        if deny:
            words = words[1:]
        if len(words) < 3 or words[1] != b"ssh-ed25519":
            continue
        patterns = words[0].decode("ascii").split(",")
        for label in labels:
            if any(w.startswith("!") and _matches(w[1:], label, True) for w in patterns):
                continue
            if any(_matches(w, label, deny) for w in patterns):
                public = b" ".join(words[1:3]).decode("ascii")
                if deny:
                    revoked.add((label, public))
                else:
                    require(pins.setdefault(label, public) == public)
    if expected is None:
        check_pins(state, pins)
        expected = pins
    if not revoked.isdisjoint(expected.items()):
        raise BackupError(tr("Ключ SSH-сервера отозван. Проверьте идентичность сервера у провайдера.",
                             "The SSH host key was revoked. Verify the server identity with your provider."))
    return pins


def key_files(sshdir, relative, state, phrase):
    key = sshdir / relative
    for parent in key.relative_to(sshdir).parents:
        profiles.plain_path(sshdir / parent)
    public = read_file(Path(str(key) + ".pub"), 16384).splitlines()
    require(len(public) == 1 and public[0].split()[:2] == state["key"].encode().split())
    raw = read_file(key, 16384)
    require(key.stat().st_nlink == 1)
    encrypted = check_key(raw, state["key"], phrase)
    return raw, encrypted


def check_dedicated(sshdir, key, state, provider=None):
    require(not provider or key.resolve() != Path(provider).resolve())
    # Compare public material only. Another instance can have a copy under
    # a different filename even without an SSH alias or a hard link.
    expected = state["key"].encode().split()
    own = Path(str(key) + ".pub")
    folders = [sshdir]
    if key.parent.parent.is_dir():
        folders.extend(key.parent.parent.iterdir())
    for folder in folders:
        profiles.plain_path(folder)
        if folder.is_dir():
            for public in folder.glob("*.pub"):
                if public != own:
                    if read_file(public, 16384).split()[:2] == expected:
                        raise BackupError(tr("У другого ключа та же публичная часть. Проверьте принадлежность ключа.",
                                             "Another key has the same public identity. Check key ownership."))


def _snapshot(sshdir, selected, include, phrase):
    alias = selected["alias"]
    store = sshdir / "vps-setup"
    require(profiles.SAFE_ALIAS.fullmatch(alias) and set(include) <= set(OPTIONAL))
    for path in (sshdir, store, sshdir / "config", profiles.alias_lock_path(store, alias),
                 store / "ssh-config.lock", store / "known-hosts.lock"):
        profiles.plain_path(path)
    with profiles.alias_lock(store, alias), profiles.lock_file(store / "ssh-config.lock"), \
            profiles.lock_file(store / "known-hosts.lock"):
        path = profiles.active_statepath(store, alias)
        profiles.plain_path(path)
        state = profiles.read_state(path, allow_pending=True, expected_installation=selected["installation"])
        require(dict(state, alias=path.stem) == selected and not profiles.backup_directory(store, alias, state).exists())
        # Recovery is bound to this workstation's operation, never to a portable profile.
        state.pop("server_recovery", None)
        desktop = state.get("desktop", {})
        provider = desktop.pop("bootstrap_key", "")
        phrase = phrase or desktop.get("key_passphrase", "")
        for name in OPTIONAL:
            if name not in include or not desktop.get("remember"):
                desktop.pop(name, None)
        if "remember" in desktop:
            desktop["remember"] = any(name in desktop for name in OPTIONAL)
        relative = profiles.identity_relative(alias, state, sshdir=sshdir)
        # A rotated key has a workstation-local filename. Portable v1 derives its own.
        state.pop("key_slot", None)
        state = applications.normalize_speedtest(state)
        check_profile(alias, state)
        raw, protected = key_files(sshdir, relative, state, phrase)
        if protected and desktop.get("key_passphrase"):
            require(phrase == desktop["key_passphrase"])
        trust = profiles.trust_option(relative, state) or "~/.ssh/known_hosts"
        pins = _pins(profiles.local_known_hosts(sshdir, trust), state)
        dedicated = state.get("layout") in (2, 4)
        if dedicated:
            key = sshdir / relative
            check_dedicated(sshdir, key, state, provider)
            config = sshdir / "config"
            original = read_file(config, 4 * 1024 * 1024) if config.exists() else b""
            other, _ = profiles.split_managed_block(original, alias, state)
            for kind, values in profiles.ssh_directives(config, other.decode()):
                if kind == "identityfile" and values:
                    require(profiles.ssh_path(values[0]).resolve() != key.resolve())
        return {"alias": alias, "profile": state, "private": raw.decode("ascii") if dedicated else None,
                "pins": pins}, protected


def export_profile(sshdir, selected, destination, password, *, include=(), phrase="", cancel=None):
    """Return whether a separate key or passphrase is needed on the new computer."""
    try:
        check_cancel(cancel)
        profiles.plain_path(destination)
        if destination.exists():
            require(destination.is_file())
        require(destination.suffix.lower() == ".setupvps" and not destination.resolve().is_relative_to(sshdir.resolve()))
        data, protected = _snapshot(sshdir, selected, include, phrase)
        check_cancel(cancel)
        sealed = _seal(data, password)

        def verify(staged):
            require(_open(read_file(staged), password) == data)
            check_cancel(cancel)

        profiles.atomic(destination, sealed, before_publish=verify)
        return data["private"] is None, protected and not data["profile"].get("desktop", {}).get("key_passphrase")
    except BackupError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError, OverflowError):
        raise BackupError(tr(
            "Не удалось создать копию. Проверьте профиль, SSH-ключи, known_hosts, хранилище паролей "
            "и свободное место вне .ssh. Закройте другие операции с профилем.",
            "Could not create the backup. Check the profile, SSH keys, known_hosts, credential store and "
            "free space outside .ssh. Finish other profile operations first.",
        )) from None
