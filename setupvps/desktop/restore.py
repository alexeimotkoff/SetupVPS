"""Validate one untrusted backup and activate the local profile last."""

import contextlib
import hashlib
import os
import re
import socket
import subprocess
import sys
import uuid
from pathlib import Path
from typing import NamedTuple

from .. import applications, openssh, profiles
from ..server.setup_i18n import tr
from . import archive
from .archive import BackupError, check_cancel, read_file, require


class Preview(NamedTuple):
    alias: str
    apps: tuple
    pending: bool
    additional: bool
    conflict: str
    digest: str


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _decode(path, password, phrase, expected=None):
    try:
        raw = read_file(path)
        digest = _digest(raw)
        if expected is not None and digest != expected:
            raise BackupError(tr("Файл изменился. Откройте его заново.", "File changed. Reopen the backup."))
        data = archive._open(raw, password)
        require(isinstance(data, dict) and set(data) == {"alias", "profile", "private", "pins"})
        state = data["profile"]
        archive.check_profile(data["alias"], state)
        labels = archive.pin_labels(state)
        pins = data["pins"]
        require(isinstance(pins, dict) and labels[0] in pins and set(pins) <= set(labels))
        for public in pins.values():
            archive._public(public)
        if state.get("layout") in (2, 4):
            phrase = state.get("desktop", {}).get("key_passphrase") or phrase
            archive.check_key(data["private"].encode("ascii"), state["key"], phrase)
        else:
            require(data["private"] is None)
        return data, digest
    except BackupError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RecursionError, OverflowError):
        raise BackupError(tr("Копия неполна или повреждена. Проверьте файл.",
                             "Backup incomplete or damaged. Check the file.")) from None


def _conflict():
    return BackupError(tr(
        "Профиль, адрес, UUID, SSH-алиас или файлы уже заняты. Проверьте локальные данные. "
        "Используйте чистую учётную запись, чтобы сохранить текущий профиль.",
        "A profile, address, UUID, SSH alias or file is already in use. Review local files. "
        "Use a clean account to keep your current profile.",
    ))


def _check_destination(sshdir, alias, state, original):
    store = sshdir / "vps-setup"
    if profiles.backup_directory(store, alias, state).exists():
        raise _conflict()
    for path in store.glob("*.state"):
        profiles.plain_path(path)
        if path.stem.casefold() == alias.casefold():
            raise _conflict()
        other = profiles.read_state(path, allow_pending=True)
        if (str(uuid.UUID(other["installation"])) == state["installation"]
                or profiles.normalize_ip(other["host"]) == state["host"]):
            raise _conflict()
    config = sshdir / "config"
    text = original.decode()
    _, marked = profiles.split_managed_block(original, alias, state)
    if marked or alias.casefold() in profiles.configured_aliases(config, text):
        raise _conflict()
    local = state.get("ports", {}).get("local")
    busy = False
    for kind, values in profiles.ssh_directives(config, text):
        if not values:
            continue
        if kind == "hostname" and values[0] == state["host"]:
            raise _conflict()
        if kind == "identityfile" and state.get("layout") in (2, 4):
            key = sshdir / profiles.identity_relative(alias, state)
            if profiles.ssh_path(values[0]).resolve() == key.resolve():
                raise _conflict()
        if local and kind in ("localforward", "dynamicforward"):
            port = values[0].rsplit(":", 1)[-1]
            busy |= port.isdecimal() and int(port) == local
    if local:
        try:
            with socket.socket() as test:
                test.bind(("127.0.0.1", local))
        except OSError:
            busy = True
        if busy:
            raise BackupError(tr("Освободите локальный порт туннеля {} и повторите проверку.",
                                 "Free local tunnel port {} and check again.").format(local))


def _shared(sshdir, alias, state, phrase):
    # The archive supplies no filename. Resolve the saved public identity locally.
    try:
        relative = profiles.identity_relative(alias, state, sshdir=sshdir)
        archive.key_files(sshdir, relative, state, state.get("desktop", {}).get("key_passphrase") or phrase)
        return relative
    except archive.PassphraseRequired:
        raise
    except (OSError, ValueError):
        raise BackupError(tr("Для проверки перенесите исходный общий ключ и его .pub в ~/.ssh.",
                             "Transfer the original shared key and its .pub file to ~/.ssh for verification.")) from None


def _config_bytes(path):
    profiles.plain_path(path)
    return read_file(path, 4 * 1024 * 1024) if path.exists() else b""


class _Plan:
    def __init__(self, sshdir, data, digest, phrase):
        alias = data["alias"]
        store = sshdir / "vps-setup"
        state = self.state = dict(data["profile"], strict_ssh=True)
        if data["private"] is None:
            state["layout"] = 3
        self.file = store / (alias + ".state")
        self.config = sshdir / "config"
        self.journal = store / ("." + alias + ".restore")
        self.folder = store / "instances" / state["installation"]
        for path in (self.file, self.journal, self.folder.parent, self.folder, store / "rollback"):
            profiles.plain_path(path)
        known_hosts = sshdir / "known_hosts"
        profiles.plain_path(known_hosts)
        if known_hosts.exists():
            for label, key in archive._pins(known_hosts, state, required=False).items():
                if data["pins"].get(label) != key:
                    raise _conflict()
        current = _config_bytes(self.config)
        self.retry = self.journal.exists()
        if self.retry:
            # Trust only a destination-encrypted checkpoint bound to these exact archive bytes.
            prefix = b"DPAPI\n" if os.name == "nt" else profiles.LINUX_PROFILE_HEADER
            require(read_file(self.journal).startswith(prefix))
            record = profiles.read_state(self.journal)
            require(record["archive"] == digest)
            self.existed = record["existed"]
            if _digest(current) != record["config"]:
                current, block = profiles.split_managed_block(current, alias, state)
                require(block and _digest(current) == record["config"])
        else:
            if self.folder.exists():
                raise _conflict()
            self.existed = self.config.exists()
        self.original = current
        self.record = dict(archive=digest, config=_digest(current), existed=self.existed)
        _check_destination(sshdir, alias, state, current)
        known = "".join(f"{host} {key}\n" for host, key in data["pins"].items())
        self.files = {self.folder / "known_hosts": known.encode()}
        if data["private"] is None:
            relative = _shared(sshdir, alias, state, phrase)
        else:
            relative = profiles.identity_relative(alias, state)
            key = sshdir / relative
            for name in (key.name, key.name + ".pub"):
                profiles.plain_path(sshdir / name)
                if (sshdir / name).exists():
                    raise _conflict()
            self.files[Path(str(key) + ".pub")] = (state["key"] + "\n").encode()
            self.files[key] = data["private"].encode("ascii")
        if self.folder.exists():
            for path in self.folder.iterdir():
                if path not in self.files or path.stat().st_nlink != 1 or read_file(path) != self.files[path]:
                    raise _conflict()
        self.updated = current
        if state.get("verified") or "config_existed" in state:
            state["config_existed"] = self.existed
            self.updated = profiles.merged_config(current, alias, state["host"], relative, state["ports"], state,
                                                  self.config)
        if _config_bytes(self.config) not in (current, self.updated):
            raise _conflict()


@contextlib.contextmanager
def _locked(sshdir, alias, *, writing):
    store = sshdir / "vps-setup"
    try:
        require(sys.platform in ("win32", "linux"))
        for path in (sshdir, store):
            profiles.plain_path(path)
            if writing:
                path.mkdir(exist_ok=True, mode=0o700)
            require(not path.exists() or path.is_dir())
        with contextlib.ExitStack() as locks:
            for path in (profiles.alias_lock_path(store, alias), store / "ssh-config.lock", store / "known-hosts.lock"):
                profiles.plain_path(path)
                if writing or path.exists():
                    locks.enter_context(profiles.lock_file(path, existing=not writing))
            yield
    except BackupError:
        raise
    except (KeyError, ValueError, OSError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        raise BackupError(tr(
            "Проверьте доступ к хранилищу паролей, права на файлы и блокировки профиля. "
            "После прерывания повторите с тем же файлом.",
            "Check the credential store, file permissions and profile locks. "
            "After an interruption retry with the same backup.",
        )) from None


def preview(sshdir, path, password, *, phrase="", cancel=None):
    check_cancel(cancel)
    data, digest = _decode(path, password, phrase)
    state, alias = data["profile"], data["alias"]
    conflict = ""
    try:
        with _locked(sshdir, alias, writing=False):
            _Plan(sshdir, data, digest, phrase)
    except archive.PassphraseRequired:
        raise
    except BackupError as error:
        conflict = str(error)
    check_cancel(cancel)
    apps = applications.planned_apps(state)
    pending = (not state.get("verified") or "password_change" in state
               or apps != applications.installed_apps(state) or "os_reboot_from" in state)
    additional = (data["private"] is None or bool(phrase) or not state.get("ssh_secured", state.get("verified")))
    return Preview(alias, apps, pending, additional, conflict, digest)


def _private_directory(folder, retry):
    folder.mkdir(mode=0o700, exist_ok=retry)
    if os.name == "nt":
        # Restrict inheritance before any key bytes enter the new directory.
        system = Path(os.environ["SystemRoot"]) / "System32"

        def run(exe, *args):
            return subprocess.run([str(system / exe), *args], capture_output=True, check=True, timeout=15,
                                  creationflags=openssh.NO_WINDOW).stdout
        match = re.search(rb"S-1-[0-9-]+", run("whoami.exe", "/user", "/fo", "csv", "/nh"))
        require(match)
        run("icacls.exe", str(folder), "/inheritance:r", "/grant:r", "*" + match[0].decode() + ":(OI)(CI)F")
    else:
        require(folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o077)


def _write_new(path, contents):
    # Write directly to the private final location. Never stage an unprotected SSH key.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    complete = False
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        complete = True
    finally:
        if not complete:
            path.unlink(missing_ok=True)


def _undo(path, expected, original=None):
    if path.exists() and _config_bytes(path) == expected:
        if original is None:
            path.unlink()
        else:
            profiles.atomic(path, original)


def _apply(plan, cancel, phrase):
    if not plan.retry:
        record = profiles.protected_state(plan.journal, plan.record)
        profiles.atomic(plan.journal, record, publish=openssh.publish_new_key_file)
    require(profiles.read_state(plan.journal) == plan.record)
    encrypted = profiles.protected_state(plan.journal, plan.state)
    plan.folder.parent.mkdir(mode=0o700, exist_ok=True)
    _private_directory(plan.folder, plan.retry)
    with contextlib.ExitStack() as undo:
        for path, contents in plan.files.items():
            check_cancel(cancel)
            if not plan.retry or not path.exists():
                _write_new(path, contents)
                undo.callback(_undo, path, contents)
            require(read_file(path) == contents)
        if plan.updated != plan.original and _config_bytes(plan.config) == plan.original:
            check_cancel(cancel)
            if plan.existed:
                def unchanged(_):
                    require(plan.config.is_file() and _config_bytes(plan.config) == plan.original)
                profiles.atomic(plan.config, plan.updated, before_publish=unchanged)
            else:
                profiles.atomic(plan.config, plan.updated, publish=openssh.publish_new_key_file)
            undo.callback(_undo, plan.config, plan.updated, plan.original if plan.existed else None)

        def ready(staged):
            require(profiles.read_state(staged, allow_pending=True) == plan.state)
            require(_config_bytes(plan.config) == plan.updated)
            for path, contents in plan.files.items():
                require(read_file(path) == contents)
            if plan.state["layout"] == 3:
                _shared(plan.config.parent, plan.file.stem, plan.state, phrase)
            check_cancel(cancel)

        profiles.atomic(plan.file, encrypted, before_publish=ready, publish=openssh.publish_new_key_file)
        undo.pop_all()
    with contextlib.suppress(OSError):
        plan.journal.unlink()


def restore_profile(sshdir, path, password, expected, *, phrase="", cancel=None):
    check_cancel(cancel)
    data, digest = _decode(path, password, phrase, expected)
    check_cancel(cancel)
    with _locked(sshdir, data["alias"], writing=True):
        plan = _Plan(sshdir, data, digest, phrase)
        check_cancel(cancel)
        _apply(plan, cancel, phrase)
    return data["alias"]
