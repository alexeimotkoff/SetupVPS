"""Validate one untrusted backup and activate the local profile last."""

import contextlib
import errno
import hashlib
import os
import re
import socket
import subprocess
import sys
import tempfile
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
        archive.check_pins(state, data["pins"])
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
        "Файлы SSH уже существуют или изменились. Сверьте их с исходными, не удаляйте их.",
        "SSH files already exist or have changed. Compare them with the originals before proceeding.",
    ))


def _completed_rollback(folder, alias, state, pins):
    # rollback_local moves the encrypted state last, also in earlier releases.
    # Credentials may be newer than the backup. Never replace or import them here.
    try:
        profiles.plain_path(folder.parent)
        profiles.plain_path(folder)
        if not folder.exists():
            return None
        saved = folder / (alias + ".state")
        if os.name != "nt":
            require(folder.stat().st_uid == os.getuid() and not folder.stat().st_mode & 0o022)
        for item in folder.iterdir():
            profiles.plain_path(item)
            if item.name == "ssh":
                for key in item.iterdir():
                    profiles.plain_path(key)
                    require(key.is_file() and key.stat().st_nlink == 1 and os.access(key, os.R_OK))
                    if key.name == "known_hosts":
                        known = archive._pins(key, state, expected=pins)
                        if state.get("verified"):
                            require(known == pins)
                        else:
                            # A later installation step can add the managed port.
                            require(all(known[host] == pins[host] for host in known.keys() & pins.keys()))
                    elif key.name == f"ssh_{alias}.pub":
                        require(read_file(key, 16384).split()[:2] == state["key"].encode().split())
            else:
                require(item.is_file() and item.stat().st_nlink == 1 and os.access(item, os.R_OK))
        raw = read_file(saved)
        require(raw.startswith(b"DPAPI\n" if os.name == "nt" else profiles.LINUX_PROFILE_HEADER))
        removed = profiles.read_state(saved, expected_installation=state["installation"], expected_host=state["host"])
        require(removed["username"] == state["username"] and removed["key"] == state["key"])
        require(removed.get("desktop", {}).get("alias", alias) == alias)
        slot = removed.get("key_slot")
        if slot is not None:
            require(uuid.UUID(slot).hex == slot)
            public = folder / "ssh" / ("ssh_" + slot + ".pub")
            require(read_file(public, 16384).split()[:2] == state["key"].encode().split())
        return _digest(raw), slot
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise BackupError(tr(
            "Не удалось подтвердить завершение локального отката этой установки. "
            "Проверьте архив отката и доступ к хранилищу паролей. Завершите прерванный откат.",
            "Cannot confirm a completed local rollback for this installation. "
            "Check the rollback archive and credential store access. Finish any interrupted rollback.",
        )) from None


def _retained_keys(folder, alias, destinations, active_key):
    """Only a completed rotation can leave older pairs in this instance directory."""
    remaining = set(folder.iterdir()) - destinations.keys()
    retained = {}
    for key in remaining:
        if key.name != "ssh_" + alias and not re.fullmatch(r"ssh_[0-9a-f]{32}", key.name):
            continue
        public = Path(str(key) + ".pub")
        require(public in remaining)
        raw = read_file(key, 16384)
        pub = read_file(public, 16384)
        require(key.stat().st_nlink == public.stat().st_nlink == 1 and len(pub.splitlines()) == 1)
        expected = b" ".join(pub.split()[:2]).decode("ascii")
        archive._public(expected)
        require(expected != active_key)
        try:
            archive.check_key(raw, expected, "")
        except archive.PassphraseRequired:
            # The OpenSSH header already matched. Never unlock a retained key.
            pass
        retained[key.name] = _digest(raw)
        retained[public.name] = _digest(pub)
    if not retained or len(retained) != len(remaining):
        raise _conflict()
    return retained


def _check_listener(state):
    local = state.get("ports", {}).get("local")
    if not local:
        return
    addresses = [(socket.AF_INET, "127.0.0.1")]
    if socket.has_ipv6 and profiles.uses_reference_options(state):
        addresses.append((socket.AF_INET6, "::1"))
    for family, address in addresses:
        try:
            with socket.socket(family) as test:
                test.bind((address, local))
        except OSError as error:
            if family == socket.AF_INET6 and error.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                continue
            raise _busy_port(local) from None


def _busy_port(local):
    return BackupError(tr("Освободите локальный порт туннеля {} и повторите проверку.",
                          "Free local tunnel port {} and check again.").format(local))


def _check_destination(sshdir, alias, state, original):
    store = sshdir / "vps-setup"
    local = state.get("ports", {}).get("local")
    for path in store.glob("*.state"):
        profiles.plain_path(path)
        if path.stem.casefold() == alias.casefold():
            raise BackupError(tr("Профиль с таким именем уже есть на этом ПК. Откройте его в списке VPS.",
                                 "This profile name is already in use. Open the existing profile in My VPS."))
        other = profiles.read_state(path, allow_pending=True)
        if (str(uuid.UUID(other["installation"])) == state["installation"]
                or profiles.normalize_ip(other["host"]) == state["host"]):
            raise BackupError(tr("UUID или IP уже есть в другом профиле. Проверьте список VPS.",
                                 "Another profile has this installation ID or IP address. Review My VPS."))
        if local and other.get("ports", {}).get("local") == local:
            raise _busy_port(local)
    config = sshdir / "config"
    text = original.decode()
    _, marked = profiles.split_managed_block(original, alias, state)
    if marked or alias.casefold() in profiles.configured_aliases(config, text):
        raise BackupError(tr("SSH-алиас занят. Проверьте Host в конфигурации SSH и включённых файлах.",
                             "SSH alias in use. Check Host entries in SSH config and included files."))
    for kind, values in profiles.ssh_directives(config, text):
        if not values:
            continue
        if kind == "hostname":
            try:
                host = profiles.normalize_ip(values[0].strip("[]"))
            except ValueError:
                continue  # Do not resolve DNS during offline restore.
            if host == state["host"]:
                raise BackupError(tr("Адрес VPS уже используется. Проверьте HostName в конфигурации SSH.",
                                     "VPS address in use. Check HostName entries in SSH config."))
        if kind == "identityfile" and state.get("layout") in (2, 4):
            key = sshdir / profiles.identity_relative(alias, state)
            if profiles.ssh_path(values[0]).resolve() == key.resolve():
                raise BackupError(tr("Путь к ключу уже используется. Проверьте IdentityFile в конфигурации SSH.",
                                     "Key path in use. Check IdentityFile entries in SSH config."))
        if local and kind in ("localforward", "dynamicforward"):
            port = values[0].rsplit(":", 1)[-1]
            if port.isdecimal() and int(port) == local:
                raise _busy_port(local)
    _check_listener(state)


def _shared(sshdir, alias, state, phrase):
    # The archive supplies no filename. Resolve the saved public identity locally.
    try:
        relative = profiles.identity_relative(alias, state, sshdir=sshdir)
        archive.key_files(sshdir, relative, state, state.get("desktop", {}).get("key_passphrase") or phrase)
        info = (sshdir / relative).stat()
    except archive.PassphraseRequired:
        raise
    except (OSError, ValueError):
        raise BackupError(tr("Для проверки перенесите исходный общий ключ и его .pub в ~/.ssh.",
                             "Transfer the original shared key and its .pub file to ~/.ssh for verification.")) from None
    if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise BackupError(tr("Общий закрытый ключ должен принадлежать вам и быть доступен только вам.",
                             "The shared private key must belong to you and be accessible only to you."))
    return relative


def _config_bytes(path):
    profiles.plain_path(path)
    return read_file(path, 4 * 1024 * 1024) if path.exists() else b""


def _check_trust(sshdir, state, pins):
    known_hosts = sshdir / "known_hosts"
    profiles.plain_path(known_hosts)
    if known_hosts.exists():
        for label, key in archive._pins(known_hosts, state, expected=pins).items():
            if pins.get(label) != key:
                raise BackupError(tr("Ключ сервера отличается от записи в known_hosts. Сверьте его у провайдера.",
                                     "Host key differs from known_hosts. Verify it with your provider."))


def _file_id(stream):
    info = os.fstat(stream.fileno())
    require(info.st_nlink == 1)
    if os.name != "nt":
        require(info.st_uid == os.getuid() and not info.st_mode & 0o077)
    return [info.st_dev, info.st_ino]


def _written(path, contents, record, stream):
    identity = _file_id(stream)
    created = record.get("created", {}).get(path.name)
    if created is not None and created != identity:
        raise _conflict()
    stream.seek(0)
    saved = stream.read(len(contents) + 1)
    # Older checkpoints recorded no file IDs and can only accept complete files.
    if saved != contents and not (created and identity[1] and contents.startswith(saved)):
        raise _conflict()
    return len(saved)


def _complete(path, contents, record):
    profiles.plain_path(path)
    require(path.is_file())
    with path.open("rb") as stream:
        return _written(path, contents, record, stream) == len(contents)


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
        for path in (self.file, self.journal, self.folder.parent, self.folder):
            profiles.plain_path(path)
        self.pins = data["pins"]
        _check_trust(sshdir, state, self.pins)
        current = _config_bytes(self.config)
        self.retry = self.journal.exists()
        if self.retry:
            # Trust only a destination-encrypted checkpoint bound to these exact archive bytes.
            prefix = b"DPAPI\n" if os.name == "nt" else profiles.LINUX_PROFILE_HEADER
            require(read_file(self.journal).startswith(prefix))
            record = profiles.read_state(self.journal)
            if record["archive"] != digest:
                raise BackupError(tr("Прервано другое восстановление. Повторите его с исходным файлом.",
                                     "Another restore was interrupted. Retry it with the original file."))
            self.existed = record["existed"]
            if _digest(current) != record["config"]:
                current, block = profiles.split_managed_block(current, alias, state)
                require(block and _digest(current) == record["config"])
        else:
            self.existed = self.config.exists()
        self.original = current
        self.record = record if self.retry else dict(archive=digest, config=_digest(current), existed=self.existed)
        self.rollback = profiles.backup_directory(store, alias, state)
        self.removed = _completed_rollback(self.rollback, alias, state, self.pins)
        # Portable profiles deliberately omit local key filenames. Reuse a rotated
        # slot only when the encrypted local removal proves who owned it.
        if not self.retry and self.folder.exists():
            if not (self.removed and self.removed[1] and data["private"] is not None):
                raise _conflict()
            self.record["key_slot"] = self.removed[1]
        if "key_slot" in self.record:
            state["key_slot"] = self.record["key_slot"]
        _check_destination(sshdir, alias, state, current)
        known = "".join(f"{host} {key}\n" for host, key in data["pins"].items())
        self.files = {self.folder / "known_hosts": known.encode()}
        if data["private"] is None:
            relative = _shared(sshdir, alias, state, phrase)
        else:
            relative = profiles.identity_relative(alias, state)
            key = sshdir / relative
            archive.check_dedicated(sshdir, key, state)
            for name in (key.name, key.name + ".pub"):
                profiles.plain_path(sshdir / name)
                if (sshdir / name).exists():
                    raise _conflict()
            self.files[Path(str(key) + ".pub")] = (state["key"] + "\n").encode()
            self.files[key] = data["private"].encode("ascii")
        if "key_slot" in self.record:
            retained = _retained_keys(self.folder, alias, self.files, state["key"])
            if self.retry:
                require(self.record["retained"] == retained)
            else:
                self.record["retained"] = retained
        if self.folder.exists():
            for path in self.folder.iterdir():
                if path.name in self.record.get("retained", {}):
                    continue
                if not self.retry or path not in self.files:
                    raise _conflict()
                _complete(path, self.files[path], self.record)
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
            plan = _Plan(sshdir, data, digest, phrase)
            for directory in (sshdir if sshdir.exists() else sshdir.parent, plan.file.parent,
                              plan.folder.parent, plan.folder):
                if directory.exists() and not os.access(directory, os.W_OK):
                    raise BackupError(tr("Проверьте права на каталог профилей и файлы SSH.",
                                         "Check write access to profile and SSH directories."))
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


def _write_new(path, contents, plan):
    # Write directly to the private final location. Never stage an unprotected SSH key.
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    complete = False
    identity = None
    try:
        with os.fdopen(fd, "wb") as stream:
            identity = _file_id(stream)
            plan.record.setdefault("created", {})[path.name] = identity
            profiles.save_state(plan.journal, plan.record)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        complete = True
    finally:
        if not complete and identity and path.is_file():
            profiles.plain_path(path)
            with path.open("rb") as stream:
                require(_file_id(stream) == identity)
            path.unlink()


def _resume(path, contents, record):
    # No creation or truncation. Recheck the opened file before appending.
    profiles.plain_path(path)
    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "a+b") as stream:
        offset = _written(path, contents, record, stream)
        stream.seek(0, os.SEEK_END)
        require(stream.tell() == offset)
        stream.write(contents[offset:])
        stream.flush()
        os.fsync(stream.fileno())


def _undo(path, expected, original=None, *, record=None):
    if path.exists() and (_complete(path, expected, record) if record else _config_bytes(path) == expected):
        if original is None:
            path.unlink()
        else:
            profiles.atomic(path, original)


def _discard_cancelled(plan, cancel, folder):
    # Only a fresh, cooperatively cancelled attempt owns an empty directory.
    # A retry may have inherited files and must keep its original checkpoint.
    if not cancel.is_set() or plan.file.exists():
        return
    profiles.plain_path(plan.folder)
    profiles.plain_path(plan.journal)
    require(os.path.samestat(folder, plan.folder.stat()) and _config_bytes(plan.config) == plan.original
            and profiles.read_state(plan.journal) == plan.record)
    if "retained" not in plan.record:
        plan.folder.rmdir()
    plan.journal.unlink()


def _apply(plan, cancel, phrase):
    if not plan.retry:
        record = profiles.protected_state(plan.journal, plan.record)
        profiles.atomic(plan.journal, record, publish=openssh.publish_new_key_file)
    require(profiles.read_state(plan.journal) == plan.record)
    encrypted = profiles.protected_state(plan.journal, plan.state)
    plan.folder.parent.mkdir(mode=0o700, exist_ok=True)
    _private_directory(plan.folder, plan.retry or "retained" in plan.record)
    with contextlib.ExitStack() as undo:
        if not plan.retry and cancel is not None:
            undo.callback(_discard_cancelled, plan, cancel, plan.folder.stat())
        for path, contents in plan.files.items():
            check_cancel(cancel)
            if not plan.retry or not path.exists():
                _write_new(path, contents, plan)
                undo.callback(_undo, path, contents, record=plan.record)
            elif not _complete(path, contents, plan.record):
                _resume(path, contents, plan.record)
            require(_complete(path, contents, plan.record))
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
            _check_trust(plan.config.parent, plan.state, plan.pins)
            _check_listener(plan.state)
            for path, contents in plan.files.items():
                require(_complete(path, contents, plan.record))
            if "retained" in plan.record:
                require(_retained_keys(plan.folder, plan.file.stem, plan.files, plan.state["key"])
                        == plan.record["retained"])
            if plan.state["layout"] == 3:
                _shared(plan.config.parent, plan.file.stem, plan.state, phrase)
            if _completed_rollback(plan.rollback, plan.file.stem, plan.state, plan.pins) != plan.removed:
                raise _conflict()
            check_cancel(cancel)
            if plan.removed:
                # Reserve a fresh, private parent. A crash here leaves the entire
                # archive intact and the restore journal resumable at its old path.
                history = Path(tempfile.mkdtemp(prefix="completed-", dir=plan.rollback.parent))
                plan.rollback.rename(history / plan.rollback.name)

        profiles.atomic(plan.file, encrypted, before_publish=ready, publish=openssh.publish_new_key_file)
        undo.pop_all()
    with contextlib.suppress(OSError):
        plan.journal.unlink()


def restore_profile(sshdir, path, password, expected, *, phrase="", cancel=None):
    check_cancel(cancel)
    data, digest = _decode(path, password, phrase, expected)
    check_cancel(cancel)
    with _locked(sshdir, data["alias"], writing=True):
        if _digest(read_file(path)) != digest:
            raise BackupError(tr("Файл изменился. Откройте его заново.", "File changed. Reopen the backup."))
        plan = _Plan(sshdir, data, digest, phrase)
        check_cancel(cancel)
        _apply(plan, cancel, phrase)
    return data["alias"]
