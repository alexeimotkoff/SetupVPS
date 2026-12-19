"""Rotate a single login. Re-prove observed state on every retry."""

import base64
import re
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from ... import applications, installer, openssh, profiles
from ...server.setup_i18n import tr
from .. import archive, install, passwords
from ..archive import BackupError, require
from ..backend import _probe_access, _verified_channel


@dataclass(frozen=True)
class Review:
    old: str
    new: str
    keep: bool
    resume: bool
    record: dict = field(repr=False)


def fingerprint(public):
    return openssh.key_fingerprint(base64.b64decode(public.split()[1], validate=True)).decode()


def remote(backend, state, phrase, record, action):
    with backend.fresh_login(state, phrase) as (ssh, env), _verified_channel(
            ssh, state, "standalone/ssh_rotation.py", "--rotate", 60, env=env) as proc:
        passwords.send(proc, [record["old"], record["new"], action])
        status = proc.stdout.readline(32).strip()
        if proc.wait() or status not in (b"dedicated", b"shared", b"kept", b"retired"):
            raise BackupError(tr(
                "Проверьте доступ root, блокировку установки и исходную запись authorized_keys. Повторите замену.",
                "Check root access, the installation lock and the original authorized_keys entry. Retry rotation."))
        return status.decode()


def dedicated(backend, state, old, relative, rest):
    if state.get("layout") not in (2, 4):
        return False
    key = backend.sshdir / relative
    try:
        archive.check_dedicated(backend.sshdir, key, dict(state, key=old), state.get("desktop", {}).get("bootstrap_key"))
        for kind, values in profiles.ssh_directives(backend.sshdir / "config", rest.decode()):
            if kind == "identityfile" and values:
                if "%" in values[0] or profiles.ssh_path(values[0]).resolve() == key.resolve():
                    return False
        for other in backend.store.glob("*.state"):
            if other.stem.casefold() != state["alias"].casefold() and backend.profile(other.stem)["key"] == old:
                return False
    except (OSError, KeyError, ValueError):
        return False
    return True


def stage(backend, state, current, phrase, remember, rest):
    with tempfile.TemporaryDirectory(dir=backend.store) as folder:
        key = Path(folder) / "replacement"
        install.generate_key(key, phrase)
        private = key.read_bytes()
        new = b" ".join(key.with_suffix(".pub").read_bytes().split()[:2]).decode()
    require(archive.check_key(private, new, phrase) and new != state["key"])
    relative = profiles.identity_relative(state["alias"], state, sshdir=backend.sshdir)
    record = dict(old=state["key"], new=new, slot=uuid.uuid4().hex, original=relative,
                  installation=state["installation"], alias=state["alias"], remember=remember,
                  private=private.decode(), phase="staged")
    status = remote(backend, state, current, record, "inspect")
    record["keep"] = status != "dedicated" or not dedicated(backend, state, state["key"], relative, rest)
    return record


def publish(path, raw, *, private=False):
    profiles.plain_path(path)
    if not path.exists():
        profiles.atomic(path, raw, publish=openssh.publish_new_key_file,
                        before_publish=openssh.restrict_windows_access if private else None)
    elif private:
        require(archive.read_file(path, 16384) == raw and path.stat().st_nlink == 1)
        openssh.restrict_windows_access(path)
        return
    require(archive.read_file(path, 16384) == raw and path.stat().st_nlink == 1)


def updated_profile(state, record, phrase):
    desktop = dict(state.get("desktop", {}))
    desktop.pop("key_passphrase", None)
    if record["remember"]:
        desktop.update(remember=True, key_passphrase=phrase)
    layout = 4 if state.get("layout") == 3 else state.get("layout", 2)
    return dict(state, key=record["new"], key_slot=record["slot"], layout=layout, desktop=desktop)


def alias_config(raw, section, record, relative):
    lines = section.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if re.match(rb"(?i)^\s*IdentityFile[ \t=]", line)]
    require(len(matches) == 1)
    index = matches[0]
    line = lines[index]
    for key in (record["original"], relative):
        value = ("~/.ssh/" + key).encode()
        if line.split() == [b"IdentityFile", value]:
            lines[index] = line.replace(value, ("~/.ssh/" + relative).encode())
            break
    else:
        raise ValueError
    if record["legacy"] and b"Host *" not in section:
        # Legacy managed sections without an instance pin end at the marker.
        newline = b"\r\n" if line.endswith(b"\r\n") else b"\n"
        lines.insert(index + 1, ("    UserKnownHostsFile " + profiles.trust_option(relative)).encode()
                     + newline + b"    UpdateHostKeys no" + newline)
        lines.insert(-1, b"Host *" + newline)
    return raw.replace(section, b"".join(lines), 1)


def prove(backend, state, phrase, *, alias=False):
    if alias:
        name = state["alias"]
        installer.verify_alias_config(name, state, applications.installed_apps(state))
        key, pin = backend._identity(state)
        effective = openssh.ssh_config(name)
        identities = effective.get("identityfile", [])
        require("~/.ssh/" + key.relative_to(backend.sshdir).as_posix() in identities)
        require(effective.get("identitiesonly") in (["yes"], ["true"]))
        options = ("BatchMode=yes", "ControlPath=none", "ControlMaster=no", "ForwardAgent=no",
                   "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
                   "UserKnownHostsFile=" + profiles.ssh_file_value(pin), "HostKeyAlgorithms=ssh-ed25519",
                   "PreferredAuthentications=publickey", "ExitOnForwardFailure=yes", "ConnectTimeout=15")
        ssh = ["ssh", "-T", *profiles.ssh_options(options), name]
        if len(identities) == 1:
            reply = _probe_access(ssh, None, state, None, alias=True)
        else:
            # Host * may add other identities. Prove the actual managed block in isolation.
            raw = archive.read_file(backend.sshdir / "config", 4 * 1024 * 1024)
            _, section = profiles.split_managed_block(raw, name, state)
            with tempfile.TemporaryDirectory(dir=backend.store) as folder:
                config = Path(folder) / "config"
                profiles.atomic(config, section)
                require(openssh.ssh_config(name, config).get("identityfile") ==
                        ["~/.ssh/" + key.relative_to(backend.sshdir).as_posix()])
                reply = _probe_access([ssh[0], "-F", str(config), *ssh[1:]], None, state, None, alias=True)
    else:
        with backend.fresh_login(state, phrase) as (ssh, env):
            reply = _probe_access(ssh, env, state, None)
    if reply != ("panel" if applications.PANEL_APP in applications.installed_apps(state) else "ssh"):
        raise BackupError(tr("Проверьте туннель, путь и пароль 3x-ui. Повторите замену ключа.",
                             "Check the tunnel, 3x-ui path and password. Retry key rotation."))


def apply(backend, state, current, phrase, record, journal, path, config, raw, section, rest, progress):
    alias = state["alias"]
    before = path.read_bytes()
    updated = updated_profile(state, record, phrase)
    key, pin = backend._identity(updated)
    relative = key.relative_to(backend.sshdir).as_posix()
    candidate = alias_config(raw, section, record, relative)
    active = state["key"] == record["new"]
    require(not active or updated == state)
    require(active or state["key"] == record["old"])
    require(archive.check_key(record["private"].encode(), updated["key"], phrase))

    def checkpoint(phase):
        record["phase"] = phase
        profiles.atomic(journal, profiles.protected_state(path, record))

    checkpoint("staged")
    for folder in (key.parent.parent, key.parent):
        profiles.plain_path(folder)
        folder.mkdir(mode=0o700, exist_ok=True)
    if "layout" not in state:
        pins = archive._pins(backend._identity(state)[1], state)
        publish(pin, "".join(f"{host} {value}\n" for host, value in pins.items()).encode())
    publish(key, record["private"].encode(), private=True)
    publish(key.with_suffix(".pub"), (record["new"] + "\n").encode())
    if not active:
        progress(tr("Добавление второго ключа…", "Adding a second key…"))
        if remote(backend, state, current, record, "add") != "dedicated":
            record["keep"] = True
        checkpoint("added")
    progress(tr("Проверка нового входа и туннелей…", "Testing fresh login and tunnels…"))
    prove(backend, updated, phrase)
    install.unlock_profile(updated, key, passphrase=phrase)
    checkpoint("proved")
    if not active:
        final = updated.copy()
        final.pop("alias")
        encrypted = profiles.protected_state(path, final)
        passwords.require_unchanged(path, before)
        passwords.require_unchanged(config, raw)
        profiles.atomic(path, encrypted)
    checkpoint("profile")
    passwords.require_unchanged(config, raw)
    if candidate != raw:
        profiles.atomic(config, candidate)
    checkpoint("alias")
    observed = backend.profile(alias)
    require(observed == updated)
    prove(backend, observed, "", alias=True)
    passwords.require_unchanged(config, candidate)
    require(backend.profile(alias) == observed)
    progress(tr("Проверка прежней авторизации…", "Checking the previous authorization…"))
    keep = record["keep"] or not dedicated(backend, observed, record["old"], record["original"], rest)
    checkpoint("verified")
    result = remote(backend, observed, phrase, record, "keep" if keep else "finish")
    checkpoint("retired" if result == "retired" else "kept")
    if not keep and result == "retired":
        old = backend.sshdir / record["original"]
        # Retain the old pair outside the active instance for same-PC restore.
        saved = backend.store / "retired" / record["slot"]
        profiles.plain_path(saved.parent)
        profiles.plain_path(saved)
        saved.mkdir(mode=0o700, parents=True, exist_ok=True)
        for file in (old, Path(str(old) + ".pub")):
            if file.exists():
                profiles.plain_path(file)
                require(not (saved / file.name).exists())
                require((openssh.private_fingerprint(old).decode() == fingerprint(record["old"])) if file == old
                        else file.read_bytes().split()[:2] == record["old"].encode().split())
                file.rename(saved / file.name)
    journal.unlink()
    return result


def rotate(backend, selected, phrase, current="", remember=False, review=None, progress=lambda _: None):
    """First call returns fingerprints. Confirmation rechecks the selection and pinned host."""
    try:
        if len(install._secret(phrase)) < 12:
            raise BackupError(tr("Новая фраза должна содержать не менее 12 символов.",
                                 "Use at least 12 characters for the new passphrase."))
        alias = selected["alias"]
        store = backend.store
        require(sys.platform in ("win32", "linux") and profiles.SAFE_ALIAS.fullmatch(alias))
        journal = profiles.rotation_path(store, alias)
        config = backend.sshdir / "config"
        for item in (backend.sshdir, store, journal, config, profiles.alias_lock_path(store, alias),
                     store / "ssh-config.lock", store / "known-hosts.lock"):
            profiles.plain_path(item)
        with profiles.alias_lock(store, alias, rotating=True), profiles.lock_file(store / "ssh-config.lock"), \
                profiles.lock_file(store / "known-hosts.lock"):
            path = profiles.active_statepath(store, alias)
            state = backend._configured(alias, expected_installation=selected["installation"])
            require(state == selected and not state.get("server_recovery"))
            raw = archive.read_file(config, 4 * 1024 * 1024)
            pending = journal.exists()
            if pending:
                require(archive.read_file(journal).startswith(b"DPAPI\n" if sys.platform == "win32"
                                                              else profiles.LINUX_PROFILE_HEADER))
                record = profiles.read_state(journal)
                require(archive.check_key(record["private"].encode(), record["new"], phrase))
            elif review is None:
                rest, section = profiles.split_managed_block(raw, alias, state)
                require(section)
                record = stage(backend, state, current, phrase, remember, rest)
                record["legacy"] = "layout" not in state
                record["pin"] = archive._pins(backend._identity(state)[1], state)
            else:
                record = review.record
            require(record["installation"] == state["installation"] and record["alias"] == alias
                    and state["key"] in (record["old"], record["new"]))
            if review is None:
                return Review(fingerprint(record["old"]), fingerprint(record["new"]), record["keep"], pending, record)
            require(review.record == record and review.resume == pending)
            try:
                rest, section = profiles.split_managed_block(raw, alias, state)
            except ValueError:
                require(record["legacy"] and pending)
                rest, section = profiles.split_managed_block(raw, alias, {})
            require(section)
            if state["key"] == record["old"]:
                require(profiles.identity_relative(alias, state, sshdir=backend.sshdir) == record["original"])
            require(archive._pins(backend._identity(state)[1], state) == record["pin"])
            backend.disconnect(alias, state["installation"])
            return apply(backend, state, current, phrase, dict(record), journal, path, config, raw, section, rest, progress)
    except BackupError:
        raise
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        raise BackupError(tr(
            "Замена не подтверждена. Проверьте SSH, ssh-agent, профиль, место на диске и доступ root. "
            "Сохраните оба ключа и повторите с той же новой фразой.",
            "Rotation unconfirmed. Check SSH, ssh-agent, the profile, disk space and root access. "
            "Keep both keys and retry with the same new passphrase.")) from None
