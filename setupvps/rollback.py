"""Archive an installation's workstation profile and managed SSH files."""

import os
import re
from pathlib import Path

from . import openssh, profiles
from .server.setup_i18n import tr


def _references(name, path):
    # OpenSSH expands e.g. %r for the other host. Keep a possible match without
    # treating every token in an unrelated directory as a shared identity.
    candidate = os.path.normcase(profiles.ssh_path(name).resolve())
    pattern = r"[^/\\]*".join(re.escape(part) for part in re.split(r"%[a-zA-Z%]", candidate))
    return re.fullmatch(pattern, os.path.normcase(path.resolve())) is not None


def _verify_legacy_key(key, archived, state, log):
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
            derived = openssh.usable_public_key(private_copy, errors).decode("ascii")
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
    if not profiles.SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый алиас для отката", "Invalid alias for rollback"))
    with profiles.alias_lock(private, alias):
        active = profiles.active_statepath(private, alias)
        alias = active.stem
        profiles.plain_path(active)
        if not active.exists():
            if alias.casefold() in profiles.configured_aliases(sshdir / "config"):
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
        state = profiles.read_state(active, protect_legacy=True, expected_installation=expected_installation,
                                    expected_host=host)
        archive = profiles.backup_directory(private, alias, state)
        shared = state.get("layout") == 3
        relative = "" if shared else profiles.identity_relative(alias, state)
        key = sshdir / relative if relative else None
        pub = Path(str(key) + ".pub") if key else None
        config = sshdir / "config"
        include_legacy = archive / "include-legacy-key"
        for path in (archive.parent, archive, archive / "ssh", include_legacy, config):
            profiles.plain_path(path)
        managed = state.get("layout") in (2, 3, 4)
        trust = profiles.trust_option(relative, state)
        known_hosts = profiles.local_known_hosts(sshdir, trust) if trust else None
        archive_legacy_key = not shared and (archive_legacy_key or include_legacy.is_file())
        if managed:
            for path in (known_hosts.parent.parent, known_hosts.parent, known_hosts):
                profiles.plain_path(path)
            if not shared:
                profiles.plain_path(key)
                profiles.plain_path(pub)
        elif archive_legacy_key:
            for path in (
                key,
                pub,
                archive / "ssh" / key.name,
                archive / "ssh" / pub.name,
            ):
                profiles.plain_path(path)
        with profiles.lock_file(private / "ssh-config.lock"):
            old = config.read_bytes() if config.exists() else b""
            rest, block = profiles.split_managed_block(old, alias, state)
            if block and managed and "config_existed" not in state:
                raise ValueError(
                    tr(
                        "Установка ещё не записывала Host {}. Проверьте найденный блок в {}.",
                        "The installer has not written a Host section for {}. Check the section in {}.",
                    ).format(alias, config)
                )
            if not block and alias.casefold() in profiles.configured_aliases(config, old.decode("utf8")):
                raise ValueError(
                    tr(
                        "Имя {} занято пользовательским блоком в {}. Чтобы освободить имя, переименуйте этот блок и повторите откат.",
                        "A user-defined section for {} exists in {}. Rename the section and run the rollback again.",
                    ).format(alias, config)
                )
            shared_hosts = False
            if managed or archive_legacy_key:
                for kind, names in profiles.ssh_directives(config, rest.decode("utf8")):
                    if kind == "userknownhostsfile" and managed and any(_references(n, known_hosts) for n in names):
                        shared_hosts = True
                    if kind == "identityfile" and names and not shared and _references(names[0], key):
                        log.note(
                            tr(
                                "Общий ключ {} используется другими настройками SSH и остаётся на месте.",
                                "Other SSH settings use the shared key {}. The file was kept.",
                            ).format(key)
                        )
                        archive_legacy_key = False
                        shared = True
                if archive_legacy_key and not managed:
                    _verify_legacy_key(key, archive / "ssh", state, log)
            archive.mkdir(mode=0o700, parents=True, exist_ok=True)
            if archive_legacy_key and not managed and not include_legacy.exists():
                profiles.atomic(include_legacy, state["installation"].encode())
            if block:
                saved = archive / "ssh-config-block"
                if saved.exists() and saved.read_bytes() != block:
                    raise ValueError(
                        tr(
                            "Содержимое блока изменилось после начала отката. Сверьте {}",
                            "The section has changed since rollback started. Compare it with {}",
                        ).format(saved)
                    )
                profiles.atomic(saved, block)
                if not config.is_file() or config.read_bytes() != old:
                    raise ValueError(tr(
                        "Во время отката изменился {}. Повторите команду.",
                        "{} changed during rollback. Run the command again.",
                    ).format(config))
                if rest or state.get("config_existed", True):
                    profiles.atomic(config, rest)
                else:
                    config.unlink()
        if managed or archive_legacy_key:
            saved_keys = archive / "ssh"
            saved_keys.mkdir(mode=0o700, exist_ok=True)
            items = [] if shared else [key, pub]
            if managed and not shared_hosts:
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
        if not shared and state.get("layout") == 4 and state.get("key"):
            openssh.forget_agent_key(state["key"], log)
        active.rename(dest)
        log.note(tr(
            "Локальный откат завершён. Архив {}",
            "Local rollback complete. Archive: {}",
        ).format(archive))
        return archive
