"""Shared access to local state files and 3x-ui records."""

import os
import re
import tempfile
from pathlib import Path
from urllib.parse import quote

if __package__:
    from .setup_i18n import tr
else:
    from setup_i18n import tr


class OperatorError(ValueError):
    """A message safe to display to the operator, without secrets or subprocess output."""


def for_version(reported, variants):
    """Choose the last applicable change, clamping older releases to the first known behavior."""
    number = reported.strip() if isinstance(reported, str) else ""
    match = re.fullmatch(r"[vV]?([0-9]{1,9})(?:\.([0-9]{1,9}))?(?:\.([0-9]{1,9}))?(?:[-+][\w.+-]+)?", number)
    if not match:
        return variants[max(variants)]
    installed = tuple(int(n or 0) for n in match.groups())
    since = max((key for key in variants if key <= installed), default=min(variants))
    return variants[since]


def panel_rows(rows):
    """An unfamiliar panel reply cannot prove that a name or port is free."""
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise OperatorError(tr("Некорректный список записей 3x-ui.", "Invalid record list from 3x-ui."))
    return rows


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic(path, content, mode=0o600):
    if path.is_symlink():
        raise ValueError(tr(
            "Ожидался обычный файл {path}",
            "Expected a regular file at {path}",
        ).format(path=path))
    fd, name = tempfile.mkstemp(prefix=".vps-port-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            if os.name == "posix":
                os.fchmod(handle.fileno(), mode)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def finish(journal):
    journal.unlink()
    sync_directory(journal.parent)


def client_path(name):
    if (
        not name
        or name in (".", "..")
        or any(ch in "/\\" or ch.isspace() or not ch.isprintable() for ch in name)
    ):
        raise OperatorError(tr(
            "В имени клиента укажите печатные символы без пробелов и косых черт.",
            "Use printable characters in the client name, without spaces or slashes.",
        ))
    return quote(name, safe="")


def port_ranges(value):
    for part in str(value).split(","):
        match = re.fullmatch(r"([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?", part.strip())
        if match:
            yield range(int(match[1]), min(65535, int(match[2] or match[1])) + 1)


class RecordDatabase:
    """Identify the running panel process and query its PostgreSQL database."""

    def __init__(self, stack):
        self.stack = stack

    def sql(self, query, **values):
        variables = []
        for key, value in values.items():
            variables.extend(("-v", f"{key}={value}"))
        return self.stack.compose(
            "exec", "-T", "postgres", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
            "-U", "xui", "-d", "xui", *variables, data=query.encode(),
        )

    def generation(self):
        info = self.stack.inspect("3xui")
        if not re.fullmatch("[a-f0-9]{64}", info["id"]) or not info["started"]:
            raise RuntimeError(tr(
                "Docker не подтвердил запущенный экземпляр панели 3xui.",
                "Docker did not confirm a running instance of the 3xui panel.",
            ))
        return info["id"], info["started"]

    def generation_alive(self, container, started):
        # Inspect the recorded container even if Compose now points at a replacement.
        if not re.fullmatch("[a-f0-9]{64}", container):
            raise ValueError(tr("Некорректный идентификатор контейнера.", "Invalid container ID."))
        running = self.stack.run(["docker", "ps", "--no-trunc", "-q", "--filter", "id=" + container])
        if running and running != container:
            raise RuntimeError(tr(
                "Docker не подтвердил состояние контейнера 3xui.",
                "Docker did not confirm the state of the 3xui container.",
            ))
        return bool(running) and self.stack.run(
            ["docker", "inspect", "--format", "{{.State.StartedAt}}", container]
        ) == started
