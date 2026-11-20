"""Local per-run diagnostics. SSH keeps its console for password/passphrase prompts."""

import contextlib
import os
import re
import subprocess
import sys
import threading
import traceback
import uuid
from datetime import datetime
from urllib.parse import quote


class RunLog:
    def __init__(self, directory, alias):
        logs = directory / "logs"
        logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.path = logs / f"{alias}-{stamp}-{uuid.uuid4().hex[:8]}.log"
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.file = os.fdopen(fd, "w", encoding="utf-8")
        self.lock = threading.Lock()
        self.secrets = ()
        self.disk_error = False
        self.stage = "Запуск"

    def __enter__(self):
        self.note(f"Журнал {self.path}")
        return self

    def __exit__(self, *_):
        try:
            self.file.close()
        except OSError as exc:
            print(f"Ошибка записи журнала {self.path}: {exc}", file=sys.stderr)

    def hide(self, *values):
        self.secrets = tuple(
            {item for value in values if value for item in (value, quote(value, safe=""))}
        )

    def clean(self, text):
        text = str(text)
        for value in self.secrets:
            text = text.replace(value, "[скрыто]")
        text = re.sub(
            r"-----BEGIN [^\r\n]*PRIVATE KEY-----.*?(?:-----END [^\r\n]*PRIVATE KEY-----|\Z)",
            "[закрытый ключ скрыт]",
            text,
            flags=re.DOTALL,
        )
        text = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@", r"\1[скрыто]@", text)
        text = re.sub(r"(?i)\b(authorization|set-cookie|cookie)\s*:[^\r\n]*", r"\1: [скрыто]", text)
        text = re.sub(
            r"""(?i)([\w-]*(?:password|passwd|secret|token|api[_-]?key)["']?\s*[:=]\s*)[^\r\n]+""",
            r"\1[скрыто]",
            text,
        )
        text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
        return "".join(c for c in text if c.isprintable() or c in "\n\t")

    def write(self, kind, text, show=False):
        safe = self.clean(text)
        with self.lock:
            if not self.disk_error:
                try:
                    for line in safe.splitlines():
                        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
                        self.file.write(f"{stamp} [{kind}] {line}\n")
                    self.file.flush()
                except OSError as exc:
                    self.disk_error = True
                    print(
                        f"Не удалось записать журнал {self.path}: {exc}. Диагностика продолжится в терминале.",
                        file=sys.stderr,
                        flush=True,
                    )
            if show:
                print(safe, file=sys.stderr, flush=True)

    def step(self, stage):
        self.stage = self.clean(stage)
        self.write("ЭТАП", self.stage, show=True)

    def note(self, text):
        self.write("ИНФО", text, show=True)

    def failed(self, exc):
        if isinstance(exc, KeyboardInterrupt):
            reason = "Остановлено пользователем (Ctrl+C)"
        elif isinstance(exc, subprocess.CalledProcessError):
            reason = f"{exc.cmd[0]} завершился с кодом {exc.returncode}"
        elif isinstance(exc, subprocess.TimeoutExpired):
            reason = f"{exc.cmd[0]} превысил время ожидания {exc.timeout} с"
        else:
            reason = str(exc) or type(exc).__name__
        self.write("ОШИБКА", f"Сбой на этапе «{self.stage}». {reason}", show=True)
        frames = traceback.extract_tb(exc.__traceback__)
        if frames:
            last = frames[-1]
            self.write(
                "КОД",
                f"{os.path.basename(last.filename)}:{last.lineno} {last.name} ({type(exc).__name__})",
            )
        self.note(f"Журнал этого запуска {self.path}")

    @contextlib.contextmanager
    def ssh_stderr(self):
        # SSH reads answers from the console. Its stderr contains diagnostics and, on
        # some platforms, prompts without a newline. stdin and protocol stdout are never copied.
        reader, writer = os.pipe()

        def drain():
            pending = bytearray()
            inside_key = False
            truncated = False

            def record(line, prompt=False):
                nonlocal inside_key
                if b"PRIVATE KEY-----" in line:
                    inside_key = b"-----END " not in line
                    return
                if inside_key:
                    return
                message = line.decode("utf-8", errors="replace").strip()
                if message:
                    if prompt:
                        print(self.clean(message), end=" ", file=sys.stderr, flush=True)
                    else:
                        self.write("SSH", message, show=True)

            with os.fdopen(reader, "rb", buffering=0) as source:
                while chunk := source.read(8192):
                    for part in chunk.splitlines(keepends=True):
                        if len(pending) + len(part) > 16384:
                            truncated = True
                        if not truncated:
                            pending.extend(part)
                        if part.endswith((b"\n", b"\r")):
                            if not truncated:
                                record(bytes(pending))
                            pending.clear()
                            truncated = False
                    if (
                        pending
                        and not truncated
                        and re.search(
                            rb"(?:password|passphrase)[^\r\n]{0,400}:\s*$|\(yes/no(?:/\[fingerprint\])?\)\?\s*$",
                            pending,
                            re.IGNORECASE,
                        )
                    ):
                        record(bytes(pending), prompt=True)
                        pending.clear()
                if pending and not truncated:
                    record(bytes(pending))

        thread = threading.Thread(target=drain, name="setupvps-ssh-stderr")
        thread.start()
        try:
            yield writer
        finally:
            os.close(writer)
            thread.join()
