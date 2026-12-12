"""Local per-run diagnostics. SSH keeps its console for password/passphrase prompts."""

import contextlib
import os
import re
import subprocess
import sys
import threading
import time
import traceback
import uuid
from datetime import datetime
from itertools import islice
from urllib.parse import quote

from .server.provision import APT_CACHE_WAIT, APT_DAILY_READY, APT_DAILY_READY_EN, APT_DAILY_WAIT, APT_DAILY_WAIT_EN
from .server.setup_i18n import tr


INSTALL_CHECK = ("ПК · Проверка адреса, алиаса и локального состояния", "PC · Checking the address, alias and local installation")
DAILY_WAIT = (APT_DAILY_WAIT, APT_DAILY_WAIT_EN)
DAILY_READY = (APT_DAILY_READY, APT_DAILY_READY_EN)


def latest_install_log(directory, alias):
    pattern = re.compile(re.escape(alias) + r"-(\d{8}-\d{6})-[a-f0-9]{8}(?:\.install)?\.log", re.I)
    runs = []
    for path in (directory / "logs").glob("*.log"):
        match = pattern.fullmatch(path.name)
        if match and path.is_file():
            runs.append((match[1], path.stat().st_mtime_ns, path))
    for _, _, path in sorted(runs, reverse=True):
        if path.name.lower().endswith(".install.log"):
            return path
        # Older runs have no type in the filename. The installer wrote its first stage just after the log path.
        with path.open(encoding="utf-8", errors="replace") as source:
            markers = (" [ЭТАП] " + INSTALL_CHECK[0], " [STAGE] " + INSTALL_CHECK[1])
            if any(line.rstrip().endswith(markers) for line in islice(source, 2)):
                return path
    raise ValueError(tr("Для этого VPS пока нет журнала установки.", "No installation log is available for this VPS yet."))


class RunLog:
    def __init__(self, directory, alias, progress=None, *, installation=False, on_phase=None):
        logs = directory / "logs"
        logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        kind = "install" if installation else "operation"
        self.path = logs / f"{alias}-{stamp}-{uuid.uuid4().hex[:8]}.{kind}.log"
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.file = os.fdopen(fd, "w", encoding="utf-8")
        self.lock = threading.Lock()
        self.progress = progress
        self.on_phase = on_phase
        self.active_phase = None
        self.secrets = ()
        self.ssh_denied = False
        self.disk_error = False
        self.stage = tr("Запуск", "Startup")
        self.apt_wait_started = None
        self.apt_wait_frame = 0
        self.apt_wait_label = ""
        self.apt_wait_timer = None

    def __enter__(self):
        self.note(tr("Журнал {}", "Log file: {}").format(self.path))
        return self

    def __exit__(self, *_):
        try:
            with self.lock:
                self._finish_apt_wait()
                self.file.close()
        except OSError as exc:
            self._show(self.clean(tr("Ошибка записи журнала {}: {}", "Error writing log file {}: {}").format(self.path, exc)))

    def hide(self, *values):
        hidden = {item for value in values if value for item in (value, quote(value, safe=""))}
        self.secrets = tuple(sorted(hidden.union(self.secrets), key=len, reverse=True))

    def _is_terminal(self):
        return self.progress is None and sys.stderr is not None and sys.stderr.isatty()

    def _show(self, text, end="\n"):
        if self.progress is not None:
            self.progress(text)
        elif sys.stderr is not None:
            print(text, end=end, file=sys.stderr, flush=True)

    def clean(self, text):
        text = str(text)
        hidden = tr("[скрыто]", "[redacted]")
        for value in self.secrets:
            text = text.replace(value, hidden)
        text = re.sub(
            r"-----BEGIN [^\r\n]*PRIVATE KEY-----.*?(?:-----END [^\r\n]*PRIVATE KEY-----|\Z)",
            tr("[закрытый ключ скрыт]", "[private key redacted]"),
            text,
            flags=re.DOTALL,
        )
        text = re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@", r"\1" + hidden + "@", text)
        text = re.sub(r"(?i)\b(authorization|set-cookie|cookie)\s*:[^\r\n]*", r"\1: " + hidden, text)
        text = re.sub(
            r"""(?i)([\w-]*(?:password|passwd|secret|token|api[_-]?key)["']?\s*[:=]\s*)[^\r\n]+""",
            r"\1" + hidden,
            text,
        )
        text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
        return "".join(c for c in text if c.isprintable() or c in "\n\t")

    def _log_text(self, kind, safe):
        if self.disk_error:
            return
        try:
            for line in safe.splitlines():
                stamp = datetime.now().astimezone().isoformat(timespec="seconds")
                self.file.write(f"{stamp} [{kind}] {line}\n")
            self.file.flush()
        except OSError as exc:
            self.disk_error = True
            self._show(self.clean(tr("Не удалось записать журнал {}: {}", "Could not write log file {}: {}").format(self.path, exc)))

    def _wait_duration(self):
        minutes, seconds = divmod(int(time.monotonic() - self.apt_wait_started), 60)
        return f"{minutes:02}:{seconds:02}"

    def _draw_apt_wait(self):
        frame = "|/-\\"[self.apt_wait_frame % 4]
        self.apt_wait_frame += 1
        print(f"\r{frame} {self.apt_wait_label} {self._wait_duration()}", end="", file=sys.stderr, flush=True)

    def _tick_apt_wait(self, stop):
        while not stop.wait(1):
            with self.lock:
                if not stop.is_set():
                    self._draw_apt_wait()

    def _show_apt_wait(self, kind, reason):
        daily = reason in DAILY_WAIT
        label = tr(*DAILY_WAIT) if daily else tr("Ожидание блокировки APT", "Waiting for the APT lock")
        if label != self.apt_wait_label:
            self._finish_apt_wait()
        if self.apt_wait_started is None:
            self.apt_wait_label = label
            self.apt_wait_started = time.monotonic()
            self.apt_wait_frame = 0
            if self.active_phase:
                self.on_phase("apt_wait", self.active_phase[1])
            self._log_text(kind, label if daily else reason)
            if not self._is_terminal():
                self._show(label + "…")
            elif daily:
                # flock sleeps on the VPS. Only the workstation needs to redraw.
                self.apt_wait_timer = threading.Event()
                threading.Thread(target=self._tick_apt_wait, args=(self.apt_wait_timer,), daemon=True).start()
        if self._is_terminal():
            self._draw_apt_wait()

    def _finish_apt_wait(self):
        if self.apt_wait_started is None:
            return
        if self.apt_wait_timer is not None:
            self.apt_wait_timer.set()
            self.apt_wait_timer = None
        summary = tr("{} заняло {}.", "{} took {}.").format(self.apt_wait_label, self._wait_duration())
        self._log_text(tr("ИНФО", "INFO"), summary)
        self._show(("\r" if self._is_terminal() else "") + summary)
        self.apt_wait_started = None
        self.apt_wait_label = ""
        if self.active_phase:
            self.on_phase(*self.active_phase)

    def write(self, kind, text, show=False):
        safe = self.clean(text)
        with self.lock:
            if safe in DAILY_READY:
                self._finish_apt_wait()
                return
            if safe in DAILY_WAIT or safe in APT_CACHE_WAIT or (
                kind in ("SSH", "VPS") and safe.startswith(("Waiting for cache lock: ", "Ожидание блокировки APT: "))
            ):
                self._show_apt_wait(kind, safe)
                return
            if self.apt_wait_label not in DAILY_WAIT or kind in ("ЭТАП", "ОШИБКА", "STAGE", "ERROR"):
                self._finish_apt_wait()
            elif show and self._is_terminal():
                print(file=sys.stderr)  # Keep other SSH diagnostics off the timer row.
            self._log_text(kind, safe)
            if show:
                self._show(safe)

    def step(self, stage, *, phase=None, checkpoint=None):
        self.ssh_denied = False
        self.stage = self.clean(stage)
        self.write(tr("ЭТАП", "STAGE"), self.stage, show=True)
        if self.on_phase is not None and isinstance(phase, str):
            with self.lock:
                self.active_phase = (phase, checkpoint or phase)
                if self.apt_wait_started is None:
                    self.on_phase(*self.active_phase)

    def note(self, text):
        self.write(tr("ИНФО", "INFO"), text, show=True)

    def failed(self, exc):
        if isinstance(exc, KeyboardInterrupt):
            reason = tr("Остановлено пользователем (Ctrl+C)", "Stopped by the user (Ctrl+C)")
        elif isinstance(exc, subprocess.CalledProcessError):
            reason = tr("{} завершился с кодом {}", "{} exited with code {}").format(exc.cmd[0], exc.returncode)
        elif isinstance(exc, subprocess.TimeoutExpired):
            reason = tr("{} превысил время ожидания {} с", "{} timed out after {} s").format(exc.cmd[0], exc.timeout)
        else:
            reason = str(exc) or type(exc).__name__
        self.write(tr("ОШИБКА", "ERROR"), tr("Сбой на этапе «{}». {}", "Failed during “{}”. {}").format(self.stage, reason), show=True)
        frames = traceback.extract_tb(exc.__traceback__)
        if frames:
            last = frames[-1]
            self.write(
                tr("КОД", "CODE"),
                f"{os.path.basename(last.filename)}:{last.lineno} {last.name} ({type(exc).__name__})",
            )
        self.note(tr("Журнал этого запуска {}", "Log for this run: {}").format(self.path))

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
                    if "Permission denied (" in message:
                        self.ssh_denied = True
                    if prompt:
                        with self.lock:
                            self._finish_apt_wait()
                            self._show(self.clean(message), end=" ")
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
            with self.lock:
                self._finish_apt_wait()
