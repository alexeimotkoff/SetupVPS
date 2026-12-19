"""Provision a Debian or Ubuntu VPS over its authenticated bootstrap connection."""

import base64
import contextlib
import errno
import hashlib
import hmac
import importlib
import ipaddress
import json
import mmap
import os
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from contextvars import ContextVar
from functools import partial
from http.client import IncompleteRead
from pathlib import Path
from types import ModuleType
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import (
    Request,
    urlopen,
)

VERSION = "3.12.0"
TAG = "v" + VERSION
IMAGE = "setup-vps/3x-ui:" + VERSION
COMMIT = "0ed4e0355cf1fe94a396d60cb637745a2ded28ec"
XRAY_VERSION = "26.11.9"
SUBSCRIPTION_PORT = 2096
SPEEDTEST_PACKAGE_VERSION = "1.2.0.84-1.ea6b6773cf"
APT_DAILY_WAIT = "Ожидание фонового обновления APT"
APT_DAILY_READY = "Блокировка фонового обновления APT освобождена."
APT_DAILY_WAIT_EN = "Waiting for the background APT update"
APT_DAILY_READY_EN = "The background APT update lock was released."
APT_CACHE_WAIT = ("Ожидание блокировки APT", "Waiting for the APT cache lock")
DOWNLOAD_RETRY_DELAY = 60
APT_ACQUIRE_IDLE = 180
APT_PROGRESS_OPTIONS = ("-o", "quiet=0", "-o", "APT::Color=0", "-o", "APT::Status-Fd=1",
                        "-o", "Debug::Acquire::Progress=1", "-o", "Debug::pkgAcquire=1")
APT_SECURITY_SUITE = ContextVar("apt_security_suite", default=None)
APT_FALLBACK_SUITE = ContextVar("apt_fallback_suite", default=None)
# Also used by grep -Ei before system Python is available. LC_ALL=C for APT and Git.
TRANSIENT_TRANSFER = (
    r"connection (was )?(reset|refused|aborted|timed out|failed)|could not connect|couldn.t connect|"
    r"failed to connect to|network is unreachable|no route to host|broken pipe|"
    r"temporary failure (in name resolution|resolving)|could not resolve (host|proxy)|"
    r"i/o timeout|timed out|tls handshake timeout|timeout awaiting response headers|client\.timeout exceeded|"
    r"early eof|unexpected eof|remote end hung up unexpectedly|tls connection was non-properly terminated|"
    r"transfer closed with .*remaining|empty reply from server|"
    r"lookup .+: (server misbehaving|no such host)|toomanyrequests|"
    r'(get "https?://|head "https?://|dial tcp|read tcp|net/http|failed to resolve reference).*context deadline exceeded|'
    r"econnreset|econnrefused|etimedout|eidletimeout|eai_again|"
    r"(408 +request timeout|429 +too many requests|500 +internal server error|502 +bad gateway|"
    r"503 +service (temporarily )?unavailable|504 +gateway time.?out)|"
    r"(http(/[0-9.]+)?|status( code)?|returned error:) (408|429|500|502|503|504)([^0-9]|$)"
)
INVALID_TRANSFER = (
    r"hash sum mismatch|checksum mismatch|eintegrity|certificate verification failed|"
    r"certificate verify failed|no_pubkey|badsig|is not signed|signatures? could(n.t| not) be verified|"
    r"no space left on device|permission denied"
)
OS_UPGRADE = ("--with-new-pkgs", "--no-remove", "upgrade")
BUILD_OUTPUT_TIMEOUT = 15 * 60
PROJECT = Path("/root/3x-ui")
DATA = Path("/var/lib/setup-vps")
DESKTOP_SOCKET = "/run/setup-vps-desktop.sock"
BOOTSTRAP_SOURCE = globals().get("BOOTSTRAP_SOURCE", b"")
COMPOSE_CLI = ()
SYSTEM_UPDATE_RECORD = Path("/etc/setup-vps-os-update-v1")
SSH_READY = Path("/etc/setup-vps-ssh-id")
ACCESS_BOOT_UNIT = Path("/etc/systemd/system/setup-vps-access-rollback.service")
SSH_SOCKET_DROPIN = Path("/etc/systemd/system/ssh.socket.d/zz-setup-vps.conf")
NFT_BOOT_ORDER = Path("/etc/systemd/system/nftables.service.d/90-setup-vps-order.conf")
NFT_PACKAGE_GUARD = Path("/run/systemd/system/nftables.service.d/90-setup-vps-apt.conf")
TOOL_DIRECTORY = "/usr/local/libexec/setup-vps"
INGRESS = TOOL_DIRECTORY + "/ingress.py"
SPEEDTEST_HASH = {
    "amd64": "35e084567a6388631fb10cf01e5e0d6b57a67d34ede2b72ba111b3d9164c8b94",
    "arm64": "98e7de9db3bf181d08bc67e647bcfc71349c8014e387289c08e54e5c55d82f37",
}
TOOL_COMMANDS = {
    "vps-port": "vps_ports.py",
    "vps-trojan": "vps_trojan.py",
    "vps-client": "vps_client.py",
    "vps-delete": "vps_delete.py",
    "vps-desktop": "vps_desktop.py",
}
TOOL_FILES = (
    *TOOL_COMMANDS.values(), "vps_state.py", "vps_delete_journal.py", "panel_api.py", "ingress.py", "setup_i18n.py",
)

# Relative destinations are inside the root-owned Compose project.
SERVER_ASSETS = {
    **{name: f"{TOOL_DIRECTORY}/{name}" for name in TOOL_FILES},
    "vpn_security/setup-vps-ingress.service": "/etc/systemd/system/setup-vps-ingress.service",
    "vpn_security/sshd.conf": "/etc/fail2ban/filter.d/setup-vps-sshd.conf",
    "vpn_security/filter.conf": "vpn_security/filter.conf",
    "vpn_security/fail2ban.local": "vpn_security/fail2ban.local",
    "vpn_security/action.conf": "vpn_security/action.conf",
    "vpn_security/jail.local": "vpn_security/jail.local",
    "vpn_security/firewall.py": "vpn_security/firewall.py",
    "vpn_security/logrotate.conf": "/etc/setup-vps/xray-logrotate.conf",
    "vpn_security/setup-vps-xray-logrotate.service": "/etc/systemd/system/setup-vps-xray-logrotate.service",
    "vpn_security/setup-vps-xray-logrotate.timer": "/etc/systemd/system/setup-vps-xray-logrotate.timer",
}
BASE_ASSETS = ("ingress.py", "vpn_security/setup-vps-ingress.service", "vpn_security/sshd.conf")
XRAY_LOG = {
    "access": "/var/log/x-ui/access.log",
    "error": "/var/log/x-ui/error.log",
    "maskAddress": "",
}


def get_language():
    # Bootstrap and recovery run this file in isolation before any tools are installed.
    return "en" if os.environ.get("SETUPVPS_LANGUAGE") == "en" else "ru"


def tr(russian, english):
    return english if get_language() == "en" else russian


def event(**fields):
    print("SETUPVPS " + json.dumps(fields, ensure_ascii=True), flush=True)


def transient_transfer(error):
    if isinstance(error, HTTPError):
        return error.code in (408, 429, 500, 502, 503, 504)
    if isinstance(error, URLError):
        return transient_transfer(error.reason)
    if isinstance(error, (TimeoutError, ConnectionError, IncompleteRead)):
        return True
    if isinstance(error, OSError) and error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, socket.EAI_AGAIN):
        return True
    detail = str(error)
    return not re.search(INVALID_TRANSFER, detail, re.I) and bool(re.search(TRANSIENT_TRANSFER, detail, re.I))


def wait_download_retry(label):
    event(info=tr(
        "{label}. Повтор через {delay} с (попытка 2 из 2).",
        "{label}. Retrying in {delay} s (attempt 2 of 2).",
    ).format(label=label, delay=DOWNLOAD_RETRY_DELAY))
    time.sleep(DOWNLOAD_RETRY_DELAY)


def retry_download(label, fetch, *args, **kwargs):
    try:
        return fetch(*args, **kwargs)
    except (OSError, RuntimeError, IncompleteRead) as exc:
        if not transient_transfer(exc):
            raise
    wait_download_retry(label)
    return fetch(*args, **kwargs)


class UbuntuMirrorUnavailable(RuntimeError):
    """The configured sources have no eligible replacement for this security suite."""


def retry_apt_download(label, fetch, *args, refresh_indexes=False, **kwargs):
    try:
        return fetch(*args, **kwargs)
    except (OSError, RuntimeError, IncompleteRead) as exc:
        if not transient_transfer(exc):
            raise
        suite = APT_FALLBACK_SUITE.get() if not APT_SECURITY_SUITE.get() and re.search(
            r"(?<![\w.-])security\.ubuntu\.com(?=[:,/\s)]|$)", str(exc), re.I) else None
    wait_download_retry(label)
    if suite:
        token = APT_SECURITY_SUITE.set(suite)
        try:
            if refresh_indexes:
                # APT needs the new origin's signed indexes to resolve package downloads.
                _update_apt_indexes()
            return fetch(*args, **kwargs)
        except UbuntuMirrorUnavailable as exc:
            APT_SECURITY_SUITE.reset(token)
            event(info=str(exc))
        except BaseException:
            APT_SECURITY_SUITE.reset(token)
            raise
    return fetch(*args, **kwargs)


def fetch_bytes(request, size, timeout, label):
    def fetch():
        try:
            response = urlopen(request, timeout=timeout)
        except HTTPError as exc:
            exc.close()
            raise
        with response:
            data = response.read(size) if size else b""
            length = getattr(response, "headers", {}).get("Content-Length")
            if size and (not data or (length and length.isdigit() and len(data) < min(size, int(length)))):
                raise IncompleteRead(data)
            return data
    try:
        return retry_download(label, fetch)
    except (OSError, IncompleteRead) as exc:
        raise RuntimeError(f"{label}: {exc}") from exc


def timeout_command(args, seconds, kill_after=None):
    stop = "--signal=KILL" if kill_after is None else f"--kill-after={kill_after}"
    return ["/usr/bin/timeout", stop, str(seconds), *args]


def apt_safe_uri(match):
    # Keep the public repository identity used by mirror recovery. Paths in private
    # sources, userinfo and query parameters can contain credentials.
    try:
        uri = urlsplit(match[0])
        host = uri.hostname or ""
        if not re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
            return "<repository>"
    except ValueError:
        return "<repository>"
    path = "/"
    if host in ("deb.debian.org", "security.debian.org") and re.match(r"/debian-security(?:/|$)", uri.path):
        path = "/debian-security/"
    if ":" in host:
        host = "[" + host + "]"
    return uri.scheme + "://" + host + path


APT_URI = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s]+")


class AptAcquireProgress:
    def __init__(self):
        self.sizes = {}
        self.observed = 0
        self.amount = ""
        self.counted = 0
        self.item = self.percent = 0
        self.host = ""
        self.queued = {}
        self.expect_path = False
        self.last_progress = None
        self.next_report = self.next_sample = 0
        self.waiting_lock = False

    @staticmethod
    def file_size(path):
        # APT may already have renamed a completed download.
        try:
            return path.lstat().st_size
        except OSError:
            return 0

    def line(self, line, now):
        # APT may connect and wait for HTTP headers without ever printing Get:.
        # Its acquisition queue records the repositories before that first response.
        queued = re.search(r"(?:^|\])Fetching (\S+)$", line)
        if queued:
            host = (urlsplit(APT_URI.sub(apt_safe_uri, queued[1])).hostname
                    if queued[1].startswith(("http://", "https://")) else None)
            self.expect_path = bool(host)
            if host:
                self.queued[host] = self.queued.get(host, 0) + 1
                if self.last_progress is None:
                    self.last_progress = now
            return
        if self.expect_path and line.startswith("to "):
            self.expect_path = False
            path = Path(line[3:])
            if path.is_absolute():
                self.sizes[path] = self.file_size(path)
            return
        if line.startswith("Dequeuing "):
            self.sizes.pop(Path(line[10:]), None)
            return
        done = re.search(r"Dequeued from https?:([a-zA-Z0-9.:-]+)$", line)
        if done:
            host = done[1].lower()
            if self.queued.get(host, 0) > 1:
                self.queued[host] -= 1
            else:
                self.queued.pop(host, None)
            return
        if "Waiting for cache lock:" in line:
            if not self.waiting_lock:
                event(info=tr(*APT_CACHE_WAIT))
            self.waiting_lock = True
            self.last_progress = None
            return
        if line.startswith(("Fetched ", "Reading package lists", "Download complete")):
            self.last_progress = None
            fetched = re.match(r"Fetched ([0-9.,]+ *[kMGTPEZY]?B)\b", line)
            if fetched:
                event(info=tr("APT получил ", "APT fetched ") + fetched[1])
            return
        # With quiet=0 APT reports the connecting host before it receives any headers.
        # The status FD and the terminal's CR-delimited meter can share one pipe record.
        host = re.search(r"\[Connecting to ([a-zA-Z0-9.:-]+)(?: |\])", line)
        source = re.match(r"(?:Get|Hit|Ign|Err):[0-9]+ (\S+://\S+)", line)
        if source:
            safe = APT_URI.sub(apt_safe_uri, source[1])
            host_name = urlsplit(safe).hostname
        else:
            host_name = host[1] if host else None
        if host_name:
            if not self.host:
                self.next_report = now
            self.host = host_name
        pulse = re.search(r"dlstatus:(\d+):(\d+(?:\.\d+)?):", line)
        if not (host_name or pulse):
            # The machine status stream contains percentages. APT's aggregate byte
            # counter is emitted by Debug::Acquire::Progress on the same pulse.
            amount = re.search(r"\] Bytes: (\d+(?:\.\d+)?) *([kMGTPEZY]?)\s*/", line)
            if amount:
                count = float(amount[1]) * 1000 ** " kMGTPEZY".index(amount[2] or " ")
                self.amount = (amount[1] + " " + amount[2]).rstrip() + "B"
                if count > self.counted and self.last_progress is not None:
                    self.last_progress = now
                self.counted = max(self.counted, count)
            return
        self.waiting_lock = False
        if self.last_progress is None:
            self.last_progress = now
        if pulse:
            item, percent = int(pulse[1]), float(pulse[2])
            if item > self.item:
                self.last_progress = now
            self.item, self.percent = max(self.item, item), percent
            if percent >= 100:
                self.last_progress = None

    def tick(self, now):
        if self.last_progress is None:
            return
        if now >= self.next_sample:
            # The queue supplies exact destination filenames, including custom APT
            # paths. Sample only network items, excluding local decompression.
            sizes = {path: self.file_size(path) for path in self.sizes}
            growth = sum(max(0, size - self.sizes[path]) for path, size in sizes.items())
            if growth:
                self.observed += growth
                self.last_progress = now
            self.sizes = sizes
            self.next_sample = now + 1
        idle = int(now - self.last_progress)
        hosts = ", ".join(list(self.queued)[:4]) if self.queued else self.host
        source = " · " + hosts if hosts else ""
        if now - self.last_progress >= APT_ACQUIRE_IDLE:
            raise TimeoutError(tr(
                "Загрузка APT{source} остановлена после {sec} с без прогресса.",
                "APT download{source} timed out after {sec} s without progress.",
            ).format(source=source, sec=APT_ACQUIRE_IDLE))
        if now >= self.next_report:
            amount = self.amount
            if not amount or (self.observed and amount == "0B"):
                amount = tr("{n} байт во временных файлах", "{n} bytes in partial files").format(n=self.observed)
            status = f"APT{source} · {amount} · {self.percent:g}%"
            if idle >= 15:
                status += tr(" · без прогресса {sec} с", " · no progress for {sec} s").format(sec=idle)
            event(info=status)
            self.next_report = now + 15


def run_apt_acquire(argv):
    progress = AptAcquireProgress()
    diagnostics = []
    warning = invalid = ""
    pending = b""
    # Only update and --download-only reach this process group. dpkg and its
    # maintainer scripts always run separately, without the acquisition timer.
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          start_new_session=True, env=dict(os.environ, LC_ALL="C")) as process:
        try:
            while True:
                readable, _, _ = select.select([process.stdout], [], [], min(1, APT_ACQUIRE_IDLE))
                now = time.monotonic()
                if readable:
                    chunk = os.read(process.stdout.fileno(), 65536)
                    records = re.split(br"[\r\n]", pending + chunk)
                    pending = records.pop()[-8192:] if chunk else b""
                    for record in records:
                        line = record.decode(errors="replace").strip()
                        if not line:
                            continue
                        progress.line(line, now)
                        if line.startswith(("E:", "W:", "N:")) or record.startswith(b"  "):
                            line = re.sub(r"[\x00-\x1f\x7f]", " ", APT_URI.sub(apt_safe_uri, line))[:600]
                            diagnostics.append(line)
                            del diagnostics[:-8]
                            if line.startswith("W: Failed to fetch "):
                                warning = line
                            if re.search(INVALID_TRANSFER, line, re.I):
                                invalid = line
                    if not chunk:
                        while process.poll() is None:
                            progress.tick(time.monotonic())
                            with contextlib.suppress(subprocess.TimeoutExpired):
                                process.wait(timeout=min(1, APT_ACQUIRE_IDLE))
                        break
                progress.tick(now)
        except BaseException as exc:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=5)
                # apt-get can exit on TERM while a method in its group is still alive.
                os.killpg(process.pid, signal.SIGKILL)
            if isinstance(exc, TimeoutError) and invalid:
                raise RuntimeError(invalid) from exc
            raise
    # Retain a failed index warning even if APT exits zero or reports more messages.
    priority = [line for line in (warning, invalid) if line]
    detail = "\n".join([*(line for line in diagnostics if line not in priority), *priority]).encode()
    return subprocess.CompletedProcess(argv, process.returncode, stdout=detail, stderr=detail)


def command(*args, data=None, capture=False, quiet=False, check=True, label=None, timeout=None, kill_after=None,
            combined_output=False, apt_progress=False):
    # Command arguments can contain the panel password. Never interpolate argv into errors.
    stream = subprocess.PIPE if capture else (subprocess.DEVNULL if quiet else sys.stderr)
    errors = subprocess.PIPE if quiet and check else (subprocess.DEVNULL if quiet else sys.stderr)
    with apt_mirror_args([str(v) for v in args], APT_SECURITY_SUITE.get()) as argv:
        if timeout is not None:
            argv = timeout_command(argv, timeout, kill_after)
        if apt_progress:
            # Last options override package operations' -q. Status-Fd gives a
            # locale-independent acquisition phase and progress, including over SSH.
            argv = [*argv, *APT_PROGRESS_OPTIONS]
            p = run_apt_acquire(argv)
        else:
            p = subprocess.run(
                argv,
                input=data,
                stdin=subprocess.DEVNULL if data is None else None,
                stdout=stream,
                stderr=subprocess.STDOUT if combined_output else errors,
                check=False,
            )
    if check and p.returncode:
        if label is None:
            label = Path(str(args[0])).name
            # These command verbs are authored here. Never print shell scripts, full argv or stdin.
            if label in ("systemctl", "git", "apt-get", "ufw", "docker"):
                verbs = {
                    "restart",
                    "enable",
                    "daemon-reload",
                    "stop",
                    "clone",
                    "diff",
                    "rev-parse",
                    "install",
                    "update",
                    "upgrade",
                    "reboot",
                    "allow",
                    "version",
                    "inspect",
                    "run",
                }
                verb = next((v for v in args[1:] if v in verbs), None)
                if verb:
                    label += " " + verb
        diagnostic = p.stdout if combined_output else p.stderr
        details = diagnostic.decode(errors="replace").strip()[-1600:] if diagnostic else ""
        raise RuntimeError(
            tr(
                "{label} завершился с кодом {returncode}",
                "{label} exited with code {returncode}",
            ).format(label=label, returncode=p.returncode) + (f"\n{details}" if details else "")
        )
    return p.stdout.decode(errors="replace").strip() if capture else p.returncode


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def atomic(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".setup-vps-")
    try:
        with os.fdopen(fd, "wb") as f:
            if os.name == "posix":
                os.fchmod(f.fileno(), mode)
            f.write(data if isinstance(data, bytes) else data.encode())
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def tool_wrapper(module):
    return f'#!/bin/sh\nexec /usr/bin/python3 -EsB {SERVER_ASSETS[module]} "$@"\n'.encode()


def desktop_access_key(root_password, installation):
    identifier = str(uuid.UUID(installation)).encode("ascii")
    return hmac.new(
        root_password.encode("utf8"), b"SetupVPS/desktop-access/v1\0" + identifier, hashlib.sha256
    ).hexdigest()


def validate_desktop_key(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError(tr("Некорректный ключ управления SetupVPS", "Invalid SetupVPS management key"))


def install_desktop_access(username, key, *, system_root=Path("/")):
    import pwd

    validate_desktop_key(key)
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username) or username == "root":
        raise ValueError(tr(
            "Недопустимый пользователь управления SetupVPS",
            "Invalid SetupVPS management user",
        ))
    account = pwd.getpwnam(username)
    if not 1000 <= account.pw_uid < 60000:
        raise ValueError(tr(
            "Для управления требуется обычная учётная запись установки",
            "Management requires the installation's regular user account",
        ))
    if not (system_root / "usr/local/sbin/vps-desktop").is_file():
        raise ValueError(tr(
            "Отсутствует серверная команда vps-desktop",
            "The vps-desktop command is missing on the server",
        ))
    units = system_root / "etc/systemd/system"
    socket_unit = f"""[Unit]
Description=SetupVPS local desktop management socket

[Socket]
ListenStream={DESKTOP_SOCKET}
Accept=yes
SocketUser=root
SocketGroup={account.pw_gid:d}
SocketMode=0660
MaxConnections=4
Backlog=8
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"""
    service_unit = """[Unit]
Description=SetupVPS desktop management request

[Service]
User=root
WorkingDirectory=/
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
ExecStart=/usr/local/sbin/vps-desktop --socket
StandardInput=socket
StandardOutput=socket
StandardError=null
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
LimitCORE=0
RuntimeMaxSec=6min
TimeoutStopSec=90s
SuccessExitStatus=1
"""
    atomic(system_root / DATA.relative_to("/") / "desktop-access.key", key + "\n", 0o600)
    atomic(units / "setup-vps-desktop@.service", service_unit, 0o644)
    atomic(units / "setup-vps-desktop.socket", socket_unit, 0o644)
    # Reapply even if a prior update wrote the units but lost power before rebinding.
    command("systemctl", "daemon-reload", timeout=30)
    command("systemctl", "enable", "setup-vps-desktop.socket", timeout=30)
    command("systemctl", "restart", "setup-vps-desktop.socket", timeout=30)
    command("systemctl", "is-active", "--quiet", "setup-vps-desktop.socket", timeout=15)


def install_server_assets(assets, ports, *, system_root=Path("/"), defer_publication=False):
    with_panel = "inbound" in ports
    required = SERVER_ASSETS if with_panel else BASE_ASSETS
    if not set(required) <= set(assets) <= set(SERVER_ASSETS) or not all(
        isinstance(assets[name], str) and assets[name].strip() for name in required
    ):
        raise ValueError(tr(
            "Неполный комплект файлов для управления портами и Fail2ban",
            "The files for port management and Fail2ban are incomplete",
        ))
    if with_panel:
        PROJECT.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in required:
        destination = SERVER_ASSETS[name]
        path = (
            (system_root / destination[1:])
            if destination.startswith("/")
            else PROJECT / destination
        )
        content = assets[name]
        if not with_panel and name.endswith("setup-vps-ingress.service"):
            content = content.replace(" docker.service", "")
        atomic(path, content, 0o644)
    if not with_panel:
        return
    for name, module in TOOL_COMMANDS.items():
        atomic(system_root / "usr/local/sbin" / name, tool_wrapper(module), 0o755)
    for name in ("logs", "fail2ban-db", "security/ports"):
        (PROJECT / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("access.log", "error.log"):
        # Opening for append preserves records on interrupted or repeated installations.
        path = PROJECT / "logs" / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        os.close(fd)
    port_file = PROJECT / "security/ports/published"
    if not port_file.exists():
        entry = f"{ports['inbound']}/tcp\n"
        if defer_publication:
            # Persist the intention first so a killed installer never mistakes an empty list
            # for an operator who removed the first inbound after installation.
            atomic(DATA / "initial-publication", entry)
        atomic(port_file, "" if defer_publication else entry)


# Every entry point resolves the release once. Its imports use the same immutable directory.
TOOL_LOADER = b"""# SetupVPS tool loader
import sys
from pathlib import Path

_lib = Path(__file__).parent
_release = _lib / (_lib / ".tools-current").read_text(encoding="ascii").strip()
sys.path.insert(0, str(_release))
__file__ = str(_release / Path(__file__).name)
exec(compile(Path(__file__).read_bytes(), __file__, "exec"))
"""


def tool_hashes(sources):
    return {
        name: hashlib.sha256(body).hexdigest() if body is not None else None
        for name, body in sources.items()
    }


def read_tool(path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(tr(
            "Ожидается обычный файл SetupVPS: {path}",
            "Expected a regular SetupVPS file at {path}",
        ).format(path=path))
    return path.read_bytes() if path.is_file() else None


def stage_tools(lib, sources):
    manifest = json.dumps(tool_hashes(sources), sort_keys=True).encode("ascii")
    release = lib / (".tools-" + hashlib.sha256(manifest).hexdigest())
    if release.exists():
        if (release.is_symlink() or not release.is_dir()
                or {p.name: read_tool(p) for p in release.iterdir()}
                != {n: b for n, b in sources.items() if b is not None}):
            raise ValueError(tr(
                "Повреждён сохранённый комплект утилит {name}",
                "The saved tool release {name} is damaged",
            ).format(name=release.name))
    else:
        with tempfile.TemporaryDirectory(dir=lib) as staging:
            files = Path(staging) / "files"
            files.mkdir(mode=0o755)
            for name, body in sources.items():
                if body is not None:
                    atomic(files / name, body, 0o644)
            os.rename(files, release)
            sync_directory(lib)
    return release.name.encode("ascii") + b"\n"


def check_tool_requirements(system_root):
    issues = []
    firewall_files = (
        SERVER_ASSETS["vpn_security/setup-vps-ingress.service"],
        "/etc/setup-vps/ingress.nft",
        "/etc/setup-vps/ingress.active",
    )
    missing = [name for name in firewall_files if not (system_root / name.lstrip("/")).is_file()]
    if missing:
        issues.append(
            tr(
                "Для vps-port настройте или восстановите управляемый firewall SetupVPS. Не найдены файлы ",
                "Configure or restore the SetupVPS managed firewall for vps-port. Missing files: ",
            ) + ", ".join(missing) + "."
        )
    address_file = DATA / "public-ip"
    try:
        address = (system_root / address_file.relative_to("/")).read_text(encoding="ascii")
        ipaddress.ip_address(address.strip())
    except (OSError, ValueError):
        issues.append(tr(
            "Для vps-client запишите IP установки одной строкой в {address_file}.",
            "For vps-client, write the installation IP on a single line in {address_file}.",
        ).format(address_file=address_file))
    # vps-trojan uses this fixed root PATH, including for its show command.
    search_dirs = ("usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin")
    search_path = os.pathsep.join(str(system_root / folder) for folder in search_dirs)
    if not shutil.which("qrencode", path=search_path):
        issues.append(tr(
            "Для vps-trojan установите пакет qrencode.",
            "Install the qrencode package for vps-trojan.",
        ))
    if issues:
        raise ValueError(tr(
            "Обновление утилит остановлено до замены файлов.\n",
            "The tool update stopped before replacing any files.\n",
        ) + "\n".join(issues))


def update_tool_files(assets, *, system_root=Path("/"), desktop_access=None, observed=None):
    if set(assets) != set(TOOL_FILES):
        raise ValueError(tr(
            "Неполный или неизвестный комплект утилит SetupVPS",
            "Incomplete or unknown SetupVPS tool bundle",
        ))
    wanted = {}
    for name in TOOL_FILES:
        body = assets[name]
        if not isinstance(body, str) or not body.strip():
            raise ValueError(tr("Пустой модуль {name}", "Module {name} is empty").format(name=name))
        compile(body, name, "exec")
        wanted[name] = body.encode("utf8")

    lib = (system_root / INGRESS.lstrip("/")).parent
    sbin = system_root / "usr/local/sbin"
    pointer = lib / ".tools-current"
    active = read_tool(pointer)
    if active and not re.fullmatch(rb"\.tools-[0-9a-f]{64}\n", active):
        raise ValueError(tr(
            "Повреждён указатель версии утилит SetupVPS",
            "The SetupVPS tool release pointer is damaged",
        ))
    active_sources = {}
    if active:
        current_dir = lib / active.decode("ascii").strip()
        if current_dir.is_symlink():
            raise ValueError(tr("Недопустимый каталог утилит", "Invalid tool directory"))
        active_sources = {name: read_tool(current_dir / name) for name in TOOL_FILES}
    entries = {name: read_tool(lib / name) for name in TOOL_FILES}
    before = dict(entries)
    for name, body in entries.items():
        if body == TOOL_LOADER:
            if not active:
                raise ValueError(tr(
                    "Отсутствует указатель версии утилит SetupVPS",
                    "The SetupVPS tool release pointer is missing",
                ))
            before[name] = active_sources[name]

    commands = {name: read_tool(sbin / name) for name in TOOL_COMMANDS}
    if observed is not None:
        # Compare the same files the desktop saw, now under install.lock. A hash is not a version.
        actual = tool_hashes({**before, **commands})
        fingerprint = hashlib.sha256(json.dumps(actual, sort_keys=True).encode("ascii")).hexdigest()
        # A newly created socket has not proved its identity to this connection.
        socket_appeared = desktop_access is not None and os.path.lexists(system_root / DESKTOP_SOCKET.lstrip("/"))
        if fingerprint != observed or socket_appeared:
            raise ValueError(tr(
                "Утилиты или сокет управления изменились во время подключения. Подключитесь снова.",
                "The tools or management socket changed during connection. Reconnect to the VPS.",
            ))
        directories = [lib, current_dir] if active else [lib]
        if any(path.name not in TOOL_FILES for folder in directories for path in folder.glob("*.py")):
            raise ValueError(tr(
                "На VPS есть дополнительные модули SetupVPS. Файлы сохранены. Обновите приложение на ПК.",
                "The VPS has additional SetupVPS modules. Files were preserved. Update the desktop app.",
            ))

    wrappers = {}
    new_wrappers = {}
    for command_name, module in TOOL_COMMANDS.items():
        path = sbin / command_name
        body = commands[command_name]
        wrapper = tool_wrapper(module)
        if body is not None and body != wrapper:
            # The first installer delivered vps-port as a standalone Python script.
            if command_name == "vps-port" and body.startswith(
                b'#!/usr/bin/python3\n"""Manage the VPN port publications of the local SetupVPS Compose project."""\n'
            ):
                before[module] = body
            else:
                raise ValueError(tr(
                    "Файл {path} отличается от команды SetupVPS",
                    "{path} differs from the SetupVPS command",
                ).format(path=path))
        if body is None:
            new_wrappers[path] = wrapper
        elif body != wrapper or (os.name == "posix" and not os.access(path, os.X_OK)):
            wrappers[path] = wrapper

    before_hashes = tool_hashes(before)
    before_hashes.update({TOOL_COMMANDS[path.name]: None for path in new_wrappers})
    event(tools_before=before_hashes)
    check_tool_requirements(system_root)
    installed = before
    if before != wanted or wrappers or new_wrappers:
        lib.mkdir(parents=True, exist_ok=True, mode=0o755)
        next_release = stage_tools(lib, wanted)
        # Test imports on the VPS interpreter before changing the active entry points.
        try:
            subprocess.run(
                [sys.executable, "-IB", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import vps_desktop",
                 str(lib / next_release.decode("ascii").strip())],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise ValueError(tr(
                "Новые утилиты не загрузились на VPS. Действующий комплект сохранён.",
                "The VPS could not load the new tools. The active bundle was preserved.",
            )) from None
        # An interrupted migration still resolves every existing command to its old source.
        if not active or before != active_sources:
            atomic(pointer, stage_tools(lib, before), 0o644)
        for name in TOOL_FILES:
            if entries[name] != TOOL_LOADER:
                atomic(lib / name, TOOL_LOADER, 0o644)
        for path, wrapper in wrappers.items():
            atomic(path, wrapper, 0o755)
        atomic(pointer, next_release, 0o644)
        # A newly introduced command requires a module absent from older releases.
        for path, wrapper in new_wrappers.items():
            atomic(path, wrapper, 0o755)
        current_dir = lib / pointer.read_text(encoding="ascii").strip()
        installed = {name: read_tool(current_dir / name) for name in TOOL_FILES}
        if installed != wanted:
            raise ValueError(tr(
                "Не удалось сверить установленные версии утилит",
                "Could not verify the installed tool versions",
            ))
    if desktop_access is not None:
        install_desktop_access(*desktop_access, system_root=system_root)
    event(tools_after=tool_hashes(installed))


def update_server_tools(request, *, system_root=Path("/")):
    import fcntl

    installation = str(uuid.UUID(request["installation"]))
    if os.geteuid() != 0:
        raise ValueError(tr(
            "Для обновления утилит нужны права root",
            "Updating the tools requires root privileges",
        ))
    data = system_root / DATA.relative_to("/")
    with (data / "install.lock").open("r+b") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(tr(
                "На VPS уже работает мастер или команда SetupVPS",
                "A SetupVPS installer or command is already running on the VPS",
            )) from None
        if ((data / "installation").read_text().strip() != installation
                or (system_root / "etc/setup-vps-install-id").read_text().strip() != installation
                or (data / "username").read_text().strip() != request["username"]):
            raise ValueError(tr(
                "Не подтверждены завершённая установка и её пользователь",
                "Could not verify the completed installation and its user",
            ))
        access = None
        if "desktop_access_key" in request:
            key = request["desktop_access_key"]
            validate_desktop_key(key)
            access = (request["username"], key)
        update_tool_files(request["tools"], system_root=system_root, desktop_access=access,
                          observed=request.get("observed"))


def compose_project(cli, folder, name):
    return (
        *cli,
        "-p",
        name,
        "--project-directory",
        folder,
        "--env-file",
        folder / ".env",
        "-f",
        folder / "compose.yaml",
        "--profile",
        "postgres",
    )


def compose_args(*args):
    if not COMPOSE_CLI:
        raise RuntimeError(tr(
            "Команда Docker Compose ещё не определена",
            "The Docker Compose command has not been determined yet",
        ))
    return (*compose_project(COMPOSE_CLI, PROJECT, "3x-ui"), *args)


def compose(*args, **kwargs):
    return command(*compose_args(*args), label=" ".join((*COMPOSE_CLI, args[0])), **kwargs)


def port_roles(apps, registry=None):
    if registry is None:
        registry = payload_module("applications", None)
    roles = ["ssh"]
    for app_id in apps:
        for role in registry.APPLICATIONS[app_id].ports:
            if role in roles:
                raise ValueError(tr("Роль порта уже выбрана: ", "Duplicate port role: ") + role)
            roles.append(role)
    return roles


def valid_server_ports(ports, initial, apps=("3x-ui",), *, roles=None):
    roles = port_roles(apps) if roles is None else roles
    return (
        isinstance(ports, dict) and ports.keys() == set(roles)
        and all(type(port) is int and 1 <= port <= 65535 for port in ports.values())
        and "ssh" in ports and ports["ssh"] >= 10001 and ports.get("panel", 10001) >= 10001
        and len(set(ports.values())) == len(roles) and initial not in ports.values()
        and ports.get("inbound") != SUBSCRIPTION_PORT
    )


def local_docker():
    os.environ.pop("DOCKER_CONTEXT", None)
    os.environ["DOCKER_HOST"] = "unix:///var/run/docker.sock"


ACTIVE_GUARD = ContextVar("workload_guard", default=None)


def shared_policy():
    mode = DATA / "ingress-mode"
    return mode.exists() and mode.read_text().strip() == "shared"


def preserve_ufw():
    return shared_policy() or ((DATA / "ingress-mode").exists() and Path("/etc/setup-vps/ingress.active").exists())


def inspect_objects(kind, ids):
    objects = []
    for pos in range(0, len(ids), 50):
        batch = ids[pos:pos + 50]
        raw = command("docker", "inspect", "--type", kind, *batch, capture=True, timeout=20)
        rows = json.loads(raw)
        if len(rows) != len(batch) or {row["Id"] for row in rows} != set(batch):
            raise RuntimeError(tr("Неполный ответ Docker.", "Incomplete Docker inspection."))
        objects.extend(rows)
    return objects


def binding_snapshot(ports):
    # Docker can enumerate IPv4 and IPv6 bindings in a different order at boot.
    return {key: sorted(values or [], key=lambda row: (row["HostIp"], row["HostPort"]))
            for key, values in (ports or {}).items()}


def workload_snapshot(panel):
    """Keep only operational metadata. Never log inspect output or container environments."""
    ids = command("docker", "ps", "-aq", "--no-trunc", capture=True, timeout=20).splitlines()
    result = {}
    owned = set()
    project = (PROJECT / "compose.yaml").is_file() and (PROJECT / ".env").is_file()
    conflict = tr("Чужой ресурс 3x-ui. Проверьте проект, контейнеры и мост svps3xui0.",
                  "Unrelated 3x-ui resource. Check the project, container names and svps3xui0 bridge.")
    for row in inspect_objects("container", ids):
        labels = row["Config"].get("Labels") or {}
        name = row["Name"].lstrip("/")
        service = {"3xui_app": "3xui", "3xui_postgres": "postgres"}.get(name)
        ours = labels.get("com.docker.compose.project") == "3x-ui"
        if panel and (service or ours):
            if not (project and ours and service and labels.get("com.docker.compose.service") == service
                    and labels.get("com.docker.compose.project.working_dir") == str(PROJECT)
                    and any(m["Source"] == str(PROJECT / ("pgdata" if service == "postgres" else "db"))
                            for m in row["Mounts"])):
                raise RuntimeError(conflict)
            owned.add(row["Id"])
            continue
        state = row["State"]
        network = row["NetworkSettings"]
        result[row["Id"]] = dict(status=state["Status"], health=(state.get("Health") or {}).get("Status"),
                                 restarts=row["RestartCount"], started=state["StartedAt"],
                                 policy=row["HostConfig"]["RestartPolicy"]["Name"],
                                 ports=binding_snapshot(network.get("Ports")),
                                 configured=binding_snapshot(row["HostConfig"].get("PortBindings")),
                                 networks={name: link.get("NetworkID") for name, link in
                                           (network.get("Networks") or {}).items()})
    nets = command("docker", "network", "ls", "-q", "--no-trunc", capture=True, timeout=20).splitlines()
    bridge = False
    for network in inspect_objects("network", nets):
        options, labels = network.get("Options") or {}, network.get("Labels") or {}
        bound = options.get(BRIDGE_OPTION) == INGRESS_BRIDGE
        if panel and (bound or network["Name"] in ("3x-ui_default", MIGRATED_NETWORK)):
            if not (project and labels.get("com.docker.compose.project") == "3x-ui"
                    and labels.get("com.docker.compose.network") == "default"
                    and network["Name"] in ("3x-ui_default", MIGRATED_NETWORK)
                    and set(network.get("Containers") or {}) <= owned):
                raise RuntimeError(conflict)
            bridge |= bound
    if panel and not bridge and Path("/sys/class/net/svps3xui0").exists():
        raise RuntimeError(conflict)
    return result


def compare_workloads(baseline, observed, *, rebooted=False):
    for identifier, original in baseline.items():
        current = observed.get(identifier)
        fields = ["status", "restarts", "started", "ports", "configured", "networks", "policy"]
        if rebooted:
            fields = ["configured", "networks", "policy"]
            if original["status"] == "running" and original["policy"] in ("always", "unless-stopped"):
                fields.extend(["status", "ports"])
        if original["health"] == "healthy" and (not rebooted or "status" in fields):
            fields.append("health")
        for field in fields:
            if field == "networks" and rebooted and current is not None:
                # Docker can recreate its built-in bridge at boot. Require a live
                # attachment on both sides and exact IDs for every custom network.
                before, after = original.get(field) or {}, current.get(field) or {}
                if before.get("bridge") and after.get("bridge") and dict(before, bridge=after["bridge"]) == after:
                    continue
            if current is None or original.get(field) != current.get(field):
                raise RuntimeError(tr("Установка остановлена. Изменился сторонний контейнер {} ({}). "
                                      "Проверьте сервис перед повтором.",
                                      "Setup paused. Unrelated container {} changed ({}). "
                                      "Check the service before retrying.").format(identifier[:12], field))


def firewall_state():
    """Detect existing policy and explicit host DNAT rules even without a socket."""
    active = False
    forwarded = {"tcp": set(), "udp": set()}
    if shutil.which("nft"):
        raw = command("nft", "-j", "list", "ruleset", capture=True, timeout=15)
        for entry in json.loads(raw)["nftables"] if raw else ():
            active |= "rule" in entry or entry.get("chain", {}).get("policy") == "drop"
            expressions = entry.get("rule", {}).get("expr", [])
            if not any("dnat" in term or "redirect" in term for term in expressions):
                continue
            for term in expressions:
                match = term.get("match", {})
                left, right = match.get("left"), match.get("right")
                payload = left.get("payload", {}) if isinstance(left, dict) else {}
                proto = payload.get("protocol")
                if proto in forwarded and payload.get("field") == "dport" and match.get("op") in ("==", "in"):
                    values = right.get("set", []) if isinstance(right, dict) else [right]
                    forwarded[proto].update(n for n in values if type(n) is int)
    for name in ("iptables-save", "ip6tables-save"):
        if not shutil.which(name):
            continue
        rules = command(name, capture=True, timeout=15) or ""
        active |= bool(re.search(r"^(-A |:\S+ (DROP|REJECT))", rules, re.M))
        for proto, port in re.findall(r"^-A .* -p (tcp|udp) .*--dport (\d+) .*?-j (?:DNAT|REDIRECT)\b", rules, re.M):
            forwarded[proto].add(int(port))
    return active, forwarded


def forwarded_ports(protocol):
    return firewall_state()[1][protocol] if ACTIVE_GUARD.get() else set()


class WorkloadGuard:
    def __init__(self, request):
        self.panel = "3x-ui" in request["state"].get("apps", ["3x-ui"])
        self.remote = request.get("check_services", False)
        self.baseline = None
        self.initially_unhealthy = set()
        self.request = request

    def begin(self):
        local_docker()
        binary = shutil.which("docker")
        running = binary and not command("systemctl", "is-active", "--quiet", "docker.service",
                                         check=False, quiet=True)
        if not running and Path("/var/run/docker.sock").exists() and not (
                binary and command("systemctl", "cat", "docker.service", check=False, quiet=True) == 0):
            raise RuntimeError(tr("Сначала проверьте локальный Docker и docker.service.",
                                  "Check the local Docker CLI and docker.service before continuing."))
        if running and Path("/var/run/docker.sock").exists():
            self.baseline = workload_snapshot(self.panel)
        policy, _ = firewall_state()
        mode = DATA / "ingress-mode"
        if not mode.exists() and not self.request.get("configured"):
            known = Path("/etc/setup-vps/ingress.nft").is_file()
            if not known and shutil.which("nft") and "table inet setup_vps" in (
                    command("nft", "list", "tables", capture=True) or "").splitlines():
                raise RuntimeError(tr("Таблица inet setup_vps уже занята.", "The inet setup_vps table already exists."))
            if not known and (policy or running or Path("/var/lib/docker").exists()):
                atomic(mode, "shared")
            elif (not known or not (DATA / "panel-configured").exists()) and (
                    self.panel or "docker" in self.request["state"].get("apps", [])):
                atomic(mode, "managed")
        if self.baseline is not None:
            self.initially_unhealthy = {key for key, row in self.baseline.items() if row["health"] == "unhealthy"}
            bad = sum(row["health"] == "unhealthy" or row["status"] != "running"
                      for row in self.baseline.values())
            event(info=tr("Docker работает. Сторонних контейнеров — {}, исходно остановлены или нездоровы — {}. "
                          "Перезагрузка прервёт работу сервисов.",
                          "Docker is running. Unrelated containers: {}, initially stopped or unhealthy: {}. "
                          "Rebooting will interrupt services.").format(len(self.baseline), bad))
        if not self.remote and self.baseline:
            event(info=tr("Разрешённые TCP-порты не указаны. Внешняя доступность не проверена.",
                          "No approved TCP endpoints. External reachability is unverified."))
        self.verify_previous_boot()
        self.check()

    def verify_previous_boot(self):
        snapshot = DATA / "workloads-before-reboot.json"
        if not snapshot.exists():
            return
        saved = json.loads(snapshot.read_bytes())
        changed = saved["boot"] != boot_id()
        if not changed and saved.get("deferred") is True:
            # A deferred run has ended. The operator may have restarted services
            # before resuming, so use this session's fresh baseline.
            return
        # SSH often starts before Docker and its health checks. Wait only for
        # recovery across a confirmed boot transition. Never retry a live loss.
        deadline = time.monotonic() + 120
        while True:
            try:
                compare_workloads(saved["containers"], self.baseline or {}, rebooted=changed)
                break
            except RuntimeError:
                if not changed or time.monotonic() >= deadline:
                    raise
                time.sleep(2)
                if command("systemctl", "is-active", "--quiet", "docker.service", check=False, quiet=True) == 0:
                    self.baseline = workload_snapshot(self.panel)
        if changed:
            snapshot.unlink()

    def check(self, *, local_only=False, before_reboot=False):
        if self.baseline is None and Path("/var/run/docker.sock").exists() and shutil.which("docker"):
            if command("systemctl", "is-active", "--quiet", "docker.service", check=False, quiet=True) == 0:
                self.baseline = {}
        if self.baseline is not None:
            observed = workload_snapshot(self.panel)
            compare_workloads(self.baseline, observed)
            for identifier, row in observed.items():
                if before_reboot and row["health"] == "unhealthy" and identifier not in self.initially_unhealthy:
                    raise RuntimeError(tr("Перед перезагрузкой контейнер {} не прошёл проверку здоровья.",
                                          "Container {} failed its health check before reboot.").format(identifier[:12]))
                previous = self.baseline.setdefault(identifier, row)
                if row["health"] == "healthy":
                    previous["health"] = "healthy"
        if self.remote and not local_only:
            event(check_services=True)
            if not select.select([sys.stdin.buffer], [], [], 30)[0] or sys.stdin.buffer.readline(64) != b"SERVICES OK\n":
                raise RuntimeError(tr("ПК не подтвердил доступность сервисов.",
                                      "The workstation did not confirm service reachability."))


def check_workloads():
    guard = ACTIVE_GUARD.get()
    if guard:
        guard.check()


@contextlib.contextmanager
def protect_workloads(request):
    guard = WorkloadGuard(request)
    os.environ["NEEDRESTART_SUSPEND"] = "1"
    guard.begin()
    token = ACTIVE_GUARD.set(guard)
    try:
        yield
    except Exception:
        # The SSH pipe can be the cause of the failure. Still verify the local
        # result after rollback without waiting on the disconnected client.
        guard.check(local_only=True)
        raise
    finally:
        ACTIVE_GUARD.reset(token)


def docker_reserved_ports(protocol="tcp"):
    local_docker()
    if not shutil.which("docker") or command("systemctl", "is-active", "--quiet", "docker.service",
                                             check=False, quiet=True):
        return set()
    containers = command("docker", "ps", "-q", capture=True).splitlines()
    reserved = set()
    for start in range(0, len(containers), 100):
        rows = command("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}",
                       *containers[start:start + 100], capture=True)
        for row in rows.splitlines():
            for key, bindings in (json.loads(row) or {}).items():
                if key.endswith("/" + protocol):
                    reserved.update(int(mapping["HostPort"]) for mapping in bindings or [])
    return reserved


def probe_port(port, kind):
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("0.0.0.0", port))
    if socket.has_ipv6:
        try:
            v6 = socket.socket(socket.AF_INET6, kind)
        except OSError:
            v6 = None
        if v6 is not None:
            with v6:
                v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    v6.bind(("::", port))
                except OSError as e:
                    if e.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                        raise


def check_recovery_ports(plan, initial):
    # Docker can own a port via NAT without a listening socket.
    reserved = {proto: docker_reserved_ports(proto) | forwarded_ports(proto) for proto in ("tcp", "udp")}
    for number, proto in plan["ports"]:
        if proto not in reserved or type(number) is not int or not 1 <= number <= 65535:
            raise ValueError(tr("Некорректная публикация VPN.", "Invalid VPN publication."))
        try:
            if number == initial or number in reserved[proto]:
                raise OSError
            probe_port(number, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
        except OSError:
            raise ValueError(tr("На целевом VPS недоступен порт {}/{}.",
                                "Port {}/{} is unavailable on the target VPS.").format(number, proto)) from None


def assigned_ports(path, initial, vpn_port=None, *, apps=("3x-ui",), extend=False, roles=None, save=True, avoid=()):
    roles = port_roles(apps) if roles is None else roles
    ports = {}
    if path.exists():
        ports = json.loads(path.read_text())
        complete = valid_server_ports(ports, initial, roles=roles)
        if not complete and not (extend and isinstance(ports, dict) and set(ports) < set(roles)
                and valid_server_ports(ports, initial, roles=ports.keys())):
            raise ValueError(tr("Некорректная сохранённая конфигурация портов", "Invalid saved port configuration"))
        if vpn_port is not None and "inbound" in ports and ports["inbound"] != vpn_port:
            if extend:
                event(port_rejected={"app": "3x-ui", "role": "inbound", "port": vpn_port})
            raise ValueError(tr("На VPS уже сохранён порт VPN {}. Повторите с этим портом.",
                                "The VPS already reserved VPN port {}. Retry with that port.").format(ports["inbound"]))
        if complete and (vpn_port is None or "inbound" in ports):
            return ports
    if vpn_port is not None and ("inbound" not in roles or type(vpn_port) is not int
                                 or not 1 <= vpn_port <= 65535 or vpn_port == SUBSCRIPTION_PORT):
        raise ValueError(tr("Недопустимый порт VPN.", "Invalid VPN port."))
    reserved = docker_reserved_ports()
    if vpn_port in reserved and vpn_port != initial and vpn_port not in ports.values():
        vpn_port = None
    reserved.update(forwarded_ports("tcp"))
    # Reserve explicit ports before allocating any random ones.
    allocation_order = sorted(roles, key=lambda role: role != "inbound")
    for role in allocation_order:
        if role in ports:
            continue
        fixed = role == "inbound" and vpn_port is not None
        candidates = (
            (vpn_port,) if fixed else (10001 + secrets.randbelow(21999) for _ in range(256))
        )
        for port in candidates:
            if not 1 <= port <= 65535 or port == initial or port in ports.values() or port in reserved:
                continue
            if not fixed and port in avoid:
                continue
            try:
                probe_port(port, socket.SOCK_STREAM)
            except OSError:
                continue
            ports[role] = port
            break
        else:
            if fixed:
                event(port_rejected={"app": "3x-ui", "role": role, "port": vpn_port})
                raise ValueError(tr(
                    "Не удалось занять порт VPN {vpn_port}/tcp.",
                    "Could not reserve VPN port {vpn_port}/tcp.",
                ).format(vpn_port=vpn_port))
            raise RuntimeError(tr(
                "Не удалось выделить свободный TCP-порт для {role}",
                "Cannot allocate a free TCP port for {role}",
            ).format(role={"inbound": "VPN", "ssh": "SSH", "panel": tr("панели", "the panel")}.get(role, role)))
    if save:
        atomic(path, json.dumps(ports))
    return ports


def normalize_panel_path(path):
    if not isinstance(path, str) or not path:
        raise ValueError(tr("Не указан путь панели 3x-ui.", "No 3x-ui panel path was provided."))
    if path == "/":
        return path
    # Decode per segment so an encoded slash cannot become a path separator.
    segments = [unquote(segment) for segment in path.strip("/").split("/")]
    if "//" in path or any(
        segment in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._~-]+", segment)
        for segment in segments
    ):
        raise ValueError(
            tr(
                "Некорректный путь панели 3x-ui. Используйте латинские буквы, цифры, -, _, . и ~. "
                "Разделяйте сегменты одним /, исключите сегменты . и ..",
                "Invalid 3x-ui panel path. Use Latin letters, digits, -, _, . and ~. Separate segments "
                "with one / and avoid . or .. segments.",
            )
        )
    return "/" + "/".join(segments) + "/"


def saved_panel_path(state):
    return normalize_panel_path(state.get("panel_path"))


SWAP_SIZE = 2 * 1024**3
BUILD_RAM_WITHOUT_SWAP = 4 * 1024**3
SWAP_PATHS = ("/swapfile", "/swapfile.setup-vps")
PROJECT_SPACE = 1024**3
IMAGE_BUILD_SPACE = 6 * 1024**3


def physical_memory():
    for line in Path("/proc/meminfo").read_text().splitlines():
        match = re.fullmatch(r"MemTotal:\s+(\d+)\s+kB", line)
        if match:
            return int(match[1]) * 1024
    raise RuntimeError(tr(
        "Не удалось определить объём ОЗУ по /proc/meminfo.",
        "Could not determine the amount of RAM from /proc/meminfo.",
    ))


def cgroup_memory_limits():
    ram = swap = combined = sys.maxsize
    membership = Path("/proc/self/cgroup")
    if not membership.is_file():
        return ram, swap, combined
    mounts = {}
    mountinfo = Path("/proc/self/mountinfo")
    if mountinfo.is_file():
        for line in mountinfo.read_text().splitlines():
            fields, _, fs = line.partition(" - ")
            kind, _, options = fs.split()[:3]
            if kind == "cgroup2" or kind == "cgroup" and "memory" in options.split(","):
                # The kernel encodes spaces, tabs and backslashes as octal escapes.
                base, target = (re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)
                                for value in fields.split()[3:5])
                mounts.setdefault(kind, (base, target))
    for line in membership.read_text().splitlines():
        hierarchy, controllers, group = line.split(":", 2)
        unified = hierarchy == "0" and not controllers
        if not unified and "memory" not in controllers.split(","):
            continue
        default = "/sys/fs/cgroup" if unified else "/sys/fs/cgroup/memory"
        base, target = mounts.get("cgroup2" if unified else "cgroup", ("/", default))
        root = Path(target)
        if base != "/" and (group == base or group.startswith(base + "/")):
            group = group[len(base):]
        # A cgroup namespace can expose only the subtree rooted at the mount.
        parts = group.strip("/").split("/")
        folder = root if ".." in parts else root.joinpath(*parts)
        while True:
            memory_file = folder / ("memory.max" if unified else "memory.limit_in_bytes")
            swap_file = folder / ("memory.swap.max" if unified else "memory.memsw.limit_in_bytes")
            mem_text = memory_file.read_text().strip() if memory_file.is_file() else ""
            swap_text = swap_file.read_text().strip() if swap_file.is_file() else ""
            if mem_text.isdecimal():
                ram = min(ram, int(mem_text))
            if swap_text.isdecimal():
                if unified:
                    swap = min(swap, int(swap_text))
                elif int(swap_text) < 1 << 60:
                    # v1 reports RAM + swap and represents infinity as LONG_MAX rounded down.
                    combined = min(combined, int(swap_text))
            if folder == root:
                break
            folder = folder.parent
    return ram, swap, combined


def active_swaps():
    rows = command("swapon", "--show=NAME,SIZE", "--bytes", "--noheadings", "--raw", capture=True)
    return {name: int(size) for name, size in (line.rsplit(None, 1) for line in rows.splitlines())}


def owned_swap_name(record):
    name = record.get("path", "/swapfile")  # Older journals only stored the inode.
    if name not in SWAP_PATHS:
        raise RuntimeError(tr(
            "Неизвестный путь в журнале временного swap.",
            "Unrecognized path in the temporary swap journal.",
        ))
    return name


def swap_anchor(record, path):
    token = record.get("anchor")
    if token is None:
        return None
    if not re.fullmatch("[0-9a-f]{32}", token):
        raise RuntimeError(tr("Повреждён журнал временного swap.", "The temporary swap journal is damaged."))
    anchor = path.parent / (".setup-vps-swap-" + token)
    if anchor.is_symlink() or (anchor.exists() and
            (not anchor.is_file() or ("inode" in record and record["inode"] != anchor.stat().st_ino))):
        raise RuntimeError(tr(
            "Изменена контрольная ссылка временного swap: {anchor}.",
            "The temporary swap verification link has changed: {anchor}.",
        ).format(anchor=anchor))
    return anchor


def check_swap_owner(record, path):
    anchor = swap_anchor(record, path)
    if path.is_file() and not path.is_symlink():
        if anchor is not None and anchor.exists():
            if path.samefile(anchor):
                return
        else:
            st = path.stat()
            if record.get("id") == [st.st_dev, st.st_ino]:
                return  # A journal from before the persistent hard link was introduced.
    raise RuntimeError(tr(
        "Изменён временный swap-файл {path}. Проверьте его владельца.",
        "The temporary swap file {path} has changed. Check its owner.",
    ).format(path=path))


def planned_swap():
    marker = DATA / "swap-owned.json"
    minimum = SWAP_SIZE - mmap.PAGESIZE  # The swap header occupies one kernel page.
    allocated = 0
    own = json.loads(marker.read_text()) if marker.exists() else None
    if own is not None:
        name = owned_swap_name(own)
        path = Path(name)
        if own.get("cleanup") and not path.exists() and not path.is_symlink():
            own = None
    ram_limit, swap_limit, combined_limit = cgroup_memory_limits()
    ram = min(physical_memory(), ram_limit)
    if own is None and ram >= BUILD_RAM_WITHOUT_SWAP:
        return
    if ram < BUILD_RAM_WITHOUT_SWAP and min(swap_limit, combined_limit - ram) < minimum:
        raise RuntimeError(tr(
            "Для сборки с ОЗУ меньше 4 ГиБ лимит swap в cgroup должен быть не меньше 2 ГиБ.",
            "Building with less than 4 GiB of RAM requires a cgroup swap limit of at least 2 GiB.",
        ))
    active = active_swaps()
    if own is not None:
        if path.exists() or path.is_symlink() or not own.get("anchor"):
            check_swap_owner(own, path)
        if active.get(name, 0) >= minimum:
            return name
    if ram >= BUILD_RAM_WITHOUT_SWAP or any(size >= minimum for size in active.values()):
        return
    if own is not None:
        if path.exists():
            allocated = min(getattr(path.stat(), "st_blocks", 0) * 512, SWAP_SIZE)
    else:
        reserved = {fields[0] for fields in map(str.split, Path("/etc/fstab").read_text().splitlines()) if fields}
        for name in SWAP_PATHS:
            path = Path(name)
            if name not in active and name not in reserved and not path.exists() and not path.is_symlink():
                break
        else:
            raise RuntimeError(tr(
                "Пути временного swap заняты. Предоставьте не менее 2 ГиБ активного swap.",
                "The temporary swap paths are already in use. Provide at least 2 GiB of active swap.",
            ))
    if shutil.disk_usage(path.parent).free + allocated < SWAP_SIZE:
        raise RuntimeError(tr(
            "Недостаточно места на {parent} для временного swap размером 2 ГиБ.",
            "Insufficient space on {parent} for 2 GiB of temporary swap.",
        ).format(parent=path.parent))
    return name


def ensure_swap_names(marker, owned, path):
    if "anchor" not in owned:
        # Journal first. Both names are on the same subvolume and remain comparable
        # across reboots, even when Btrfs assigns a different anonymous st_dev.
        owned["anchor"] = uuid.uuid4().hex
        atomic(marker, json.dumps(owned))
    anchor = swap_anchor(owned, path)
    if not anchor.exists():
        if "inode" in owned:
            raise RuntimeError(tr(
                "Пропала контрольная ссылка временного swap: {anchor}.",
                "The temporary swap verification link is missing: {anchor}.",
            ).format(anchor=anchor))
        if "id" in owned:
            check_swap_owner(owned, path)
            os.link(path, anchor)
        else:
            fd = os.open(anchor, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
    if "inode" not in owned:
        owned["inode"] = anchor.stat().st_ino
        sync_directory(path.parent)
        atomic(marker, json.dumps(owned))
    if not path.exists() and not path.is_symlink():
        os.link(anchor, path)
    check_swap_owner(owned, path)
    sync_directory(path.parent)
    if "id" in owned:
        del owned["id"]
        atomic(marker, json.dumps(owned))
    return anchor


def create_swap():
    marker = DATA / "swap-owned.json"
    if marker.exists() and json.loads(marker.read_text()).get("cleanup"):
        remove_swap()
    name = planned_swap()
    if name is None:
        if marker.exists():
            remove_swap()
        return
    path = Path(name)
    owned = json.loads(marker.read_text()) if marker.exists() else {"path": name, "fstab": False}
    try:
        anchor = ensure_swap_names(marker, owned, path)
        size = active_swaps().get(name)
        if size is not None and size < SWAP_SIZE - mmap.PAGESIZE:
            command("swapoff", path)
            check_swap_owner(owned, path)
            size = None
        if size is None:
            with anchor.open("r+b") as f:
                if command("findmnt", "-n", "-o", "FSTYPE", "-T", anchor, capture=True) == "btrfs":
                    # Btrfs only accepts NOCOW on an empty file, including after interruption.
                    f.truncate(0)
                    command("chattr", "+C", anchor)
                subprocess.run(
                    ["dd", "if=/dev/zero", "bs=1M", f"count={SWAP_SIZE // 1024**2}", "status=none"],
                    stdout=f,
                    check=True,
                )
                f.truncate(SWAP_SIZE)
            command("mkswap", anchor, quiet=True)
            check_swap_owner(owned, path)
            command("swapon", path)
        if active_swaps().get(name, 0) < SWAP_SIZE - mmap.PAGESIZE:
            raise RuntimeError(tr(
                "Ядро не подтвердило 2 ГиБ активного swap в {name}.",
                "The kernel did not confirm 2 GiB of active swap in {name}.",
            ).format(name=name))
        fstab = Path("/etc/fstab")
        swap_line = f"{name} none swap sw 0 0"
        content = fstab.read_text()
        if swap_line not in content.splitlines():
            if not owned.get("fstab", True):
                owned["fstab"] = True
                atomic(marker, json.dumps(owned))
            newline = "\n" if content and not content.endswith("\n") else ""
            atomic(fstab, content + newline + swap_line + "\n", fstab.stat().st_mode & 0o777)
    except Exception:
        remove_swap()
        raise


def remove_swap():
    marker = DATA / "swap-owned.json"
    if not marker.exists():
        return
    owned = json.loads(marker.read_text())
    name = owned_swap_name(owned)
    path = Path(name)
    anchor = swap_anchor(owned, path)
    exists = path.exists() or path.is_symlink()
    if not exists and anchor is None and owned.get("cleanup"):
        marker.unlink()
        return
    if exists or anchor is None:
        check_swap_owner(owned, path)
    owned["cleanup"] = True
    atomic(marker, json.dumps(owned))
    if exists and name in active_swaps():
        command("swapoff", path)
        check_swap_owner(owned, path)
    fstab = Path("/etc/fstab")
    if owned.get("fstab", True):
        original = fstab.read_text()
        lines = [x for x in original.splitlines(keepends=True) if x.rstrip("\r\n") != f"{name} none swap sw 0 0"]
        if "".join(lines) != original:
            atomic(fstab, "".join(lines), fstab.stat().st_mode & 0o777)
    if exists:
        check_swap_owner(owned, path)
        path.unlink()
    if anchor is not None:
        anchor.unlink(missing_ok=True)
    sync_directory(path.parent)
    marker.unlink()


def daemon_storage_options(service, binary):
    if not shutil.which(binary):
        return {}
    definition = command("systemctl", "show", "-p", "ExecStart", "--value", service,
                         capture=True, quiet=True, check=False)
    match = re.search(r"argv\[\]=(.*?) ;", definition)
    if not match:
        return {}
    args = iter(shlex.split(match[1]))
    options = {}
    for arg in args:
        key, equals, value = arg.partition("=")
        if key in ("--data-root", "--root", "--config", "-c", "--config-file", "--storage-driver", "-s"):
            options[key] = value if equals else next(args)
    return options


def image_storage_dirs(default_snapshotter=None):
    if shutil.which("docker") and command("systemctl", "is-active", "--quiet", "docker.service",
                                         quiet=True, check=False) == 0:
        # The workstation environment and an idle docker.socket must not select the daemon.
        template = '{"DockerRootDir":{{json .DockerRootDir}},"DriverStatus":{{json .DriverStatus}}}'
        info = json.loads(command("docker", "--host=unix:///var/run/docker.sock", "info",
                                  "--format", template, capture=True, quiet=True))
        docker_root = info["DockerRootDir"]
        snapshotter = ["driver-type", "io.containerd.snapshotter.v1"] in (info["DriverStatus"] or [])
    else:
        flags = daemon_storage_options("docker.service", "dockerd")
        config = Path(flags.get("--config-file", "/etc/docker/daemon.json"))
        daemon = json.loads(config.read_text()) if config.is_file() else {}
        docker_root = flags.get("--data-root", daemon.get("data-root", "/var/lib/docker"))
        # A fresh Engine 29+ uses the system containerd store by default.
        if default_snapshotter is None and shutil.which("dockerd"):
            version = command("dockerd", "--version", capture=True, quiet=True, check=False)
            match = re.match(r"Docker version (\d+)\.", version)
            if match:
                default_snapshotter = int(match[1]) >= 29
        classic = "--storage-driver" in flags or "-s" in flags or daemon.get("storage-driver")
        snapshotter = daemon.get("features", {}).get("containerd-snapshotter", default_snapshotter is not False and not classic)
    paths = [docker_root]
    if snapshotter:
        root = "/var/lib/containerd"
        flags = daemon_storage_options("containerd.service", "containerd")
        config = Path(flags.get("--config", flags.get("-c", "/etc/containerd/config.toml")))
        if "--root" in flags:
            root = flags["--root"]
        elif config.is_file():
            # The installed binary resolves imports using its own TOML parser.
            content = (command("containerd", "--config", config, "config", "dump", capture=True, quiet=True)
                       if shutil.which("containerd") else config.read_text())
            top = re.split(r"^\s*\[", content, maxsplit=1, flags=re.MULTILINE)[0]
            match = re.search(r"""^\s*root\s*=\s*("[^"\n]+"|'[^'\n]+')""", top, re.MULTILINE)
            if match:
                value = match[1]
                root = json.loads(value) if value.startswith('"') else value[1:-1]
        paths.append(root)
    if not all(isinstance(p, str) and p.startswith("/") for p in paths):
        raise RuntimeError(tr(
            "Не удалось определить каталог данных Docker/containerd.",
            "Could not determine the Docker/containerd data directory.",
        ))
    return [Path(p) for p in paths]


def build_space_requirements(default_snapshotter=None):
    # Docker and containerd may share layer storage. Count its budget once per
    # filesystem, then add the separate project budget for sources and bind mounts.
    targets = [(PROJECT, "project", PROJECT_SPACE)]
    targets.extend((p, "images", IMAGE_BUILD_SPACE) for p in image_storage_dirs(default_snapshotter))
    locations = []
    budgets = {}
    for target, purpose, size in targets:
        folder = target
        while not folder.exists():
            if folder == folder.parent:
                raise RuntimeError(tr(
                    "Не удалось определить файловую систему для {target}.",
                    "Could not identify the filesystem for {target}.",
                ).format(target=target))
            folder = folder.parent
        # Subvolumes of one Btrfs filesystem can have different st_dev values.
        # Pseudo filesystems (e.g. overlay) may have no UUID.
        device = command("findmnt", "-n", "-o", "UUID", "-T", folder,
                         capture=True, quiet=True, check=False) or folder.stat().st_dev
        budgets.setdefault(device, {})[purpose] = size
        locations.append((target, folder, device))
    return [(target, folder, sum(budgets[device].values())) for target, folder, device in locations]


def check_build_space(requirements):
    for target, folder, required in requirements:
        free = shutil.disk_usage(folder).free
        if free < required:
            raise RuntimeError(tr(
                "Недостаточно места для сборки на файловой системе {target}. Требуется {required_gib:g} "
                "ГиБ, свободно {free_gib:.2f} ГиБ.",
                "Insufficient build space on the filesystem for {target}. Required: {required_gib:g} GiB. "
                "Available: {free_gib:.2f} GiB.",
            ).format(target=target, required_gib=required / 1024**3, free_gib=free / 1024**3))


def preflight_build_resources(default_snapshotter=None):
    event(progress=tr(
        "Проверка места для проекта и Docker, ОЗУ и активного swap",
        "Checking project and Docker disk space, RAM and active swap",
    ))
    requirements = build_space_requirements(default_snapshotter)
    check_build_space(requirements)
    create_swap()
    if (DATA / "swap-owned.json").exists():
        try:
            # Count the real remaining space after the kernel accepted the temporary file.
            check_build_space(requirements)
        except Exception:
            remove_swap()
            raise


def check_boot_space():
    boot = Path("/boot")
    if not boot.is_dir():
        return
    plan = command("apt-get", "-s", *OS_UPGRADE, capture=True)
    packages = re.findall(r"^(?:Inst|Conf) ([^:\s]+)", plan, re.MULTILINE)
    if not packages:
        return
    kernel_image = re.compile(r"linux-image-(?:unsigned-)?(\d[\w.+~-]*?)(?:-unsigned)?")
    kernels = {match[1] for name in packages if (match := kernel_image.fullmatch(name))}

    def largest(pattern):
        return max((p.stat().st_size for p in boot.glob(pattern) if p.is_file()), default=0)

    initrd = largest("initrd.img-*")
    if not initrd and not kernels:
        return
    mib = 1024**2
    # Package triggers can rebuild an existing initrd even without a kernel upgrade.
    # update-initramfs stages its replacement alongside the live image.
    new_kernels = sum(not (boot / ("vmlinuz-" + release)).is_file() for release in kernels)
    required = initrd
    if kernels:
        kernel_files = sum(largest(prefix + "-*") for prefix in ("vmlinuz", "System.map", "config", "abi"))
        replacing = len(kernels) > new_kernels
        image_size = initrd or 128 * mib
        required = new_kernels * image_size + (image_size if initrd or replacing else 0)
        required += (new_kernels + int(replacing)) * (kernel_files or 32 * mib)
    required += max(16 * mib, required // 8)
    free = shutil.disk_usage(boot).free
    if free < required:
        raise RuntimeError(tr(
            "Недостаточно места в /boot для обновления ядра или initramfs. По плану APT нужно около "
            "{required_mib} МиБ, свободно {free_mib} МиБ. Освободите место в /boot и повторите запуск.",
            "Insufficient space in /boot for the kernel or initramfs update. APT needs about "
            "{required_mib} MiB and {free_mib} MiB is available. Free up space in /boot and try again.",
        ).format(required_mib=(required + mib - 1) // mib, free_mib=free // mib))


def read_release(text):
    fields = {}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "VERSION_ID", "VERSION_CODENAME", "UBUNTU_CODENAME"):
            parts = shlex.split(value)
            if len(parts) == 1:
                fields[key] = parts[0]
    distro = fields.get("ID", "?")
    version = fields.get("VERSION_ID", "?")
    if distro not in ("ubuntu", "debian"):
        raise RuntimeError(
            tr(
                "Обнаружена ОС {distro} {version}. Поддерживаются Ubuntu и Debian с APT и systemd.",
                "Detected {distro} {version}. SetupVPS supports Ubuntu and Debian with APT and systemd.",
            ).format(distro=distro, version=version)
        )
    suite = (fields.get("UBUNTU_CODENAME") if distro == "ubuntu" else None) or fields.get(
        "VERSION_CODENAME", ""
    )
    if not re.fullmatch(r"[a-z][a-z0-9-]*", suite):
        raise RuntimeError(
            tr(
                "{distro} {version}: в os-release отсутствует корректное кодовое имя выпуска",
                "{distro} {version}: os-release does not contain a valid release codename",
            ).format(distro=distro, version=version)
        )
    return distro, version, suite


def major_version(version):
    match = re.match(r"(?:\d+:)?v?(\d+)(?:\.|$)", version or "")
    return int(match.group(1)) if match else 0


def find_compose(template=None, *, check_engine=True):
    # Probe the actual operations first, even for an unversioned or vendor-supplied CLI.
    with contextlib.ExitStack() as cleanup:
        root, project = PROJECT, "3x-ui"
        if template is not None:
            root = Path(cleanup.enter_context(tempfile.TemporaryDirectory()))
            project = "setup-vps-preflight"
            (root / "src").mkdir()
            atomic(root / "compose.yaml", template)
            atomic(root / ".env", "POSTGRES_PASSWORD=probe\nPANEL_PORT=32001\nXRAY_PORT=32002\n")
        for cli in (("docker", "compose"), ("docker-compose",)):
            if not shutil.which(cli[0]):
                continue
            prefix = compose_project(cli, root, project)
            try:
                command(*prefix, "config", "--format", "json", quiet=True, timeout=20)
                if check_engine:
                    command(*prefix, "ps", "-q", quiet=True, timeout=20)
            except (OSError, RuntimeError):
                # The installed project's diagnostics may include values from .env.
                event(info=tr(
                    "{command} не удалось проверить проект Compose.",
                    "{command} could not check the Compose project.",
                ).format(command=" ".join(cli)))
                continue
            return cli
    return None


def apt_candidate(name):
    detail = command("apt-cache", "policy", name, capture=True, quiet=True)
    candidate = re.search(r"^\s*Candidate:\s*(\S+)", detail, re.MULTILINE)
    return candidate[1] if candidate and candidate[1] != "(none)" else None


def pick_package(names, minimum=1):
    return next((name for name in names if major_version(apt_candidate(name)) >= minimum), None)


def package_status(name):
    return command(
        "dpkg-query", "-W", "-f=${db:Status-Status}", name, capture=True, quiet=True, check=False
    )


def installed(name):
    return package_status(name) == "installed"


def boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


SPEEDTEST_VERSION = r"^Speedtest by Ookla [0-9]+([.][0-9]+)+( |$)"


def speedtest_binary():
    return next((path for path in ("/usr/bin/speedtest", "/usr/local/bin/speedtest") if Path(path).is_file()), None)


def speedtest_version():
    version = command(speedtest_binary() or "/usr/bin/speedtest", "--version", capture=True, timeout=5).splitlines()
    if not version or not re.match(SPEEDTEST_VERSION, version[0]):
        raise RuntimeError(tr(
            "Команда speedtest не подтвердила версию Ookla CLI",
            "speedtest did not report the Ookla CLI version",
        ))
    return version[0]


# The workstation embeds these scripts before the user chooses a language. Select it on the VPS.
SHELL_MESSAGE = r'''
setupvps_message() {
    if [ "${SETUPVPS_LANGUAGE:-ru}" = en ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi
}
'''

# A first-boot oneshot can already be queued behind network-online while no package lock is held.
FIRSTBOOT_WAIT_SH = SHELL_MESSAGE + r"""
firstboot_jobs() {
    systemctl list-jobs --no-pager --no-legend '*firstboot*.service' cloud-config.service cloud-final.service
}
jobs=$(firstboot_jobs) || exit 1
if [ -n "$jobs" ]; then
    setupvps_message 'Ожидание первичной настройки VPS.' 'Waiting for VPS first-boot setup.' >&2
    printf '%s\n' "$jobs" >&2
    while [ -n "$jobs" ]; do
        sleep 2
        jobs=$(firstboot_jobs) || exit 1
    done
fi
""".strip()


# Use the same BSD flock as debconf's File driver. Its database can be replaced while we wait.
DEBCONF_WAIT = "perl -MFcntl=:flock -e " + shlex.quote(r"""
for my $name (qw(config passwords templates)) {
    my $path = "/var/cache/debconf/$name.dat";
    open my $db, "<", $path or do { next if $!{ENOENT}; die "$path: $!\n"; };
    next if flock($db, LOCK_EX | LOCK_NB);
    redo if $!{EINTR};
    die "$path: $!\n" unless $!{EWOULDBLOCK};
    print STDERR (($ENV{SETUPVPS_LANGUAGE} // '') eq 'en'
        ? "Waiting for debconf to release $path.\n" : "Ожидание освобождения $path (debconf).\n");
    while (!flock($db, LOCK_EX)) { die "$path: $!\n" unless $!{EINTR}; }
    redo;
}
""".strip())


@contextlib.contextmanager
def apt_daily_session():
    """Share apt.systemd.daily's own lock while running a batch of package operations."""
    import fcntl

    command("sh", "-ec", FIRSTBOOT_WAIT_SH, label=tr(
        "Проверка очереди первичной настройки VPS",
        "Checking the VPS first-boot job queue",
    ))
    # An existing debconf owner may still need APT to finish its own transaction.
    command("sh", "-ec", DEBCONF_WAIT, label=tr("Проверка блокировки debconf", "Checking the debconf lock"))
    setting = command("apt-config", "shell", "StateDir", "Dir::State/d", capture=True)
    (assignment,) = shlex.split(setting)
    state_dir = Path(assignment.split("=", 1)[1])
    with (state_dir / "daily_lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            event(info=tr(APT_DAILY_WAIT, APT_DAILY_WAIT_EN))
            fcntl.flock(lock, fcntl.LOCK_EX)
            event(info=tr(APT_DAILY_READY, APT_DAILY_READY_EN))
        yield


def download_apt_packages(*args):
    retry_apt_download(tr(
        "Загрузка пакетов APT",
        "Downloading APT packages",
    ), command, "apt-get", "-o", "Acquire::Retries=0",
                   "-o", "DPkg::Lock::Timeout=-1", "--download-only", *args, quiet=True, apt_progress=True,
                   refresh_indexes=True)


@contextlib.contextmanager
def safe_package_plan(args):
    """Exclude installed runtimes and firewall services for this transaction only."""
    guard = ACTIVE_GUARD.get()
    if not guard or (guard.baseline is None and not shared_policy()):
        yield args
        return
    protected = ENGINE_PACKAGES | {"iptables", "nftables", "ufw", "fail2ban", "netplan.io",
                                    "network-manager", "ifupdown", "firewalld", "netfilter-persistent"}
    names = sorted(name for name in protected if installed(name))
    if not names:
        yield args
        return
    # Keep local preferences. A private pin avoids a host-wide apt-mark hold.
    with tempfile.TemporaryDirectory(prefix="setup-vps-policy-") as directory:
        original = Path("/etc/apt/preferences")
        prefs = Path(directory) / "preferences"
        atomic(prefs, "Package: " + " ".join(names) + "\nPin: version *\nPin-Priority: -1\n\n"
               + (original.read_text() if original.is_file() else ""))
        options = ("-o", "Dir::Etc::preferences=" + str(prefs))
        simulation = command("apt-get", "-s", *options, *args, capture=True)
        changed = set(re.findall(r"^(?:Inst|Remv) ([^:\s]+)", simulation, re.M))
        blocked = changed.intersection(names)
        if blocked:
            raise RuntimeError(tr("Операция потребует перезапуска служб. Обновите вручную и повторите: ",
                                  "This operation would restart services. Update manually and retry: ")
                               + ", ".join(sorted(blocked)))
        # Check the real archives under the APT frontend lock as well as the simulation.
        hook = ('while IFS= read -r deb; do name=$(dpkg-deb -f "$deb" Package) || exit 1; '
                'case "$name" in ' + "|".join(names) + ') echo "Protected service: $name" >&2; exit 1;; esac; done')
        event(info=tr("APT оставит текущие версии пакетов: ", "APT will keep installed versions of: ")
              + ", ".join(names))
        yield (*options, "-o", "DPkg::Pre-Install-Pkgs::=" + hook, *args)


def change_packages(*args, before_ssh=False, local_deb=None):
    if local_deb is not None:
        args += (str(local_deb),)
    check_workloads()
    with safe_package_plan(args) as plan:
        apply_packages(*plan, before_ssh=before_ssh, local_deb=local_deb)
    check_workloads()


def apply_packages(*args, before_ssh, local_deb):
    # Other package managers may also use dpkg independently of the daily service.
    download_apt_packages(*args)
    # Recheck under APT's frontend lock, before preconfiguration, in case a new owner appeared.
    apt = ("apt-get", "-o", "DPkg::Lock::Timeout=-1", "-o", "DPkg::Pre-Invoke::=" + DEBCONF_WAIT)
    if local_deb is None:
        # APT also needs its acquire step to hand a local .deb to dpkg.
        apt += ("--no-download",)
    check_workloads()
    if before_ssh:
        command("env", "NEEDRESTART_SUSPEND=1", *apt, *args, label=tr(
            "Установка пакетов до сохранения SSH",
            "Installing packages before saving the SSH configuration",
        ))
    else:
        command(*apt, *args)


def install_before_ssh(*packages):
    # APT supplies the actual archives to this hook under its frontend lock, before dpkg.
    # An upgrade of an active nftables.service may reload the provider's entire ruleset.
    guard = r'''import os
import subprocess
import sys

def tr(russian, english):
    return english if os.environ.get("SETUPVPS_LANGUAGE") == "en" else russian

protected = ("nftables", "ufw", "iptables", "openssh-server")
query = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${db:Status-Status}\n", *protected],
                       text=True, capture_output=True)
if query.returncode not in (0, 1):  # 1 also means that a requested package is absent.
    sys.exit(tr("Не удалось проверить состояние пакетов SSH и сетевого экрана.",
                "Could not check the state of SSH and firewall packages."))
states = dict(line.split() for line in query.stdout.splitlines())
for name, state in states.items():
    if state not in ("not-installed", "config-files", "installed"):
        sys.exit(tr("До сохранения SSH требуется завершить настройку пакета {name} ({state}).",
                    "Finish configuring package {name} ({state}) before saving SSH.").format(name=name, state=state))
for archive in sys.stdin:
    name = subprocess.check_output(["dpkg-deb", "-f", archive.rstrip("\n"), "Package"], text=True).strip()
    if states.get(name) == "installed" or (name == "nftables" and
            subprocess.run(["systemctl", "is-active", "--quiet", "nftables.service"]).returncode == 0):
        sys.exit(tr("До сохранения SSH и правил firewall APT требует изменить {name}. Проверьте пакет через консоль VPS.",
                    "APT needs to change {name} before SSH and firewall settings are saved. "
                    "Check the package in the VPS console.").format(name=name))
'''
    hook = "/usr/bin/python3 -IB -c " + shlex.quote(guard)
    change_packages(
        "-yq", "--no-upgrade", "--no-remove", "--no-install-recommends", "-o", "DPkg::Pre-Install-Pkgs::=" + hook,
        "install", *packages, before_ssh=True,
    )


def speedtest_package(arch):
    if arch not in SPEEDTEST_HASH:
        raise ValueError(tr("Нет пакета Ookla Speedtest для {}.", "No Ookla Speedtest package for {}.").format(arch))
    filename = f"speedtest_{SPEEDTEST_PACKAGE_VERSION}_{arch}.deb"
    cache = DATA / filename
    limit = 4 * 1024 * 1024 + 1
    if cache.is_file():
        with cache.open("rb") as existing:
            package = existing.read(limit)
        if len(package) < limit and hashlib.sha256(package).hexdigest() == SPEEDTEST_HASH[arch]:
            return cache, package
    url = f"https://packagecloud.io/ookla/speedtest-cli/packages/ubuntu/jammy/{filename}/download.deb"
    package = fetch_bytes(url, limit, 60, tr(
        "Загрузка пакета Ookla Speedtest с packagecloud.io для {arch}",
        "Downloading the Ookla Speedtest package from packagecloud.io for {arch}",
    ).format(arch=arch))
    if len(package) >= limit or hashlib.sha256(package).hexdigest() != SPEEDTEST_HASH[arch]:
        raise RuntimeError(tr(
            "SHA-256 пакета Ookla Speedtest не совпадает с опубликованным издателем",
            "The Ookla Speedtest package SHA-256 does not match the publisher's checksum",
        ))
    atomic(cache, package)
    return cache, package


def install_speedtest(arch):
    reinstall = installed("speedtest")
    if not installed("ca-certificates"):
        change_packages("-y", "--no-remove", "install", "ca-certificates")
    cache, package = speedtest_package(arch)
    with tempfile.TemporaryDirectory(prefix="setup-vps-speedtest-") as temp:
        folder = Path(temp)
        folder.chmod(0o755)  # APT's _apt user must be able to read the public .deb.
        deb = folder / cache.name
        deb.write_bytes(package)
        deb.chmod(0o644)
        options = ("--reinstall",) if reinstall else ()
        try:
            change_packages("-y", "--no-remove", *options, "install", local_deb=deb)
        except RuntimeError:
            # Never run a global repair or remove a pre-existing package. Only finish our interrupted unpack.
            if package_status("speedtest") in ("unpacked", "half-configured"):
                command("dpkg", "--configure", "speedtest")
            raise
    cache.unlink()


@contextlib.contextmanager
def optional_speedtest():
    try:
        yield
    except Exception as exc:  # Only package-specific operations belong inside this boundary.
        event(speedtest={"error": str(exc) or type(exc).__name__})


class Speedtest:
    """Built-in package shared with the standalone OS update path."""

    dependencies = ()

    def __init__(self, arch):
        self.arch = arch

    def preflight_sources(self):
        with optional_speedtest():
            # A minimal SSH image may only get its CA bundle with the required base packages.
            if not speedtest_binary() and installed("ca-certificates"):
                speedtest_package(self.arch)

    def install(self, *, locked=False):
        event(phase="speedtest", progress=tr(
            "Установка и проверка Ookla Speedtest CLI",
            "Installing and verifying the Ookla Speedtest CLI",
        ))
        # Package lock acquisition is optional. Failure to restore the firewall guard is fatal.
        with contextlib.ExitStack() as locks, optional_speedtest():
            binary = speedtest_binary()
            repair = binary and package_status("speedtest") in ("unpacked", "half-configured")
            if not binary or repair:
                if not locked:
                    locks.enter_context(protect_package_firewall())
                    locks.enter_context(apt_daily_session())
                if repair:
                    command("dpkg", "--configure", "speedtest")
                else:
                    install_speedtest(self.arch)
            event(speedtest={"version": speedtest_version()})
            return "verified"
        return "failed"


def wait_for_apt_lists(path):
    import fcntl

    # APT uses a POSIX write lock. Wait on that inode, then close it before apt-get retries.
    with contextlib.suppress(FileNotFoundError), Path(path).open("rb") as lock:
        fcntl.lockf(lock, fcntl.LOCK_SH)


# The same check runs in the bootstrap shell when APT must install Python first.
RESOLVED_SH = SHELL_MESSAGE + r"""
conf=/etc/resolv.conf
unit=systemd-resolved.service
# -m follows relative links even when the service has not created /run/systemd/resolve yet.
case "$(readlink -m "$conf")" in
    /run/systemd/resolve/stub-resolv.conf|/run/systemd/resolve/resolv.conf|\
    /usr/lib/systemd/resolv.conf|/lib/systemd/resolv.conf) ;;
    *)
        grep -Eq '^[[:space:]]*nameserver[[:space:]]+127\.0\.0\.(53|54)([[:space:]#;]|$)' "$conf" 2>/dev/null || exit 0 ;;
esac
state=$(systemctl is-enabled "$unit" 2>/dev/null) || :
action=
case "$state" in
    enabled|static|indirect|generated|alias)
        if ! systemctl is-active --quiet "$unit"; then
            systemctl start "$unit"
            action=$(setupvps_message 'Служба DNS systemd-resolved запущена.' 'Started the systemd-resolved DNS service.')
        fi ;;
    masked|masked-runtime|not-found)
        setupvps_message "Для DNS требуется $unit. systemctl сообщает «$state»." \
            "DNS requires $unit. systemctl reports '$state'." >&2
        exit 1 ;;
    *)
        systemctl enable --now "$unit"
        action=$(setupvps_message 'Служба DNS systemd-resolved запущена, автозапуск включён.' \
            'Started the systemd-resolved DNS service and enabled it at boot.') ;;
esac
if ! systemctl is-active --quiet "$unit"; then
    setupvps_message "Служба $unit не запустилась." "$unit failed to start." >&2
    exit 1
fi
if [ ! -s "$conf" ]; then
    setupvps_message "Служба $unit активна, но файл $conf отсутствует или пуст." \
        "$unit is active, but $conf is missing or empty." >&2
    exit 1
fi
[ -z "$action" ] || echo "$action"
""".strip()


def ensure_resolved():
    event(progress=tr(
        "Проверка службы DNS перед обращением к APT",
        "Checking the DNS service before contacting APT",
    ))
    action = command("sh", "-ec", RESOLVED_SH, capture=True, quiet=True, label=tr(
        "Проверка systemd-resolved",
        "Checking systemd-resolved",
    ))
    if action:
        event(info=action)


def update_apt_indexes(*options):
    retry_apt_download(tr("Обновление индексов APT", "Updating APT package indexes"), _update_apt_indexes, *options)


def _update_apt_indexes(*options):
    # DPkg::Lock::Timeout does not cover APT's separate package-list lock.
    while True:
        try:
            output = command("apt-get", "-o", "Acquire::Retries=0", "-o", "APT::Update::Error-Mode=any",
                             *options, "update", quiet=True, capture=True, combined_output=True, apt_progress=True)
            if output:
                if any(line.startswith("W: Failed to fetch ") for line in output.splitlines()):
                    raise RuntimeError(output)
                print(output, file=sys.stderr, flush=True)
            return
        except RuntimeError as exc:
            message = str(exc)
            lock = re.search(r"Could not get lock (/[^\r\n]+?/lock)(?:\. | - )[^\r\n]*", message)
            if not lock or not any(
                text in lock[0] for text in ("held by process", "Resource temporarily unavailable")
            ):
                raise
            print(tr("Ожидание блокировки APT: ", "Waiting for cache lock: ") + lock.group(),
                  file=sys.stderr, flush=True)
            wait_for_apt_lists(lock[1])


# Used by the Python bootstrap and the staged archive check. Keep result available
# to their lock/404 handlers and report the wait before sleeping.
APT_BOOTSTRAP_OUTPUT = r'''
use strict;
use warnings;
my ($host, $next_report, @tail, $warning, $invalid);
while (<STDIN>) {
    chomp;
    # Only the hostname of a private source is safe to expose. The official
    # Debian security path is needed by the signed archive recovery check.
    s{([a-z][a-z0-9+.-]*://)(\S+)}{
        my ($scheme, $uri) = ($1, $2);
        $uri =~ s{\A[^/?#]*@}{};
        my ($name) = $uri =~ m{\A(\[[\da-f:]+\]|[a-z\d.-]+)(?=[:/?#]|\z)}i;
        !$name ? "<repository>" : $scheme . $name .
            ($uri =~ m{\A(?:security|deb)\.debian\.org/debian-security(?:/|\z)}i ? "/debian-security/" : "/")
    }gei;
    if (/^(?:Fetching|(?:Get|Ign|Err|Hit):\d+) https?:\/\/([^\/ ]+)/) {
        $host = $1;
        next;
    }
    if (/^\[ *[\d.e+-]+\] Bytes: ([\d.]+ *[kMGTPEZY]?) *\/.*# Files: (\d+) \/ (\d+)/i) {
        if (!$next_report || time >= $next_report) {
            my ($amount, $done, $total) = ($1, $2, $3);
            $amount =~ s/ +$//;
            print STDERR "APT ", ($host // ""), " · ${amount}B · $done/$total\n";
            $next_report = time + 15;
        }
        next;
    }
    next if /^\s*(?:to |Queue is:|Dequeu|Fetching |Starting |Done |$)/;
    $_ = substr($_, 0, 600);
    $warning = $_ if /^W: Failed to fetch /;
    $invalid = $_ if /INVALID_TRANSFER/i;
    push @tail, $_;
    shift @tail if @tail > 8;
}
print "$_\n" for grep { defined } @tail, $warning, $invalid;
'''.replace("INVALID_TRANSFER", INVALID_TRANSFER)

APT_FETCH_SH = SHELL_MESSAGE + (r'''
bootstrap_apt_get() {
    if [ -n "${ubuntu_mirror_main:-}" ]; then
        set -- -o "Dir::Etc::sourcelist=$ubuntu_mirror_main" -o "Dir::Etc::sourceparts=$mirror_dir/parts" \
            -o APT::Get::List-Cleanup=0 "$@"
    fi
    apt-get "$@"
}
apt_fetch_once() (
    status_file=$(mktemp) || exit 1
    trap 'rm -f "$status_file"' EXIT
    {
        code=0
        bootstrap_apt_get -o Acquire::Retries=0 -o Acquire::http::Timeout=IDLE -o Acquire::https::Timeout=IDLE \
            -o Debug::pkgAcquire=1 -o Debug::Acquire::Progress=1 "$@" 2>&1 || code=$?
        printf '%s\n' "$code" > "$status_file"
    } | perl -e APT_BOOTSTRAP_FILTER || exit 1
    read -r code < "$status_file" || exit 1
    exit "$code"
)
apt_fetch() {
    retried= waiting=
    while :; do
        if result=$(apt_fetch_once "$@"); then
            if ! printf '%s\n' "$result" | grep -Eq '^W: Failed to fetch '; then return 0; fi
            status=100
        else
            status=$?
        fi
        case "$result" in
            *'Could not get lock '*'held by process'*|*'Could not get lock '*'Resource temporarily unavailable'*)
                if [ -z "$waiting" ]; then
                    setupvps_message 'Ожидание блокировки APT: другой процесс обновляет списки пакетов' \
                        'Waiting for cache lock: another APT process is updating package lists' >&2
                fi
                waiting=yes; sleep 2 || return $?; continue ;;
        esac
        if printf '%s\n' "$result" | grep -Eiq 'INVALID_TRANSFER' ||
           ! printf '%s\n' "$result" | grep -Eiq 'TRANSIENT_TRANSFER'; then
            return "$status"
        fi
        [ -z "$retried" ] || return "$status"
        printf '%s\n' "$result" >&2
        setupvps_message 'Загрузка APT. Повтор через RETRY_DELAY с (попытка 2 из 2).' \
            'APT download. Retrying in RETRY_DELAY s (attempt 2 of 2).' >&2
        sleep RETRY_DELAY || return $?
        retried=yes
        if [ "${ID:-}" = ubuntu ] && [ "${SETUPVPS_APT_SECURITY_MIRROR:-auto}" = auto ] &&
           [ -z "${ubuntu_mirror_main:-}" ] &&
           printf '%s\n' "$result" | grep -Eiq '(^|[^[:alnum:]_.-])security[.]ubuntu[.]com([:,/)[:space:]]|$)'; then
            if stage_ubuntu_mirror; then
                case " $* " in *' --download-only '*)
                    (apt_fetch -q -o APT::Update::Error-Mode=any update || { printf '%s\n' "$result" >&2; exit 1; }) || return 1 ;;
                esac
            else
                mirror_status=$?
                [ "$mirror_status" -eq 3 ] || return "$mirror_status"
            fi
        fi
    done
}
'''.replace("INVALID_TRANSFER", INVALID_TRANSFER)
   .replace("TRANSIENT_TRANSFER", TRANSIENT_TRANSFER)
   .replace("APT_BOOTSTRAP_FILTER", shlex.quote(APT_BOOTSTRAP_OUTPUT))
   .replace("IDLE", str(APT_ACQUIRE_IDLE))
   .replace("RETRY_DELAY", str(DOWNLOAD_RETRY_DELAY)))


# perl-base is Essential on Debian, including cloud images without Python. The
# bootstrap and the Python preflight use the same signed-archive recovery.
BULLSEYE_MIRROR_404 = (
    r"https?://(deb[.]debian[.]org/debian-security|security[.]debian[.]org(/debian-security)?)"
    r"(/| ).*(404|does not have a Release file)"
)
BULLSEYE_ARCHIVE = r'''use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(basename dirname);
use File::Temp qw(tempdir tempfile);

sub message { return ($ENV{SETUPVPS_LANGUAGE} // '') eq 'en' ? $_[1] : $_[0]; }

my ($main, $parts, @download) = @ARGV;
my $official = qr{(?:deb[.]debian[.]org/debian-security|security[.]debian[.]org(?:/debian-security)?)/?}i;
my $field = qr{[^\r\n]*(?:\r?\n[ \t][^\r\n]*)*};

sub security_stanza {
    my ($text) = @_;
    return $text if $text =~ /^Enabled:\s*(?:no|false|0)\s*$/im;
    my ($suites) = $text =~ /^Suites:($field)/im;
    return $text unless defined $suites && grep { $_ eq 'bullseye-security' } split ' ', $suites;
    my $archive = $text;
    $archive =~ s{^(URIs:)($field)}{
        my ($key, $uris) = ($1, $2);
        $uris =~ s{(?<!\S)(https?)://$official(?=\s|$)}{$1://archive.debian.org/debian-security}ig;
        $key . $uris
    }eim;
    return $text if $archive eq $text;
    my @others = grep { $_ ne 'bullseye-security' } split ' ', $suites;
    return $archive unless @others;
    $text =~ s{^(Suites:)$field}{$1 . ' ' . join(' ', @others)}eim;
    $archive =~ s{^(Suites:)$field}{$1 bullseye-security}im;
    return "$text\n\n$archive";
}

sub read_source {
    my ($path) = @_;
    open my $fh, '<:raw', $path or die "$path: $!";
    local $/;
    return <$fh> // '';
}

my $stage = tempdir(CLEANUP => 1);
mkdir "$stage/parts" or die $!;
my @sources = ($main);
if (-d $parts) {
    opendir my $dir, $parts or die "$parts: $!";
    push @sources, map { "$parts/$_" } sort grep { /^[a-zA-Z0-9_.-]+\.(?:list|sources)$/ } readdir $dir;
}
my $staged_main = "$stage/" . basename($main);
my @changes;
for my $path (@sources) {
    next unless -f $path;
    my $original = read_source($path);
    my $new = $original;
    if ($path =~ /\.sources$/) {
        my @paragraphs = split /(\r?\n[ \t]*\r?\n)/, $new, -1;
        for (my $i = 0; $i < @paragraphs; $i += 2) {
            $paragraphs[$i] = security_stanza($paragraphs[$i]);
        }
        $new = join '', @paragraphs;
    } else {
        $new =~ s{^([ \t]*deb(?:-src)?[ \t]+(?:\[[^\]\n]*\][ \t]+)?)(https?)://$official(?=[ \t]+bullseye-security(?:\s|$))}
                 {$1$2://archive.debian.org/debian-security}img;
    }
    my $staged = $path eq $main ? $staged_main : "$stage/parts/" . basename($path);
    open my $out, '>:raw', $staged or die "$staged: $!";
    print {$out} $new or die $!;
    close $out or die $!;
    push @changes, [abs_path($path), $original, $new] if $new ne $original;
}
die message("Нет действующего официального источника bullseye-security для восстановления.\n",
            "No active official bullseye-security source to recover\n") unless @changes;
my @apt = ('sh', '-c', <<'APT_DOWNLOAD', 'setup-vps-apt', '-o', "Dir::Etc::sourcelist=$staged_main", '-o', "Dir::Etc::sourceparts=$stage/parts");
APT_FETCH_FUNCTION
apt_fetch "$@"; status=$?; printf '%s\n' "$result"; exit "$status"
APT_DOWNLOAD
system(@apt, '-o', 'APT::Get::List-Cleanup=0', '-o', 'APT::Update::Error-Mode=any', 'update') == 0
    or die message("Не удалось проверить индексы архива Debian.\n", "Debian archive index check failed\n");
if (@download) {
    system(@apt, @download) == 0 or die message("Не удалось скачать пакеты из архива Debian.\n",
                                                "Debian archive package download failed\n");
}
for my $change (@changes) {
    my ($path, $original, $new) = @$change;
    die message("Источник APT изменился во время проверки: $path\n", "APT source changed during verification: $path\n")
        unless read_source($path) eq $original;
    my ($fh, $tmp) = tempfile('.setup-vps-XXXXXXXX', DIR => dirname($path), UNLINK => 1);
    my @st = stat($path);
    print {$fh} $new or die $!;
    close $fh or die $!;
    chown $st[4], $st[5], $tmp or die "$tmp: $!";
    chmod $st[2] & 07777, $tmp or die "$tmp: $!";
    rename $tmp, $path or die "$path: $!";
    print STDERR message("Используется проверенный архив Debian для bullseye-security в $path\n",
                         "Using the verified Debian archive for bullseye-security in $path\n");
}
'''.replace("APT_FETCH_FUNCTION", APT_FETCH_SH)
BULLSEYE_ARCHIVE_SH = (
    'eval "$(apt-config shell Main Dir::Etc::sourcelist/f Parts Dir::Etc::sourceparts/d)"\n'
    + "perl -e " + shlex.quote(BULLSEYE_ARCHIVE) + ' -- "$Main" "$Parts" "$@"'
)


# perl-base is present before Python on supported Ubuntu images. Both bootstrap
# paths use the same source selection, without changing the provider's files.
UBUNTU_SECURITY_SOURCES = r'''use strict;
use warnings;

my ($main, $parts, $suite, $stage) = @ARGV;
my $security = "$suite-security";
my $field = qr{[^\r\n]*(?:(?:\r?\n\#[^\r\n]*)*\r?\n[ \t]+[^\r\n]*)*};
my ($mirror, $https_security, $changed);
sub message { return ($ENV{SETUPVPS_LANGUAGE} // '') eq 'en' ? $_[1] : $_[0]; }

sub official_host {
    my ($uri) = @_;
    return '' unless $uri =~ m{\A(https?)://((?:[a-z]{2}\.archive|security)\.ubuntu\.com)(?::([0-9]+))?/ubuntu/?\z}i;
    my ($scheme, $host, $port) = (lc($1), lc($2), $3);
    return '' if defined($port) && $port ne ($scheme eq 'https' ? '443' : '80');
    return $host;
}

sub words {
    my ($value) = @_;
    return () unless defined $value;
    $value =~ s/^#[^\r\n]*//mg;
    return split ' ', $value;
}

sub replace_field {
    my ($text, $name, @values) = @_;
    $text =~ s{^($name:)($field)}{
        my ($key, $old) = ($1, $2);
        my @comments = ($old =~ /^(#[^\r\n]*)/mg);
        join "\n", @comments, "$key " . join(' ', @values)
    }eim;
    return $text;
}

sub source_entry {
    my ($text, $deb822, $discover) = @_;
    my (@types, @uris, @suites);
    my ($prefix, $rest);
    if ($deb822) {
        my $enabled = join ' ', words(($text =~ /^Enabled:($field)/im)[0]);
        return $text if $enabled =~ /\A(?:no|false|off|disable|without|[+-]?0+)\z/i;
        @types = words(($text =~ /^Types:($field)/im)[0]);
        @uris = words(($text =~ /^URIs:($field)/im)[0]);
        @suites = words(($text =~ /^Suites:($field)/im)[0]);
    } else {
        return $text unless $text =~ /^([ \t]*(deb(?:-src)?)[ \t]+(?:\[[^\]\r\n#]*\][ \t]+)?)([^\s#]+)([ \t]+([^\s#]+).*)\z/s;
        ($prefix, $rest) = ($1, $4);
        @types = ($2);
        @uris = ($3);
        @suites = ($5);
    }
    my $binary = grep { $_ eq 'deb' } @types;
    my @security_uris = grep { official_host($_) eq 'security.ubuntu.com' } @uris;
    my $is_security = @security_uris && ($binary || grep { $_ eq 'deb-src' } @types)
        && (grep { $_ eq $security } @suites);
    if ($discover) {
        $https_security ||= grep { m{^https://}i } @security_uris if $is_security;
        if (!$mirror && $binary && (grep { $_ eq $suite } @suites)) {
            for my $uri (@uris) {
                my $host = official_host($uri);
                if ($host && $host ne 'security.ubuntu.com') {
                    # Minimal images can have APT and its Ubuntu keyring before
                    # ca-certificates. Retain a configured HTTP source there.
                    my $scheme = $uri =~ m{^https://}i || -s '/etc/ssl/certs/ca-certificates.crt' ? 'https' : 'http';
                    $mirror = "$scheme://$host/ubuntu";
                    last;
                }
            }
        }
        return $text;
    }
    return $text unless $is_security;
    $changed = 1;
    return "$prefix$mirror$rest" unless $deb822;
    my @new_uris = map { official_host($_) eq 'security.ubuntu.com' ? $mirror : $_ } @uris;
    my $seen_mirror = 0;
    my $replacement = replace_field($text, 'URIs', grep { $_ ne $mirror || !$seen_mirror++ } @new_uris);
    my @other_suites = grep { $_ ne $security } @suites;
    return $replacement unless @other_suites;
    return replace_field($text, 'Suites', @other_suites) . "\n\n" . replace_field($replacement, 'Suites', $security);
}

umask 0077;
mkdir "$stage/parts" or die "$stage/parts: $!";
my $main_name = $main =~ /\.sources\z/ ? 'sources.sources' : 'sources.list';
my @paths = ([$main, "$stage/$main_name"]);
if (-d $parts) {
    opendir my $dir, $parts or die "$parts: $!";
    for my $name (sort readdir $dir) {
        next unless $name =~ /\A(?!\.)[a-zA-Z0-9_.-]+\.(?:list|sources)\z/ && -f "$parts/$name";
        push @paths, ["$parts/$name", "$stage/parts/$name"];
    }
    closedir $dir;
}
my @sources;
for my $pair (@paths) {
    my ($path, $target) = @$pair;
    my $text = '';
    if (-f $path) {
        open my $in, '<:raw', $path or die "$path: $!";
        local $/;
        $text = <$in> // '';
        close $in or die "$path: $!";
    }
    my $deb822 = $path =~ /\.sources\z/;
    my @entries = $deb822 ? split(/(\r?\n[ \t]*\r?\n)/, $text, -1) : split(/(?<=\n)/, $text, -1);
    source_entry($_, $deb822, 1) for @entries;
    push @sources, [$target, $deb822, \@entries];
}
sub unavailable { print STDERR message(@_), "\n"; exit 3; }
unavailable("Не найдено настроенное официальное региональное зеркало Ubuntu для $suite.",
            "No configured official Ubuntu country mirror for $suite.") unless $mirror;
$mirror =~ s{^http:}{https:} if $https_security;
for my $source (@sources) {
    my ($target, $deb822, $entries) = @$source;
    open my $out, '>:raw', $target or die "$target: $!";
    print {$out} source_entry($_, $deb822, 0) or die "$target: $!" for @$entries;
    close $out or die "$target: $!";
}
unavailable("Не найден действующий источник security.ubuntu.com для $security.",
            "No active security.ubuntu.com source for $security.") unless $changed;
print "$mirror\n";
'''

UBUNTU_APT_MIRROR_SH = r'''
ubuntu_mirror_main=
stage_ubuntu_mirror() {
    mirror_config=$(apt-config shell Main Dir::Etc::sourcelist/f Parts Dir::Etc::sourceparts/d) || return 1
    eval "$mirror_config"
    mirror_dir=$(mktemp -d) || return 1
    trap 'rm -rf -- "$mirror_dir"' 0
    trap 'exit 1' HUP INT TERM
    suite=${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}
    mirror=$(perl -e STAGE_SOURCES -- "${Main:-}" "${Parts:-}" "$suite" "$mirror_dir") || {
        status=$?
        rm -rf -- "$mirror_dir"
        trap - 0 HUP INT TERM
        return "$status"
    }
    case "${Main:-}" in *.sources) ubuntu_mirror_main=$mirror_dir/sources.sources ;; *) ubuntu_mirror_main=$mirror_dir/sources.list ;; esac
    setupvps_message "Зеркало Ubuntu для $suite-security: $mirror" "Ubuntu mirror for $suite-security: $mirror" >&2
}
set --
if [ "$ID" = ubuntu ] && [ "${SETUPVPS_APT_SECURITY_MIRROR:-auto}" = 1 ]; then
    stage_ubuntu_mirror || exit 1
fi
'''.replace("STAGE_SOURCES", shlex.quote(UBUNTU_SECURITY_SOURCES))


@contextlib.contextmanager
def apt_mirror_args(args, suite):
    index = 0
    if args and os.path.basename(str(args[0])) == "env":
        index = 1
        while index < len(args) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", str(args[index])):
            index += 1
    if not suite or index >= len(args) or os.path.basename(str(args[index])) not in ("apt-get", "apt-cache"):
        yield args
        return
    # Isolated repository checks supply their own paths and must keep that scope.
    if any(re.match(r"^(?:-o|--option=)?(?:dir|dir::etc(?:::(?:sourcelist|sourceparts))?|rootdir)=", str(arg), re.I)
           or str(arg).startswith(("-c", "--config-file")) for arg in args[index + 1:]):
        yield args
        return
    setting = command(*args[:index], "apt-config", "shell", "Main", "Dir::Etc::sourcelist/f",
                      "Parts", "Dir::Etc::sourceparts/d", capture=True)
    paths = dict(item.split("=", 1) for item in shlex.split(setting, posix=True))
    with tempfile.TemporaryDirectory(prefix="setup-vps-apt-") as directory:
        stage = Path(directory)
        main = paths.get("Main", "")
        parts = paths.get("Parts", "")
        result = subprocess.run(
            ["perl", "-e", UBUNTU_SECURITY_SOURCES, "--", main.replace(os.sep, "/"), parts.replace(os.sep, "/"),
             suite, stage.as_posix()], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if result.returncode == 3:
            raise UbuntuMirrorUnavailable(result.stderr.decode("utf-8", "replace").strip())
        if result.returncode:
            raise RuntimeError(result.stderr.decode("utf-8", "replace").strip())
        if "update" in args[index + 1:]:
            event(info=tr("Зеркало Ubuntu для {suite}-security: {url}", "Ubuntu mirror for {suite}-security: {url}")
                  .format(suite=suite, url=result.stdout.decode("ascii").strip()))
        staged_main = stage / ("sources.sources" if main.endswith(".sources") else "sources.list")
        options = ("-o", "Dir::Etc::sourcelist=" + str(staged_main), "-o", "Dir::Etc::sourceparts=" + str(stage / "parts"),
                   "-o", "APT::Get::List-Cleanup=0")
        yield (*args[:index + 1], *options, *args[index + 1:])


def preflight_apt(distro, suite, *packages):
    try:
        if packages:
            download_apt_packages("-y", *packages)
        else:
            update_apt_indexes()
    except RuntimeError as exc:
        if (distro, suite) != ("debian", "bullseye") or not re.search(BULLSEYE_MIRROR_404, str(exc)):
            raise
        event(progress=tr(
            "Проверка подписанного архива Debian для bullseye-security",
            "Checking the signed Debian archive for bullseye-security",
        ))
        args = ("-o", "DPkg::Lock::Timeout=-1", "-y", "--download-only", *packages) if packages else ()
        command("sh", "-ec", BULLSEYE_ARCHIVE_SH, "setup-vps", *args, label=tr(
            "Проверка архива Debian bullseye-security",
            "Checking the Debian bullseye-security archive",
        ))


def write_firewall_dropin(path, content):
    if path.is_symlink() or (path.exists() and path.read_bytes() != content.encode()):
        raise RuntimeError(tr(
            "Проверьте существующие настройки systemd в {path}",
            "Check the existing systemd settings in {path}",
        ).format(path=path))
    if not path.exists():
        atomic(path, content, 0o644)


def order_firewall_boot():
    if shared_policy():
        return
    # Stock nftables may flush all tables on start. UFW and our policy must load afterwards.
    write_firewall_dropin(NFT_BOOT_ORDER, "[Unit]\nBefore=ufw.service setup-vps-ingress.service\n")


@contextlib.contextmanager
def protect_package_firewall():
    order_firewall_boot()
    # Keep PID 1 from stopping or starting the stock flush-all service during dpkg.
    # Clearing ExecReload makes reload-or-restart follow the refused restart path.
    # /run disappears on reboot. A retry also reuses a guard left by an interrupted installer.
    guard = "[Unit]\nRefuseManualStart=yes\nRefuseManualStop=yes\n[Service]\nExecReload=\n"
    write_firewall_dropin(NFT_PACKAGE_GUARD, guard)
    try:
        command("systemctl", "daemon-reload")
        result = command(
            "systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "-p", "Job",
            "-p", "RefuseManualStart", "-p", "RefuseManualStop", "-p", "CanReload",
            "nftables.service", capture=True, check=False,
        )
        state = dict(line.split("=", 1) for line in result.splitlines() if "=" in line)
        unavailable = state.get("LoadState") in ("masked", "not-found") and state.get("ActiveState") == "inactive"
        guarded = (state.get("LoadState") == "loaded" and state.get("RefuseManualStart") == "yes"
                   and state.get("RefuseManualStop") == "yes" and state.get("CanReload") == "no")
        if not (unavailable or guarded) or state.get("Job") or state.get("ActiveState") in (
            "activating", "deactivating", "reloading",
        ):
            raise RuntimeError(tr(
                "Не удалось защитить правила активной nftables.service перед обновлением пакетов",
                "Could not protect the active nftables.service rules before updating packages",
            ))
        yield
    finally:
        if (not NFT_PACKAGE_GUARD.is_symlink() and NFT_PACKAGE_GUARD.is_file()
                and NFT_PACKAGE_GUARD.read_bytes() == guard.encode()):
            NFT_PACKAGE_GUARD.unlink()
        command("systemctl", "daemon-reload")


def retry_speedtest(arch, *, locked=False):
    # Configured CLI updates run outside the application installer and its journal.
    path = DATA / "applications.json"
    if Speedtest(arch).install(locked=locked) == "verified" and path.is_file():
        record = json.loads(path.read_bytes())
        if record["app_status"].get("speedtest") == "failed":
            record["app_status"]["speedtest"] = "verified"
            atomic(path, json.dumps(record))


def prepare_system(installation, arch, *, speedtest=True):
    """Return the boot that must end, or None after a verified reboot."""
    current = boot_id()
    os.environ.update(
        DEBIAN_FRONTEND="noninteractive",
        NEEDRESTART_MODE="l",
        UCF_FORCE_CONFFOLD="1",
        APT_LISTCHANGES_FRONTEND="none",
    )
    if SYSTEM_UPDATE_RECORD.exists():
        record = SYSTEM_UPDATE_RECORD.read_text().splitlines()
        if len(record) != 2 or record[0] != installation:
            raise ValueError(tr(
                "Запись об обновлении ОС принадлежит другой установке или повреждена",
                "The OS update record belongs to another installation or is damaged",
            ))
        before = str(uuid.UUID(record[1]))
        if speedtest:
            retry_speedtest(arch)
        if before != current:
            event(system_ready=current)
            return None
        order_firewall_boot()
        return current
    with protect_package_firewall(), apt_daily_session():
        if ACTIVE_GUARD.get():
            atomic(DATA / "pending-os-update", installation + "\n" + current + "\n")
        event(phase="update", progress=tr("Обновление индексов APT", "Updating APT package indexes"))
        update_apt_indexes()
        check_boot_space()
        event(progress=tr(
            "Обновление установленных пакетов ОС (apt upgrade)",
            "Upgrading installed OS packages (apt upgrade)",
        ))
        change_packages(
            "-o",
            "Dpkg::Options::=--force-confold",
            "-y",
            *OS_UPGRADE,
        )
        if speedtest:
            retry_speedtest(arch, locked=True)
    atomic(SYSTEM_UPDATE_RECORD, f"{installation}\n{current}\n", 0o644)
    if ACTIVE_GUARD.get():
        (DATA / "pending-os-update").unlink(missing_ok=True)
    return current


def reboot_consent(stream):
    # A saved checkpoint alone never grants permission. EOF, old clients and
    # ambiguous responses are safe even after SSH has cut over.
    def expired(*_):
        raise TimeoutError

    # A buffered read can consume both lines in one system call. A second
    # select() on the descriptor would miss consent already in that buffer.
    timed = hasattr(signal, "SIGALRM") and stream is getattr(sys.stdin, "buffer", None)
    if timed:
        previous = signal.signal(signal.SIGALRM, expired)
        signal.alarm(200)
    try:
        if stream.readline(64) != b"STATE SAVED\n":
            return None
        return {b"REBOOT NOW\n": True, b"DEFER\n": False}.get(stream.readline(64))
    except (TimeoutError, OSError):
        return None
    finally:
        if timed:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)


def reboot_system(before, confirm=True, *, hostkey=None):
    event(progress=tr("Проверка SSH перед перезагрузкой VPS", "Checking SSH before rebooting the VPS"))
    port = json.loads((DATA / "ports.json").read_bytes())["ssh"]
    # After an OpenSSH upgrade ssh.socket can be listening before ssh.service creates its runtime directory.
    runtime = Path("/run/sshd")
    if not runtime.exists() and command(
        "systemctl", "is-active", "--quiet", "ssh.socket", quiet=True, check=False
    ) == 0:
        command("install", "-d", "-m", "0755", "-o", "root", "-g", "root", runtime)
    effective = command("/usr/sbin/sshd", "-T", capture=True)
    if {line for line in effective.splitlines() if line.startswith("port ")} != {f"port {port}"}:
        raise RuntimeError(tr(
            "Порт sshd перед перезагрузкой не соответствует сохранённому порту {port}",
            "The sshd port before reboot differs from the saved port {port}",
        ).format(port=port))
    command("systemctl", "daemon-reload")
    validate_ssh_boot(port)
    event(phase="reboot", progress=tr("Ожидает перезагрузки после обновления ОС",
                                      "Reboot pending after the OS update"))
    check_workloads()
    if hostkey is not None:
        # Package scripts can change sshd. Require a new pinned login after the
        # service and socket checks, before either deferral or reboot consent.
        wait_key(port, hostkey, final=True)
    guard = ACTIVE_GUARD.get()
    snapshot = DATA / "workloads-before-reboot.json"
    if guard and guard.baseline:
        atomic(snapshot, json.dumps({"boot": before, "containers": guard.baseline}))
    event(reboot=before)
    approved = confirm and reboot_consent(sys.stdin.buffer)
    if approved and boot_id() != before:
        raise RuntimeError(tr("Загрузка уже изменилась.", "The boot ID has already changed."))
    if guard:
        # Include containers started while the operator was deciding, also for a manual reboot.
        guard.check(local_only=True, before_reboot=approved)
        if guard.baseline:
            atomic(snapshot, json.dumps({"boot": before, "containers": guard.baseline, "deferred": approved is False}))
        else:
            snapshot.unlink(missing_ok=True)
    if not approved:
        event(deferred=True)
        return
    command("systemctl", "--no-block", "reboot")


def update_installed(installation, *, speedtest=True, apt_security_mirror=None, check_services=False,
                     verify_boot=None):
    """Run as root via su on a previously verified, key-only VPS."""
    import fcntl

    print("SETUPVPS-ROOT-READY", flush=True)
    installation = str(uuid.UUID(installation))
    if (
        os.geteuid() != 0
        or (DATA / "installation").read_text().strip() != installation
        or Path("/etc/setup-vps-install-id").read_text().strip() != installation
    ):
        raise ValueError(tr(
            "Идентификатор настроенного VPS или права root не подтверждены",
            "Could not verify the configured VPS ID or root privileges",
        ))
    os.environ.update(
        LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    with (DATA / "install.lock").open("a") as handle, select_apt_mirror(apt_security_mirror):
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if verify_boot:
            current = boot_id()
            record = SYSTEM_UPDATE_RECORD.read_text().splitlines()
            if (current != verify_boot or len(record) != 2 or record[0] != installation
                    or str(uuid.UUID(record[1])) == current):
                raise ValueError(tr("Не подтверждена новая загрузка.", "Could not verify the new boot."))
            with protect_workloads({"state": {}, "configured": True}):
                port = json.loads((DATA / "ports.json").read_bytes())["ssh"]
                validate_ssh_boot(port)
                if Path(INGRESS).is_file():
                    command("/usr/bin/python3", "-IB", INGRESS, "--verify")
                check_workloads()
            event(checked_boot=current)
            return
        arch = command("dpkg", "--print-architecture", capture=True)
        if arch not in ("amd64", "arm64"):
            raise RuntimeError(tr(
                "Архитектура {arch} не поддерживается",
                "Unsupported architecture: {arch}",
            ).format(arch=arch))
        with protect_workloads({"state": {}, "configured": True, "check_services": check_services}):
            ensure_resolved()
            before = prepare_system(installation, arch, speedtest=speedtest)
            check_workloads()
            if before:
                reboot_system(before)


def add_docker_repository(distro, suite, arch):
    base = f"https://download.docker.com/linux/{distro}"
    indexes = command("apt-get", "indextargets", "--format", "$(SITE) $(RELEASE)", capture=True)
    if f"{base} {suite}" in indexes.splitlines():
        return
    if not installed("ca-certificates"):
        preflight_apt(distro, suite, "--no-upgrade", "--no-remove", "--no-install-recommends", "install", "ca-certificates")
        install_before_ssh("ca-certificates")
    fetch_bytes(Request(f"{base}/dists/{suite}/InRelease", method="HEAD"), 0, 20,
                tr(
                    "Проверка APT-репозитория Docker для {distro}/{suite} ({arch})",
                    "Checking the Docker APT repository for {distro}/{suite} ({arch})",
                ).format(distro=distro, suite=suite, arch=arch))
    key = fetch_bytes(f"{base}/gpg", 65537, 20, tr(
        "Загрузка открытого ключа репозитория Docker",
        "Downloading the Docker repository public key",
    ))
    if len(key) > 65536 or not key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        raise RuntimeError(tr(
            "Некорректный открытый ключ репозитория Docker",
            "Invalid Docker repository public key",
        ))
    keyfile = Path("/etc/apt/keyrings/setup-vps-docker.asc")
    source = Path("/etc/apt/sources.list.d/setup-vps-docker.list")
    entry = f"deb [arch={arch} signed-by={keyfile}] {base} {suite} stable\n"
    if (
        source.is_symlink()
        or keyfile.is_symlink()
        or (source.exists() and source.read_text() != entry)
    ):
        raise RuntimeError(tr(
            "Неожиданная конфигурация APT в {source} или {keyfile}",
            "Unexpected APT configuration in {source} or {keyfile}",
        ).format(source=source, keyfile=keyfile))
    existing_source = source.exists()
    old_key = keyfile.read_bytes() if keyfile.exists() else None
    try:
        atomic(keyfile, key, 0o644)
        atomic(source, entry, 0o644)
        apt_candidate("docker-ce")  # Validate the combined source configuration before updating.
        update_apt_indexes(
            "-q",
            "-o",
            f"Dir::Etc::sourcelist={source}",
            "-o",
            "Dir::Etc::sourceparts=-",
            "-o",
            "APT::Get::List-Cleanup=0",
        )
    except (OSError, RuntimeError):
        if not existing_source:
            source.unlink(missing_ok=True)
        if old_key is None:
            keyfile.unlink(missing_ok=True)
        else:
            atomic(keyfile, old_key, 0o644)
        raise


ENGINE_PACKAGES = {"docker.io", "docker-ce", "docker-ce-cli", "docker-cli", "containerd", "containerd.io", "runc"}


def check_docker_replacements(plan, selected=(), engine=""):
    removed = set(re.findall(r"^Remv ([^:\s]+)", plan, re.MULTILINE))
    changes = set(re.findall(r"^Inst ([^:\s]+)", plan, re.MULTILINE))
    unsafe = removed | (ENGINE_PACKAGES & (changes | set(selected)) if engine else set())
    if unsafe:
        raise RuntimeError(tr(
            "APT предлагает удалить пакеты или заменить работающий Docker. Сначала проверьте план APT: ",
            "APT would remove packages or replace the running Docker installation. Review the APT plan first: ",
        ) + ", ".join(sorted(unsafe)))


def engine_version():
    return command("docker", "version", "--format", "{{.Server.Version}}", capture=True, quiet=True)


def select_docker_packages(distro, suite, arch, template, *, start_service, standalone=False):
    local_docker()
    host = os.environ["DOCKER_HOST"]
    binary = shutil.which("docker")
    engine = ""
    running = False
    if command("systemctl", "cat", "docker.service", quiet=True, check=False) == 0:
        running = command("systemctl", "is-active", "--quiet", "docker.service", quiet=True, check=False) == 0
        if running or shutil.which("dockerd"):
            if not binary:
                raise RuntimeError(tr("Установите CLI для существующего Docker и повторите.",
                                      "Install the matching CLI for the existing Docker engine and retry."))
            if start_service and not running:
                command("systemctl", "start", "docker.service")
                running = True
            if running:
                # A failed daemon call propagates. Missing version metadata is not a failed probe.
                engine = engine_version() or "unknown"
            else:
                version = command("dockerd", "--version", capture=True, quiet=True, check=False)
                match = re.match(r"Docker version ([^,\s]+)", version)
                engine = match[1] if match else "unknown"
    elif Path("/var/run/docker.sock").exists() or shutil.which("dockerd"):
        raise RuntimeError(tr("Проверьте локальный Docker. Управление через docker.service недоступно.",
                              "Check local Docker. It is not managed by docker.service."))
    if engine:
        event(info=tr("Уже установлен Docker Engine {}", "Found Docker Engine {}").format(engine))
    if standalone:
        return docker_packages(distro, suite, arch, engine, True, True), engine, None
    if not running:
        os.environ["DOCKER_HOST"] = "unix:///dev/null"
    try:
        cli = find_compose(template, check_engine=running)
        buildx = bool(binary) and command("docker", "buildx", "version", quiet=True, check=False) == 0
    finally:
        os.environ["DOCKER_HOST"] = host
    return docker_packages(distro, suite, arch, engine, cli, buildx), engine, cli


def docker_packages(distro, suite, arch, engine, cli, buildx):
    if engine and cli and buildx:
        return []
    official = installed("docker-ce") or installed("docker-ce-cli")
    if not official:
        native = []
        if not engine:
            native.append(pick_package(("docker.io",), 28))
            if apt_candidate("docker-cli") and not installed("docker-cli"):
                native.append("docker-cli")
        if not cli:
            native.append(pick_package(("docker-compose-v2", "docker-compose"), 2))
        if not buildx:
            native.append("docker-buildx" if apt_candidate("docker-buildx") else None)
        if all(native):
            return native
        if engine or installed("docker.io") or installed("docker-cli"):
            raise RuntimeError(tr("Установите совместимые Compose v2 и Buildx без замены Docker.",
                                  "Install matching Compose v2 and Buildx plugins without replacing Docker."))
    required = [] if engine else ["docker-ce", "containerd.io"]
    if not engine and not installed("docker-ce-cli"):
        required.append("docker-ce-cli")
    if not cli:
        required.append("docker-compose-plugin")
    if not buildx:
        required.append("docker-buildx-plugin")

    def available():
        return all(apt_candidate(name) for name in required) and (
            engine or major_version(apt_candidate("docker-ce")) >= 28)

    if not available():
        add_docker_repository(distro, suite, arch)
        if not available():
            raise RuntimeError(tr("Недоступны пакеты Docker: ", "Docker packages unavailable: ") + ", ".join(required))
    return required


def verify_engine():
    local_docker()
    command("systemctl", "is-active", "--quiet", "docker.service")
    command("docker", "info", "--format", "{{.ID}}", quiet=True, timeout=20)
    version = engine_version() or "unknown"
    enabled = ("systemctl", "is-enabled", "docker.service")
    if command(*enabled, capture=True, quiet=True, check=False) != "enabled":
        command("systemctl", "enable", "docker.service", quiet=True)
        if command(*enabled, capture=True) != "enabled":
            raise RuntimeError(tr("Не удалось включить автозапуск Docker.", "Could not enable Docker at boot."))
    return version


def install_docker_packages(selected, engine):
    if not selected:
        return
    event(progress=tr("Установка пакетов Docker: ", "Installing Docker packages: ") + ", ".join(selected))
    plan = command("apt-get", "-s", "install", *selected, capture=True)
    check_docker_replacements(plan, selected, engine)
    change_packages("-yq", "--no-remove", "--no-install-recommends", "install", *selected)


HOST_PACKAGES = (
    "ca-certificates", "git", "openssh-server", "iproute2", "iptables", "ufw",
    "nftables", "fail2ban", "logrotate", "python3-systemd", "qrencode",
)


BASE_PACKAGES = ("ca-certificates", "openssh-server", "iproute2", "iptables", "ufw", "nftables",
                 "fail2ban", "python3-systemd")

APP_PACKAGES = tuple(p for p in HOST_PACKAGES if p not in BASE_PACKAGES)


def preflight_os_packages(distro, suite, arch=None, template=None, *, base_only=False, app_only=False, standalone=False):
    """Download the OS upgrade and install plan while the provider's SSH login still works."""
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    preflight_apt(distro, suite)
    universe = ("fail2ban",) if base_only or standalone else ("fail2ban", "qrencode")
    if distro == "ubuntu" and not all(apt_candidate(p) for p in universe):
        event(progress=tr(
            "Подключение компонента universe в настроенных источниках Ubuntu",
            "Enabling the universe component in the configured Ubuntu sources",
        ))
        if not shutil.which("add-apt-repository"):
            install_before_ssh("software-properties-common")
        command("add-apt-repository", "-y", "-n", "universe")
        update_apt_indexes()
        missing = [p for p in universe if not apt_candidate(p)]
        if missing:
            raise RuntimeError(tr(
                "В источниках Ubuntu {suite} нет пакетов universe: {packages}",
                "The Ubuntu {suite} sources are missing these universe packages: {packages}",
            ).format(suite=suite, packages=', '.join(missing)))

    if base_only:
        preflight_apt(distro, suite, *OS_UPGRADE)
        preflight_apt(distro, suite, "--no-remove", "install", *BASE_PACKAGES)
        return

    if arch is None:
        arch = command("dpkg", "--print-architecture", capture=True)
    selected, engine, _ = select_docker_packages(distro, suite, arch, template, start_service=False, standalone=standalone)
    if distro == "ubuntu" and suite == "focal" and "docker-ce" in selected:
        event(info=tr(
            "Ubuntu 20.04 использует архивный Docker CE {version} для focal.",
            "Ubuntu 20.04 uses the archived Docker CE {version} for focal.",
        ).format(version=apt_candidate('docker-ce')))
    host_packages = APP_PACKAGES if app_only else HOST_PACKAGES
    if standalone:
        host_packages = () if app_only else BASE_PACKAGES
        if not host_packages and not selected:
            return
    plan = command("apt-get", "-s", "install", *host_packages, *selected, capture=True)
    check_docker_replacements(plan, selected, engine)
    if not app_only:
        event(progress=tr(
            "Загрузка пакетов для обновления ОС до изменения SSH",
            "Downloading OS upgrade packages before changing SSH",
        ))
        preflight_apt(distro, suite, *OS_UPGRADE)
    event(progress=tr(
        "Загрузка пакетов для установки Docker и служб VPS",
        "Downloading packages for Docker and VPS services",
    ))
    preflight_apt(distro, suite, "--no-remove", "install", *host_packages, *selected)
    for package in selected:
        if package in ("docker-ce", "docker.io"):
            return major_version(apt_candidate(package)) >= 29


def packages(distro, suite, arch, template, *, base_only=False, app_only=False, standalone=False):
    global COMPOSE_CLI
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    update_apt_indexes("-q")
    host_packages = BASE_PACKAGES if base_only else HOST_PACKAGES
    if app_only:
        host_packages = () if standalone else tuple(name for name in APP_PACKAGES if not installed(name))
    if shared_policy():
        host_packages = tuple(name for name in host_packages if not installed(name))
    if host_packages:
        change_packages("-yq", "--no-remove", "-o", "Dpkg::Options::=--force-confold",
                        "install", *host_packages)
    if base_only:
        return
    selected, engine, cli = select_docker_packages(distro, suite, arch, template, start_service=True, standalone=standalone)
    install_docker_packages(selected, engine)
    if not engine and command("systemctl", "is-active", "--quiet", "docker.service", quiet=True, check=False):
        command("systemctl", "start", "docker.service")
    if standalone:
        return
    engine = verify_engine()
    verified = find_compose(template)
    if not verified and cli and selected:
        replacements = docker_packages(distro, suite, arch, engine, None, True)
        if any(name not in selected for name in replacements):
            install_docker_packages(replacements, engine)
            verified = find_compose(template)
    if not verified:
        raise RuntimeError(
            tr(
                "После установки не найдена рабочая команда docker compose или docker-compose",
                "No working docker compose or docker-compose command was found after installation",
            )
        )
    COMPOSE_CLI = verified
    command("docker", "buildx", "version", quiet=True)
    event(
        info=tr(
            "Docker Engine {engine}. Для запуска используется {command} --profile postgres up -d",
            "Docker Engine {engine}. The stack starts with {command} --profile postgres up -d",
        ).format(engine=engine, command=' '.join(COMPOSE_CLI))
    )


BRIDGE_OPTION = "com.docker.network.bridge.name"
INGRESS_BRIDGE = "svps3xui0"
MIGRATED_NETWORK = "3x-ui_ingress"


def use_installed_compose(detected=None):
    global COMPOSE_CLI
    local_docker()
    if detected or not COMPOSE_CLI:
        detected = detected or find_compose()
        if not detected:
            raise RuntimeError(tr("Не найдена рабочая команда Docker Compose.", "Docker Compose is unavailable."))
        COMPOSE_CLI = detected


def account(request):
    import grp
    import pwd

    username = request["state"]["username"]
    try:
        row = pwd.getpwnam(username)
    except KeyError:
        command("useradd", "-m", "-U", "-s", "/bin/bash", username)
        row = pwd.getpwnam(username)
    if not 1000 <= row.pw_uid < 60000 or any(
        g.gr_name in ("sudo", "wheel", "docker", "lxd")
        and (username in g.gr_mem or g.gr_gid == row.pw_gid)
        for g in grp.getgrall()
    ):
        raise RuntimeError(
            tr(
                "{username}: требуется обычная учётная запись без административных групп",
                "{username}: a regular account without administrative groups is required",
            ).format(username=username)
        )
    if any(g.gr_name == "users" for g in grp.getgrall()):
        command("usermod", "-aG", "users", username)
    ssh = Path(row.pw_dir) / ".ssh"
    auth = ssh / "authorized_keys"
    if ssh.is_symlink() or auth.is_symlink():
        raise RuntimeError(tr(
            "В пути к настройкам SSH пользователя обнаружена посторонняя символьная ссылка",
            "Unexpected symlink in account SSH path",
        ))
    ssh.mkdir(exist_ok=True, mode=0o700)
    # This is a new managed account. Install exactly its intended login key.
    atomic(auth, request["pub"] + "\n")
    os.chmod(ssh, 0o700)
    for f in (ssh, auth):
        os.chown(f, row.pw_uid, row.pw_gid)
    command(
        "chpasswd",
        data=(username + ":" + request["state"]["user_password"] + "\n").encode(),
        quiet=True,
    )


def report_ingress(ports, *, containers=True):
    allowed = set((PROJECT / "security/ports/published").read_text().splitlines()) if containers else set()
    allowed.add(f"{ports['ssh']}/tcp")
    observed = set()

    def remember(address, port, protocol):
        address = address.partition("%")[0].strip("[]")
        if address != "*" and ipaddress.ip_address(address).is_loopback:
            return
        observed.add(f"{int(port)}/{protocol}")

    for line in command("ss", "-H", "-lntu", capture=True).splitlines():
        fields = line.split()
        address, port = fields[4].rsplit(":", 1)
        remember(address, port, fields[0])
    containers = command("docker", "ps", "-q", capture=True).splitlines() if containers else []
    for start in range(0, len(containers), 100):
        rows = command(
            "docker",
            "inspect",
            "--format",
            "{{json .NetworkSettings.Ports}}",
            *containers[start : start + 100],
            capture=True,
        )
        for row in rows.splitlines():
            for dest, mappings in (json.loads(row) or {}).items():
                for mapping in mappings or ():
                    remember(mapping["HostIp"] or "*", mapping["HostPort"], dest.split("/")[1])
    label = tr("Разрешены входящие SSH/VPN: ", "Allowed incoming SSH/VPN ports: ") if containers else tr(
        "Разрешён входящий SSH: ", "Allowed incoming SSH: ")
    event(info=label + ", ".join(sorted(allowed)))
    blocked = sorted(observed - allowed - {"68/udp", "546/udp"})
    if blocked and not (DATA / "ingress-mode").exists():
        event(
            info=tr(
                "Дополнительные слушающие или опубликованные порты, закрытые firewall извне: ",
                "Additional listening or published ports blocked by the firewall from outside: ",
            )
            + ", ".join(blocked)
        )


def wait_key(port, hostkey, final):
    event(check_port=port, host_key=hostkey, final=final)
    if (
        not select.select([sys.stdin.buffer], [], [], 135)[0]
        or sys.stdin.buffer.readline().strip() != b"OK"
    ):
        raise RuntimeError(tr(
            "ПК не подтвердил новое SSH-подключение по ключу",
            "The workstation did not confirm a new key-only connection",
        ))


def configure_fail2ban(ports):
    body = (
        "[sshd]\nenabled = true\nbackend = systemd\nfilter = setup-vps-sshd\n"
        # Debian also supplies a jail-level match. Include the per-connection OpenSSH processes.
        "journalmatch = _UID=0 _COMM=sshd + _UID=0 _COMM=sshd-session + _UID=0 _COMM=sshd-auth\n"
        "               _UID=0 SYSLOG_IDENTIFIER=sshd + _UID=0 SYSLOG_IDENTIFIER=sshd-session"
        " + _UID=0 SYSLOG_IDENTIFIER=sshd-auth\n"
        + f"port = {ports['ssh']}\nmaxretry = 3\nfindtime = 600\nbantime = 36000\n"
    )
    atomic(Path("/etc/fail2ban/jail.d/setup-vps.local"), body, 0o644)
    command("fail2ban-client", "-t", quiet=True)
    command("systemctl", "enable", "--now", "fail2ban")
    shared = shared_policy()
    if not shared:
        command("systemctl", "restart", "fail2ban")
    # The Type=simple service becomes active before its socket and sshd jail are ready.
    deadline = time.monotonic() + 30
    while True:
        try:
            if shared:
                command("fail2ban-client", "reload", "sshd", quiet=True, timeout=10)
                shared = False
            command("fail2ban-client", "status", "sshd", quiet=True,
                    timeout=max(1, deadline - time.monotonic()))
            return
        except RuntimeError:
            if time.monotonic() + 1 >= deadline:
                raise
            time.sleep(1)


def validate_sshd(conf, ssh_port, username):
    command("/usr/sbin/sshd", "-t", "-f", conf)
    source = os.environ["SSH_CONNECTION"].split()
    for user in (username, "root"):
        spec = f"user={user},host={source[0]},addr={source[0]},laddr={source[2]},lport={ssh_port}"
        output = command("/usr/sbin/sshd", "-T", "-f", conf, "-C", spec, capture=True)
        lines = set(output.lower().splitlines())
        expected = {
            f"port {ssh_port}",
            "loglevel verbose",
            "permitrootlogin no",
            "passwordauthentication no",
            "pubkeyauthentication yes",
            "authenticationmethods publickey",
            "permitemptypasswords no",
            f"allowusers {username}",
        }
        keyboard = {
            line.split()[-1]
            for line in lines
            if line.split(" ", 1)[0]
            in ("kbdinteractiveauthentication", "challengeresponseauthentication")
        }
        if not expected <= lines or keyboard != {"no"}:
            raise RuntimeError(tr(
                "Фактические настройки аутентификации SSH отличаются от ожидаемых",
                "Unexpected effective SSH authentication settings",
            ))


def ssh_config_text(auth_file, ssh_port, username):
    return (
        f"LogLevel VERBOSE\nPort {ssh_port}\nInclude {auth_file}\nPermitRootLogin no\nPubkeyAuthentication yes\n"
        f"AuthenticationMethods publickey\nAllowUsers {username}\nAuthorizedKeysFile .ssh/authorized_keys\n"
        "UsePAM yes\nAllowTcpForwarding local\nX11Forwarding no\nSubsystem sftp internal-sftp\n"
    )


AUTH_RULES = "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitEmptyPasswords no\n"


def auth_rules():
    current = command("/usr/sbin/sshd", "-T", "-f", "/dev/null", capture=True)
    kbd = re.search(r"^kbdinteractiveauthentication ", current, re.MULTILINE)
    challenge = re.search(r"^challengeresponseauthentication ", current, re.MULTILINE)
    if kbd:
        return AUTH_RULES + ("ChallengeResponseAuthentication no\n" if challenge else "")
    if challenge:
        return AUTH_RULES.replace("KbdInteractiveAuthentication", "ChallengeResponseAuthentication")
    raise RuntimeError(tr(
        "sshd не сообщил параметр отключения клавиатурной аутентификации",
        "sshd did not report the setting for disabling keyboard-interactive authentication",
    ))


def probe_new_ssh(ports, hostkey, username):
    port = ports["ssh"]
    unit = "setup-vps-key-test-" + secrets.token_hex(4)
    with tempfile.TemporaryDirectory(dir=DATA) as temp:
        folder = Path(temp)
        auth = folder / "auth.conf"
        config = folder / "sshd_config"
        atomic(auth, auth_rules())
        atomic(config, ssh_config_text(auth, port, username))
        validate_sshd(config, port, username)
        # The original SSH service keeps its original listener until this key-only probe succeeds.
        command(
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit",
            unit,
            "--property=RuntimeMaxSec=180",
            "/usr/sbin/sshd",
            "-D",
            "-e",
            "-f",
            config,
            "-o",
            f"PidFile={folder}/sshd.pid",
        )
        try:
            for _ in range(50):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(tr("Временная служба SSH не запустилась", "The temporary SSH listener did not start"))
            wait_key(port, hostkey, final=False)
        finally:
            command("systemctl", "stop", unit + ".service", quiet=True, check=False)


@contextlib.contextmanager
def transaction_lock(folder, *, timeout=None):
    import fcntl

    with (folder / "guard.lock").open("a") as handle:
        if timeout is None:
            fcntl.flock(handle, fcntl.LOCK_EX)
        else:
            deadline = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError(tr(
                            "Не удалось остановить предыдущее переключение доступа",
                            "Could not stop the previous access change",
                        ))
                    time.sleep(0.1)
        yield


def ssh_socket_addresses(port):
    addresses = [f"0.0.0.0:{port}"]
    inet6 = Path("/proc/net/if_inet6")
    if inet6.exists() and inet6.read_text().strip():
        addresses.append(f"[::]:{port}")
    return addresses


def validate_ssh_boot(port):
    # An active standalone daemon can coexist with a socket enabled only for the next boot.
    boot_units = set(command("systemctl", "list-dependencies", "--all", "--plain", "--no-pager",
                             "default.target", capture=True).split())
    states = {unit: command("systemctl", "show", "-p", "UnitFileState", "--value", unit,
                            capture=True, check=False) for unit in ("ssh.service", "ssh.socket")}
    if not any(unit in boot_units and state in ("enabled", "static", "generated", "indirect")
               for unit, state in states.items()):
        raise RuntimeError(tr(
            "Не подтверждён постоянный автозапуск ssh.service или ssh.socket",
            "Could not verify that ssh.service or ssh.socket is enabled at boot",
        ))
    if "ssh.socket" in boot_units and states["ssh.socket"] not in ("", "masked", "masked-runtime", "bad", "not-found"):
        listen = command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket", capture=True)
        if set(listen.splitlines()) != {address + " (Stream)" for address in ssh_socket_addresses(port)}:
            raise RuntimeError(tr(
                "Настройки ListenStream для ssh.socket не соответствуют SSH-порту {port}",
                "The ListenStream settings for ssh.socket do not match SSH port {port}",
            ).format(port=port))


def reload_ssh(socket_active, *, boot=False, timeout=None, verify_port=None):
    execute = partial(command, timeout=timeout) if timeout is not None else command
    execute("systemctl", "daemon-reload")
    if verify_port is not None:
        validate_ssh_boot(verify_port)
    ctl = ("systemctl",)
    if boot:
        # A reboot can select a different listener than the one saved before the cutover.
        socket_state = execute("systemctl", "show", "-p", "ActiveState", "--value", "ssh.socket",
                               capture=True, check=False)
        socket_active = socket_state in ("active", "activating", "reloading")
        service_state = execute("systemctl", "show", "-p", "ActiveState", "--value", "ssh.service",
                                capture=True)
        if not socket_active and service_state == "inactive" and socket_state != "failed":
            return  # The normal boot jobs will use the restored configuration.
        if socket_state == "failed" and service_state == "inactive":
            socket_active = True
        # On a retry SSH may have already started. Its units are ordered after this recovery job.
        ctl = ("systemctl", "--job-mode=ignore-dependencies")
    if not socket_active:
        execute(*ctl, "restart", "ssh.service")
        return
    # Read the loaded unit even when a failed cutover left the socket inactive.
    accept = execute("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True)
    if accept == "yes":
        # Per-connection ssh@.service units coexist with the socket; ssh.service conflicts.
        execute(*ctl, "restart", "ssh.socket")
        return
    if accept != "no":
        raise RuntimeError(tr(
            "Не удалось определить параметр Accept для ssh.socket",
            "Could not determine the Accept setting for ssh.socket",
        ))
    service_active = (
        execute("systemctl", "is-active", "--quiet", "ssh.service", quiet=True, check=False) == 0
    )
    # Release both copies of the listener even if a connection just activated ssh.service.
    execute(*ctl, "stop", "ssh.socket", "ssh.service")
    execute(*ctl, "start", "ssh.socket")
    if service_active:
        execute(*ctl, "start", "ssh.service")


def cloud_shells(manifest):
    if "cloud_shells" in manifest:
        return manifest["cloud_shells"]
    return {"ubuntu": manifest["ubuntu_shell"]} if manifest.get("ubuntu_shell") else {}


def ssh_secured(installation):
    if not SSH_READY.exists():
        return False
    if SSH_READY.read_text().strip() != installation:
        raise ValueError(tr(
            "Подтверждение SSH принадлежит другой установке",
            "SSH confirmation belongs to another installation",
        ))
    return True


def restore_ssh_settings(record):
    with contextlib.ExitStack() as restore:
        if "root_hash" in record:
            restore.callback(command, "chpasswd", "-e", data=("root:" + record["root_hash"] + "\n").encode(),
                             quiet=True, timeout=8)
        for user, shell in cloud_shells(record).items():
            restore.callback(command, "usermod", "--shell", shell, user, timeout=8)
        for name, original in record["files"].items():
            path = Path(name)
            if original is None:
                restore.callback(path.unlink, missing_ok=True)
            else:
                restore.callback(atomic, path, base64.b64decode(original[0]), original[1])


def restore_ssh(folder, token):
    """Read the SSH-only journal left by an earlier installer."""
    with transaction_lock(folder):
        manifest = json.loads((folder / "manifest.json").read_text())
        if (
            manifest["id"] != token
            or (folder / "committed").exists()
            or (folder / "restored").exists()
            or (manifest.get("installation") and ssh_secured(manifest["installation"]))
        ):
            return
        restore_ssh_settings(manifest)
        reload_ssh(manifest["socket"], timeout=8)
        atomic(folder / "restored", token)
        if manifest.pop("root_hash", None) is not None:
            atomic(folder / "manifest.json", json.dumps(manifest))


def install_access_boot_unit(journal):
    unit = (
        "[Unit]\nDescription=Restore unconfirmed SetupVPS SSH and firewall settings\n"
        "DefaultDependencies=no\nAfter=local-fs.target nftables.service systemd-sysctl.service\n"
        "Before=sysinit.target network-pre.target ufw.service "
        "setup-vps-ingress.service ssh.socket ssh.service\n"
        f"ConditionPathExists={journal}\n\n"
        "[Service]\nType=oneshot\nTimeoutStartSec=4min\nTimeoutStopSec=5s\n"
        f"Environment=SETUPVPS_LANGUAGE={get_language()}\n"
        f"ExecStart=/usr/bin/python3 -IB {journal.with_name('recover.py')} --restore-access-boot\n"
        "Restart=on-failure\nRestartSec=10s\n\n[Install]\nWantedBy=sysinit.target\n"
    )
    if not ACCESS_BOOT_UNIT.is_file() or ACCESS_BOOT_UNIT.read_text() != unit:
        atomic(ACCESS_BOOT_UNIT, unit, 0o644)
    command("systemctl", "daemon-reload", timeout=8)
    command("systemctl", "enable", ACCESS_BOOT_UNIT.name, timeout=8)


def install_recovery_helpers(folder, request):
    for name, source in (("ingress.py", request["server_assets"]["ingress.py"].encode("utf-8")),
                         ("recover.py", BOOTSTRAP_SOURCE)):
        helper = folder / name
        if not helper.is_file() or helper.read_bytes() != source:
            atomic(helper, source)


def snapshot_ssh_files(originals, paths):
    for path in paths:
        if path.is_symlink():
            raise RuntimeError(tr("Обнаружена посторонняя символьная ссылка: ", "Unexpected symlink at ") + str(path))
        if str(path) not in originals:
            originals[str(path)] = (
                [base64.b64encode(path.read_bytes()).decode(), path.stat().st_mode & 0o777]
                if path.exists() else None
            )


def arm_access_rollback(request, paths=(), socket_active=None, shells=None):
    folder = DATA / "access-rollback"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    journal = folder / "pending.json"
    token = secrets.token_hex(8)
    recovery = folder / "recover.py"
    with transaction_lock(folder):
        if journal.exists():
            raise RuntimeError(tr(
                "Предыдущее переключение доступа ещё не завершено",
                "The previous access change is still in progress",
            ))
        if socket_active is None and not ssh_secured(request["state"]["installation"]):
            raise RuntimeError(tr(
                "SSH уже был возвращён к исходной конфигурации",
                "SSH has already been restored to its original configuration",
            ))
        originals = {}
        snapshot_ssh_files(originals, paths)
        install_recovery_helpers(folder, request)
        (folder / "firewall.json").unlink(missing_ok=True)
        command("/usr/bin/python3", "-IB", folder / "ingress.py", "--snapshot", folder)
        install_access_boot_unit(journal)
        command("sync")  # Persist the boot unit, its wants link, the helper and the snapshot.
        record = {
            "id": token,
            "installation": request["state"]["installation"],
            "files": originals,
            "socket": socket_active,
            "cloud_shells": shells or {},
        }
        atomic(journal, json.dumps(record))
        try:
            command(
                "systemd-run", "--quiet", "--collect", "--unit", "setup-vps-rollback-" + token,
                "--on-active=4min", "--timer-property=AccuracySec=1s",
                "--property=Restart=on-failure", "--property=RestartSec=10s",
                "--property=RuntimeMaxSec=4min", "--property=TimeoutStopSec=5s",
                "--setenv=SETUPVPS_LANGUAGE=" + get_language(),
                "/usr/bin/python3", "-IB", recovery, "--restore-access", token,
            )
        except BaseException:
            # No SSH or firewall settings have been changed yet.
            finish_access_journal(journal)
            raise
    return token


@contextlib.contextmanager
def access_step(token):
    folder = DATA / "access-rollback"
    with transaction_lock(folder):
        journal = folder / "pending.json"
        record = json.loads(journal.read_bytes()) if journal.exists() else {}
        if record.get("id") != token or (folder / ("stopping-" + token)).exists():
            raise RuntimeError(tr(
                "Проверка доступа истекла. Повторите установку со входа провайдера.",
                "Access verification expired. Restart the installation using the provider login.",
            ))
        yield journal, record


def finish_access_journal(journal, *, timeout=None):
    # A reboot must see either a replayable journal or all of the confirmed/restored settings.
    command("sync", timeout=timeout)
    journal.unlink()
    sync_directory(journal.parent)


def stop_access_jobs(folder, socket_active):
    units = {"setup-vps-ingress.service"}
    if not shared_policy():
        units.add("ufw.service")
    if socket_active is not None:
        units.update(("ssh.service", "ssh.socket"))

    def current_jobs():
        jobs = command("systemctl", "list-jobs", "--no-legend", "--full", "--plain", capture=True, timeout=8)
        return {f[1]: f[0] for f in map(str.split, jobs.splitlines()) if len(f) >= 2 and f[1] in units}

    pending = current_jobs()
    if not pending:
        return
    try:
        if "ufw.service" in pending:
            command("/usr/bin/python3", "-IB", folder / "ingress.py", "--check-ufw", timeout=8)
        command("systemctl", "--job-mode=ignore-dependencies", "stop", *sorted(pending), timeout=8)
    except (OSError, RuntimeError):
        # Cancel the current job IDs: submitting stop may have replaced a start job.
        # A running oneshot can survive cancellation. Preserve the main sshd process.
        try:
            jobs = current_jobs()
            if jobs:
                command("systemctl", "cancel", *jobs.values(), check=False, timeout=5)
        finally:
            for unit in pending:
                scope = ("--kill-who=control",) if unit.startswith("ssh.") else ()
                command("systemctl", "kill", *scope, "--signal=SIGKILL", unit, check=False, timeout=5)
        raise


def restore_access(token=None, *, boot=False, request=None):
    folder = DATA / "access-rollback"
    journal = folder / "pending.json"
    try:
        pending = json.loads(journal.read_bytes())
    except FileNotFoundError:
        return
    current = pending["id"]
    if token is not None and token != current:
        return
    if request is not None and pending["installation"] != request["state"]["installation"]:
        raise RuntimeError(tr(
            "Журнал доступа принадлежит другой установке",
            "The access journal belongs to another installation",
        ))
    # Fence late launches before trying the lock held by a potentially stuck worker.
    # A delayed watchdog can only stop workers belonging to its own transaction.
    stopping = folder / ("stopping-" + current)
    stopping.touch(mode=0o600)
    stop_error = None
    if not boot:
        workers = f"setup-vps-change-{current}-*.service"
        try:
            command("systemctl", "stop", workers, timeout=10)
        except (OSError, RuntimeError) as exc:
            stop_error = exc
            with contextlib.suppress(OSError, RuntimeError):
                command("systemctl", "kill", "--signal=SIGKILL", workers, check=False, timeout=5)
    with transaction_lock(folder, timeout=12):
        record = json.loads(journal.read_bytes()) if journal.exists() else {}
        if record.get("id") != current:
            stopping.unlink(missing_ok=True)
            return
        with contextlib.ExitStack() as restore:
            # Each part gets an attempt even if an earlier part fails. Restore the
            # SSH listener before UFW hooks and the independent kernel snapshot replay.
            restore.callback(
                command, "/usr/bin/python3", "-IB", folder / "ingress.py",
                "--restore-boot" if boot else "--restore", folder, timeout=120,
            )
            if record["socket"] is not None:
                restore.callback(reload_ssh, record["socket"], boot=boot, timeout=8)
            restore.callback(restore_ssh_settings, record)
            if request is not None:
                install_recovery_helpers(folder, request)
                install_access_boot_unit(journal)
            if not boot:
                # Killing the worker does not cancel jobs it already sent to PID 1.
                stop_access_jobs(folder, record["socket"])
            if stop_error is not None:
                raise stop_error
        finish_access_journal(journal, timeout=10)
        stopping.unlink(missing_ok=True)


def run_access_change(token, action, **options):
    # Only the worker holds guard.lock while changing settings. Stop kills its entire
    # control group, including ingress.py, ufw and any children, even if SSH drops.
    completed = command(
        "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
        "--unit", f"setup-vps-change-{token}-{action}",
        "--property=RuntimeMaxSec=4min", "--property=TimeoutStopSec=5s",
        "--property=KillMode=control-group", "--setenv=LC_ALL=C", "--setenv=PATH=" + os.environ["PATH"],
        "--setenv=SETUPVPS_LANGUAGE=" + get_language(),
        "--setenv=SSH_CONNECTION=" + os.environ.get("SSH_CONNECTION", ""),
        "/usr/bin/python3", "-IB", DATA / "access-rollback" / "recover.py",
        "--change-access", token, action, data=json.dumps(options).encode(), capture=True,
    )
    if completed != "OK":
        raise RuntimeError(tr("Этап переключения доступа прерван", "The access change was interrupted"))


def apply_ssh_policy(journal, record, port, username, *, resume):
    main = Path("/etc/ssh/sshd_config")
    auth = Path("/etc/ssh/sshd_config.d/40-cloud-init.conf")
    addresses = ssh_socket_addresses(port)
    binds = "[Socket]\nListenStream=\n" + "".join(f"ListenStream={a}\n" for a in addresses)
    if len(addresses) > 1:
        binds += "BindIPv6Only=ipv6-only\n"
    files = {SSH_SOCKET_DROPIN: binds.encode()}
    if resume:
        # Preserve other sshd settings of an installation sealed by an older installer.
        content = main.read_bytes()
        if not content.startswith(b"LogLevel VERBOSE\n"):
            files[main] = b"LogLevel VERBOSE\n" + content
    else:
        files[main] = ssh_config_text(auth, port, username).encode()
        files[auth] = auth_rules().encode()
    changes = {path: content for path, content in files.items()
               if not path.is_file() or path.read_bytes() != content}
    if changes:
        # Older pending journals may cover only the firewall, or only an active socket.
        snapshot_ssh_files(record["files"], changes)
        if record["socket"] is None:
            record["socket"] = command("systemctl", "is-active", "--quiet", "ssh.socket",
                                       quiet=True, check=False) == 0
        atomic(journal, json.dumps(record))
        for path, content in changes.items():
            atomic(path, content, 0o644)
    validate_sshd(main, port, username)
    if changes or not resume:
        reload_ssh(record["socket"], verify_port=port)
    else:
        command("systemctl", "daemon-reload")
        validate_ssh_boot(port)


def change_access(token, action, options):
    with access_step(token) as (journal, record):
        if action in ("allow-ssh", "firewall") and not preserve_ufw():
            command("/usr/bin/python3", "-IB", journal.with_name("ingress.py"), "--check-ufw")
        if action == "allow-ssh":
            if not preserve_ufw():
                command("ufw", "prepend", "allow", f"{options['port']}/tcp")
        elif action in ("switch-ssh", "resume-ssh"):
            apply_ssh_policy(journal, record, options["port"], options["username"], resume=action == "resume-ssh")
        elif action == "handoff":
            shadow = command("getent", "shadow", "root", capture=True, quiet=True).split(":")
            if len(shadow) != 9 or shadow[0] != "root":
                raise RuntimeError(tr(
                    "Не удалось подготовить откат учётной записи root",
                    "Could not prepare rollback for the root account",
                ))
            atomic(journal, json.dumps(dict(record, root_hash=shadow[1])))
            for user in cloud_shells(record):
                command("usermod", "--shell", "/usr/sbin/nologin", user)
            command("chpasswd", data=("root:" + options["root"] + "\n").encode(), quiet=True)
            atomic(SSH_READY, record["installation"] + "\n", 0o644)
        elif action == "firewall":
            ports = options["ports"]
            if options["assets"] is not None:
                install_server_assets(options["assets"], ports, defer_publication=True)
            order_firewall_boot()
            command("systemctl", "daemon-reload")
            if not preserve_ufw():
                command("ufw", "prepend", "allow", f"{ports['ssh']}/tcp")
            command("/usr/bin/python3", "-IB", INGRESS, "--install")
        else:
            raise ValueError(tr("Неизвестный этап переключения доступа", "Unknown access configuration step"))


def secure_ingress(request, ports, hostkey, *, install_assets):
    journal = DATA / "access-rollback" / "pending.json"
    if journal.exists():
        record = json.loads(journal.read_bytes())
        if record["installation"] != request["state"]["installation"]:
            raise RuntimeError(tr(
                "Журнал доступа принадлежит другой установке",
                "The access journal belongs to another installation",
            ))
        token = record["id"]
        with access_step(token):
            # A resumed transition must use the current rollback code with its original snapshot.
            install_recovery_helpers(journal.parent, request)
            if not journal.with_name("firewall.json").is_file():
                raise RuntimeError(tr(
                    "Отсутствует исходный снимок firewall для незавершённого переключения SSH",
                    "The original firewall snapshot is missing for the unfinished SSH change",
                ))
            command("/usr/bin/python3", "-IB", journal.with_name("ingress.py"), "--snapshot", journal.parent,
                    timeout=10)
            install_access_boot_unit(journal)
    else:
        # Covers existing installations, the first run after reboot, and repairs after Docker starts.
        token = arm_access_rollback(request)
    timer = "setup-vps-rollback-" + token + ".timer"
    try:
        command("systemctl", "restart", timer)
        assets = request["server_assets"] if install_assets else None
        if install_assets:
            run_access_change(token, "resume-ssh", port=ports["ssh"], username=request["state"]["username"])
        check_workloads()
        run_access_change(token, "firewall", ports=ports, assets=assets)
        check_workloads()
        event(progress=tr(
            "Проверка нового входа по SSH с включённым firewall",
            "Testing a new SSH login with the firewall enabled",
        ))
        wait_key(ports["ssh"], hostkey, final=True)
        with access_step(token) as (journal, _):
            finish_access_journal(journal)
    except BaseException:
        restore_access(token)
        raise
    finally:
        if not journal.exists():
            command("systemctl", "stop", timer, quiet=True, check=False, timeout=8)
    event(secured=True)


def ssh_switch(request, ports, hostkey, provider_accounts):
    import pwd

    ssh_port = ports["ssh"]
    username = request["state"]["username"]
    main = Path("/etc/ssh/sshd_config")
    auth = Path("/etc/ssh/sshd_config.d/40-cloud-init.conf")
    # Finish a previous attempt before taking a new baseline via the provider's login.
    restore_access(request=request)
    legacy = DATA / "ssh-rollback"
    manifest = legacy / "manifest.json"
    if manifest.exists() and not (legacy / "committed").exists():
        restore_ssh(legacy, json.loads(manifest.read_bytes())["id"])
    active = command("systemctl", "is-active", "--quiet", "ssh.socket", quiet=True, check=False) == 0
    shells = {
        row.pw_name: row.pw_shell
        for row in pwd.getpwall()
        if row.pw_name in provider_accounts
        and 1000 <= row.pw_uid < 60000
        and row.pw_shell.rsplit("/", 1)[-1] not in ("false", "nologin", "")
    }
    paths = (main, auth, SSH_READY, SSH_SOCKET_DROPIN)
    token = arm_access_rollback(request, paths, active, shells)
    timer = "setup-vps-rollback-" + token + ".timer"
    try:
        event(info=tr(
            "Откат SSH и firewall включён до проверки нового входа с ПК и при перезагрузке.",
            "SSH and firewall rollback is armed until the workstation verifies the new login, including "
            "across reboots.",
        ))
        # A disabled UFW can already have user rules denying the new SSH port.
        check_workloads()
        run_access_change(token, "allow-ssh", port=ssh_port)
        probe_new_ssh(ports, hostkey, username)
        event(progress=tr(
            "Применение и проверка нового sshd_config",
            "Applying and checking the new sshd_config",
        ))
        command("systemctl", "restart", timer)
        check_workloads()
        run_access_change(token, "switch-ssh", port=ssh_port, username=username)
        wait_key(ssh_port, hostkey, final=True)
        run_access_change(token, "handoff", root=request["state"]["root"])
        # The next, key-only session can use su. Only its post-firewall ACK commits the journal.
        command("systemctl", "restart", timer)
        event(handoff=True)
    except BaseException:
        restore_access(token)
        raise


def prepare_ssh(req, ports, provider_accounts):
    sealed = ssh_secured(req["state"]["installation"])
    if req.get("resume"):
        if not sealed:
            raise RuntimeError(tr(
                "На VPS отсутствует подтверждение переключения SSH",
                "SSH change confirmation is missing on the VPS",
            ))
        return True
    if sealed:
        raise RuntimeError(tr(
            "Продолжение установки требует входа выбранного пользователя по ключу",
            "To resume the installation, sign in as the selected user with the SSH key",
        ))
    username = req["state"]["username"]
    event(phase="ssh", progress=tr(
        "Настройка учётной записи и публичного ключа {username}",
        "Configuring the account and public key for {username}",
    ).format(username=username))
    account(req)
    hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip()
    event(progress=tr(
        "Проверка нового SSH-ключа и подготовка отката доступа",
        "Checking the new SSH key and preparing access rollback",
    ))
    ssh_switch(req, ports, hostkey, provider_accounts)
    # Close the provider session. All package installation uses a fresh key-only connection.
    return False


class ProvisionHost:
    """Expose base services and bind the selected module's stack operations to this host."""

    def __init__(self, module, version=VERSION):
        self.module = module
        if version != VERSION:
            if version != module.PREVIOUS_IMAGE.split(":")[1]:
                raise ValueError(tr("Нет совместимой сборки 3x-ui.", "No compatible 3x-ui build."))
            self.VERSION, self.TAG = version, "v" + version
            self.COMMIT, self.IMAGE = module.PREVIOUS_COMMIT, module.PREVIOUS_IMAGE
            self.XRAY_VERSION = module.PREVIOUS_XRAY

    def __getattr__(self, name):
        if name in globals():
            return globals()[name]
        return getattr(self.module.Stack, name).__get__(self)


def __getattr__(name):
    # Compatibility for callers that imported panel helpers before the stack was modular.
    if name.startswith("_"):
        raise AttributeError(name)
    from . import provision_3xui
    if name not in vars(provision_3xui.Stack):
        raise AttributeError(name)
    return getattr(ProvisionHost(provision_3xui), name)


def payload_module(name, source):
    # The initial/root SSH transport streams this program and its selected modules via stdin.
    # Import from the checkout for local callers and compatibility tests.
    if source is None:
        if __package__:
            prefix = __package__.rsplit(".", 1)[0] if name == "applications" else __package__
            return importlib.import_module("." + name, package=prefix)
        return importlib.import_module(name)
    module = ModuleType(name)
    exec(compile(source, name + ".py", "exec"), module.__dict__)
    return module


class Docker:
    dependencies = ("docker",)

    def __init__(self, platform):
        self.platform = platform

    def preflight_dependency(self, dependency, *, adding):
        preflight_os_packages(*self.platform, app_only=adding, standalone=True)
        return not adding

    def preflight_sources(self):
        pass

    def prepare_firewall(self, assets):
        # A previous SSH-only installation can still have the legacy drop policy and helper.
        if shared_policy():
            return
        if (DATA / "ingress-mode").read_text().strip() != "managed":
            raise ValueError(tr("Не подтверждён режим firewall.", "Firewall mode not confirmed."))
        atomic(Path(INGRESS), assets["ingress.py"], 0o644)
        command("/usr/bin/python3", "-IB", INGRESS, "--sync")

    def install(self, prepared):
        if not prepared and (not shutil.which("docker") or
                             command("systemctl", "is-active", "--quiet", "docker.service", quiet=True, check=False)):
            event(phase="packages", progress=tr("Установка Docker Engine и CLI", "Installing Docker Engine and CLI"))
            with protect_package_firewall(), apt_daily_session():
                self.preflight_dependency("docker", adding=True)
                packages(*self.platform, None, app_only=True, standalone=True)
        version = verify_engine()
        event(info=tr("Проверены Docker Engine {}, CLI и автозапуск.",
                      "Verified Docker Engine {}, CLI and startup at boot.").format(version))


def application_plan(req, platform, *, adding=False):
    registry = payload_module("applications", req.get("application_source"))
    state = req["state"]
    planned = registry.planned_apps(state)
    selected = registry.parse_app_ids(req["app_ids"]) if adding else planned
    if adding and (not selected or not set(selected) <= set(planned)):
        raise ValueError(tr("Приложения отсутствуют в плане установки.", "Applications are missing from the plan."))
    path = DATA / "applications.json"
    if path.is_file():
        record = json.loads(path.read_bytes())
        saved = registry.parse_app_ids(record["apps"])
        if (set(record["app_status"]) != set(saved) or
                any(value not in ("pending", "installed", "verified")
                    and not (key == registry.SPEEDTEST_APP and value == "failed")
                    for key, value in record["app_status"].items())):
            raise ValueError(tr("Повреждено состояние приложений на VPS.", "Invalid application state on the VPS."))
    else:
        # Profiles predating app selection always installed the panel. Recheck its running
        # services before acknowledging a retry. Never infer installation from a client flag.
        saved = ()
        if adding:
            roles = json.loads((DATA / "ports.json").read_bytes())
            if valid_server_ports(roles, None, roles=port_roles(registry.DEFAULT_APPS, registry)):
                saved = registry.DEFAULT_APPS
            elif not valid_server_ports(roles, None, roles=["ssh"]):
                raise ValueError(tr("Некорректные порты установки.", "Invalid installation ports."))
        record = {"apps": list(saved), "app_status": dict.fromkeys(saved, "installed")}
    if adding:
        # A completed CLI setup can drop an unsuccessful optional install locally.
        if registry.SPEEDTEST_APP not in planned and record["app_status"].get(registry.SPEEDTEST_APP) == "failed":
            del record["app_status"][registry.SPEEDTEST_APP]
            saved = tuple(record["app_status"])
        expected = registry.parse_app_ids([*saved, *selected])
        if not set(expected) <= set(planned):
            raise ValueError(tr("План приложений не совпадает с сохранённым на VPS.",
                                "The application plan differs from the plan on the VPS."))
    elif path.exists() and (set(planned) ^ set(saved)) - {registry.SPEEDTEST_APP}:
        raise ValueError(tr("На VPS уже сохранён другой план приложений.",
                            "A different application plan was saved on the VPS."))
    # Before the catalog migration this optional choice could change across a reboot.
    if not adding and registry.SPEEDTEST_APP not in planned:
        record["app_status"].pop(registry.SPEEDTEST_APP, None)
    handlers = {}
    for app_id in selected:
        record["app_status"].setdefault(app_id, "pending")
        if app_id == registry.SPEEDTEST_APP:
            if req.get("speedtest", True):
                handlers[app_id] = Speedtest(platform[2])
            else:  # Preflight already reported a failure in this run.
                record["app_status"][app_id] = "failed"
            continue
        if app_id == "docker":
            handlers[app_id] = Docker(platform)
            continue
        name = registry.APPLICATIONS[app_id].server_module
        source = req.get("app_modules", {}).get(app_id)
        module = payload_module(name, source)
        version = req.get("recovery", {}).get("version", VERSION)
        handler = module.Application(ProvisionHost(module, version), req, *platform)
        handler.dependencies = registry.APPLICATIONS[app_id].dependencies
        if adding and app_id not in saved:
            handler.check_destination()
        if adding or "apps" in state:
            digest = handler.settings_digest()
            existing = record.setdefault("settings_digests", {}).setdefault(app_id, digest)
            if existing != digest:
                raise ValueError(tr("Настройки приложения отличаются от сохранённых.",
                                    "Application settings differ from the saved settings."))
        handlers[app_id] = handler
    record["apps"] = list(expected if adding else planned)
    record.setdefault("base_verified", adding)
    return record, handlers, port_roles(record["apps"], registry)


def confirm_ports(ports, *, apps=None, changes=()):
    fields = {"ports": ports}
    if apps is not None:
        fields["apps"] = apps
    if changes:
        fields["port_changes"] = changes
    event(**fields)
    if sys.stdin.buffer.readline().strip() != b"PORTS OK":
        raise RuntimeError(tr("ПК не подтвердил сохранение портов", "The workstation did not save and confirm the ports"))


def commit_ports(record, ports, *, adding, previous=None):
    # Journal first. A lost PORTS OK must replay the same assignment, even if
    # the conflicting container has since gone away.
    journal = DATA / "applications.json"
    if previous is not None:
        record["port_update"] = {"old": previous, "new": ports}
    atomic(journal, json.dumps(record))
    atomic(DATA / "ports.json", json.dumps(ports))
    changes = record.get("port_changes", []) if record["app_status"].get("3x-ui") == "pending" else ()
    confirm_ports(ports, apps=record["apps"] if adding else None, changes=changes)


def finish_port_update(record, state):
    update = record.get("port_update")
    if not update:
        return
    old, new = update["old"], update["new"]
    if "inbound" in old and (PROJECT / ".env").exists():
        path = PROJECT / ".env"
        def contents(ports):
            return f"POSTGRES_PASSWORD={state['db']}\nPANEL_PORT={ports['panel']}\nXRAY_PORT={ports['inbound']}\n"
        if path.read_text() == contents(old):
            atomic(path, contents(new))
        elif path.read_text() != contents(new):
            raise ValueError(tr("Настройки .env изменены.", "The deployment .env was changed."))
    pending = DATA / "initial-publication"
    if "inbound" in old and pending.exists():
        before, after = (f"{ports['inbound']}/tcp\n" for ports in (old, new))
        if pending.read_text() not in (before, after):
            raise ValueError(tr("Изменён порт VPN.", "The pending VPN port changed."))
        atomic(pending, after)
        if old.get("panel") != new["panel"]:
            command("/usr/bin/python3", "-IB", INGRESS, "--sync")
    record.pop("port_update")
    atomic(DATA / "applications.json", json.dumps(record))


def reserve_ports(req, record, roles, initial, *, adding=False, avoid=()):
    path = DATA / "ports.json"
    saved = json.loads(path.read_bytes()) if path.exists() else {}
    state = req["state"]
    known = state.get("ports", {})
    requested = req.get("vpn_port")
    update = record.get("port_update")
    if update:
        ports = update["new"]
        if (saved not in (ports, update["old"]) or not valid_server_ports(ports, initial, roles=roles)
                or req.get("recovery") or record["app_status"].get("3x-ui") != "pending"):
            raise ValueError(tr("Не подтверждена замена портов.", "Cannot verify the pending port change."))
        commit_ports(record, ports, adding=adding)
        finish_port_update(record, state)
        return ports
    if any(role in known and known[role] != value for role, value in saved.items()):
        raise ValueError(tr("Порты отличаются от сохранённых на VPS.", "Ports differ from those saved on the VPS."))
    ports = assigned_ports(path, initial, requested, extend=adding, roles=roles, save=False, avoid=avoid)
    if requested is not None and requested != ports.get("inbound"):
        if req.get("recovery") or record["app_status"].get("3x-ui") != "pending":
            raise ValueError(tr("Нельзя менять порт восстановления.", "Cannot change the restore port."))
        record["port_changes"] = [["inbound", requested, ports["inbound"]]]
        # An extension starts with just the SSH role.
        commit_ports(record, ports, adding=adding, previous=saved)
        finish_port_update(record, state)
    else:
        commit_ports(record, ports, adding=adding)
    return ports


def repair_publication(handler, record, ports, adding, conflicts):
    req = handler.request
    # A bind failure can leave our own *unstarted* Compose container behind.
    # Require the same project, service and mounts as the workload guard.
    identifier = command("docker", "ps", "-aq", "--no-trunc", "--filter", "name=^/3xui_app$", capture=True)
    if identifier:
        workload_snapshot(True)
    if (req.get("recovery") or handler.configured() or record["app_status"]["3x-ui"] != "pending"
            or len(record.get("port_changes", [])) >= 8
            or (identifier and inspect_objects("container", [identifier])[0]["State"]["Status"] != "created")):
        raise ValueError(tr("Занят сохранённый порт. Проверьте конфигурацию Docker.",
                            "A saved port is in use. Check the existing Docker deployment."))
    previous = ports.copy()
    reserved = docker_reserved_ports() | forwarded_ports("tcp") | set(ports.values()) | {req.get("initial_port")}
    reserved.add(req["state"].get("ports", {}).get("local"))
    for role in ("panel", "inbound"):
        if ports[role] not in conflicts:
            continue
        for _ in range(256):
            port = 10001 + secrets.randbelow(21999)
            if port in reserved:
                continue
            try:
                probe_port(port, socket.SOCK_STREAM)
            except OSError:
                continue
            record.setdefault("port_changes", []).append([role, ports[role], port])
            ports[role] = port
            reserved.add(port)
            break
        else:
            raise RuntimeError(tr("Не найден свободный порт.", "No free replacement port was found."))
    commit_ports(record, ports, adding=adding, previous=previous)
    finish_port_update(record, handler.state)


def apply_applications(handlers, record, ports, *, adding):
    prepared = set()
    for app_id, handler in handlers.items():
        check_workloads()
        if isinstance(handler, Docker):
            handler.install("docker" in prepared)
            record["app_status"][app_id] = "verified"
            atomic(DATA / "applications.json", json.dumps(record))
            continue
        if isinstance(handler, Speedtest):
            record["app_status"][app_id] = handler.install()
            atomic(DATA / "applications.json", json.dumps(record))
            continue
        state = record["app_status"][app_id]
        if not handler.configured():
            if state != "pending":
                raise RuntimeError(tr("На VPS нет подтверждения настройки {}.",
                                      "The VPS has no configuration record for {}.").format(app_id))
            if adding:
                handler.prepare_firewall(ports)
            for dependency in handler.dependencies:
                if dependency not in prepared and not handler.dependency_ready(dependency):
                    with protect_package_firewall(), apt_daily_session():
                        if adding:
                            handler.preflight_dependency(dependency, adding=True)
                        handler.install_dependency(dependency)
                prepared.add(dependency)
            if adding:
                handler.preflight_sources()
            if app_id == "3x-ui":
                handler.host.reassign = partial(repair_publication, handler, record, ports, adding)
            check_workloads()
            handler.install(ports, adding=adding)
        if state != "verified":
            record["app_status"][app_id] = "installed"
            atomic(DATA / "applications.json", json.dumps(record))
        check_workloads()
        handler.verify(ports)
        if state != "verified":
            handler.enable_management()
            record["app_status"][app_id] = "verified"
            atomic(DATA / "applications.json", json.dumps(record))


def add_apps(req, platform):
    import fcntl

    state = req["state"]
    with (DATA / "install.lock").open("r+b") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (Path("/etc/setup-vps-install-id").read_text().strip() != state["installation"] or
                (DATA / "installation").read_text().strip() != state["installation"] or
                (DATA / "username").read_text().strip() != state["username"]):
            raise ValueError(tr("Не подтверждены завершённая установка и её пользователь.",
                                "Could not verify the completed installation and its user."))
        with protect_workloads(req):
            record, handlers, roles = application_plan(req, platform, adding=True)
            ports = reserve_ports(req, record, roles, None, adding=True)
            os.environ["DEBIAN_FRONTEND"] = "noninteractive"
            sys.path.insert(0, TOOL_DIRECTORY)
            if "docker" in handlers and "panel" not in ports:
                handlers["docker"].prepare_firewall(req["server_assets"])
            apply_applications(handlers, record, ports, adding=True)
            check_workloads()
            event(applied=True)


def system_release():
    release = Path("/etc/os-release")
    if not release.is_file():
        release = Path("/usr/lib/os-release")
    return read_release(release.read_text())


@contextlib.contextmanager
def select_apt_mirror(enabled, release=None):
    distro, _, codename = release or system_release()
    suite = codename if distro == "ubuntu" else None
    token = APT_SECURITY_SUITE.set(suite if enabled is True else None)
    fallback = APT_FALLBACK_SUITE.set(suite if enabled is None else None)
    try:
        yield
    finally:
        APT_FALLBACK_SUITE.reset(fallback)
        APT_SECURITY_SUITE.reset(token)


def deploy(req):
    import fcntl
    import grp
    import pwd

    event(progress=tr(
        "Проверка ОС, прав и идентификатора установки",
        "Checking the OS, privileges and installation ID",
    ))
    os.environ.update(
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C"
    )
    release = system_release()
    distro, version, suite = release
    event(info=tr(
        "Обнаружена ОС: {distro} {version} ({suite})",
        "Detected OS: {distro} {version} ({suite})",
    ).format(distro=distro, version=version, suite=suite))
    if os.geteuid() != 0:
        raise RuntimeError(tr(
            "Нужны права root или sudo без пароля для начальной учётной записи",
            "The initial account requires root access or passwordless sudo",
        ))
    if not Path("/run/systemd/system").is_dir() or not all(
        shutil.which(name) for name in ("apt-get", "dpkg", "systemctl")
    ):
        raise RuntimeError(tr(
            "{distro} {version}: нужны APT и работающий systemd",
            "{distro} {version}: APT and a running systemd are required",
        ).format(distro=distro, version=version))
    arch = command("dpkg", "--print-architecture", capture=True)
    if arch not in ("amd64", "arm64") and not (
            req.get("operation") == "add_apps" and set(req["app_ids"]) == {"speedtest"}):
        raise RuntimeError(
            tr(
                "{distro} {version}: архитектура {arch}. Сборка поддерживает amd64 и arm64.",
                "{distro} {version} uses {arch}. The build supports amd64 and arm64.",
            ).format(distro=distro, version=version, arch=arch)
        )
    event(info=tr("Архитектура VPS: {arch}", "VPS architecture: {arch}").format(arch=arch))
    os.umask(0o022)
    st = req["state"]
    platform = (distro, suite, arch)
    mirror = select_apt_mirror(req.get("apt_security_mirror"), release)
    if req.get("operation") == "add_apps":
        with mirror:
            return add_apps(req, platform)
    username = st["username"]
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username) or username in (
        "root",
        req["bootstrap_user"],
    ):
        raise ValueError(tr(
            "Недопустимое имя нового пользователя ОС и 3x-ui",
            "Invalid name for the new OS and 3x-ui account",
        ))
    if not re.fullmatch(
        r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}", req["pub"]
    ):
        raise ValueError(tr(
            "Ожидается публичный SSH-ключ Ed25519, RSA или ECDSA",
            "Expected an Ed25519, RSA or ECDSA public SSH key",
        ))
    command("ssh-keygen", "-lf", "-", data=(req["pub"] + "\n").encode("ascii"), quiet=True)
    if not all(
        re.fullmatch(r"[A-Za-z0-9!@%+,._=\-]{36}", st[k]) for k in ("root", "user_password")
    ):
        raise ValueError(tr("Некорректный формат учётных данных", "Invalid credential format"))
    provider_accounts = {distro, req["bootstrap_user"]} - {"root", username}
    humans = [
        p.pw_name
        for p in pwd.getpwall()
        if (p.pw_uid == 0 or 1000 <= p.pw_uid < 60000)
        and p.pw_shell.rsplit("/", 1)[-1] not in ("false", "nologin", "")
        and p.pw_name not in ("root", username)
        and (p.pw_uid == 0 or p.pw_name not in provider_accounts)
    ]
    if humans:
        raise RuntimeError(tr("На VPS есть посторонние интерактивные учётные записи: ",
                              "Extra interactive accounts on the VPS: ") + ", ".join(humans))
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (DATA / "install.lock").open("a") as handle, mirror:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = DATA / "installation"
        if owner.exists() and owner.read_text() != st["installation"]:
            raise RuntimeError(tr("Этот VPS принадлежит другой установке", "This VPS belongs to a different installation"))
        login_file = DATA / "username"
        if login_file.exists() and login_file.read_text() != username:
            raise RuntimeError(tr(
                "Выбранный логин отличается от сохранённого на VPS",
                "The selected login differs from the one saved on the VPS",
            ))
        recovery = req.get("recovery")
        if recovery and not req.get("resume"):
            if Path("/etc/setup-vps-install-id").exists() or (DATA / "panel-configured").exists():
                raise RuntimeError(tr("Для восстановления нужен чистый VPS.", "Recovery requires a clean VPS."))
            check_recovery_ports(recovery, req["initial_port"])
        if not owner.exists():
            if PROJECT.exists():
                raise RuntimeError(tr("Обнаружена существующая установка. Используйте чистый VPS",
                                      "An existing deployment was found. Use a fresh VPS"))
            if any(p.pw_name == username for p in pwd.getpwall()) or any(
                g.gr_name == username for g in grp.getgrall()
            ):
                raise RuntimeError(
                    tr(
                        "Имя {username} уже занято пользователем или группой на VPS. Для новой установки "
                        "выберите свободное имя.",
                        "A user or group named {username} already exists on the VPS. Choose an unused name "
                        "for this installation.",
                    ).format(username=username)
                )
            atomic(owner, st["installation"])
        if not login_file.exists():
            atomic(login_file, username)
        initial = req["initial_port"]
        with protect_workloads(req):
            record, handlers, roles = application_plan(req, platform)
            avoid = set(recovery["avoid"]) if recovery else set()
            ports = reserve_ports(req, record, roles, initial, avoid=avoid)
            if shared_policy():
                event(info=tr("Сохраняю текущий firewall. Проверьте, что ваши правила разрешают SSH на порту {}.",
                              "Keeping your firewall. Check that your rules allow SSH on port {}.").format(ports["ssh"]))
            if recovery and avoid.intersection((ports["ssh"], ports.get("panel"))):
                raise ValueError(tr("Порт VPN занят службой VPS.", "A VPS service occupies a VPN port."))
            os.environ["DEBIAN_FRONTEND"] = "noninteractive"
            ensure_resolved()
            missing_firewall = {
                tool: package for tool, package in (("ufw", "ufw"), ("nft", "nftables")) if not shutil.which(tool)
            }
            if not req.get("resume") or missing_firewall:
                with apt_daily_session():
                    if not req.get("resume"):
                        event(progress=tr(
                            "Проверка доступности пакетов ОС до изменения SSH",
                            "Checking OS package availability before changing SSH",
                        ))
                        preflighted = set()
                        base_checked = False
                        for handler in handlers.values():
                            for dependency in handler.dependencies:
                                if dependency not in preflighted:
                                    includes_base = handler.preflight_dependency(dependency, adding=False)
                                    base_checked = base_checked or includes_base
                                    preflighted.add(dependency)
                        if not base_checked:
                            preflight_os_packages(distro, suite, arch, base_only=True)
                        check_boot_space()
                    else:
                        update_apt_indexes()
                    if missing_firewall:
                        install_before_ssh(*missing_firewall.values())
                        missing = [tool for tool in missing_firewall if not shutil.which(tool)]
                        if missing:
                            raise RuntimeError(tr(
                                "После установки APT отсутствуют команды firewall: ",
                                "Firewall commands missing after APT installation: ",
                            ) + ", ".join(missing))
            if not req.get("resume"):
                for handler in handlers.values():
                    if recovery and isinstance(handler, Speedtest):
                        if not speedtest_binary():
                            speedtest_package(arch)
                    else:
                        handler.preflight_sources()
                if recovery:
                    check_recovery_ports(recovery, initial)
                    event(recovery_ready=True)
                    if sys.stdin.buffer.readline().strip() != b"RECOVERY OK":
                        raise RuntimeError(tr("Восстановление не подтверждено.", "Recovery was not confirmed."))
                    check_recovery_ports(recovery, initial)
            if not prepare_ssh(req, ports, provider_accounts):
                return
            event(phase="firewall", progress=tr(
                "Проверка правил доступа SetupVPS для IPv4 и IPv6",
                "Checking SetupVPS access rules for IPv4 and IPv6",
            ))
            hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip()
            secure_ingress(req, ports, hostkey, install_assets=True)
            sys.path.insert(0, TOOL_DIRECTORY)
            atomic(DATA / "public-ip", str(ipaddress.ip_address(req["public_ip"])) + "\n")
            before = prepare_system(st["installation"], arch, speedtest=False)
            if before:
                if req.get("expect_new_boot") == before:
                    raise RuntimeError(
                        tr(
                            "Ядро VPS всё ещё в прежней загрузке. После перезагрузки повторите запуск мастера.",
                            "The VPS is still running the previous boot. Run the installer again after the "
                            "reboot.",
                        )
                    )
                reboot_system(before, hostkey=hostkey)
                return
            event(phase="packages", progress=tr("Установка базовых служб VPS", "Installing base VPS services"))
            with protect_package_firewall(), apt_daily_session():
                packages(distro, suite, arch, None, base_only=True)
            event(progress=tr("Проверка защиты SSH с Fail2ban", "Checking SSH protection with Fail2ban"))
            configure_fail2ban(ports)
            if command("/usr/bin/python3", "-IB", INGRESS, "--verify", quiet=True, check=False):
                secure_ingress(req, ports, hostkey, install_assets=False)
            validate_sshd(Path("/etc/ssh/sshd_config"), ports["ssh"], username)
            record["base_verified"] = True
            atomic(DATA / "applications.json", json.dumps(record))
            apply_applications(handlers, record, ports, adding=False)
            if "panel" not in ports:
                report_ingress(ports, containers=False)
            check_workloads()
            atomic(Path("/etc/setup-vps-install-id"), st["installation"] + "\n", 0o644)
            event(applied=True)


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["--restore-access-boot"]:
            restore_access(boot=True)
        elif len(sys.argv) == 3 and sys.argv[1] == "--restore-access":
            restore_access(sys.argv[2])
        elif len(sys.argv) == 4 and sys.argv[1] == "--change-access":
            change_access(sys.argv[2], sys.argv[3], json.load(sys.stdin.buffer))
            print("OK", flush=True)
        elif len(sys.argv) == 3 and sys.argv[1] == "--restore-ssh":
            restore_ssh(DATA / "ssh-rollback", sys.argv[2])
        elif len(sys.argv) >= 3 and sys.argv[1] == "--update-installed":
            options = sys.argv[3:]
            verify_boot = None
            if len(options) == 2 and options[0] == "--verify-boot":
                verify_boot = str(uuid.UUID(options[1]))
                options = []
            mirror_flags = {"--apt-security-mirror", "--no-apt-security-mirror"}.intersection(options)
            if (len(set(options)) != len(options) or len(mirror_flags) > 1
                    or set(options) - {"--no-speedtest", "--check-services"} - mirror_flags):
                raise ValueError(tr(
                    "Неизвестный параметр обновления настроенного VPS",
                    "Unknown option for updating a configured VPS",
                ))
            update_installed(sys.argv[2], speedtest="--no-speedtest" not in options,
                             check_services="--check-services" in options, verify_boot=verify_boot,
                             apt_security_mirror=("--apt-security-mirror" in mirror_flags) if mirror_flags else None)
        else:
            deploy(json.loads(sys.stdin.buffer.readline()))
    except Exception as exc:  # noqa: BLE001 -- report every remote failure across the SSH protocol
        last = traceback.extract_tb(exc.__traceback__)[-1]
        message = f"{type(exc).__name__}: {exc}"
        location = f"{Path(last.filename).name}:{last.lineno} {last.name}"
        if sys.argv[1:2] == ["--change-access"]:
            print(f"{location}: {message}", file=sys.stderr)
        else:
            event(error=message, location=location)
        sys.exit(1)
