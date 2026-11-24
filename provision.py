"""Provision a Debian or Ubuntu VPS over its authenticated bootstrap connection."""

import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from pathlib import Path
from urllib.error import URLError
from urllib.parse import unquote
from urllib.request import (
    ProxyHandler,
    Request,
    build_opener,
    urlopen,
)

VERSION = "3.11.0"
TAG = "v" + VERSION
IMAGE = "setup-vps/3x-ui:" + VERSION
COMMIT = "c621ba9014a6aa21fd7c9ecf45655e44e24ebf13"
XRAY_VERSION = "26.10.21"
SUBSCRIPTION_PORT = 2096
PROJECT = Path("/root/3x-ui")
DATA = Path("/var/lib/setup-vps")
BOOTSTRAP_SOURCE = globals().get("BOOTSTRAP_SOURCE", b"")
COMPOSE_CLI = ()
SYSTEM_UPDATE_RECORD = Path("/etc/setup-vps-os-update-v1")
SSH_READY = Path("/etc/setup-vps-ssh-id")
ACCESS_BOOT_UNIT = Path("/etc/systemd/system/setup-vps-access-rollback.service")
SSH_SOCKET_DROPIN = Path("/etc/systemd/system/ssh.socket.d/zz-setup-vps.conf")
INGRESS = "/usr/local/libexec/setup-vps/ingress.py"
SPEEDTEST_HASH = {
    "amd64": "35e084567a6388631fb10cf01e5e0d6b57a67d34ede2b72ba111b3d9164c8b94",
    "arm64": "98e7de9db3bf181d08bc67e647bcfc71349c8014e387289c08e54e5c55d82f37",
}
TOOL_COMMANDS = {
    "vps-port": "vps_ports.py",
    "vps-trojan": "vps_trojan.py",
    "vps-client": "vps_client.py",
}
TOOL_FILES = (*TOOL_COMMANDS.values(), "panel_api.py", "ingress.py")

# Relative destinations are inside the root-owned Compose project.
SERVER_ASSETS = {
    "ingress.py": INGRESS,
    "vpn_security/setup-vps-ingress.service": "/etc/systemd/system/setup-vps-ingress.service",
    "vps_ports.py": "/usr/local/libexec/setup-vps/vps_ports.py",
    "vps_trojan.py": "/usr/local/libexec/setup-vps/vps_trojan.py",
    "vps_client.py": "/usr/local/libexec/setup-vps/vps_client.py",
    "panel_api.py": "/usr/local/libexec/setup-vps/panel_api.py",
    "vpn_security/filter.conf": "vpn_security/filter.conf",
    "vpn_security/fail2ban.local": "vpn_security/fail2ban.local",
    "vpn_security/action.conf": "vpn_security/action.conf",
    "vpn_security/jail.local": "vpn_security/jail.local",
    "vpn_security/firewall.py": "vpn_security/firewall.py",
    "vpn_security/logrotate.conf": "/etc/setup-vps/xray-logrotate.conf",
    "vpn_security/setup-vps-xray-logrotate.service": "/etc/systemd/system/setup-vps-xray-logrotate.service",
    "vpn_security/setup-vps-xray-logrotate.timer": "/etc/systemd/system/setup-vps-xray-logrotate.timer",
}
XRAY_LOG = {
    "access": "/var/log/x-ui/access.log",
    "error": "/var/log/x-ui/error.log",
    "maskAddress": "",
}


def event(**fields):
    print("SETUPVPS " + json.dumps(fields, ensure_ascii=True), flush=True)


def command(*args, data=None, capture=False, quiet=False, check=True, label=None):
    # Command arguments can contain the panel password. Never interpolate argv into errors.
    stream = subprocess.PIPE if capture else (subprocess.DEVNULL if quiet else sys.stderr)
    p = subprocess.run(
        [str(v) for v in args],
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        stdout=stream,
        stderr=subprocess.PIPE
        if quiet and check
        else (subprocess.DEVNULL if quiet else sys.stderr),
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
        details = p.stderr.decode(errors="replace").strip()[-1600:] if p.stderr else ""
        raise RuntimeError(
            f"{label} завершился с кодом {p.returncode}" + (f"\n{details}" if details else "")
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


def install_server_assets(assets, ports, *, system_root=Path("/")):
    if set(assets) != set(SERVER_ASSETS) or not all(
        isinstance(body, str) and body.strip() for body in assets.values()
    ):
        raise ValueError("Неполный комплект файлов для управления портами и Fail2ban")
    PROJECT.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name, destination in SERVER_ASSETS.items():
        path = (
            (system_root / destination[1:])
            if destination.startswith("/")
            else PROJECT / destination
        )
        atomic(path, assets[name], 0o644)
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
        atomic(port_file, f"{ports['inbound']}/tcp\n")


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
        raise ValueError(f"Ожидается обычный файл SetupVPS: {path}")
    return path.read_bytes() if path.is_file() else None


def stage_tools(lib, sources):
    manifest = json.dumps(tool_hashes(sources), sort_keys=True).encode("ascii")
    release = lib / (".tools-" + hashlib.sha256(manifest).hexdigest())
    if release.exists():
        if (release.is_symlink() or not release.is_dir()
                or {p.name: read_tool(p) for p in release.iterdir()}
                != {n: b for n, b in sources.items() if b is not None}):
            raise ValueError(f"Повреждён сохранённый комплект утилит {release.name}")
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
            "Для vps-port настройте или восстановите управляемый firewall SetupVPS. "
            "Не найдены файлы " + ", ".join(missing) + "."
        )
    address_file = DATA / "public-ip"
    try:
        address = (system_root / address_file.relative_to("/")).read_text(encoding="ascii")
        ipaddress.ip_address(address.strip())
    except (OSError, ValueError):
        issues.append(f"Для vps-client запишите IP установки одной строкой в {address_file}.")
    # vps-trojan uses this fixed root PATH, including for its show command.
    search_dirs = ("usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin")
    search_path = os.pathsep.join(str(system_root / folder) for folder in search_dirs)
    if not shutil.which("qrencode", path=search_path):
        issues.append("Для vps-trojan установите пакет qrencode.")
    if issues:
        raise ValueError("Обновление утилит остановлено до замены файлов.\n" + "\n".join(issues))


def update_tool_files(assets, *, system_root=Path("/")):
    if set(assets) != set(TOOL_FILES):
        raise ValueError("Неполный или неизвестный комплект утилит SetupVPS")
    wanted = {}
    for name in TOOL_FILES:
        body = assets[name]
        if not isinstance(body, str) or not body.strip():
            raise ValueError(f"Пустой модуль {name}")
        compile(body, name, "exec")
        wanted[name] = body.encode("utf8")

    lib = (system_root / INGRESS.lstrip("/")).parent
    sbin = system_root / "usr/local/sbin"
    pointer = lib / ".tools-current"
    active = read_tool(pointer)
    if active and not re.fullmatch(rb"\.tools-[0-9a-f]{64}\n", active):
        raise ValueError("Повреждён указатель версии утилит SetupVPS")
    entries = {name: read_tool(lib / name) for name in TOOL_FILES}
    before = dict(entries)
    for name, body in entries.items():
        if body == TOOL_LOADER:
            if not active:
                raise ValueError("Отсутствует указатель версии утилит SetupVPS")
            before[name] = read_tool(lib / active.decode("ascii").strip() / name)

    wrappers = {}
    missing_commands = []
    for command_name, module in TOOL_COMMANDS.items():
        path = sbin / command_name
        body = read_tool(path)
        if body is None:
            missing_commands.append(module)
        wrapper = tool_wrapper(module)
        if body is not None and body != wrapper:
            # The first installer delivered vps-port as a standalone Python script.
            if command_name == "vps-port" and body.startswith(
                b'#!/usr/bin/python3\n"""Manage the VPN port publications of the local SetupVPS Compose project."""\n'
            ):
                before[module] = body
            else:
                raise ValueError(f"Файл {path} отличается от команды SetupVPS")
        if body != wrapper or (os.name == "posix" and not os.access(path, os.X_OK)):
            wrappers[path] = wrapper

    before_hashes = tool_hashes(before)
    before_hashes.update(dict.fromkeys(missing_commands))
    event(tools_before=before_hashes)
    check_tool_requirements(system_root)
    installed = before
    if before != wanted or wrappers:
        lib.mkdir(parents=True, exist_ok=True, mode=0o755)
        next_release = stage_tools(lib, wanted)
        previous_release = stage_tools(lib, before)
        # An interrupted migration still resolves every existing command to its old source.
        if active != previous_release:
            atomic(pointer, previous_release, 0o644)
        for name in TOOL_FILES:
            if entries[name] != TOOL_LOADER:
                atomic(lib / name, TOOL_LOADER, 0o644)
        for path, wrapper in wrappers.items():
            atomic(path, wrapper, 0o755)
        atomic(pointer, next_release, 0o644)
        current_dir = lib / pointer.read_text(encoding="ascii").strip()
        installed = {name: read_tool(current_dir / name) for name in TOOL_FILES}
        if installed != wanted:
            raise ValueError("Не удалось сверить установленные версии утилит")
    event(tools_after=tool_hashes(installed))


def update_server_tools(request):
    import fcntl

    installation = str(uuid.UUID(request["installation"]))
    if os.geteuid() != 0:
        raise ValueError("Для обновления утилит нужны права root")
    with (DATA / "install.lock").open("r+b") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("На VPS уже работает мастер или команда SetupVPS") from None
        if ((DATA / "installation").read_text().strip() != installation
                or Path("/etc/setup-vps-install-id").read_text().strip() != installation
                or (DATA / "username").read_text().strip() != request["username"]):
            raise ValueError("Не подтверждены завершённая установка и её пользователь")
        update_tool_files(request["tools"])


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


def compose(*args, **kwargs):
    if not COMPOSE_CLI:
        raise RuntimeError("Команда Docker Compose ещё не определена")
    return command(
        *compose_project(COMPOSE_CLI, PROJECT, "3x-ui"),
        *args,
        label=" ".join((*COMPOSE_CLI, args[0])),
        **kwargs,
    )


def valid_server_ports(ports, initial):
    return (
        isinstance(ports, dict)
        and ports.keys() == {"ssh", "panel", "inbound"}
        and all(type(port) is int and 1 <= port <= 65535 for port in ports.values())
        and min(ports["ssh"], ports["panel"]) >= 10001
        and len(set(ports.values())) == 3
        and initial not in ports.values()
        and ports["inbound"] != SUBSCRIPTION_PORT
    )


def assigned_ports(path, initial, vpn_port=None):
    if path.exists():
        ports = json.loads(path.read_text())
        if not valid_server_ports(ports, initial):
            raise ValueError("Invalid saved port configuration")
        if vpn_port is not None and ports["inbound"] != vpn_port:
            raise ValueError(f"На VPS уже сохранён порт VPN {ports['inbound']}/tcp.")
        return ports
    if vpn_port == SUBSCRIPTION_PORT:
        raise ValueError(f"{vpn_port}/tcp уже используется для подписок 3x-ui.")
    # Prefer ports below the Linux ephemeral range. Reject existing IPv4 or IPv6 listeners.
    ports = {}
    for role in ("inbound", "ssh", "panel"):
        fixed = role == "inbound" and vpn_port is not None
        candidates = (
            (vpn_port,) if fixed else (10001 + secrets.randbelow(21999) for _ in range(256))
        )
        for port in candidates:
            if not 1 <= port <= 65535 or port == initial or port in ports.values():
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("0.0.0.0", port))
                if socket.has_ipv6:
                    try:
                        v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                    except OSError:
                        v6 = None
                    if v6 is not None:
                        with v6:
                            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                            try:
                                v6.bind(("::", port))
                            except OSError as e:
                                import errno

                                if e.errno not in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                                    raise
            except OSError:
                continue
            ports[role] = port
            break
        else:
            if fixed:
                raise ValueError(f"Не удалось занять порт VPN {vpn_port}/tcp.")
            raise RuntimeError("Cannot allocate a free TCP port for " + role)
    atomic(path, json.dumps(ports))
    return ports


def normalize_panel_path(path):
    if not isinstance(path, str) or not path:
        raise ValueError("Не указан путь панели 3x-ui.")
    if path == "/":
        return path
    # Decode per segment so an encoded slash cannot become a path separator.
    segments = [unquote(segment) for segment in path.strip("/").split("/")]
    if "//" in path or any(
        segment in (".", "..") or not re.fullmatch(r"[A-Za-z0-9._~-]+", segment)
        for segment in segments
    ):
        raise ValueError(
            "Некорректный путь панели 3x-ui. Используйте латинские буквы, цифры, -, _, . и ~. "
            "Разделяйте сегменты одним /, исключите сегменты . и .."
        )
    return "/" + "/".join(segments) + "/"


def saved_panel_path(state):
    return normalize_panel_path(state.get("panel_path"))


def panel_settings(port, base_path):
    return {
        "webListen": "0.0.0.0",
        "webDomain": "127.0.0.1",
        "webPort": port,
        "webBasePath": base_path,
        "sessionMaxAge": 360,
        "trustedProxyCIDRs": "127.0.0.1/32,::1/128",
        "panelOutbound": "",
        "pageSize": 25,
        "restartXrayOnClientDisable": True,
        "subEnable": True,
        "subPort": SUBSCRIPTION_PORT,
    }


def configure_panel(panel, port, base_path):
    desired = panel_settings(port, base_path)
    settings = panel.request("panel/api/setting/all", {})
    if any(settings.get(k) != v for k, v in desired.items()):
        settings.update(desired)
        panel.request("panel/api/setting/update", settings)
        return True
    return False


def configure_access_log(panel):
    response = panel.request("panel/api/xray/", {})
    settings = json.loads(response) if isinstance(response, str) else response
    template = settings["xraySetting"]
    log = template.setdefault("log", {})
    if all(log.get(key, "") == value for key, value in XRAY_LOG.items()):
        return
    log.update(XRAY_LOG)
    panel.request(
        "panel/api/xray/update",
        {"xraySetting": json.dumps(template), "outboundTestUrl": settings["outboundTestUrl"]},
        form=True,
    )


def swap_active():
    return (
        "/swapfile"
        in command("swapon", "--show=NAME", "--noheadings", "--raw", capture=True).splitlines()
    )


SWAP_LINE = "/swapfile none swap sw 0 0"
SWAP_SIZE = 2 * 1024**3


def create_swap():
    marker = DATA / "swap-owned.json"
    path = Path("/swapfile")
    fstab = Path("/etc/fstab")
    if marker.exists():
        own = json.loads(marker.read_text())
        if path.is_symlink() or not path.is_file():
            raise RuntimeError("Temporary swap file changed; inspect /swapfile")
        st = path.stat()
        if [st.st_dev, st.st_ino] != own["id"]:
            raise RuntimeError("Temporary swap file changed; inspect /swapfile")
    else:
        # swapon reports usable bytes, excluding the header page (up to 64 KiB on arm64).
        sizes = command("swapon", "--show=SIZE", "--bytes", "--noheadings", "--raw", capture=True)
        if sum(int(size) for size in sizes.split()) >= SWAP_SIZE - 65536:
            return
        if path.exists() or path.is_symlink():
            if not swap_active():
                raise RuntimeError(
                    "/swapfile already exists and is not active; inspect it before building"
                )
            return
        if any(x.split() and x.split()[0] == "/swapfile" for x in fstab.read_text().splitlines()):
            raise RuntimeError("Existing /swapfile entry in fstab")
        if shutil.disk_usage("/").free < 3 * 1024**3:
            raise RuntimeError("Insufficient disk space for the 2 GiB swap file and build")
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as f:
            st = os.fstat(f.fileno())
            atomic(marker, json.dumps({"id": [st.st_dev, st.st_ino]}))
    if not swap_active():
        with path.open("r+b") as f:
            if command("findmnt", "-n", "-o", "FSTYPE", "-T", path, capture=True) == "btrfs":
                # Btrfs only accepts the NOCOW attribute before data is allocated.
                # This file may still contain data from an interrupted earlier build.
                f.truncate(0)
                command("chattr", "+C", path)
            subprocess.run(
                ["dd", "if=/dev/zero", "bs=1M", "count=2048", "status=none"],
                stdout=f,
                check=True,
            )
            f.truncate(SWAP_SIZE)
        command("mkswap", path, quiet=True)
        command("swapon", path)
    content = fstab.read_text()
    if SWAP_LINE not in content.splitlines():
        atomic(fstab, content.rstrip("\n") + "\n" + SWAP_LINE + "\n", fstab.stat().st_mode & 0o777)


def remove_swap():
    marker = DATA / "swap-owned.json"
    if not marker.exists():
        return
    path = Path("/swapfile")
    owned = json.loads(marker.read_text())
    if not path.exists() and owned.get("cleanup"):
        marker.unlink()
        return
    st = path.lstat()
    if owned["id"] != [st.st_dev, st.st_ino]:
        raise RuntimeError("Swap ownership changed; cleanup stopped")
    owned["cleanup"] = True
    atomic(marker, json.dumps(owned))
    if swap_active():
        command("swapoff", path)
    fstab = Path("/etc/fstab")
    original = fstab.read_text().splitlines(keepends=True)
    atomic(
        fstab,
        "".join(x for x in original if x.rstrip("\r\n") != SWAP_LINE),
        fstab.stat().st_mode & 0o777,
    )
    path.unlink()
    marker.unlink()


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
            f"Обнаружена ОС {distro} {version}. Поддерживаются Ubuntu и Debian с APT и systemd."
        )
    suite = (fields.get("UBUNTU_CODENAME") if distro == "ubuntu" else None) or fields.get(
        "VERSION_CODENAME", ""
    )
    if not re.fullmatch(r"[a-z][a-z0-9-]*", suite):
        raise RuntimeError(
            f"{distro} {version}: в os-release отсутствует корректное кодовое имя выпуска"
        )
    return distro, version, suite


def major_version(version):
    match = re.match(r"(?:\d+:)?v?(\d+)(?:\.|$)", version or "")
    return int(match.group(1)) if match else 0


def compose_probe(cli, template, *, check_engine=True):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        atomic(root / "compose.yaml", template)
        atomic(root / ".env", "POSTGRES_PASSWORD=probe\nPANEL_PORT=32001\nXRAY_PORT=32002\n")
        prefix = compose_project(cli, root, "setup-vps-preflight")
        # vps-port reads normalized publications in Compose JSON.
        command(*prefix, "config", "--format", "json", quiet=True)
        if check_engine:
            command(*prefix, "ps", "-q", quiet=True)


def find_compose(template=None, *, check_engine=True):
    for cli in (("docker", "compose"), ("docker-compose",)):
        if shutil.which(cli[0]):
            try:
                version = command(*cli, "version", "--short", capture=True, quiet=True)
            except RuntimeError:
                continue
            if major_version(version) < 2:
                if major_version(version) == 1:
                    event(
                        info=f"Обнаружен {' '.join(cli)} {version}. Для проекта нужен Compose 2 или новее."
                    )
                continue
            if template is not None:
                try:
                    compose_probe(cli, template, check_engine=check_engine)
                except RuntimeError as exc:
                    event(
                        info=f"{' '.join(cli)} {version}: проверка совместимости не прошла. {exc}"
                    )
                    continue
            return cli, version
    return None


def apt_candidate(name):
    detail = command("apt-cache", "policy", name, capture=True, quiet=True)
    candidate = re.search(r"^\s*Candidate:\s*(\S+)", detail, re.MULTILINE)
    return candidate[1] if candidate and candidate[1] != "(none)" else None


def pick_package(names, minimum=1):
    return next((name for name in names if major_version(apt_candidate(name)) >= minimum), None)


def installed(name):
    value = command(
        "dpkg-query", "-W", "-f=${db:Status-Status}", name, capture=True, quiet=True, check=False
    )
    return value == "installed"


def boot_id():
    return str(uuid.UUID(Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def speedtest_version():
    version = command("/usr/bin/speedtest", "--version", capture=True).splitlines()
    if not version or "Speedtest by Ookla" not in version[0]:
        raise RuntimeError("Команда /usr/bin/speedtest не подтвердила версию Ookla CLI")
    return version[0]


@contextlib.contextmanager
def apt_daily_session():
    """Share apt.systemd.daily's own lock while running a batch of package operations."""
    import fcntl

    setting = command("apt-config", "shell", "StateDir", "Dir::State/d", capture=True)
    (assignment,) = shlex.split(setting)
    state_dir = Path(assignment.split("=", 1)[1])
    with (state_dir / "daily_lock").open("ab") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            event(info="Система автоматически обновляет пакеты. Мастер продолжит после завершения.")
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def change_packages(*args, before_ssh=False):
    # Other package managers may also use dpkg independently of the daily service.
    apt = ("apt-get", "-o", "DPkg::Lock::Timeout=-1")
    if before_ssh:
        command("env", "NEEDRESTART_SUSPEND=1", *apt, *args, label="Установка пакетов до сохранения SSH")
    else:
        command(*apt, *args)


def install_before_ssh(*packages):
    # APT supplies the actual archives to this hook under its frontend lock, before dpkg.
    # An upgrade of an active nftables.service may reload the provider's entire ruleset.
    guard = r'''import subprocess
import sys

protected = ("nftables", "ufw", "iptables", "openssh-server")
query = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${db:Status-Status}\n", *protected],
                       text=True, capture_output=True)
if query.returncode not in (0, 1):  # 1 also means that a requested package is absent.
    sys.exit("Не удалось проверить состояние пакетов SSH и сетевого экрана.")
states = dict(line.split() for line in query.stdout.splitlines())
for name, state in states.items():
    if state not in ("not-installed", "config-files", "installed"):
        sys.exit(f"До сохранения SSH требуется завершить настройку пакета {name} ({state}).")
for archive in sys.stdin:
    name = subprocess.check_output(["dpkg-deb", "-f", archive.rstrip("\n"), "Package"], text=True).strip()
    if states.get(name) == "installed" or (name == "nftables" and
            subprocess.run(["systemctl", "is-active", "--quiet", "nftables.service"]).returncode == 0):
        sys.exit(f"До сохранения SSH и правил firewall APT требует изменить {name}. Проверьте пакет через консоль VPS.")
'''
    hook = "/usr/bin/python3 -IB -c " + shlex.quote(guard)
    change_packages(
        "-yq", "--no-upgrade", "--no-remove", "--no-install-recommends", "-o", "DPkg::Pre-Install-Pkgs::=" + hook,
        "install", *packages, before_ssh=True,
    )


def install_speedtest(arch):
    if installed("speedtest"):
        return
    if not installed("ca-certificates"):
        change_packages("-y", "--no-remove", "install", "ca-certificates")
    # Ookla publishes these .deb files with ca-certificates as their only dependency.
    filename = f"speedtest_1.2.0.84-1.ea6b6773cf_{arch}.deb"
    url = (
        f"https://packagecloud.io/ookla/speedtest-cli/packages/ubuntu/jammy/{filename}/download.deb"
    )
    with urlopen(url, timeout=60) as response:
        package = response.read(4 * 1024 * 1024 + 1)
    if hashlib.sha256(package).hexdigest() != SPEEDTEST_HASH[arch]:
        raise RuntimeError("SHA-256 пакета Ookla Speedtest не совпадает с опубликованным издателем")
    with tempfile.TemporaryDirectory(prefix="setup-vps-speedtest-") as temp:
        folder = Path(temp)
        folder.chmod(0o755)  # APT's _apt user must be able to read the public .deb.
        deb = folder / filename
        deb.write_bytes(package)
        deb.chmod(0o644)
        change_packages("-y", "--no-remove", "install", str(deb))


def wait_for_apt_lists(path):
    import fcntl

    # APT uses a POSIX write lock. Wait on that inode, then close it before apt-get retries.
    with contextlib.suppress(FileNotFoundError), Path(path).open("rb") as lock:
        fcntl.lockf(lock, fcntl.LOCK_SH)


def update_apt_indexes(*options):
    # DPkg::Lock::Timeout does not cover APT's separate package-list lock.
    while True:
        try:
            output = command("apt-get", *options, "update", quiet=True, capture=True)
            if output:
                print(output, file=sys.stderr, flush=True)
            return
        except RuntimeError as exc:
            message = str(exc)
            lock = re.search(r"Could not get lock (/[^\r\n]+?/lock)(?:\. | - )[^\r\n]*", message)
            if not lock or not any(
                text in lock[0] for text in ("held by process", "Resource temporarily unavailable")
            ):
                raise
            print(f"Waiting for cache lock: {lock.group()}", file=sys.stderr, flush=True)
            wait_for_apt_lists(lock[1])


def prepare_system(installation, arch):
    """Return the boot that must end, or None after a verified reboot."""
    current = boot_id()
    if SYSTEM_UPDATE_RECORD.exists():
        record = SYSTEM_UPDATE_RECORD.read_text().splitlines()
        if len(record) != 2 or record[0] != installation:
            raise ValueError("Запись об обновлении ОС принадлежит другой установке или повреждена")
        before = str(uuid.UUID(record[1]))
        if before != current:
            event(info=speedtest_version())
            event(system_ready=current)
            return None
        return current
    os.environ.update(
        DEBIAN_FRONTEND="noninteractive",
        NEEDRESTART_MODE="l",
        UCF_FORCE_CONFFOLD="1",
        APT_LISTCHANGES_FRONTEND="none",
    )
    event(progress="Обновление индексов APT")
    with apt_daily_session():
        update_apt_indexes("-o", "APT::Update::Error-Mode=any")
        event(progress="Обновление установленных пакетов ОС (apt upgrade)")
        change_packages(
            "-o",
            "Dpkg::Options::=--force-confold",
            "-y",
            "--with-new-pkgs",
            "--no-remove",
            "upgrade",
        )
        event(progress="Установка и проверка Ookla Speedtest CLI")
        install_speedtest(arch)
    event(info=speedtest_version())
    atomic(SYSTEM_UPDATE_RECORD, f"{installation}\n{current}\n", 0o644)
    return current


def reboot_system(before, confirm):
    event(progress="Перезагрузка VPS после обновления ОС")
    event(reboot=before)
    if confirm and sys.stdin.buffer.readline().strip() != b"REBOOT OK":
        raise RuntimeError("ПК не подтвердил сохранение состояния перед перезагрузкой")
    command("systemctl", "--no-block", "reboot")


def update_installed(installation):
    """Run as root via su on a previously verified, key-only VPS."""
    import fcntl

    print("SETUPVPS-ROOT-READY", flush=True)
    installation = str(uuid.UUID(installation))
    if (
        os.geteuid() != 0
        or (DATA / "installation").read_text().strip() != installation
        or Path("/etc/setup-vps-install-id").read_text().strip() != installation
    ):
        raise ValueError("Идентификатор настроенного VPS или права root не подтверждены")
    os.environ.update(
        LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    with (DATA / "install.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        arch = command("dpkg", "--print-architecture", capture=True)
        if arch not in SPEEDTEST_HASH:
            raise RuntimeError(f"Архитектура {arch} не поддерживается")
        before = prepare_system(installation, arch)
        if before:
            reboot_system(before, confirm=False)


def add_docker_repository(distro, suite, arch):
    base = f"https://download.docker.com/linux/{distro}"
    indexes = command("apt-get", "indextargets", "--format", "$(SITE) $(RELEASE)", capture=True)
    if f"{base} {suite}" in indexes.splitlines():
        return
    if not installed("ca-certificates"):
        install_before_ssh("ca-certificates")
    try:
        with urlopen(Request(f"{base}/dists/{suite}/InRelease", method="HEAD"), timeout=20):
            pass
        with urlopen(f"{base}/gpg", timeout=20) as response:
            key = response.read(65537)
        if len(key) > 65536 or not key.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"):
            raise RuntimeError("Некорректный открытый ключ репозитория Docker")
    except (OSError, URLError) as exc:
        raise RuntimeError(
            f"Не удалось открыть официальный APT-репозиторий Docker для {distro}/{suite} ({arch}): {exc}"
        ) from exc
    keyfile = Path("/etc/apt/keyrings/setup-vps-docker.asc")
    source = Path("/etc/apt/sources.list.d/setup-vps-docker.list")
    entry = f"deb [arch={arch} signed-by={keyfile}] {base} {suite} stable\n"
    if (
        source.is_symlink()
        or keyfile.is_symlink()
        or (source.exists() and source.read_text() != entry)
    ):
        raise RuntimeError(f"Неожиданная конфигурация APT в {source} или {keyfile}")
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
            "-o",
            "APT::Update::Error-Mode=any",
        )
    except (OSError, RuntimeError):
        if not existing_source:
            source.unlink(missing_ok=True)
        if old_key is None:
            keyfile.unlink(missing_ok=True)
        else:
            atomic(keyfile, old_key, 0o644)
        raise


def check_docker_replacements(plan, selected=(), engine=""):
    removed = set(re.findall(r"^Remv (\S+)", plan, re.MULTILINE))
    expected = {
        "docker.io",
        "docker-cli",
        "containerd",
        "runc",
        "docker-compose",
        "docker-compose-v2",
        "docker-buildx",
    }
    extra = removed - expected
    if extra:
        raise RuntimeError("APT предлагает удалить сторонние пакеты: " + ", ".join(sorted(extra)))
    if engine and (removed or "docker.io" in selected or "docker-ce" in selected):
        if command("docker", "ps", "-aq", capture=True):
            raise RuntimeError(
                f"На VPS с Docker {engine} есть контейнеры. Для замены движка требуется чистый VPS."
            )
    return removed


def engine_version():
    return command("docker", "version", "--format", "{{.Server.Version}}", capture=True, quiet=True)


def select_docker_packages(distro, suite, arch, template, *, start_service):
    os.environ.pop("DOCKER_CONTEXT", None)
    host = "unix:///var/run/docker.sock"
    os.environ["DOCKER_HOST"] = host
    binary = shutil.which("docker")
    engine = ""
    running = False
    if command("systemctl", "cat", "docker.service", quiet=True, check=False) == 0:
        if start_service:
            command("systemctl", "start", "docker")
        if binary:
            running = start_service or command(
                "systemctl", "is-active", "--quiet", "docker.service", quiet=True, check=False
            ) == 0
            if running:
                engine = engine_version()
            elif shutil.which("dockerd"):
                version = command("dockerd", "--version", capture=True, quiet=True, check=False)
                match = re.match(r"Docker version ([^,\s]+)", version)
                if match:
                    engine = match[1]
    elif binary and Path("/var/run/docker.sock").exists():
        raise RuntimeError("Docker управляется вне docker.service. Требуется системный Docker на новом VPS.")
    if engine:
        event(info=f"Уже установлен Docker Engine {engine}")
    # Even a client-side plugin probe must not activate an idle docker.socket.
    if not running:
        os.environ["DOCKER_HOST"] = "unix:///dev/null"
    try:
        cli = find_compose(template, check_engine=running and major_version(engine) >= 28)
        buildx = bool(binary) and command("docker", "buildx", "version", quiet=True, check=False) == 0
    finally:
        os.environ["DOCKER_HOST"] = host
    selected = docker_packages(distro, suite, arch, engine, cli, buildx)
    return selected, engine if running else "", cli


def docker_packages(distro, suite, arch, engine, cli, buildx):
    has_engine = major_version(engine) >= 28
    if has_engine and cli and buildx:
        return []
    if not installed("docker-ce"):
        native = []
        if not has_engine:
            native.append(pick_package(("docker.io",), 28))
            if apt_candidate("docker-cli"):
                native.append("docker-cli")
        if not cli:
            native.append(pick_package(("docker-compose-v2", "docker-compose"), 2))
        if not buildx:
            native.append("docker-buildx" if apt_candidate("docker-buildx") else None)
        if all(native):
            return native

    required = (
        "docker-ce",
        "docker-ce-cli",
        "containerd.io",
        "docker-compose-plugin",
        "docker-buildx-plugin",
    )

    def have_official():
        return major_version(apt_candidate("docker-ce")) >= 28 and all(
            apt_candidate(name) for name in required[1:]
        )

    if not have_official():
        event(progress=f"Подключение официального репозитория Docker для {distro}/{suite} ({arch})")
        add_docker_repository(distro, suite, arch)
        if not have_official():
            raise RuntimeError(
                f"Для {distro}/{suite} ({arch}) нет полного набора Docker Engine 28+, Compose и Buildx"
            )
    if has_engine and installed("docker-ce"):
        return [
            name
            for name, needed in (
                ("docker-compose-plugin", not cli),
                ("docker-buildx-plugin", not buildx),
            )
            if needed
        ]
    return list(required)


def install_docker_packages(selected, engine):
    if not selected:
        return
    event(progress="Установка пакетов Docker: " + ", ".join(selected))
    plan = command("apt-get", "-s", "install", *selected, capture=True)
    removed = check_docker_replacements(plan, selected, engine)
    change_packages("-yq", *([] if removed else ["--no-remove"]), "install", *selected)


HOST_PACKAGES = (
    "ca-certificates", "git", "openssh-server", "iproute2", "iptables", "ufw",
    "nftables", "fail2ban", "logrotate", "python3-systemd", "qrencode",
)


def preflight_os_packages(distro, suite, arch=None, template=None):
    """Check the installation plan while the provider's SSH login still works."""
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    update_apt_indexes("-o", "APT::Update::Error-Mode=any")
    if distro == "ubuntu" and not all(apt_candidate(p) for p in ("fail2ban", "qrencode")):
        event(progress="Подключение компонента universe в настроенных источниках Ubuntu")
        if not shutil.which("add-apt-repository"):
            install_before_ssh("software-properties-common")
        command("add-apt-repository", "-y", "-n", "universe")
        update_apt_indexes("-o", "APT::Update::Error-Mode=any")
        missing = [p for p in ("fail2ban", "qrencode") if not apt_candidate(p)]
        if missing:
            raise RuntimeError(f"В источниках Ubuntu {suite} нет пакетов universe: {', '.join(missing)}")

    if arch is None:
        arch = command("dpkg", "--print-architecture", capture=True)
    selected, engine, _ = select_docker_packages(distro, suite, arch, template, start_service=False)
    if distro == "ubuntu" and suite == "focal" and "docker-ce" in selected:
        event(info=f"Ubuntu 20.04 использует архивный Docker CE {apt_candidate('docker-ce')} для focal.")
    plan = command("apt-get", "-s", "install", *HOST_PACKAGES, *selected, capture=True)
    check_docker_replacements(plan, selected, engine)


def packages(distro, suite, arch, template):
    global COMPOSE_CLI
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    update_apt_indexes("-q")
    change_packages(
        "-yq",
        "--no-remove",
        "-o",
        "Dpkg::Options::=--force-confold",
        "install",
        *HOST_PACKAGES,
    )
    selected, engine, cli = select_docker_packages(distro, suite, arch, template, start_service=True)
    install_docker_packages(selected, engine)
    command("systemctl", "enable", "--now", "docker")
    engine = engine_version()
    if major_version(engine) < 28:
        raise RuntimeError(
            f"Docker Engine {engine}: для публикации панели только на loopback требуется 28.0.0+"
        )
    verified = find_compose(template)
    if not verified and cli and selected:
        replacements = docker_packages(distro, suite, arch, engine, None, True)
        if any(name not in selected for name in replacements):
            install_docker_packages(replacements, engine)
            verified = find_compose(template)
    if not verified:
        raise RuntimeError(
            "После установки не найдена рабочая команда docker compose или docker-compose версии 2+"
        )
    COMPOSE_CLI, version = verified
    command("docker", "buildx", "version", quiet=True)
    event(
        info=f"Docker Engine {engine}, Compose {version}. Команда: {' '.join(COMPOSE_CLI)} --profile postgres up -d"
    )


def build_stack(compose_yaml, state, ports):
    event(progress=f"Получение исходников и проверка тега 3x-ui {TAG}")
    PROJECT.mkdir(mode=0o700, parents=True, exist_ok=True)
    src = PROJECT / "src"
    if not src.exists():
        with tempfile.TemporaryDirectory(dir=PROJECT) as tmp:
            checkout = Path(tmp) / "source"
            command(
                "git",
                "clone",
                "--quiet",
                "--branch",
                TAG,
                "--depth",
                "1",
                "https://github.com/MHSanaei/3x-ui.git",
                checkout,
            )
            checkout.rename(src)
    if command("git", "-C", src, "rev-parse", "HEAD", capture=True) != COMMIT:
        raise RuntimeError(
            f"Исходники в {src} отличаются от релиза {TAG}. Проверьте версию установки"
        )
    if command("git", "-C", src, "diff", "--quiet", "HEAD", check=False):
        raise RuntimeError("Tracked 3x-ui source files were modified")
    # Only the Go build subprocess uses HTTP/1.1 for fetching its modules.
    upstream = (src / "Dockerfile").read_bytes()
    if upstream.count(b"RUN go build ") != 1:
        raise RuntimeError("Unexpected build recipe in the pinned tag")
    recipe = upstream.replace(b"RUN go build ", b"RUN GODEBUG=http2client=0 go build -v ")
    atomic(PROJECT / "Dockerfile.setup", recipe)
    compose_file = PROJECT / "compose.yaml"
    if not compose_file.exists() or compose_file.read_text() == "name: 3x-ui\n" + compose_yaml:
        atomic(compose_file, compose_yaml)
    credentials = PROJECT / ".env"
    env = f"POSTGRES_PASSWORD={state['db']}\nPANEL_PORT={ports['panel']}\nXRAY_PORT={ports['inbound']}\n"
    if not credentials.exists():
        atomic(credentials, env)
    if credentials.read_text() != env:
        raise RuntimeError("Deployment environment differs from the saved installation")
    event(progress="Проверка конфигурации Docker Compose")
    compose("config", "--quiet")
    built = DATA / "built"
    if (
        not built.exists()
        or built.read_text() != COMMIT
        or command("docker", "image", "inspect", IMAGE, quiet=True, check=False)
    ):
        event(progress="Подготовка временного swap на 2 ГиБ")
        create_swap()
        incomplete = DATA / "incomplete-image"
        event(progress=f"Сборка Docker-образа 3x-ui {TAG}")
        compose("build", *(["--no-cache"] if incomplete.exists() else []), "3xui")
        event(progress="Проверка версий в собранном образе")
        pattern = XRAY_VERSION.replace(".", "[.]")
        verify = f'test "$(/app/x-ui -v)" = "{VERSION}" && /app/bin/xray-linux-* version | grep -q "^Xray {pattern} "'
        if command(
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "/bin/sh",
            IMAGE,
            "-ec",
            verify,
            quiet=True,
            check=False,
        ):
            atomic(incomplete, COMMIT)
            raise RuntimeError(
                "Incomplete built image; repeat the setup to rebuild without cached layers"
            )
        incomplete.unlink(missing_ok=True)
        atomic(built, COMMIT)
    event(progress="Удаление временного swap после сборки")
    remove_swap()
    start_panel(state, ports)


def wait_database():
    container = compose("ps", "-q", "postgres", capture=True)
    if not container:
        raise RuntimeError("После запуска Compose контейнер PostgreSQL не работает")
    deadline = time.monotonic() + 180
    while True:
        status = command(
            "docker",
            "inspect",
            "--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            container,
            capture=True,
        )
        if status == "running healthy":
            return
        if status not in ("created starting", "running starting") or time.monotonic() >= deadline:
            raise RuntimeError(f"Проверка PostgreSQL: {status} (предел ожидания 180 с)")
        time.sleep(2)


def start_panel(state, ports):
    username = state["username"]
    base_path = saved_panel_path(state)
    event(progress="Запуск PostgreSQL и ожидание готовности")
    compose("up", "-d", "postgres")
    wait_database()
    first = not (DATA / "panel-configured").exists()
    if first:
        event(progress="Создание администратора 3x-ui в PostgreSQL")
        # Keep the password out of Docker's stored command.
        set_admin = (
            'IFS= read -r pw && exec /app/x-ui setting -username "$1" -password "$pw" '
            '-port "$2" -webBasePath "$3" -listenIP 0.0.0.0'
        )
        compose(
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "--entrypoint",
            "/bin/sh",
            "3xui",
            "-c",
            set_admin,
            "setup-vps",
            username,
            str(ports["panel"]),
            base_path,
            data=(state["user_password"] + "\n").encode(),
            quiet=True,
        )
    event(progress="Запуск контейнера 3x-ui и проверка версий")
    compose("up", "-d")
    if first:
        compose("restart", "3xui", quiet=True)
    if compose("exec", "-T", "3xui", "/app/x-ui", "-v", capture=True) != VERSION:
        raise RuntimeError("Unexpected running 3x-ui version")
    core = compose(
        "exec", "-T", "3xui", "/bin/sh", "-ec", "/app/bin/xray-linux-* version", capture=True
    )
    if not core.startswith(f"Xray {XRAY_VERSION} "):
        raise RuntimeError(f"Проверка версии Xray {XRAY_VERSION} не прошла")
    event(progress="Вход в веб-панель и проверка настроек")
    panel = wait_panel(username, state["user_password"], ports["panel"], base_path)
    if first and configure_panel(panel, ports["panel"], base_path):
        compose("restart", "3xui", quiet=True)
        panel = wait_panel(username, state["user_password"], ports["panel"], base_path)
    if first:
        event(progress="Настройка журналов Xray для защиты VPN-подключений")
        configure_access_log(panel)
    settings = panel.request("panel/api/setting/all", {})
    if any(
        settings.get(key) != value
        for key, value in panel_settings(ports["panel"], base_path).items()
    ):
        raise RuntimeError("Panel configuration was not applied")
    event(progress="Проверка администратора панели в PostgreSQL")
    check_database(username)
    event(progress="Проверка журнала работающего Xray и правила Fail2ban")
    verify_security()
    if first:
        atomic(DATA / "panel-configured", COMMIT)


def verify_security():
    # Print only logging settings. The rest of config.json may contain client secrets.
    check = (
        "import json; from pathlib import Path; "
        "log=json.loads(Path('/app/bin/config.json').read_text())['log']; "
        "print(json.dumps({k: log.get(k, '') for k in ('access', 'error', 'maskAddress')}))"
    )
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            raw = compose("exec", "-T", "3xui", "python3", "-c", check, capture=True, quiet=True)
            if json.loads(raw) == XRAY_LOG:
                break
        except (RuntimeError, ValueError):
            pass
        time.sleep(1)
    else:
        raise RuntimeError("Работающая конфигурация Xray не подтвердила пути журналов и полный IP")
    compose("exec", "-T", "3xui", "fail2ban-client", "status", "setup-vps-auth", quiet=True)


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
            f"{username}: требуется обычная учётная запись без административных групп"
        )
    if any(g.gr_name == "users" for g in grp.getgrall()):
        command("usermod", "-aG", "users", username)
    ssh = Path(row.pw_dir) / ".ssh"
    auth = ssh / "authorized_keys"
    if ssh.is_symlink() or auth.is_symlink():
        raise RuntimeError("Unexpected symlink in account SSH path")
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


def wait_panel(username, password, port, base_path):
    from panel_api import Panel

    url = f"http://127.0.0.1:{port}{base_path}"
    for attempt in range(60):
        try:
            with build_opener(ProxyHandler({})).open(url + "csrf-token", timeout=2) as resp:
                if resp.status == 200:
                    break
        except (OSError, URLError):
            pass
        time.sleep(1)
    return Panel(url, username, password)


def check_database(username):
    query = "SELECT current_database() || ':' || username FROM users ORDER BY id"
    result = compose(
        "exec",
        "-T",
        "postgres",
        "psql",
        "-XAtq",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "xui",
        "-d",
        "xui",
        "-c",
        query,
        capture=True,
    )
    if result != f"xui:{username}":
        raise RuntimeError(
            "The PostgreSQL database does not contain the expected 3x-ui administrator"
        )


def check_publications(ports):
    bindings = {}
    for service in ("3xui", "postgres"):
        container = compose("ps", "-q", service, capture=True)
        raw = command(
            "docker",
            "inspect",
            "--format",
            "{{json .NetworkSettings.Ports}}",
            container,
            capture=True,
        )
        bindings[service] = json.loads(raw) or {}
    panel = str(ports["panel"])
    expected = [{"HostIp": "127.0.0.1", "HostPort": panel}]
    if bindings["3xui"].get(panel + "/tcp") != expected or any(bindings["postgres"].values()):
        raise RuntimeError("Unexpected Docker publication of the panel or PostgreSQL")
    manifest = PROJECT / "security/ports/published"
    published = (
        manifest.read_text().splitlines() if manifest.is_file() else [f"{ports['inbound']}/tcp"]
    )
    actual = {key for key, rows in bindings["3xui"].items() if rows}
    if actual != set(published) | {panel + "/tcp"}:
        raise RuntimeError("В 3x-ui обнаружены лишние или отсутствующие публикации Docker")
    for key in published:
        port = key.partition("/")[0]
        listeners = bindings["3xui"].get(key) or []
        if not listeners or not all(
            row["HostIp"] in ("0.0.0.0", "::") and row["HostPort"] == port for row in listeners
        ):
            raise RuntimeError(f"Docker не подтвердил публикацию VPN-порта {key}")


def report_ingress(ports):
    allowed = set((PROJECT / "security/ports/published").read_text().splitlines())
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
    containers = command("docker", "ps", "-q", capture=True).splitlines()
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
    event(info="Разрешены входящие SSH/VPN: " + ", ".join(sorted(allowed)))
    blocked = sorted(observed - allowed - {"68/udp", "546/udp"})
    if blocked:
        event(
            info="Дополнительные слушающие или опубликованные порты, закрытые firewall извне: "
            + ", ".join(blocked)
        )


def wait_key(port, hostkey, final):
    event(check_port=port, host_key=hostkey, final=final)
    if (
        not select.select([sys.stdin.buffer], [], [], 135)[0]
        or sys.stdin.buffer.readline().strip() != b"OK"
    ):
        raise RuntimeError("Workstation did not confirm a new key-only connection")


def configure_fail2ban(ports):
    body = (
        "[sshd]\nenabled = true\nbackend = systemd\n"
        + f"port = {ports['ssh']}\nmaxretry = 3\nfindtime = 600\nbantime = 36000\n"
    )
    atomic(Path("/etc/fail2ban/jail.d/setup-vps.local"), body, 0o644)
    command("systemctl", "enable", "--now", "fail2ban")
    command("systemctl", "restart", "fail2ban")


def validate_sshd(conf, ssh_port, username):
    command("/usr/sbin/sshd", "-t", "-f", conf)
    source = os.environ["SSH_CONNECTION"].split()
    for user in (username, "root"):
        spec = f"user={user},host={source[0]},addr={source[0]},laddr={source[2]},lport={ssh_port}"
        output = command("/usr/sbin/sshd", "-T", "-f", conf, "-C", spec, capture=True)
        lines = set(output.splitlines())
        expected = {
            f"port {ssh_port}",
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
            raise RuntimeError("Unexpected effective SSH authentication settings")


def ssh_config_text(auth_file, ssh_port, username):
    return (
        f"Port {ssh_port}\nInclude {auth_file}\nPermitRootLogin no\nPubkeyAuthentication yes\n"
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
    raise RuntimeError("sshd не сообщил параметр отключения клавиатурной аутентификации")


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
                raise RuntimeError("Temporary SSH listener did not start")
            wait_key(port, hostkey, final=False)
        finally:
            command("systemctl", "stop", unit + ".service", quiet=True, check=False)


@contextlib.contextmanager
def transaction_lock(folder):
    import fcntl

    with (folder / "guard.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def reload_ssh(socket_active, *, boot=False):
    command("systemctl", "daemon-reload")
    ctl = ("systemctl",)
    if boot:
        units = ("ssh.socket", "ssh.service") if socket_active else ("ssh.service",)
        if all(
            command("systemctl", "show", "-p", "ActiveState", "--value", unit, capture=True) == "inactive"
            for unit in units
        ):
            return  # The normal boot jobs will use the restored configuration.
        # On a retry SSH may have already started. Its units are ordered after this recovery job.
        ctl = ("systemctl", "--job-mode=ignore-dependencies")
    if not socket_active:
        command(*ctl, "restart", "ssh.service")
        return
    # Read the loaded unit even when a failed cutover left the socket inactive.
    accept = command("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True)
    if accept == "yes":
        # Per-connection ssh@.service units coexist with the socket; ssh.service conflicts.
        command(*ctl, "restart", "ssh.socket")
        return
    if accept != "no":
        raise RuntimeError("Не удалось определить параметр Accept для ssh.socket")
    service_active = (
        command("systemctl", "is-active", "--quiet", "ssh.service", quiet=True, check=False) == 0
    )
    # Release both copies of the listener even if a connection just activated ssh.service.
    command(*ctl, "stop", "ssh.socket", "ssh.service")
    command(*ctl, "start", "ssh.socket")
    if service_active:
        command(*ctl, "start", "ssh.service")


def cloud_shells(manifest):
    if "cloud_shells" in manifest:
        return manifest["cloud_shells"]
    return {"ubuntu": manifest["ubuntu_shell"]} if manifest.get("ubuntu_shell") else {}


def ssh_secured(installation):
    if not SSH_READY.exists():
        return False
    if SSH_READY.read_text().strip() != installation:
        raise ValueError("Подтверждение SSH принадлежит другой установке")
    return True


def restore_ssh_settings(record):
    for name, original in record["files"].items():
        path = Path(name)
        if original is None:
            path.unlink(missing_ok=True)
        else:
            atomic(path, base64.b64decode(original[0]), original[1])
    for user, shell in cloud_shells(record).items():
        command("usermod", "--shell", shell, user)
    if "root_hash" in record:
        command("chpasswd", "-e", data=("root:" + record["root_hash"] + "\n").encode(), quiet=True)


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
        reload_ssh(manifest["socket"])
        atomic(folder / "restored", token)
        if manifest.pop("root_hash", None) is not None:
            atomic(folder / "manifest.json", json.dumps(manifest))


def arm_access_rollback(request, paths=(), socket_active=None, shells=None):
    folder = DATA / "access-rollback"
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    journal = folder / "pending.json"
    token = secrets.token_hex(8)
    recovery = folder / "recover.py"
    with transaction_lock(folder):
        if journal.exists():
            raise RuntimeError("Предыдущее переключение доступа ещё не завершено")
        if socket_active is None and not ssh_secured(request["state"]["installation"]):
            raise RuntimeError("SSH уже был возвращён к исходной конфигурации")
        originals = {}
        for path in paths:
            if path.is_symlink():
                raise RuntimeError("Unexpected symlink at " + str(path))
            originals[str(path)] = (
                [base64.b64encode(path.read_bytes()).decode(), path.stat().st_mode & 0o777]
                if path.exists() else None
            )
        atomic(recovery, BOOTSTRAP_SOURCE)
        atomic(folder / "ingress.py", request["server_assets"]["ingress.py"])
        (folder / "firewall.json").unlink(missing_ok=True)
        command("/usr/bin/python3", "-IB", folder / "ingress.py", "--snapshot", folder)
        unit = (
            "[Unit]\nDescription=Restore unconfirmed SetupVPS SSH and firewall settings\n"
            "DefaultDependencies=no\nAfter=local-fs.target nftables.service systemd-sysctl.service\n"
            "Before=sysinit.target network-pre.target ufw.service "
            "setup-vps-ingress.service ssh.socket ssh.service\n"
            f"ConditionPathExists={journal}\n\n"
            "[Service]\nType=oneshot\n"
            f"ExecStart=/usr/bin/python3 -IB {recovery} --restore-access-boot\n"
            "Restart=on-failure\nRestartSec=10s\n\n[Install]\nWantedBy=sysinit.target\n"
        )
        if not ACCESS_BOOT_UNIT.is_file() or ACCESS_BOOT_UNIT.read_text() != unit:
            atomic(ACCESS_BOOT_UNIT, unit, 0o644)
            command("systemctl", "daemon-reload")
        command("systemctl", "enable", ACCESS_BOOT_UNIT.name)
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
            raise RuntimeError("Проверка доступа истекла. Повторите установку со входа провайдера.")
        yield journal, record


def finish_access_journal(journal):
    # A reboot must see either a replayable journal or all of the confirmed/restored settings.
    command("sync")
    journal.unlink()
    sync_directory(journal.parent)


def restore_access(token=None, *, boot=False):
    folder = DATA / "access-rollback"
    journal = folder / "pending.json"
    try:
        current = json.loads(journal.read_bytes())["id"]
    except FileNotFoundError:
        return
    if token is not None and token != current:
        return
    # Fence late launches before trying the lock held by a potentially stuck worker.
    # A delayed watchdog can only stop workers belonging to its own transaction.
    stopping = folder / ("stopping-" + current)
    stopping.touch(mode=0o600)
    if not boot:
        command("systemctl", "stop", f"setup-vps-change-{current}-*.service")
    with transaction_lock(folder):
        record = json.loads(journal.read_bytes()) if journal.exists() else {}
        if record.get("id") != current:
            stopping.unlink(missing_ok=True)
            return
        if not boot:
            # Killing systemctl in the worker does not cancel jobs it sent to PID 1.
            units = {"ufw.service", "setup-vps-ingress.service"}
            if record["socket"] is not None:
                units.update(("ssh.service", "ssh.socket"))
            jobs = command("systemctl", "list-jobs", "--no-legend", "--full", "--plain", capture=True)
            pending = {
                fields[1] for fields in map(str.split, jobs.splitlines())
                if len(fields) >= 2 and fields[1] in units
            }
            if pending:
                command("systemctl", "--job-mode=ignore-dependencies", "stop", *sorted(pending))
        restore_ssh_settings(record)
        try:
            command(
                "/usr/bin/python3", "-IB", folder / "ingress.py",
                "--restore-boot" if boot else "--restore", folder,
            )
        finally:
            if record["socket"] is not None:
                reload_ssh(record["socket"], boot=boot)
        finish_access_journal(journal)
        stopping.unlink(missing_ok=True)


def run_access_change(token, action, **options):
    # Only the worker holds guard.lock while changing settings. Stop kills its entire
    # control group, including ingress.py, ufw and any children, even if SSH drops.
    completed = command(
        "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
        "--unit", f"setup-vps-change-{token}-{action}",
        "--property=RuntimeMaxSec=4min", "--property=TimeoutStopSec=5s",
        "--property=KillMode=control-group", "--setenv=LC_ALL=C", "--setenv=PATH=" + os.environ["PATH"],
        "--setenv=SSH_CONNECTION=" + os.environ.get("SSH_CONNECTION", ""),
        "/usr/bin/python3", "-IB", DATA / "access-rollback" / "recover.py",
        "--change-access", token, action, data=json.dumps(options).encode(), capture=True,
    )
    if completed != "OK":
        raise RuntimeError("Этап переключения доступа прерван")


def change_access(token, action, options):
    with access_step(token) as (journal, record):
        if action == "allow-ssh":
            command("ufw", "prepend", "allow", f"{options['port']}/tcp")
        elif action == "switch-ssh":
            port, username = options["port"], options["username"]
            main = Path("/etc/ssh/sshd_config")
            auth = Path("/etc/ssh/sshd_config.d/40-cloud-init.conf")
            atomic(auth, auth_rules(), 0o644)
            atomic(main, ssh_config_text(auth, port, username), 0o644)
            if record["socket"]:
                binds = f"[Socket]\nListenStream=\nListenStream=0.0.0.0:{port}\n"
                inet6 = Path("/proc/net/if_inet6")
                if inet6.exists() and inet6.read_text().strip():
                    binds += f"ListenStream=[::]:{port}\nBindIPv6Only=ipv6-only\n"
                atomic(SSH_SOCKET_DROPIN, binds, 0o644)
            validate_sshd(main, port, username)
            reload_ssh(record["socket"])
        elif action == "handoff":
            shadow = command("getent", "shadow", "root", capture=True, quiet=True).split(":")
            if len(shadow) != 9 or shadow[0] != "root":
                raise RuntimeError("Не удалось подготовить откат учётной записи root")
            atomic(journal, json.dumps(dict(record, root_hash=shadow[1])))
            for user in cloud_shells(record):
                command("usermod", "--shell", "/usr/sbin/nologin", user)
            command("chpasswd", data=("root:" + options["root"] + "\n").encode(), quiet=True)
            atomic(SSH_READY, record["installation"] + "\n", 0o644)
        elif action == "firewall":
            ports = options["ports"]
            if options["assets"] is not None:
                install_server_assets(options["assets"], ports)
                command("systemctl", "daemon-reload")
            command("ufw", "prepend", "allow", f"{ports['ssh']}/tcp")
            command("/usr/bin/python3", "-IB", INGRESS, "--install")
        else:
            raise ValueError("Неизвестный этап переключения доступа")


def secure_ingress(request, ports, hostkey, *, install_assets):
    journal = DATA / "access-rollback" / "pending.json"
    if journal.exists():
        record = json.loads(journal.read_bytes())
        if record["installation"] != request["state"]["installation"]:
            raise RuntimeError("Журнал доступа принадлежит другой установке")
        token = record["id"]
        with access_step(token):
            # A resumed transition must use the current rollback code with its original snapshot.
            helpers = {
                "ingress.py": request["server_assets"]["ingress.py"].encode("utf-8"),
                "recover.py": BOOTSTRAP_SOURCE,
            }
            for name, content in helpers.items():
                helper = journal.with_name(name)
                if not helper.is_file() or helper.read_bytes() != content:
                    atomic(helper, content)
    else:
        # Covers existing installations, the first run after reboot, and repairs after Docker starts.
        token = arm_access_rollback(request)
    timer = "setup-vps-rollback-" + token + ".timer"
    try:
        command("systemctl", "restart", timer)
        assets = request["server_assets"] if install_assets else None
        run_access_change(token, "firewall", ports=ports, assets=assets)
        event(progress="Проверка нового входа по SSH с включённым firewall")
        wait_key(ports["ssh"], hostkey, final=True)
        with access_step(token) as (journal, _):
            finish_access_journal(journal)
    except BaseException:
        restore_access(token)
        raise
    finally:
        if not journal.exists():
            command("systemctl", "stop", timer, quiet=True, check=False)
    event(secured=True)


def ssh_switch(request, ports, hostkey, provider_accounts):
    import pwd

    ssh_port = ports["ssh"]
    username = request["state"]["username"]
    main = Path("/etc/ssh/sshd_config")
    auth = Path("/etc/ssh/sshd_config.d/40-cloud-init.conf")
    # Finish a previous attempt before taking a new baseline via the provider's login.
    restore_access()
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
    paths = [main, auth, SSH_READY] + ([SSH_SOCKET_DROPIN] if active else [])
    token = arm_access_rollback(request, paths, active, shells)
    timer = "setup-vps-rollback-" + token + ".timer"
    try:
        event(info="Откат SSH и firewall включён до проверки нового входа с ПК и при перезагрузке.")
        # A disabled UFW can already have user rules denying the new SSH port.
        run_access_change(token, "allow-ssh", port=ssh_port)
        probe_new_ssh(ports, hostkey, username)
        event(progress="Применение и проверка нового sshd_config")
        command("systemctl", "restart", timer)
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
            raise RuntimeError("На VPS отсутствует подтверждение переключения SSH")
        return True
    if sealed:
        raise RuntimeError("Продолжение установки требует входа выбранного пользователя по ключу")
    username = req["state"]["username"]
    event(progress=f"Настройка учётной записи и публичного ключа {username}")
    account(req)
    hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip()
    event(progress="Проверка нового SSH-ключа и подготовка отката доступа")
    ssh_switch(req, ports, hostkey, provider_accounts)
    # Close the provider session. All package installation uses a fresh key-only connection.
    return False


def deploy(req):
    import fcntl
    import grp
    import pwd

    event(progress="Проверка ОС, прав и идентификатора установки")
    os.environ.update(
        PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C"
    )
    release = Path("/etc/os-release")
    if not release.is_file():
        release = Path("/usr/lib/os-release")
    distro, version, suite = read_release(release.read_text())
    event(info=f"Обнаружена ОС: {distro} {version} ({suite})")
    if os.geteuid() != 0:
        raise RuntimeError("Нужны права root или sudo без пароля для начальной учётной записи")
    if not Path("/run/systemd/system").is_dir() or not all(
        shutil.which(name) for name in ("apt-get", "dpkg", "systemctl")
    ):
        raise RuntimeError(f"{distro} {version}: нужны APT и работающий systemd")
    arch = command("dpkg", "--print-architecture", capture=True)
    if arch not in ("amd64", "arm64"):
        raise RuntimeError(
            f"{distro} {version}: архитектура {arch}. Сборка поддерживает amd64 и arm64."
        )
    event(info=f"Архитектура VPS: {arch}")
    os.umask(0o022)
    st = req["state"]
    username = st["username"]
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", username) or username in (
        "root",
        req["bootstrap_user"],
    ):
        raise ValueError("Недопустимое имя нового пользователя ОС и 3x-ui")
    if not re.fullmatch(
        r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)) [A-Za-z0-9+/]+={0,2}", req["pub"]
    ):
        raise ValueError("Ожидается публичный SSH-ключ Ed25519, RSA или ECDSA")
    command("ssh-keygen", "-lf", "-", data=(req["pub"] + "\n").encode("ascii"), quiet=True)
    if not all(
        re.fullmatch(r"[A-Za-z0-9!@%+,._=\-]{36}", st[k]) for k in ("root", "user_password")
    ):
        raise ValueError("Invalid credential format")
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
        raise RuntimeError("Extra interactive accounts on target: " + ", ".join(humans))
    DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (DATA / "install.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = DATA / "installation"
        if owner.exists() and owner.read_text() != st["installation"]:
            raise RuntimeError("This VPS belongs to a different installation")
        login_file = DATA / "username"
        if login_file.exists() and login_file.read_text() != username:
            raise RuntimeError("Выбранный логин отличается от сохранённого на VPS")
        if not owner.exists():
            if PROJECT.exists():
                raise RuntimeError("Existing deployment; use a fresh VPS")
            if any(p.pw_name == username for p in pwd.getpwall()) or any(
                g.gr_name == username for g in grp.getgrall()
            ):
                raise RuntimeError(
                    f"Имя {username} уже занято пользователем или группой на VPS. Для новой установки выберите свободное имя."
                )
            atomic(owner, st["installation"])
        if not login_file.exists():
            atomic(login_file, username)
        initial = req["initial_port"]
        ports = assigned_ports(DATA / "ports.json", initial, req.get("vpn_port"))
        event(ports=ports)
        if sys.stdin.buffer.readline().strip() != b"PORTS OK":
            raise RuntimeError("Workstation did not save and confirm the ports")
        os.environ["DEBIAN_FRONTEND"] = "noninteractive"
        missing_firewall = {
            tool: package for tool, package in (("ufw", "ufw"), ("nft", "nftables")) if not shutil.which(tool)
        }
        if not req.get("resume") or missing_firewall:
            with apt_daily_session():
                if not req.get("resume"):
                    event(progress="Проверка доступности пакетов ОС до изменения SSH")
                    preflight_os_packages(distro, suite, arch, req["compose_yaml"])
                else:
                    update_apt_indexes()
                if missing_firewall:
                    install_before_ssh(*missing_firewall.values())
                    missing = [tool for tool in missing_firewall if not shutil.which(tool)]
                    if missing:
                        raise RuntimeError("После установки APT отсутствуют команды firewall: " + ", ".join(missing))
        if not prepare_ssh(req, ports, provider_accounts):
            return
        event(progress="Включение UFW и фильтра IPv4/IPv6 до публикаций Docker")
        hostkey = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().strip()
        secure_ingress(req, ports, hostkey, install_assets=True)
        sys.path.insert(0, "/usr/local/libexec/setup-vps")
        atomic(DATA / "public-ip", str(ipaddress.ip_address(req["public_ip"])) + "\n")
        before = prepare_system(st["installation"], arch)
        if before:
            if req.get("expect_new_boot") == before:
                raise RuntimeError(
                    "Ядро VPS всё ещё в прежней загрузке. После перезагрузки повторите запуск мастера."
                )
            reboot_system(before, confirm=True)
            return
        event(progress="Установка пакетов, Docker и Docker Compose")
        with apt_daily_session():
            packages(distro, suite, arch, req["compose_yaml"])
        event(progress="Настройка Fail2ban и ротации журналов")
        configure_fail2ban(ports)
        command("systemctl", "start", "setup-vps-xray-logrotate.service")
        command("systemctl", "enable", "--now", "setup-vps-xray-logrotate.timer")
        command("systemctl", "is-active", "--quiet", "setup-vps-xray-logrotate.timer")
        build_stack(req["compose_yaml"], st, ports)
        event(progress="Сверка и восстановление правил firewall, проверка публикаций Docker")
        if command("/usr/bin/python3", "-IB", INGRESS, "--verify", quiet=True, check=False):
            secure_ingress(req, ports, hostkey, install_assets=False)
        check_publications(ports)
        report_ingress(ports)
        validate_sshd(Path("/etc/ssh/sshd_config"), ports["ssh"], username)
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
        elif len(sys.argv) == 3 and sys.argv[1] == "--update-installed":
            update_installed(sys.argv[2])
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
