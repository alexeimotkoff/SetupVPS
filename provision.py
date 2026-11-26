"""Provision a Debian or Ubuntu VPS over its authenticated bootstrap connection."""

import base64
import contextlib
import hashlib
import ipaddress
import json
import mmap
import os
import re
import secrets
import select
import selectors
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
from functools import partial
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
APT_DAILY_WAIT = "Ожидание фонового обновления APT"
APT_DAILY_READY = "Блокировка фонового обновления APT освобождена."
OS_UPGRADE = ("--with-new-pkgs", "--no-remove", "upgrade")
BUILD_OUTPUT_TIMEOUT = 15 * 60
PROJECT = Path("/root/3x-ui")
DATA = Path("/var/lib/setup-vps")
BOOTSTRAP_SOURCE = globals().get("BOOTSTRAP_SOURCE", b"")
COMPOSE_CLI = ()
SYSTEM_UPDATE_RECORD = Path("/etc/setup-vps-os-update-v1")
SSH_READY = Path("/etc/setup-vps-ssh-id")
ACCESS_BOOT_UNIT = Path("/etc/systemd/system/setup-vps-access-rollback.service")
SSH_SOCKET_DROPIN = Path("/etc/systemd/system/ssh.socket.d/zz-setup-vps.conf")
NFT_BOOT_ORDER = Path("/etc/systemd/system/nftables.service.d/90-setup-vps-order.conf")
NFT_PACKAGE_GUARD = Path("/run/systemd/system/nftables.service.d/90-setup-vps-apt.conf")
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
XRAY_LOG = {
    "access": "/var/log/x-ui/access.log",
    "error": "/var/log/x-ui/error.log",
    "maskAddress": "",
}


def event(**fields):
    print("SETUPVPS " + json.dumps(fields, ensure_ascii=True), flush=True)


def timeout_command(args, seconds, kill_after=None):
    stop = "--signal=KILL" if kill_after is None else f"--kill-after={kill_after}"
    return ["/usr/bin/timeout", stop, str(seconds), *args]


def command(*args, data=None, capture=False, quiet=False, check=True, label=None, timeout=None, kill_after=None):
    # Command arguments can contain the panel password. Never interpolate argv into errors.
    stream = subprocess.PIPE if capture else (subprocess.DEVNULL if quiet else sys.stderr)
    argv = [str(v) for v in args]
    if timeout is not None:
        argv = timeout_command(argv, timeout, kill_after)
    p = subprocess.run(
        argv,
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


def compose_args(*args):
    if not COMPOSE_CLI:
        raise RuntimeError("Команда Docker Compose ещё не определена")
    return (*compose_project(COMPOSE_CLI, PROJECT, "3x-ui"), *args)


def compose(*args, **kwargs):
    return command(*compose_args(*args), label=" ".join((*COMPOSE_CLI, args[0])), **kwargs)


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
    raise RuntimeError("Не удалось определить объём ОЗУ по /proc/meminfo.")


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
        raise RuntimeError("Неизвестный путь в журнале временного swap.")
    return name


def swap_anchor(record, path):
    token = record.get("anchor")
    if token is None:
        return None
    if not re.fullmatch("[0-9a-f]{32}", token):
        raise RuntimeError("Повреждён журнал временного swap.")
    anchor = path.parent / (".setup-vps-swap-" + token)
    if anchor.is_symlink() or (anchor.exists() and
            (not anchor.is_file() or ("inode" in record and record["inode"] != anchor.stat().st_ino))):
        raise RuntimeError(f"Изменена контрольная ссылка временного swap: {anchor}.")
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
    raise RuntimeError(f"Изменён временный swap-файл {path}. Проверьте его владельца.")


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
        raise RuntimeError("Для сборки с ОЗУ меньше 4 ГиБ лимит swap в cgroup должен быть не меньше 2 ГиБ.")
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
            raise RuntimeError("Пути временного swap заняты. Предоставьте не менее 2 ГиБ активного swap.")
    if shutil.disk_usage(path.parent).free + allocated < SWAP_SIZE:
        raise RuntimeError(f"Недостаточно места на {path.parent} для временного swap размером 2 ГиБ.")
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
            raise RuntimeError(f"Пропала контрольная ссылка временного swap: {anchor}.")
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
            raise RuntimeError(f"Ядро не подтвердило 2 ГиБ активного swap в {name}.")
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
        raise RuntimeError("Не удалось определить каталог данных Docker/containerd.")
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
                raise RuntimeError(f"Не удалось определить файловую систему для {target}.")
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
            raise RuntimeError(f"Недостаточно места для сборки на файловой системе {target}. "
                               f"Требуется {required / 1024**3:g} ГиБ, свободно {free / 1024**3:.2f} ГиБ.")


def preflight_build_resources(default_snapshotter=None):
    event(progress="Проверка места для проекта и Docker, ОЗУ и активного swap")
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
        raise RuntimeError(f"Недостаточно места в /boot для обновления ядра или initramfs. "
                           f"По плану APT нужно около {(required + mib - 1) // mib} МиБ, "
                           f"свободно {free // mib} МиБ. Освободите место в /boot и повторите запуск.")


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
            event(info=APT_DAILY_WAIT)
            fcntl.flock(lock, fcntl.LOCK_EX)
            event(info=APT_DAILY_READY)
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


def speedtest_package(arch):
    filename = f"speedtest_1.2.0.84-1.ea6b6773cf_{arch}.deb"
    cache = DATA / filename
    limit = 4 * 1024 * 1024 + 1
    if cache.is_file():
        with cache.open("rb") as existing:
            package = existing.read(limit)
        if len(package) < limit and hashlib.sha256(package).hexdigest() == SPEEDTEST_HASH[arch]:
            return cache, package
    url = f"https://packagecloud.io/ookla/speedtest-cli/packages/ubuntu/jammy/{filename}/download.deb"
    try:
        with urlopen(url, timeout=60) as response:
            package = response.read(limit)
    except OSError as exc:
        raise RuntimeError(f"Не удалось загрузить пакет Ookla Speedtest с packagecloud.io для {arch}: {exc}") from exc
    if len(package) >= limit or hashlib.sha256(package).hexdigest() != SPEEDTEST_HASH[arch]:
        raise RuntimeError("SHA-256 пакета Ookla Speedtest не совпадает с опубликованным издателем")
    atomic(cache, package)
    return cache, package


def install_speedtest(arch):
    if installed("speedtest"):
        return
    if not installed("ca-certificates"):
        change_packages("-y", "--no-remove", "install", "ca-certificates")
    cache, package = speedtest_package(arch)
    with tempfile.TemporaryDirectory(prefix="setup-vps-speedtest-") as temp:
        folder = Path(temp)
        folder.chmod(0o755)  # APT's _apt user must be able to read the public .deb.
        deb = folder / cache.name
        deb.write_bytes(package)
        deb.chmod(0o644)
        change_packages("-y", "--no-remove", "install", str(deb))
    cache.unlink()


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
die "No active official bullseye-security source to recover\n" unless @changes;
my @apt = ('apt-get', '-o', "Dir::Etc::sourcelist=$staged_main", '-o', "Dir::Etc::sourceparts=$stage/parts");
system(@apt, '-o', 'APT::Get::List-Cleanup=0', '-o', 'APT::Update::Error-Mode=any', 'update') == 0
    or die "Debian archive index check failed\n";
if (@download) {
    system(@apt, @download) == 0 or die "Debian archive package download failed\n";
}
for my $change (@changes) {
    my ($path, $original, $new) = @$change;
    die "APT source changed during verification: $path\n" unless read_source($path) eq $original;
    my ($fh, $tmp) = tempfile('.setup-vps-XXXXXXXX', DIR => dirname($path), UNLINK => 1);
    my @st = stat($path);
    print {$fh} $new or die $!;
    close $fh or die $!;
    chown $st[4], $st[5], $tmp or die "$tmp: $!";
    chmod $st[2] & 07777, $tmp or die "$tmp: $!";
    rename $tmp, $path or die "$path: $!";
    print STDERR "Using the verified Debian archive for bullseye-security in $path\n";
}
'''
BULLSEYE_ARCHIVE_SH = (
    'eval "$(apt-config shell Main Dir::Etc::sourcelist/f Parts Dir::Etc::sourceparts/d)"\n'
    + "perl -e " + shlex.quote(BULLSEYE_ARCHIVE) + ' -- "$Main" "$Parts" "$@"'
)


def preflight_apt(distro, suite, *packages):
    args = ("-o", "DPkg::Lock::Timeout=-1", "-y", "--download-only", *packages) if packages else ()
    try:
        if args:
            command("apt-get", *args, quiet=True)
        else:
            update_apt_indexes("-o", "APT::Update::Error-Mode=any")
    except RuntimeError as exc:
        if (distro, suite) != ("debian", "bullseye") or not re.search(BULLSEYE_MIRROR_404, str(exc)):
            raise
        event(progress="Проверка подписанного архива Debian для bullseye-security")
        command("sh", "-ec", BULLSEYE_ARCHIVE_SH, "setup-vps", *args, label="Проверка архива Debian bullseye-security")


def write_firewall_dropin(path, content):
    if path.is_symlink() or (path.exists() and path.read_bytes() != content.encode()):
        raise RuntimeError(f"Проверьте существующие настройки systemd в {path}")
    if not path.exists():
        atomic(path, content, 0o644)


def order_firewall_boot():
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
            raise RuntimeError("Не удалось защитить правила активной nftables.service перед обновлением пакетов")
        yield
    finally:
        if (not NFT_PACKAGE_GUARD.is_symlink() and NFT_PACKAGE_GUARD.is_file()
                and NFT_PACKAGE_GUARD.read_bytes() == guard.encode()):
            NFT_PACKAGE_GUARD.unlink()
        command("systemctl", "daemon-reload")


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
        order_firewall_boot()
        return current
    os.environ.update(
        DEBIAN_FRONTEND="noninteractive",
        NEEDRESTART_MODE="l",
        UCF_FORCE_CONFFOLD="1",
        APT_LISTCHANGES_FRONTEND="none",
    )
    with protect_package_firewall(), apt_daily_session():
        event(progress="Обновление индексов APT")
        update_apt_indexes("-o", "APT::Update::Error-Mode=any")
        check_boot_space()
        event(progress="Обновление установленных пакетов ОС (apt upgrade)")
        change_packages(
            "-o",
            "Dpkg::Options::=--force-confold",
            "-y",
            *OS_UPGRADE,
        )
        event(progress="Установка и проверка Ookla Speedtest CLI")
        install_speedtest(arch)
    event(info=speedtest_version())
    atomic(SYSTEM_UPDATE_RECORD, f"{installation}\n{current}\n", 0o644)
    return current


def reboot_system(before, confirm):
    event(progress="Проверка SSH перед перезагрузкой VPS")
    port = json.loads((DATA / "ports.json").read_bytes())["ssh"]
    # After an OpenSSH upgrade ssh.socket can be listening before ssh.service creates its runtime directory.
    runtime = Path("/run/sshd")
    if not runtime.exists() and command(
        "systemctl", "is-active", "--quiet", "ssh.socket", quiet=True, check=False
    ) == 0:
        command("install", "-d", "-m", "0755", "-o", "root", "-g", "root", runtime)
    effective = command("/usr/sbin/sshd", "-T", capture=True)
    if {line for line in effective.splitlines() if line.startswith("port ")} != {f"port {port}"}:
        raise RuntimeError(f"Порт sshd перед перезагрузкой не соответствует сохранённому порту {port}")
    command("systemctl", "daemon-reload")
    validate_ssh_boot(port)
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
        preflight_apt(distro, suite, "--no-upgrade", "--no-remove", "--no-install-recommends", "install", "ca-certificates")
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
    """Download the OS upgrade and install plan while the provider's SSH login still works."""
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    preflight_apt(distro, suite)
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
    removed = check_docker_replacements(plan, selected, engine)
    event(progress="Загрузка пакетов для обновления ОС до изменения SSH")
    preflight_apt(distro, suite, *OS_UPGRADE)
    event(progress="Загрузка пакетов для установки Docker и служб VPS")
    preflight_apt(distro, suite, *([] if removed else ["--no-remove"]), "install", *HOST_PACKAGES, *selected)
    for package in selected:
        if package in ("docker-ce", "docker.io"):
            return major_version(apt_candidate(package)) >= 29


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


BRIDGE_OPTION = "com.docker.network.bridge.name"
INGRESS_BRIDGE = "svps3xui0"
MIGRATED_NETWORK = "3x-ui_ingress"


def stack_bridge():
    model = json.loads(compose("config", "--format", "json", capture=True))
    services = model["services"]
    networks = set(services["3xui"].get("networks") or ())
    if len(networks) != 1 or set(services["postgres"].get("networks") or ()) != networks:
        raise RuntimeError(f"Для панели и PostgreSQL требуется общая сеть моста {INGRESS_BRIDGE}.")
    key = networks.pop()
    return key, model["networks"][key]


def prepare_stack_bridge(path):
    key, network = stack_bridge()
    interface = (network.get("driver_opts") or {}).get(BRIDGE_OPTION)
    if network.get("driver", "bridge") == "bridge" and interface == INGRESS_BRIDGE:
        return network.get("name") == MIGRATED_NETWORK
    original = path.read_text()
    if (key != "default" or network.get("name") != "3x-ui_default" or network.get("ipam")
            or set(network) - {"name", "driver", "ipam"}
            or network.get("driver", "bridge") != "bridge" or "# END SetupVPS VPN ports" not in original
            or re.search(r"(?m)^(?:['\"]?networks['\"]?\s*:|\.\.\.)", original)):
        raise RuntimeError(f"Для VPN нужен Docker bridge {INGRESS_BRIDGE}. Проверьте networks в {path}.")
    # The first installer used Docker's implicit default network. Network driver options
    # are immutable. Migrate services to a separate network without deleting the old one.
    updated = (original.rstrip("\n") + "\n\nnetworks:\n  default:\n"
               f"    name: {MIGRATED_NETWORK}\n    driver: bridge\n    driver_opts:\n"
               f"      {BRIDGE_OPTION}: {INGRESS_BRIDGE}\n")
    atomic(path, updated, path.stat().st_mode & 0o777)
    try:
        _, network = stack_bridge()
        if (network.get("name") != MIGRATED_NETWORK
                or network.get("driver_opts", {}).get(BRIDGE_OPTION) != INGRESS_BRIDGE):
            raise RuntimeError(f"Docker Compose не подтвердил мост {INGRESS_BRIDGE}.")
    except BaseException:
        if path.read_text() == updated:
            atomic(path, original, path.stat().st_mode & 0o777)
        raise
    return True


def uses_ingress_bridge(container):
    networks = json.loads(command("docker", "inspect", "--format",
                                  "{{json .NetworkSettings.Networks}}", container, capture=True)) or {}
    if len(networks) != 1:
        return False
    name, details = next(iter(networks.items()))
    network = json.loads(command("docker", "network", "inspect", "--format",
                                 '{"Driver":{{json .Driver}},"Options":{{json .Options}}}',
                                 details.get("NetworkID") or name, capture=True))
    return network.get("Driver") == "bridge" and (network.get("Options") or {}).get(BRIDGE_OPTION) == INGRESS_BRIDGE


GITHUB_EGRESS = (
    "Для VPS только с IPv6 проверьте исходящий IPv4, DNS64/NAT64 или HTTPS-прокси. "
    "Для сборки доступ к GitHub потребуется также из Docker."
)


def panel_source():
    PROJECT.mkdir(mode=0o700, parents=True, exist_ok=True)
    src = PROJECT / "src"

    def verify(path):
        if command("git", "-C", path, "rev-parse", "HEAD", capture=True) != COMMIT:
            raise RuntimeError(f"Исходники в {path} отличаются от релиза {TAG}. Проверьте версию установки")
        if command("git", "-C", path, "diff", "--quiet", "HEAD", check=False):
            raise RuntimeError("Tracked 3x-ui source files were modified")

    if not src.exists():
        with tempfile.TemporaryDirectory(dir=PROJECT) as tmp:
            checkout = Path(tmp) / "source"
            try:
                command("git", "clone", "--quiet", "--branch", TAG, "--depth", "1",
                        "https://github.com/MHSanaei/3x-ui.git", checkout)
            except RuntimeError as exc:
                raise RuntimeError(f"Не удалось клонировать 3x-ui с github.com. {GITHUB_EGRESS}") from exc
            verify(checkout)
            checkout.rename(src)
    else:
        verify(src)
    return src


def preflight_external_sources(arch):
    missing = [name for name in ("ca-certificates", "git") if not installed(name)]
    if missing:
        with apt_daily_session():
            install_before_ssh(*missing)
    if not installed("speedtest"):
        event(progress="Загрузка и проверка SHA-256 пакета Ookla Speedtest до изменения SSH")
        speedtest_package(arch)
    event(progress=f"Загрузка и проверка исходников 3x-ui {TAG} до изменения SSH")
    panel_source()
    platform = {"amd64": "64", "arm64": "arm64-v8a"}[arch]
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{XRAY_VERSION}/Xray-linux-{platform}.zip"
    try:
        with urlopen(Request(url, headers={"Range": "bytes=0-0"}), timeout=30) as response:
            if not response.read(1):
                raise OSError("пустой ответ при загрузке Xray")
    except OSError as exc:
        raise RuntimeError(f"Не удалось скачать Xray с github.com для {arch}: {exc}. {GITHUB_EGRESS}") from exc


def panel_dockerfile(upstream):
    upstream = upstream.replace(b"\r\n", b"\n")
    npm = b"\nRUN npm ci\n"
    go = b"RUN go build "
    if upstream.count(npm) != 1 or upstream.count(go) != 1:
        raise RuntimeError("Unexpected build recipe in the pinned tag")
    # A cache mount keeps verified downloads when npm or another parallel stage fails.
    install = rb"""
RUN --mount=type=cache,target=/root/.npm \
    set -o pipefail; \
    log=$(mktemp) || exit 1; \
    npm ci --prefer-offline 2>&1 | tee "$log" || { \
        status=$?; \
        grep -Eq '^npm (error|ERR!) code (EIDLETIMEOUT|ETIMEDOUT|ECONNRESET|EAI_AGAIN)( |$)' "$log" || exit "$status"; \
        echo 'Retrying npm ci after a registry connection error' >&2; \
        npm ci --prefer-offline || exit $?; \
    }; \
    rm -f "$log"
"""
    return upstream.replace(npm, install).replace(go, b"RUN GODEBUG=http2client=0 go build -v ")


def stalled_build_layer(output, idle_seconds):
    # Only complete lines update a transfer. Reading chunks keeps a partial line from blocking the timer.
    progress = re.compile(r"^(#\d+ sha256:[0-9a-f]{64})\s+([\d.]+[a-zA-Z]+) / ([\d.]+[a-zA-Z]+) (\d+(?:\.\d+)?)s\b")
    layers = {}
    last_download = time.monotonic()
    output_deadline = last_download + idle_seconds
    partial_line = b""
    with selectors.DefaultSelector() as selector:
        selector.register(output, selectors.EVENT_READ)
        while True:
            deadline, reason = output_deadline, "BuildKit перестал выводить сообщения"
            for layer, (size, _, changed) in layers.items():
                # BuildKit queues some layers at zero while another transfer makes progress.
                since = max(changed, last_download) if size == "0B" else changed
                if since + idle_seconds <= deadline:
                    deadline, reason = since + idle_seconds, f"Остановилась загрузка слоя {layer}"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return reason
            if not selector.select(remaining):
                continue
            chunk = output.buffer.read1(65536)
            if not chunk:
                if partial_line:
                    print(partial_line.decode("utf8", errors="replace"), file=sys.stderr, flush=True)
                return None
            lines = (partial_line + chunk).split(b"\n")
            partial_line = lines.pop()
            for raw in lines:
                line = raw.decode("utf8", errors="replace").rstrip("\r")
                print(line, file=sys.stderr, flush=True)
                now = time.monotonic()
                # Give quiet compilation and layer exports more time than registry transfers.
                output_deadline = now + BUILD_OUTPUT_TIMEOUT
                match = progress.match(line)
                if not match:
                    finished = re.match(r"^(#\d+) (?:DONE|CACHED|CANCELED)\b", line)
                    if finished:
                        layers = {k: v for k, v in layers.items() if not k.startswith(finished[1] + " ")}
                    continue
                layer, received, total, elapsed = match.groups()
                if line.endswith(" done") or (received != "0B" and received == total):
                    layers.pop(layer, None)
                    last_download = now
                    continue
                seconds = float(elapsed)
                previous, first_elapsed, changed = layers.get(layer, (None, seconds, now))
                if received != previous or seconds < first_elapsed or (received == "0B" and last_download > changed):
                    layers[layer] = received, seconds, now
                    if received != "0B":
                        last_download = now
                elif seconds - first_elapsed >= idle_seconds:
                    return f"Остановилась загрузка слоя {layer}"


def stop_image_build(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=15)
        # Compose can exit on TERM while a plugin in the same group is still downloading.
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def build_panel_image(*, no_cache):
    args = (*compose_project(COMPOSE_CLI, PROJECT, "3x-ui"), "build", *(["--no-cache"] if no_cache else []), "3xui")
    for idle_seconds in (180, 600):
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace", start_new_session=True,
                              env=dict(os.environ, BUILDKIT_PROGRESS="plain")) as process:
            try:
                reason = stalled_build_layer(process.stdout, idle_seconds)
                if reason is None:
                    try:
                        code = process.wait(timeout=idle_seconds)
                    except subprocess.TimeoutExpired:
                        reason = "Docker Compose закрыл поток вывода и не завершил сборку"
            except BaseException:
                stop_image_build(process)
                raise
            if reason is None:
                if code:
                    raise RuntimeError(f"Docker Compose не собрал 3x-ui (код {code})")
                return
            stop_image_build(process)
        if idle_seconds == 180:
            event(progress=f"{reason}. Повтор сборки")
    raise RuntimeError(f"Повторная сборка Docker остановлена. {reason}.")


def panel_image_versions_match():
    pattern = XRAY_VERSION.replace(".", "[.]")
    probe = (f'if test "$(/app/x-ui -v)" = "{VERSION}" && '
             f'/app/bin/xray-linux-* version | grep -q "^Xray {pattern} "; '
             'then echo ok; else echo mismatch; fi')
    result = command("docker", "run", "--rm", "--pull=never", "--network", "none",
                     "--entrypoint", "/bin/sh", IMAGE, "-ec", probe, capture=True, quiet=True)
    if result not in ("ok", "mismatch"):
        raise RuntimeError("Docker не вернул результат проверки версий 3x-ui и Xray")
    return result == "ok"


def build_stack(compose_yaml, state, ports):
    built = DATA / "built"
    incomplete = DATA / "incomplete-image"
    verified = built.exists() and built.read_text() == COMMIT
    pending = incomplete.exists() and incomplete.read_text() == COMMIT
    local_image = (verified or pending) and bool(
        command("docker", "image", "ls", "-q", IMAGE, capture=True, quiet=True)
    )
    no_cache = local_image and pending and not panel_image_versions_match()
    needs_build = not local_image or no_cache
    if needs_build:
        preflight_build_resources()
    event(progress=f"Проверка исходников 3x-ui {TAG}")
    src = panel_source()
    atomic(PROJECT / "Dockerfile.setup", panel_dockerfile((src / "Dockerfile").read_bytes()))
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
    migrating = prepare_stack_bridge(compose_file)
    if needs_build:
        event(progress=f"Сборка Docker-образа 3x-ui {TAG}")
        built.unlink(missing_ok=True)
        build_panel_image(no_cache=no_cache)
        # A completed build can be checked again if Docker or the installer stops here.
        atomic(incomplete, COMMIT)
        event(progress="Проверка версий в собранном образе")
        if not panel_image_versions_match():
            raise RuntimeError(
                "Incomplete built image; repeat the setup to rebuild without cached layers"
            )
    if needs_build or pending:
        atomic(built, COMMIT)
        incomplete.unlink(missing_ok=True)
    event(progress="Удаление временного swap после сборки")
    remove_swap()
    start_panel(state, ports, migrating=migrating)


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


def log_postgres_start(output):
    """Forward Compose output and identify a registry timeout in its final diagnostic."""
    pulling = False
    last = ""
    for line in output:
        print(line, end="", file=sys.stderr, flush=True)
        message = line.strip().lower()
        if not message:
            continue
        last = message
        if re.search(r"\bpulling\b", message):
            pulling = True
        elif message.endswith(" pulled") or message.startswith(("container ", "network ", "volume ",
                                                                 "creating ", "recreating ", "starting ")):
            pulling = False
    # The daemon can report the registry request directly, without a Compose progress line.
    registry_error = re.search(r'\b(?:get|head) "https?://[^"\s]+/v2/|\bfailed to (?:pull|resolve reference|'
                               r'fetch (?:anonymous|oauth) token)\b|\bfailed to copy:.*\b(?:tcp|https?)\b', last)
    if not (pulling or registry_error):
        return False
    if re.search(r"\b(?:i/o timeout|connection timed out|tls handshake timeout|timeout awaiting response headers|"
                 r"client\.timeout exceeded|408 request timeout|504 gateway timeout)\b", last):
        return True
    # Unpacking a downloaded layer can also exceed a deadline. Require evidence of a transfer.
    transfer = re.search(r'\b(?:tcp|udp|net/http|failed to resolve reference)\b|\b(?:get|head) "https?://', last)
    return bool(transfer and re.search(r"\b(?:operation timed out|context deadline exceeded)\b", last))


def start_database(*, recreate):
    args = compose_args("up", "-d", *(["--force-recreate"] if recreate else []), "postgres")
    for attempt, minutes in enumerate((10, 60), 1):
        event(progress=f"Загрузка образа и запуск PostgreSQL, попытка {attempt}/2 (до {minutes} мин)")
        with subprocess.Popen(timeout_command(args, minutes * 60, kill_after=15), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace") as process:
            try:
                pull_timeout = log_postgres_start(process.stdout)
                code = process.wait()
            except BaseException:
                process.terminate()
                raise
        if code == 0:
            wait_database()
            return
        # GNU timeout returns 124 on TERM, or SIGKILL if Compose ignored TERM.
        if code not in (124, 137, -9) and not (code == 1 and pull_timeout):
            raise RuntimeError(f"Docker Compose не запустил PostgreSQL (код {code})")
    raise RuntimeError("Истекло время запуска PostgreSQL. Проверьте доступ VPS к реестру Docker и повторите установку.")


def start_panel(state, ports, *, migrating=False):
    username = state["username"]
    base_path = saved_panel_path(state)
    recreate = set()
    if migrating:
        for service in ("postgres", "3xui"):
            container = compose("ps", "-a", "-q", service, capture=True)
            if container and not uses_ingress_bridge(container):
                recreate.add(service)
    start_database(recreate="postgres" in recreate)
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
    if "3xui" in recreate:
        compose("up", "-d", "--no-deps", "--force-recreate", "3xui")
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
    containers = {name: compose("ps", "-q", name, capture=True) for name in ("3xui", "postgres")}
    for service, container in containers.items():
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
    if not uses_ingress_bridge(containers["3xui"]):
        raise RuntimeError(f"Работающий контейнер панели не подключён к мосту {INGRESS_BRIDGE}.")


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
    command("systemctl", "restart", "fail2ban")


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
            raise RuntimeError("Unexpected effective SSH authentication settings")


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
                        raise RuntimeError("Не удалось остановить предыдущее переключение доступа")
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
        raise RuntimeError("Не подтверждён постоянный автозапуск ssh.service или ssh.socket")
    if "ssh.socket" in boot_units and states["ssh.socket"] not in ("", "masked", "masked-runtime", "bad", "not-found"):
        listen = command("systemctl", "show", "-p", "Listen", "--value", "ssh.socket", capture=True)
        if set(listen.splitlines()) != {address + " (Stream)" for address in ssh_socket_addresses(port)}:
            raise RuntimeError(f"Настройки ListenStream для ssh.socket не соответствуют SSH-порту {port}")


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
        raise RuntimeError("Не удалось определить параметр Accept для ssh.socket")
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
        raise ValueError("Подтверждение SSH принадлежит другой установке")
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
            raise RuntimeError("Unexpected symlink at " + str(path))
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
            raise RuntimeError("Предыдущее переключение доступа ещё не завершено")
        if socket_active is None and not ssh_secured(request["state"]["installation"]):
            raise RuntimeError("SSH уже был возвращён к исходной конфигурации")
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


def finish_access_journal(journal, *, timeout=None):
    # A reboot must see either a replayable journal or all of the confirmed/restored settings.
    command("sync", timeout=timeout)
    journal.unlink()
    sync_directory(journal.parent)


def stop_access_jobs(folder, socket_active):
    units = {"ufw.service", "setup-vps-ingress.service"}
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
        raise RuntimeError("Журнал доступа принадлежит другой установке")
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
        "--setenv=SSH_CONNECTION=" + os.environ.get("SSH_CONNECTION", ""),
        "/usr/bin/python3", "-IB", DATA / "access-rollback" / "recover.py",
        "--change-access", token, action, data=json.dumps(options).encode(), capture=True,
    )
    if completed != "OK":
        raise RuntimeError("Этап переключения доступа прерван")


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
        if action in ("allow-ssh", "firewall"):
            command("/usr/bin/python3", "-IB", journal.with_name("ingress.py"), "--check-ufw")
        if action == "allow-ssh":
            command("ufw", "prepend", "allow", f"{options['port']}/tcp")
        elif action in ("switch-ssh", "resume-ssh"):
            apply_ssh_policy(journal, record, options["port"], options["username"], resume=action == "resume-ssh")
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
            order_firewall_boot()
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
            install_recovery_helpers(journal.parent, request)
            if not journal.with_name("firewall.json").is_file():
                raise RuntimeError("Отсутствует исходный снимок firewall для незавершённого переключения SSH")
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
                    default_snapshotter = preflight_os_packages(distro, suite, arch, req["compose_yaml"])
                    check_boot_space()
                else:
                    update_apt_indexes()
                if missing_firewall:
                    install_before_ssh(*missing_firewall.values())
                    missing = [tool for tool in missing_firewall if not shutil.which(tool)]
                    if missing:
                        raise RuntimeError("После установки APT отсутствуют команды firewall: " + ", ".join(missing))
        if not req.get("resume"):
            preflight_build_resources(default_snapshotter)
            preflight_external_sources(arch)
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
        with protect_package_firewall(), apt_daily_session():
            event(progress="Установка пакетов, Docker и Docker Compose")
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
