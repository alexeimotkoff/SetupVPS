"""One-shot Debian/Ubuntu observations, streamed over SSH without installing files."""

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path


def command(*args):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=2,
                                env=dict(os.environ, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1"))
    except FileNotFoundError:
        raise OSError from None
    if result.returncode:
        if b"permission denied" in result.stderr.lower() or b"access denied" in result.stderr.lower():
            raise PermissionError
        if b"No such container" in result.stderr or b"No such object" in result.stderr:
            raise FileNotFoundError
        raise OSError
    return result.stdout.decode().strip()


def probe(read, *args):
    try:
        return read(*args)
    except PermissionError:
        return "denied"
    except (TimeoutError, subprocess.TimeoutExpired):
        return "timeout"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unavailable"
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError, ArithmeticError):
        return "unknown"


def service(name):
    fields = command("systemctl", "show", "-p", "LoadState", "-p", "ActiveState", "-p", "SubState", name)
    unit = dict(line.split("=", 1) for line in fields.splitlines())
    if unit["LoadState"] == "not-found":
        return "missing"
    if unit["ActiveState"] == "active":
        return "running" if unit["SubState"] == "running" else "unknown"
    return {"inactive": "stopped", "failed": "failed"}.get(unit["ActiveState"], "unknown")


def firewall():
    status = command("ufw", "status").splitlines()[0]
    return {"Status: active": "running", "Status: inactive": "stopped"}.get(status, "unknown")


def operating_system(root):
    fields = dict(line.split("=", 1) for line in (root / "etc/os-release").read_text().splitlines() if "=" in line)
    return fields["ID"].strip('"').capitalize() + " " + fields["VERSION_ID"].strip('"')


def cpu(root):
    def sample():
        name, *times = (root / "proc/stat").read_text().splitlines()[0].split()
        if name != "cpu" or len(times) < 5:
            raise ValueError
        ticks = list(map(int, times[:8]))
        return sum(ticks), ticks[3] + ticks[4]

    total, idle = sample()
    time.sleep(1)
    after, quiet = sample()
    return round(100 * (1 - (quiet - idle) / (after - total)), 1)


def memory(root, kind):
    items = {}
    for line in (root / "proc/meminfo").read_text().splitlines():
        match = re.fullmatch(r"(\w+):\s+(\d+) kB", line)
        if match:
            items[match[1]] = int(match[2]) * 1024
    total = items[kind + "Total"]
    free = items["MemAvailable" if kind == "Mem" else "SwapFree"]
    return [total - free, total]


def disk(path):
    stat = os.statvfs(path)
    return [(stat.f_blocks - stat.f_bfree) * stat.f_frsize, stat.f_bavail * stat.f_frsize]


def reboot(root):
    if (root / "run/reboot-required").exists():
        return "required"
    record = root / "etc/setup-vps-os-update-v1"
    if record.exists() and record.read_text().splitlines()[1] == (root / "proc/sys/kernel/random/boot_id").read_text().strip():
        return "required"
    return "unmarked"


def speedtest(root):
    if not any((root / path).is_file() for path in ("usr/bin/speedtest", "usr/local/bin/speedtest")):
        return "missing"
    return "installed"


def package_version(name):
    status, version = command("dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", name).split()
    return version if status == "installed" else "unknown"


def docker(*args):
    # A query to docker.socket could activate a stopped daemon. Check before
    # every call, including after a partially successful collection.
    if service("docker.service") != "running":
        raise OSError
    return command("docker", "--host=unix:///var/run/docker.sock", *args)


def container(name):
    fields = ("{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} "
              "{{.Config.Image}} {{json .NetworkSettings.Ports}}")
    status, health, image, ports = docker("inspect", "--type=container", "-f", fields, name).split(" ", 3)
    if status == "running":
        state = {"healthy": "running", "unhealthy": "unavailable"}.get(health, "unknown")
        if name == "3xui_app" and health == "none":
            state = "running"
    else:
        state = "stopped" if status in ("exited", "dead", "paused", "created") else "unknown"
    return state, image.rsplit(":", 1)[-1], ports


def processes():
    # Docker needs the PID column to filter host ps output to this container.
    header, *rows = docker("top", "3xui_app", "-eo", "pid,comm").splitlines()
    if header.split() not in (["PID", "COMMAND"], ["PID", "COMM"]) or not rows:
        raise ValueError
    return [row.split(None, 1)[1].strip() for row in rows]


def isolation(data, ports):
    port = json.loads((data / "ports.json").read_bytes())["panel"]
    bindings = json.loads(ports)[f"{port}/tcp"]
    if bindings == [{"HostIp": "127.0.0.1", "HostPort": str(port)}]:
        return "private"
    if any(item.get("HostIp") in ("0.0.0.0", "::") for item in bindings):
        return "public"
    return "unknown"


def stack(data):
    engine = probe(service, "docker.service")
    yield "docker", engine
    if engine != "running":
        for key in ("panel", "postgres", "xray", "isolation"):
            yield key, "denied" if engine == "denied" else "unavailable"
        return
    yield "docker_version", probe(docker, "version", "--format", "{{.Server.Version}}")
    db = probe(container, "3xui_postgres")
    yield "postgres", db[0] if isinstance(db, tuple) else db
    if isinstance(db, tuple):
        yield "postgres_image", db[1]
    app = probe(container, "3xui_app")
    status = app[0] if isinstance(app, tuple) else app
    if isinstance(app, tuple):
        yield "panel_image", app[1]
    if status != "running":
        yield "panel", status
        yield "xray", "stopped" if status == "stopped" else "unavailable"
        yield "isolation", "unknown"
        return
    yield "isolation", probe(isolation, data, app[2])
    names = probe(processes)
    if isinstance(names, list):
        yield "panel", "running" if "x-ui" in names else "stopped"
        yield "xray", "running" if any(name.startswith("xray") for name in names) else "stopped"
    else:
        yield "panel", names
        yield "xray", names


def plan(data, local):
    file = data / "applications.json"
    if not file.exists():
        return local
    record = json.loads(file.read_bytes())
    saved = record["app_status"]
    if not isinstance(saved, dict) or set(saved) != set(record["apps"]):
        raise ValueError
    if any(status not in ("pending", "installed", "verified", "failed") for status in saved.values()):
        raise ValueError
    # A configured CLI run can confirm an existing binary without reinstalling it.
    # Let collect probe the file even if the original optional installation failed.
    if (record.get("base_verified") is True and local.get("speedtest") == "verified"
            and saved.get("speedtest") in (None, "failed")):
        saved["speedtest"] = "verified"
    for name, status in local.items():
        saved[name] = saved.get(name, "unknown") if status == "verified" else status
    return saved


def collect(local, root=Path("/")):
    data = root / "var/lib/setup-vps"
    yield "os", probe(operating_system, root)
    yield "arch", probe(lambda: os.uname().machine)
    yield "kernel", probe(lambda: os.uname().release)
    yield "uptime", probe(lambda: int(float((root / "proc/uptime").read_text().split()[0])))
    yield "ram", probe(memory, root, "Mem")
    yield "swap", probe(memory, root, "Swap")
    yield "disk", probe(disk, root)
    yield "cpu", probe(cpu, root)
    yield "ssh", "running"  # This very channel authenticated as the expected user.
    yield "firewall", probe(firewall)
    mode = data / "ingress-mode"
    if mode.exists() and mode.read_text().strip() == "shared":
        yield "ingress", probe(lambda: "running" if command("systemctl", "is-active",
                                                            "setup-vps-ingress.service") == "active" else "stopped")
    yield "fail2ban", probe(service, "fail2ban.service")
    yield "reboot", probe(reboot, root)
    yield "access", probe(lambda: "pending" if (data / "access-rollback/pending.json").exists() else "clear")
    journals = ("vps-port-transaction.json", "initial-publication", "server-restore.json",
                "trojan-routes-transaction.json")
    yield "management", probe(lambda: "pending" if any((data / name).exists() for name in journals)
                              or any(data.glob("setup-vps-delete-*.json"))
                              else "clear")
    apps = probe(plan, data, local)
    if isinstance(apps, dict):
        statuses = set(apps.values())
        operation = "failed" if "failed" in statuses else "pending" if statuses & {"pending", "installed"} else "clear"
        yield "applications", "unknown" if "unknown" in statuses else operation
    else:
        yield "applications", apps
    for name in local:
        status = apps[name] if isinstance(apps, dict) else apps
        if status != "verified":
            yield "panel" if name == "3x-ui" else name, "pending" if status in ("installed", "pending") else status
        elif name == "docker" and local.get("3x-ui") != "verified":
            engine = probe(service, "docker.service")
            yield "docker", engine
            if engine == "running":
                yield "docker_version", probe(docker, "version", "--format", "{{.Server.Version}}")
        elif name == "speedtest":
            state = probe(speedtest, root)
            yield "speedtest", state
            if state == "installed":
                yield "speedtest_version", probe(package_version, "speedtest")
        elif name == "3x-ui":
            devices = {probe(lambda: root.stat().st_dev)}
            for name, folder in (("project_disk", "root/3x-ui"), ("docker_disk", "var/lib/docker")):
                path = root / folder
                device = probe(lambda: path.stat().st_dev)
                if isinstance(device, int) and device not in devices:
                    yield name, probe(disk, path)
                    devices.add(device)
            yield from stack(data)


# Share the wire allowlist with the desktop. Never forward a command's raw
# diagnostics, unexpected package metadata or the contents of a journal.
ERRORS = ("denied", "timeout", "missing", "unknown", "unavailable")
DISKS = ("disk", "project_disk", "docker_disk")
VERSIONS = ("docker_version", "postgres_image", "panel_image", "speedtest_version")
STATES = {
    "ssh": ("running",), "speedtest": ("installed", "pending", "failed"),
    "isolation": ("private", "public"), "reboot": ("required", "unmarked"),
    "access": ("pending", "clear"), "applications": ("pending", "failed", "clear"),
    "management": ("pending", "clear"),
    **dict.fromkeys(("firewall", "ingress", "fail2ban", "docker", "postgres", "panel", "xray"),
                    ("running", "stopped", "failed", "pending")),
}


def checked(key, value):
    if not isinstance(key, str) or key not in (*STATES, *DISKS, *VERSIONS, "os", "arch", "kernel",
                                               "uptime", "cpu", "ram", "swap"):
        raise ValueError
    if value == "missing" and key not in STATES:
        return "unavailable"
    if value in ERRORS or value in STATES.get(key, ()):
        return value
    if key in (*DISKS, "ram", "swap") and isinstance(value, list) and len(value) == 2:
        if all(type(n) is int and 0 <= n < 2**64 for n in value):
            if key in DISKS:
                return value if sum(value) else "unknown"
            if value[0] <= value[1] and (key == "swap" or value[1]):
                return value
    if key == "uptime" and type(value) is int and 0 <= value < 2**40:
        return value
    if key == "cpu" and type(value) in (float, int) and 0 <= value <= 100:
        return value
    if isinstance(value, str) and len(value) <= 64:
        if key == "os" and re.fullmatch(r"(Debian|Ubuntu) \d+(\.\d+)?", value):
            return value
        if key == "arch" and value in ("x86_64", "aarch64", "armv7l", "i686", "ppc64le", "s390x", "riscv64"):
            return value
        if key in (*VERSIONS, "kernel") and re.fullmatch(r"v?\d+([.]\d+)*([-+~][a-zA-Z0-9._+~-]+)?", value):
            return value
    return "unknown"


if __name__ == "__main__":
    signal.alarm(30)
    for key, value in collect(json.loads(sys.stdin.buffer.readline())):
        print(json.dumps([key, checked(key, value)]), flush=True)
