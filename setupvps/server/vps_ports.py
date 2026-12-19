#!/usr/bin/python3
"""Manage the VPN port publications of the local SetupVPS Compose project."""

import errno
import http.client
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote

if __package__:
    from .setup_i18n import ArgumentParser, set_language, system_language, tr
    from . import ingress, vps_delete_journal as deletion
    from .vps_state import OperatorError, atomic, finish
else:
    from setup_i18n import ArgumentParser, set_language, system_language, tr
    import ingress
    import vps_delete_journal as deletion
    from vps_state import OperatorError, atomic, finish

PROJECT = Path("/root/3x-ui")
DATA = Path("/var/lib/setup-vps")
INGRESS_TOOL = str(Path(__file__).resolve().with_name("ingress.py"))
BEGIN = b"      # BEGIN SetupVPS VPN ports"
END = b"      # END SetupVPS VPN ports"
INITIAL = b'      - "${XRAY_PORT}:${XRAY_PORT}/tcp"'
PUBLISHED = Path("security/ports/published")
CONTAINER_LIST = "/etc/fail2ban/setup-vps-ports/published"
JOURNAL = "vps-port-transaction.json"
WILDCARDS = {"0.0.0.0", "::"}
INFO = (
    '{"id":{{json .Id}},"started":{{json .State.StartedAt}},"running":{{json .State.Running}},'
    '"mode":{{json .HostConfig.NetworkMode}},"all":{{json .HostConfig.PublishAllPorts}},'
    '"networks":{{json .NetworkSettings.Networks}},"ports":{{json .NetworkSettings.Ports}}}'
)


class PortInUse(OperatorError):
    """Another listener or Docker publication already holds this host port."""


@contextmanager
def installation_lock(data, mode="a", *, restoring=False):
    import fcntl

    with (data / "install.lock").open(mode) as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise OperatorError(tr(
                "Сейчас работает установщик или другая команда VPS.",
                "The installer or another VPS command is already running.",
            )) from None
        if not restoring and (data / "server-restore.json").exists():
            raise OperatorError(tr("Завершите восстановление данных сервера.",
                                   "Complete server data recovery first."))
        yield


def parse_port(value):
    match = re.fullmatch(r"([0-9]{1,5})(?:/(tcp|udp))?", value)
    if not match or not 1 <= int(match[1]) <= 65535:
        raise OperatorError(
            tr(
                "Укажите порт от 1 до 65535 в формате PORT, PORT/tcp или PORT/udp",
                "Enter a port from 1 to 65535 as PORT, PORT/tcp or PORT/udp",
            )
        )
    return int(match[1]), match[2] or "tcp"


def reserved(roles):
    result = {roles["ssh"], roles["panel"], roles.get("live_panel", roles["panel"])}
    if roles.get("subscription") is not None:
        result.add(roles["subscription"])
    return result


def port_text(items):
    return "".join(f"{number}/{proto}\n" for number, proto in sorted(items))


class Block:
    """Preserve every byte outside the two markers, including the original line endings."""

    def __init__(self, raw, inbound):
        lines = raw.splitlines(keepends=True)
        bare = [line.rstrip(b"\r\n") for line in lines]
        if bare.count(BEGIN) != 1 or bare.count(END) != 1:
            raise ValueError(
                tr(
                    "В compose.yaml не найдена единственная пара маркеров VPN-портов",
                    "Expected exactly one pair of VPN port markers in compose.yaml",
                )
            )
        start, end = bare.index(BEGIN), bare.index(END)
        if end <= start:
            raise ValueError(tr("Нарушен порядок маркеров VPN-портов", "The VPN port markers are out of order"))
        parents = []
        for line in bare[:start]:
            value = line.lstrip(b" ")
            if not value or value.startswith(b"#"):
                continue
            indent = len(line) - len(value)
            while parents and parents[-1][0] >= indent:
                parents.pop()
            if indent <= 4:
                parents.append((indent, value.split(b"#", 1)[0].rstrip()))
        if parents != [(0, b"services:"), (2, b"3xui:"), (4, b"ports:")]:
            raise ValueError(tr(
                "Маркеры должны находиться в services.3xui.ports",
                "The markers must be inside services.3xui.ports",
            ))
        self._head = b"".join(lines[: start + 1])
        self._tail = b"".join(lines[end:])
        self._eol = b"\r\n" if lines[start].endswith(b"\r\n") else b"\n"
        self._inbound = inbound
        self._entries = {}
        for line in lines[start + 1 : end]:
            bare_line = line.rstrip(b"\r\n")
            if bare_line == INITIAL:
                item = (inbound, "tcp")
            else:
                match = re.fullmatch(
                    rb'      - "([1-9][0-9]{0,4}):\1/(tcp|udp)"', bare_line
                )
                if not match:
                    raise ValueError(
                        tr(
                            "Внутри маркеров есть неизвестная строка. Проверьте compose.yaml",
                            "Unrecognized line between the markers. Check compose.yaml",
                        )
                    )
                item = parse_port(match[1].decode() + "/" + match[2].decode())
            if item in self._entries:
                raise ValueError(tr(
                    "Внутри маркеров повторяется {port}/{protocol}",
                    "Duplicate port {port}/{protocol} between the markers",
                ).format(port=item[0], protocol=item[1]))
            self._entries[item] = line

    @property
    def body(self):
        return b"".join(self._entries.values())

    @property
    def ports(self):
        return self._entries.keys()

    def with_body(self, body):
        return self._head + body + self._tail

    def edited(self, item, add):
        entries = self._entries.copy()
        if add:
            number, proto = item
            line = (
                INITIAL
                if item == (self._inbound, "tcp")
                else f'      - "{number}:{number}/{proto}"'.encode()
            )
            entries[item] = line + self._eol
        else:
            del entries[item]
        return b"".join(entries.values())


def command(args, timeout=20, *, data=None):
    # Compose's normalized model may contain the database password. Never relay CLI output on errors.
    label = [args[0]]
    if tuple(args[:2]) in (("docker", "compose"), ("docker", "network")):
        label.append(args[1])
    verb = next(
        (
            arg
            for arg in args[1:]
            if arg in {"version", "config", "up", "inspect", "ps", "exec"}
        ),
        None,
    )
    if verb:
        label.append(verb)
        if verb in ("up", "ps", "exec"):
            label.extend(
                arg
                for arg in args[args.index(verb) + 1 :]
                if arg in {"3xui", "postgres"}
            )
    stage = " ".join(label)
    firewall_command = args[:3] == [
        "/usr/bin/python3",
        "-IB",
        INGRESS_TOOL,
    ]
    if firewall_command:
        stage = "firewall " + args[-1]
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("COMPOSE_")
        and k
        not in {
            "XRAY_PORT",
            "PANEL_PORT",
            "POSTGRES_PASSWORD",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
            "DOCKER_TLS",
        }
    }
    if os.name == "posix":
        env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
    try:
        run = subprocess.run(
            args,
            stdin=subprocess.DEVNULL if data is None else None,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if firewall_command else subprocess.DEVNULL,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(tr(
            "{stage} не завершился за {timeout} с",
            "{stage} timed out after {timeout} s",
        ).format(stage=stage, timeout=timeout)) from None
    if run.returncode:
        detail = (
            run.stderr.decode(errors="replace").strip()[-1200:]
            if firewall_command
            else ""
        )
        raise RuntimeError(tr(
            "{stage} завершился с кодом {returncode}",
            "{stage} exited with code {returncode}",
        ).format(stage=stage, returncode=run.returncode) + (f"\n{detail}" if detail else ""))
    return run.stdout.decode().strip()


def bindings(raw):
    result = set()
    for container_port, rows in (raw or {}).items():
        target, proto = container_port.split("/")
        for row in rows or []:
            result.add((int(target), proto, int(row["HostPort"]), row["HostIp"]))
    return result


def check_free(number, proto):
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    for family, host in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        try:
            with socket.socket(family, kind) as probe:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                if family == socket.AF_INET6:
                    probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                probe.bind((host, number))
        except OSError as exc:
            if family == socket.AF_INET6 and exc.errno in (
                errno.EADDRNOTAVAIL,
                errno.EAFNOSUPPORT,
                errno.EPROTONOSUPPORT,
            ):
                continue
            reason = tr(
                "Порт {number}/{proto} недоступен для публикации на {host}",
                "Port {number}/{proto} cannot be published on {host}",
            ).format(number=number, proto=proto, host=host)
            if exc.errno == errno.EADDRINUSE:
                raise PortInUse(reason) from exc
            raise ValueError(reason) from exc


def wait_panel(number, base_path, timeout=45):
    # Connect directly to loopback. HTTPConnection follows neither proxies nor redirects.
    if any(ord(ch) < 32 for ch in base_path):
        raise ValueError(tr(
            "Некорректный webBasePath в настройках 3x-ui",
            "Invalid webBasePath in the 3x-ui settings",
        ))
    base = quote(base_path.strip("/"), safe="/%")
    route = "/" + (base + "/" if base else "") + "csrf-token"
    deadline = time.monotonic() + timeout
    while True:
        conn = http.client.HTTPConnection("127.0.0.1", number, timeout=2)
        try:
            conn.request("GET", route)
            response = conn.getresponse()
            if response.status == 200:
                body = json.loads(response.read(8192))
                if (
                    isinstance(body, dict)
                    and body.get("success") is True
                    and isinstance(body.get("obj"), str)
                    and body["obj"]
                ):
                    return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            conn.close()
        if time.monotonic() >= deadline:
            raise RuntimeError(
                tr(
                    "Панель 3x-ui не ответила на запрос csrf-token через 127.0.0.1",
                    "The 3x-ui panel did not respond to the csrf-token request on 127.0.0.1",
                )
            )
        time.sleep(0.5)


class Stack:
    def __init__(self, project, runner=command):
        self.project = project
        self.run = runner
        # Select a working frontend using read-only operations. Never replay a write on another CLI.
        for cli in (("docker", "compose"), ("docker-compose",)):
            self.cli = cli
            try:
                model = json.loads(self.compose("config", "--format", "json"))
                services = model.get("services") if isinstance(model, dict) else None
                if not isinstance(services, dict) or not {"3xui", "postgres"} <= services.keys():
                    continue
                self.compose("ps", "-q", "postgres")
            except (OSError, RuntimeError, ValueError):
                continue
            break
        else:
            raise RuntimeError(
                tr(
                    "Docker Compose не смог прочитать проект 3x-ui и обратиться к локальному Docker Engine",
                    "Docker Compose could not read the 3x-ui project and access the local Docker Engine",
                )
            )

    def compose(self, *args, path=None, timeout=20, data=None):
        return self.run(
            [
                *self.cli,
                "-p",
                "3x-ui",
                "--project-directory",
                str(self.project),
                "--env-file",
                str(self.project / ".env"),
                "-f",
                str(path or self.project / "compose.yaml"),
                "--profile",
                "postgres",
                *args,
            ],
            timeout=timeout,
            **({"data": data} if data is not None else {}),
        )

    def config(self, path, roles, managed):
        model = json.loads(self.compose("config", "--format", "json", path=path))
        services = model["services"]
        if services["postgres"].get("ports"):
            raise ValueError(tr(
                "В compose.yaml обнаружена публикация PostgreSQL",
                "compose.yaml publishes a PostgreSQL port",
            ))
        for name in ("3xui", "postgres"):
            svc = services[name]
            if svc.get("network_mode") not in (None, "bridge", "default"):
                raise ValueError(tr(
                    "Для {name} требуется сеть Docker bridge",
                    "{name} requires a Docker bridge network",
                ).format(name=name))
            for network in svc.get("networks") or ():
                config = model.get("networks", {}).get(network) or {}
                if config.get("driver", "bridge") != "bridge":
                    raise ValueError(tr(
                        "Для {name} требуется сеть Docker bridge",
                        "{name} requires a Docker bridge network",
                    ).format(name=name))
                if config.get("external"):
                    self.check_bridges([config.get("name", network)])
        panel = roles["panel"]
        panel_binding = (panel, "tcp", panel, "127.0.0.1")
        blocked = reserved(roles)
        result = set()
        for row in services["3xui"].get("ports", []):
            try:
                target, public = int(row["target"]), int(row["published"])
            except (KeyError, ValueError, TypeError):
                raise ValueError(
                    tr(
                        "Для изменения VPN-портов все публикации 3xui должны иметь фиксированный номер",
                        "All 3xui port mappings must use fixed port numbers before VPN ports can be changed",
                    )
                ) from None
            entry = (
                target,
                row.get("protocol", "tcp"),
                public,
                row.get("host_ip") or "",
            )
            if entry != panel_binding and (target in blocked or public in blocked):
                raise ValueError(
                    tr(
                        "Compose публикует защищённый порт {public}:{target}/{protocol} панели, SSH или "
                        "подписки",
                        "Compose publishes protected port {public}:{target}/{protocol} used by the panel, "
                        "SSH or subscriptions",
                    ).format(public=public, target=target, protocol=entry[1])
                )
            result.add(entry)
        if panel_binding not in result:
            raise ValueError(
                tr(
                    "В Compose отсутствует приватная публикация панели на 127.0.0.1",
                    "Compose is missing the private panel port mapping on 127.0.0.1",
                )
            )
        for number, proto in managed:
            if (number, proto, number, "") not in result:
                raise ValueError(
                    tr(
                        "Compose не публикует управляемый порт {number}/{proto} на всех адресах",
                        "Compose does not publish managed port {number}/{proto} on all addresses",
                    ).format(number=number, proto=proto)
                )
        return result

    def check_bridges(self, names):
        if not names:
            raise ValueError(tr(
                "У контейнера отсутствует сеть Docker bridge",
                "The container has no Docker bridge network",
            ))
        drivers = self.run(
            ["docker", "network", "inspect", "--format", "{{.Driver}}", *names]
        ).splitlines()
        if len(drivers) != len(names) or set(drivers) != {"bridge"}:
            raise ValueError(
                tr(
                    "Контейнер подключён к сети другого типа вместо Docker bridge",
                    "The container uses a network type other than Docker bridge",
                )
            )

    def inspect(self, service):
        container = self.compose("ps", "-q", service)
        if not re.fullmatch(r"[a-f0-9]{12,64}", container):
            raise RuntimeError(tr(
                "Не найден работающий контейнер {service}",
                "No running container found for {service}",
            ).format(service=service))
        info = json.loads(self.run(["docker", "inspect", "--format", INFO, container]))
        if (
            not info["running"]
            or info["all"]
            or info["mode"] in ("host", "none")
            or info["mode"].startswith("container:")
        ):
            raise ValueError(
                tr(
                    "Недопустимый режим сети или состояние контейнера {service}",
                    "Invalid network mode or container state for {service}",
                ).format(service=service)
            )
        self.check_bridges(list((info["networks"] or {}).keys()))
        return info

    def database(self, expected=None):
        info = self.inspect("postgres")
        if bindings(info["ports"]):
            raise ValueError(tr(
                "У контейнера PostgreSQL обнаружена публикация портов",
                "The PostgreSQL container publishes ports",
            ))
        # Query the inspected container by ID even if Compose replaces it concurrently.
        database_id = self.run(
            [
                "docker", "exec", info["id"], "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
                "-U", "xui", "-d", "xui", "-c",
                "SELECT system_identifier, oid FROM pg_catalog.pg_control_system() "
                "CROSS JOIN pg_catalog.pg_database WHERE datname = current_database()",
            ]
        )
        if not re.fullmatch(r"-?[0-9]+\|[0-9]+", database_id):
            raise ValueError(tr(
                "Не удалось определить идентификаторы кластера PostgreSQL и базы xui",
                "Could not identify the PostgreSQL cluster and the xui database",
            ))
        identity = {"container": info["id"], "started": info["started"], "database": database_id}
        if expected is not None and expected != identity:
            raise ValueError(tr(
                "Во время операции изменился контейнер PostgreSQL, его время запуска или база xui",
                "The PostgreSQL container, its start time or the xui database changed during the operation",
            ))
        return identity

    def app_bindings(self, configured):
        actual = bindings(self.inspect("3xui")["ports"])
        matched = set()
        for target, proto, public, host in actual:
            options = {(target, proto, public, host)}
            if host in WILDCARDS:
                options.add((target, proto, public, ""))
            present = configured.intersection(options)
            if not present:
                raise ValueError(tr(
                    "В Docker обнаружена посторонняя публикация 3xui",
                    "Docker has an unexpected 3xui port mapping",
                ))
            matched.update(present)
        if matched != configured:
            raise ValueError(tr(
                "Фактические публикации 3xui отличаются от Compose",
                "The actual 3xui port mappings differ from Compose",
            ))

    def panel_version(self):
        # A custom or older build may not report its version. The operation can still work.
        try:
            return self.compose("exec", "-T", "3xui", "/app/x-ui", "-v", timeout=3)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return None

    def settings(self, roles, require_private=True):
        query = (
            "SELECT COALESCE(json_object_agg(key, value), '{}'::json) FROM settings "
            "WHERE key IN ('webPort', 'subEnable', 'subPort', 'webBasePath', 'webListen')"
        )
        raw = self.compose(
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
        )
        settings = json.loads(raw)
        web_port = int(settings.get("webPort", 2053))
        roles["live_panel"] = web_port
        if require_private and web_port != roles["panel"]:
            raise ValueError(
                tr(
                    "В настройках 3x-ui webPort={web_port}, а приватная публикация настроена на {panel}",
                    "The 3x-ui settings use webPort={web_port}, but the private port mapping uses {panel}",
                ).format(web_port=web_port, panel=roles['panel'])
            )
        listen = settings.get("webListen") or ""
        if require_private and (
            listen == "localhost"
            or (listen and ipaddress.ip_address(listen).is_loopback)
        ):
            raise ValueError(
                tr(
                    "webListen указывает на loopback внутри контейнера. Публикация с хоста до панели не "
                    "дойдёт",
                    "webListen points to loopback inside the container. The host port cannot reach the "
                    "panel",
                )
            )
        enabled = str(settings.get("subEnable", "true")).lower()
        if enabled not in {"0", "f", "false", "1", "t", "true"}:
            raise ValueError(tr(
                "Недопустимый subEnable в настройках подписки 3x-ui",
                "Invalid subEnable in the 3x-ui subscription settings",
            ))
        roles["subscription"] = None
        if enabled in {"1", "t", "true"}:
            roles["subscription"] = int(settings.get("subPort", 2096))
            if not 1 <= roles["subscription"] <= 65535:
                raise ValueError(tr(
                    "Недопустимый subPort в настройках подписки 3x-ui",
                    "Invalid subPort in the 3x-ui subscription settings",
                ))
        return settings.get("webBasePath") or "/"

    def health(self, panel, base_path, managed):
        if self.compose("exec", "-T", "3xui", "cat", CONTAINER_LIST) != port_text(
            managed
        ).rstrip("\n"):
            raise ValueError(
                tr(
                    "Список опубликованных портов в контейнере отличается от Compose",
                    "The container's published ports differ from Compose",
                )
            )
        wait_panel(panel, base_path)

    def free(self, item):
        number, proto = item
        check_free(number, proto)
        # Docker can publish exclusively through NAT with no host socket to probe.
        running = self.run(["docker", "ps", "-q"]).splitlines()
        for offset in range(0, len(running), 128):
            raw = self.run(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{json .NetworkSettings.Ports}}",
                    *running[offset : offset + 128],
                ]
            )
            for row in raw.splitlines():
                if any(
                    (host_port, protocol) == item
                    for _, protocol, host_port, _ in bindings(json.loads(row))
                ):
                    raise PortInUse(tr(
                        "Порт {number}/{proto} уже опубликован Docker",
                        "Docker already publishes port {number}/{proto}",
                    ).format(number=number, proto=proto))

    def up(self):
        self.compose("up", "-d", "--no-deps", "--no-build", "3xui", timeout=120)

    def ingress(self, action):
        self.run(
            [
                "/usr/bin/python3",
                "-IB",
                INGRESS_TOOL,
                action,
            ],
            timeout=120,
        )


def install_block(path, inbound, accepted, body):
    block = Block(path.read_bytes(), inbound)
    current = block.body
    if current not in accepted:
        raise ValueError(
            tr(
                "Управляемый блок compose.yaml изменён вручную во время операции",
                "The managed block in compose.yaml was edited during the operation",
            )
        )
    if current != body:
        atomic(path, block.with_body(body), path.stat().st_mode & 0o777)


def write_list(project, items):
    path = project / PUBLISHED
    value = port_text(items).encode()
    if not path.is_file() or path.read_bytes() != value:
        atomic(path, value, 0o644)


def same_database(previous, db):
    if isinstance(previous, list):
        # Legacy journals only recorded [container ID, StartedAt].
        return len(previous) == 2 and previous[0] == db["container"]
    return previous["database"] == db["database"]


def transaction(journal, block, inbound):
    record = json.loads(journal.read_bytes())
    orig, new = (record[key].encode("ascii") for key in ("before", "after"))
    desired, attempted = (set(Block(block.with_body(body), inbound).ports) for body in (orig, new))
    if len(desired ^ attempted) != 1:
        raise ValueError(tr("Повреждён журнал портов.", "Damaged port journal."))
    return orig, new, desired, attempted, record["postgres"]


def recover(project, journal, roles, stack):
    path = project / "compose.yaml"
    block = Block(path.read_bytes(), roles["inbound"])
    orig, new, desired, attempted, previous = transaction(journal, block, roles["inbound"])
    was_add = len(desired) < len(attempted)

    def restore_files():
        install_block(path, roles["inbound"], (orig, new), orig)
        write_list(project, desired)

    if was_add:
        restore_files()
    else:
        # The removal may have stopped before either the list or the live firewall changed.
        write_list(project, attempted)
    stack.ingress("--sync")
    db = stack.database()
    if not same_database(previous, db):
        raise ValueError(tr(
            "Не удалось подтвердить исходную базу PostgreSQL из журнала операции",
            "Could not verify the original PostgreSQL database from the operation journal",
        ))
    if not was_add:
        restore_files()
    stack.settings(roles, require_private=False)
    configured = stack.config(path, roles, desired)
    try:
        stack.app_bindings(configured)
    except (ValueError, RuntimeError):
        stack.up()
        stack.app_bindings(configured)
    stack.health(roles["panel"], stack.settings(roles), desired)
    stack.database(db)
    stack.ingress("--verify" if was_add else "--sync")
    finish(journal)


def port_roles(data):
    roles = json.loads((data / "ports.json").read_bytes())
    if (
        set(roles) != {"ssh", "panel", "inbound"}
        or any(
            type(port) is not int or not 1 <= port <= 65535 for port in roles.values()
        )
        or len(set(roles.values())) != 3
    ):
        raise ValueError(tr("Повреждён ports.json установщика", "The installer's ports.json file is damaged"))
    return roles


def manage(project, data, stack, action, item=None, *, verify_ready=None):
    roles = port_roles(data)
    journal = data / JOURNAL
    if journal.exists():
        recover(project, journal, roles, stack)
    base_path = stack.settings(roles)
    if item and item[0] in reserved(roles):
        raise OperatorError(tr(
            "Порт {port} используется SSH, панелью или подпиской",
            "Port {port} is in use by SSH, the panel or subscriptions",
        ).format(port=item[0]))
    path = project / "compose.yaml"
    original = path.read_bytes()
    block = Block(original, roles["inbound"])
    managed = block.ports
    configured = stack.config(path, roles, managed)
    db = stack.database()
    stack.app_bindings(configured)
    if (project / PUBLISHED).read_bytes() != port_text(managed).encode():
        raise ValueError(tr(
            "Список опубликованных портов на VPS отличается от Compose",
            "The ports published on the VPS differ from Compose",
        ))
    stack.health(roles["panel"], base_path, managed)
    stack.ingress("--verify")
    add = action == "add"
    if action == "list" or (item in managed) == add:
        if add and verify_ready is not None:
            verify_ready()
        return sorted(managed)
    if add:
        stack.free(item)
    after = (managed | {item}) if add else (managed - {item})
    before = block.body
    body = block.edited(item, add)
    number, proto = item
    mutation = {(number, proto, number, "")}
    expected = configured | mutation if add else configured - mutation
    with tempfile.NamedTemporaryFile(
        dir=project, suffix=".yaml", prefix=".vps-port-", delete=False
    ) as handle:
        candidate = Path(handle.name)
    try:
        candidate.write_bytes(block.with_body(body))
        parsed = stack.config(candidate, roles, after)
        if parsed != expected or (
            not add and any((p, t) == item for _, t, p, _ in parsed)
        ):
            raise ValueError(
                tr(
                    "Порт {number}/{proto} пересекается с ручной публикацией Compose",
                    "Port {number}/{proto} conflicts with a manual Compose port mapping",
                ).format(number=number, proto=proto)
            )
    finally:
        candidate.unlink(missing_ok=True)
    transaction = {
        "before": before.decode(),
        "after": body.decode(),
        "postgres": db,
    }
    record = json.dumps(transaction).encode()
    atomic(journal, record)
    try:
        install_block(path, roles["inbound"], (before,), body)
        write_list(project, after)
        if not add:
            stack.ingress("--sync")
        stack.settings(roles)
        if stack.config(path, roles, after) != parsed:
            raise ValueError(tr(
                "Публикации compose.yaml изменились во время операции",
                "Port mappings in compose.yaml changed during the operation",
            ))
        stack.up()
        base_path = stack.settings(roles)
        if stack.config(path, roles, after) != parsed:
            raise ValueError(tr(
                "Публикации compose.yaml изменились во время проверки",
                "Port mappings in compose.yaml changed during verification",
            ))
        stack.app_bindings(parsed)
        stack.health(roles["panel"], base_path, after)
        stack.database(db)
        if verify_ready is not None:
            verify_ready()
        if add:
            stack.ingress("--sync")
        else:
            stack.ingress("--verify")
        finish(journal)
    except (Exception, KeyboardInterrupt) as failure:
        try:
            # finish() may unlink the record before the directory fsync is interrupted.
            if not journal.exists():
                atomic(journal, record)
            recover(project, journal, roles, stack)
        except (Exception, KeyboardInterrupt) as rollback:
            raise RuntimeError(
                tr(
                    "Сбой операции ({failure}). Не удалось завершить откат ({rollback}). Повторите "
                    "vps-port list.",
                    "Operation failed ({failure}). Rollback failed ({rollback}). Run vps-port list again.",
                ).format(failure=failure, rollback=rollback)
            ) from failure
        if isinstance(failure, KeyboardInterrupt):
            raise KeyboardInterrupt(
                tr(
                    "Операция прервана. Прежние публикации восстановлены.",
                    "Operation interrupted. The previous port mappings have been restored.",
                )
            ) from failure
        raise RuntimeError(tr(
            "{failure}. Прежние публикации восстановлены.",
            "{failure}. The previous port mappings have been restored.",
        ).format(failure=failure)) from failure
    return sorted(after)


def recover_deletions(stack, data, *, keep_port=None):
    """Reconcile port and deletion journals in order under the installation lock."""
    if (data / JOURNAL).exists():
        manage(stack.project, data, stack, "list")
    deletion.recover_all(stack, data, manage, keep_port=keep_port)


ERRORS = (OSError, RuntimeError, ValueError, KeyError, TypeError, AttributeError, RecursionError,
          subprocess.SubprocessError)


def firewall(roles):
    # Avoid ufw status / iptables -C (xtables.lock). Check the saved UFW blocks,
    # active services and the exact, stateless nft rendering saved at apply time.
    mode = ingress.policy_mode()
    for unit in ingress.FIREWALL_UNITS:
        if unit != "ufw.service" or mode != "shared":
            command(["systemctl", "is-active", "--quiet", unit])
    rules = ingress.CONFIG.read_text()
    allowed = set()
    for proto, numbers in re.findall(r"^    (tcp|udp) dport \{ ([0-9, ]+) \} accept$", rules, re.M):
        allowed.update((int(value), proto) for value in numbers.split(","))
    allowed.discard((roles["ssh"], "tcp"))
    if mode != "legacy":
        allowed = {(int(n), proto) for proto, n in re.findall(r"ct status dnat (tcp|udp) dport (\d+) ", rules)}
        expected = ingress.scoped_rules(roles["ssh"], allowed, panel=roles["panel"])
    else:
        expected = ingress.nft_rules(roles["ssh"], allowed)
    if (rules != expected
            or ingress.live_rules() != ingress.SNAPSHOT.read_text()):
        raise ValueError
    if mode == "shared":
        return allowed
    for path, prefix in ingress.ufw_files():
        original = path.read_text()
        ufw_ports = allowed if mode == "legacy" else set()
        if original != ingress.ufw_rules(original, prefix, roles["ssh"], ufw_ports, containers=mode == "legacy"):
            raise ValueError
    return allowed


def observe(roles):
    # Do not invoke Compose (plugins may initialize state) or touch a stopped Docker socket.
    command(["systemctl", "is-active", "--quiet", "docker.service"])

    def container(name):
        info = json.loads(command(["docker", "inspect", "--format", INFO, name]))
        if (not info["running"] or info["all"] or not info["networks"]
                or info["mode"] in ("host", "none") or info["mode"].startswith("container:")):
            raise ValueError
        return info, bindings(info["ports"])

    _, rows = container("3xui_app")
    panel = roles["panel"]
    private = (panel, "tcp", panel, "127.0.0.1")
    if private not in rows:
        raise ValueError
    rows.remove(private)
    if any(host not in WILDCARDS or public != target or proto not in ("tcp", "udp")
           for target, proto, public, host in rows):
        raise ValueError
    actual = {(number, proto) for number, proto, _, _ in rows}
    try:
        info, published = container("3xui_postgres")
        if published:
            raise ValueError
        query = rb"""
SELECT system_identifier, oid FROM pg_catalog.pg_control_system()
CROSS JOIN pg_catalog.pg_database WHERE datname=current_database();
SELECT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conname ~ '^setup_vps_delete_');
SELECT to_regclass('setup_vps.client_attach_pins') IS NOT NULL AS installed \gset
\if :installed
SELECT EXISTS (SELECT FROM setup_vps.client_attach_pins);
\endif
"""
        lines = command(["docker", "exec", "-i", "-e", "PGOPTIONS=-c default_transaction_read_only=on",
                               info["id"], "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-U", "xui", "-d", "xui"],
                              data=query).splitlines()
        if len(lines) not in (2, 3) or not re.fullmatch(r"-?\d+\|\d+", lines[0]) or set(lines[1:]) - {"t", "f"}:
            raise ValueError
        return actual, {"database": lines[0], "container": info["id"]}, "t" in lines[1:]
    except ERRORS:
        return actual, None, None


def deletion_effect(path, database, problems):
    record = json.loads(path.read_bytes())
    action, target = record["action"], record["target"]
    deletion.validate(action, target)
    if "database" in record and database and database["database"] != record["database"]:
        problems.append("database")
    if (not re.fullmatch("setup-vps-delete-[0-9a-f]{32}", path.stem)
            or type(record["owner"]) is not bool or type(record["sending"]) is not bool):
        raise ValueError
    if record["sending"]:
        container, started = record["generation"]
        if not re.fullmatch("[a-f0-9]{64}", container) or not isinstance(started, str) or not started:
            raise ValueError
    scope = "client" if action == deletion.CLIENT else ("remote" if target["node_id"] else "local")
    candidates = record.get("close_ports", [])
    if (not isinstance(candidates, list) or set(candidates) - deletion.TRANSPORTS
            or (candidates and (scope != "local" or not target["port"]))):
        raise ValueError
    return [scope, [str(target["port"]) + "/" + proto for proto in sorted(candidates)], record["sending"]]


def inspect_locked():
    roles = port_roles(DATA)
    problems = []
    report = {"conflicts": problems, "deletions": []}

    def store(key, values):
        report[key] = port_text(values).splitlines()

    try:
        block = Block((PROJECT / "compose.yaml").read_bytes(), roles["inbound"])
        store("compose", block.ports)
    except ERRORS:
        block = None
        problems.append("compose")
    try:
        path = PROJECT / PUBLISHED
        published = ingress.vpn_ports(roles, path)
        store("published", published)
        if path.read_bytes() != port_text(published).encode() or not block or published != block.ports:
            problems.append("published")
    except ERRORS:
        problems.append("published")
    database = None
    try:
        actual, database, guards = observe(roles)
        store("docker", actual)
        if report["docker"] != report.get("compose") or any(p in reserved(roles) for p, _ in actual):
            problems.append("docker")
        if guards:
            problems.append("guards")
    except ERRORS:
        problems.append("docker")
    try:
        store("firewall", firewall(roles))
        if report["firewall"] != report.get("published") or report["firewall"] != report.get("docker"):
            problems.append("firewall")
    except ERRORS:
        problems.append("firewall")
    journal = DATA / JOURNAL
    pending = journal.exists()
    if pending:
        try:
            orig, new, before, after, previous = transaction(journal, block, roles["inbound"])
            store("before", before)
            store("after", after)
            if block.body not in (orig, new):
                problems.append("edited")
            if database and not same_database(previous, database):
                database = None
        except ERRORS:
            problems.append("journal")
    if not database:
        problems.append("database")
    for path in sorted(DATA.glob("setup-vps-delete-*.json")):
        pending = True
        try:
            report["deletions"].append(deletion_effect(path, database, problems))
        except ERRORS:
            problems.append("journal")
    if (DATA / "initial-publication").exists():
        problems.append("initial")
    report["status"] = "pending" if pending else ("unknown" if problems else "clean")
    return report


def diagnose(recover=False):
    try:
        with installation_lock(DATA, mode="rb", restoring=True):
            record = DATA / "server-restore.json"
            if record.exists():
                if record.stat().st_size <= 1024 * 1024:
                    try:
                        if json.loads(record.read_bytes()).get("kind") == "upgrade":
                            return {"status": "upgrade"}
                    except (ValueError, AttributeError):
                        pass
                return {"status": "restore"}
            report = inspect_locked()
            if recover and report["status"] == "pending":
                if {"journal", "edited", "initial"} & set(report["conflicts"]):
                    report["status"] = "failed"
                    return report
                try:
                    recover_deletions(Stack(PROJECT), DATA)
                except ERRORS:
                    report = inspect_locked()
                    report["status"] = "failed"
                else:
                    report = inspect_locked()
                    report["status"] = "recovered" if report["status"] == "clean" else "failed"
            return report
    except OperatorError:
        return {"status": "busy"}
    except ERRORS:
        return {"status": "unknown"}


def describe(report):
    """Allowlist the wire fields before displaying anything from a VPS."""
    status = {
        "clean": ("Незавершённых операций нет.", "No pending operations."),
        "pending": ("Есть незавершённые операции.", "Pending operations found."),
        "failed": ("Восстановление не завершено. Проверьте конфликты.", "Recovery incomplete. Check conflicts."),
        "recovered": ("Восстановление подтверждено.", "Recovery verified."),
        "busy": ("Блокировка занята. Повторите позже.", "Installation lock busy. Retry later."),
        "upgrade": ("Обновление прервано. Откройте «Обновить 3x-ui и Xray» для проверки и отката.",
                    "Upgrade interrupted. Open Upgrade 3x-ui and Xray to check and roll back."),
        "restore": ("Восстановление данных прервано. Откройте «Данные сервера» и выполните откат.",
                    "Server data restore interrupted. Open Server data and choose Undo restore."),
        "unknown": ("Не удалось подтвердить состояние VPS.", "Could not verify VPS state."),
    }
    problems = {
        "journal": ("Журнал повреждён или недоступен", "Journal unreadable or damaged"),
        "compose": ("Проверьте блок Compose", "Check the Compose block"),
        "edited": ("Блок Compose изменён вручную", "Compose block changed manually"),
        "published": ("Проверьте список публикаций", "Check publication file"),
        "docker": ("Проверьте контейнеры и привязки", "Check containers and bindings"),
        "firewall": ("Проверьте правила и службы", "Check firewall rules and services"),
        "guards": ("Активны ограничения SQL", "SQL guards or assignment pins present"),
        "initial": ("Завершите установку", "Finish installation"),
        "database": ("Исходная база PostgreSQL не подтверждена", "Original PostgreSQL database unverified"),
    }

    def values(items):
        if not isinstance(items, list) or not all(isinstance(item, str) and
                re.fullmatch(r"[1-9]\d{0,4}/(tcp|udp)", item) for item in items):
            raise ValueError
        return ", ".join(items) or "—"

    lines = [tr(*status[report["status"]])]
    for key, ru, en in (("before", "До операции", "Before"), ("after", "Планировалось", "Proposed"),
                        ("compose", "Compose", "Compose"), ("published", "Список на диске", "Publication file"),
                        ("docker", "Docker", "Docker"), ("firewall", "Файрвол", "Firewall")):
        if key in report:
            lines.append(tr(ru, en) + "   " + values(report[key]))
    if "before" in report:
        lines.append(tr("Возврат к прежним портам. Удалённый порт останется закрытым до проверки базы и панели.",
                        "Revert to previous ports. Removed ports stay closed until database and panel checks pass."))
    for scope, candidates, sending in report.get("deletions", []):
        name = {"local": ("Локальный вход", "Local inbound"), "remote": ("Удалённый узел", "Remote node"),
                "client": ("Клиент", "Client")}[scope]
        lines.append(tr(*name) + " · " + (tr("Закрыть, если свободны", "Close if unused") + " " + values(candidates)
                                          if candidates else tr("Без смены портов", "No port changes")))
        if sending:
            lines.append(tr("Защита останется до завершения процесса панели.",
                            "Guard retained while the original panel process is alive."))
    if report.get("deletions"):
        lines.append(tr("Проверить удаление и снять защиту, когда это безопасно. Запрос не повторяется.",
                        "Check deletion and release guards when safe. No deletion request is resent."))
    lines.extend("• " + tr(*problems[name]) for name in dict.fromkeys(report.get("conflicts", [])))
    if report["status"] == "pending":
        lines.append(tr("При восстановлении возможен перерыв в работе VPN и панели.",
                        "Recovery may briefly interrupt VPN and panel access."))
    return "\n".join(lines)


def main(argv=None):
    parser = ArgumentParser(
        prog="vps-port", description=tr(
            "Публикации VPN-портов 3x-ui на VPS",
            "Manage 3x-ui VPN port mappings on the VPS",
        )
    )
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("list", help=tr("восстановить операции и показать порты", "recover pending changes and list ports"))
    commands.add_parser("inspect", help=tr("проверить без изменений", "inspect without changes"))
    recovery = commands.add_parser("recover", help=tr("восстановить, возможен перерыв VPN",
                                                     "recover pending operations, VPN may disconnect"))
    recovery.add_argument("--confirm", action="store_true", required=True,
                          help=tr("подтвердить изменение портов и возможный перерыв VPN",
                                  "allow port changes and possible VPN interruption"))
    for action in ("add", "remove"):
        commands.add_parser(action).add_argument("port", metavar=tr("ПОРТ[/tcp|/udp]", "PORT[/tcp|/udp]"))
    args = parser.parse_args(argv)
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise ValueError(tr(
            "Запустите vps-port от root на установленном VPS",
            "Run vps-port as root on the installed VPS",
        ))
    if args.action in ("inspect", "recover"):
        report = diagnose(args.action == "recover")
        print(describe(report))
        if report["status"] not in ("clean", "recovered") and (
                args.action == "recover" or report["status"] != "pending"):
            raise SystemExit(1)
        return
    item = parse_port(args.port) if args.action != "list" else None
    with installation_lock(DATA):
        stack = Stack(PROJECT)
        recover_deletions(stack, DATA, keep_port=item if args.action == "add" else None)
        values = manage(PROJECT, DATA, stack, args.action, item)
    sys.stdout.write(port_text(values))


if __name__ == "__main__":
    set_language(os.environ.get("SETUPVPS_LANGUAGE") or system_language())

    def interrupted(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except KeyboardInterrupt as error:
        print(
            str(error)
            or tr(
                "Операция прервана. Проверка или восстановление: vps-port list",
                "Operation interrupted. Run vps-port list to check or recover the port mappings",
            ),
            file=sys.stderr,
        )
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(f"vps-port: {error}", file=sys.stderr)
        sys.exit(1)
