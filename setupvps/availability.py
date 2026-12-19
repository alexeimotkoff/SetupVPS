"""Short-lived workstation checks, limited to TCP endpoints approved for this run."""

import socket
import threading
import time
from contextvars import ContextVar

from .applications import PANEL_APP
from .server.setup_i18n import tr

CURRENT = ContextVar("service_checks", default=None)


def port_notice(change):
    role, old, new = change
    return tr("Порт {} занят Docker. {} · {} → {}/tcp",
              "Docker already publishes port {}. {} · {} → {}/tcp").format(
                  old, "VPN" if role == "inbound" else "3x-ui", old, new)


def verify_port_changes(state, ports, request, changes, log):
    history = state.get("port_changes", [])
    saved = state.get("ports", {})
    expected = {key: value for key, value in saved.items() if key != "local"}
    if request["vpn_port"] is not None:
        expected.setdefault("inbound", request["vpn_port"])
    if changes:
        if (not isinstance(changes, list) or changes[:len(history)] != history or len(changes) > 16
                or request.get("recovery") or PANEL_APP not in request["app_modules"]):
            raise ValueError(tr("Неожиданная замена портов.", "Unexpected port reassignment."))
        for change in changes[len(history):]:
            if (not isinstance(change, list) or len(change) != 3 or change[0] not in ("inbound", "panel")
                    or state.get("app_status", {}).get(PANEL_APP) != "pending"
                    or type(change[1]) is not int or type(change[2]) is not int
                    or not 1 <= change[1] <= 65535 or not 10001 <= change[2] <= 31999
                    or expected.get(change[0]) != change[1] or change[2] in expected.values()
                    or change[2] == saved.get("local")):
                raise ValueError(tr("Не подтверждена причина замены порта Docker.",
                                    "Could not verify the Docker port change."))
            expected[change[0]] = change[2]
    if any(ports.get(k) != v for k, v in expected.items()):
        raise ValueError(tr("Порты сервера отличаются от сохранённых при установке",
                            "Remote ports differ from the saved setup"))
    if changes:
        for change in changes[len(history):]:
            log.note(port_notice(change))
        state["port_changes"] = changes


def endpoints(values):
    if isinstance(values, str):
        values = [int(value) if value.strip().isdecimal() else 0 for value in values.split(",")] if values.strip() else []
    if not values:
        return ()
    if len(values) > 16 or any(type(p) is not int or not 1 <= p <= 65535 for p in values):
        raise ValueError(tr("Укажите до 16 TCP-портов от 1 до 65535 через запятую.",
                            "Enter up to 16 comma-separated TCP ports between 1 and 65535."))
    return tuple(dict.fromkeys(values))


def check_reachability(baseline, results):
    for port, reachable in baseline.items():
        if reachable is not True:
            continue
        if results.get(port) is None:
            raise ValueError(tr("Нет результата проверки TCP {}. Установка приостановлена.",
                                "Missing check result for TCP {}. Setup paused.").format(port))
        if results[port] is not True:
            raise ValueError(tr("Потерян доступ к TCP {}. Проверьте сервис перед повтором.",
                                "TCP {} became unreachable. Check the service before retrying.").format(port))


class ServiceChecks:
    def __init__(self, host, ports, log):
        self.host, self.ports, self.log = host, endpoints(ports), log
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.error = None
        self.rebooting = False
        self.workers = []

    def probe(self, port):
        try:
            with socket.create_connection((self.host, port), timeout=1):
                return True
        except (ConnectionRefusedError, socket.timeout, TimeoutError):
            return False
        except OSError:
            return None

    def watch(self, port):
        while not self.stop.wait(0.75):
            if self.rebooting:
                continue
            result = self.probe(port)
            with self.lock:
                if self.rebooting:
                    continue
                try:
                    check_reachability({port: self.baseline[port]}, {port: result})
                except ValueError as exc:
                    self.error = exc
                    return
                self.last[port] = time.monotonic()

    def __enter__(self):
        self.baseline = {p: self.probe(p) for p in self.ports}
        self.last = dict.fromkeys(self.ports, time.monotonic())
        for p, status in self.baseline.items():
            text = {True: tr("доступен", "reachable"), False: tr("исходно недоступен", "unreachable at baseline"),
                    None: tr("не проверен", "unverified")}[status]
            self.log.note(f"TCP {p} · {text}")
            thread = threading.Thread(target=self.watch, args=(p,), daemon=True)
            self.workers.append(thread)
            thread.start()
        self.token = CURRENT.set(self if self.ports else None)
        return self

    def check(self):
        with self.lock:
            if self.error:
                raise self.error
            if not self.rebooting:
                check_reachability(self.baseline, {p: True for p in self.ports if time.monotonic() - self.last[p] < 5})
        if self.rebooting:
            check_reachability(self.baseline, {p: self.probe(p) for p in self.ports})
            with self.lock:
                self.last = dict.fromkeys(self.ports, time.monotonic())
                self.rebooting = False

    def __exit__(self, kind, value, trace):
        CURRENT.reset(self.token)
        self.stop.set()
        for worker in self.workers:
            worker.join(timeout=2)
        if self.ports and kind and not self.rebooting:
            try:
                self.check()
                check_reachability(self.baseline, {p: self.probe(p) for p in self.ports})
            except ValueError as exc:
                self.log.note(str(exc))
        if self.ports and not kind:
            self.check()
            current = {p: self.probe(p) for p in self.ports}
            check_reachability(self.baseline, current)
            self.log.note(tr("Доступны TCP-порты из разрешённого списка: {} из {}.",
                             "Approved TCP ports reachable: {} of {}.").format(
                                 sum(v is True for v in current.values()), len(current)))


def respond(process):
    monitor = CURRENT.get()
    if not monitor:
        raise ValueError(tr("Проверка TCP не согласована.", "No TCP checks were approved."))
    monitor.check()
    process.stdin.write(b"SERVICES OK\n")
    process.stdin.flush()
