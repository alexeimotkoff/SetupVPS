"""Observe the disposable guest from the QEMU host. No retries or credentials in reports."""

import http.client
import json
import os
import socket
import threading
import time
from collections import Counter, defaultdict

PORTS = (41001, 41002, 41003, 41004, 41005, 41006)
PUBLIC = PORTS[0]
REBOOTS = ("reboot", "reboot-after-panel")


def containers(token, *, bind=""):
    published = " ".join(f"-p {bind}{p}:{p}" + ("/udp" if p == 41003 else "")
                         for p in (41001, 41002, 41003, 41005))
    return f"""set -eu
docker network create --subnet=172.29.52.0/24 test-net
docker volume create test-volume
docker run -d --name test-echo --restart unless-stopped --network test-net --ip 172.29.52.2 \
  --health-cmd 'test -s /data/sentinel' --health-interval=2s -e TOKEN={token} \
  -v test-volume:/data -v /fixture.py:/fixture.py:ro {published} -p 127.0.0.1:41004:41004 \
  python:3.12-alpine python /fixture.py
docker run -d --name test-denied --restart always --network test-net --ip 172.29.52.3 \
  -v test-volume:/data:ro -v /fixture.py:/fixture.py:ro -e DENIED=1 -p {bind}41006:41006 \
  python:3.12-alpine python /fixture.py
"""


class Monitor:
    def __init__(self, host, token, report, *, private=41004):
        self.host = host
        self.token = token.encode()
        self.report = report
        self.private = private
        self.stage = "before"
        self.data = defaultdict(Counter)
        self.outage = defaultdict(float)
        self.failure = {}
        self.last = {}
        self.stop = threading.Event()
        self.connection = None
        self.recovered = set()
        self.probes = {"http": lambda: self.http(41001), "tcp": self.tcp, "udp": self.udp,
                       "persistent": self.persistent, "private": self.blocked,
                       "allowed": lambda: self.http(41005), "denied": lambda: self.http(41006)}

    def http(self, port):
        client = http.client.HTTPConnection(self.host, port, timeout=0.65)
        try:
            client.request("GET", "/")
            response = client.getresponse()
            return response.status == 200 and response.read(256) == self.token
        finally:
            client.close()

    def source_denied(self):
        client = http.client.HTTPConnection(self.host, 41005, timeout=0.65, source_address=("198.18.52.3", 0))
        try:
            client.request("GET", "/")
            result = client.getresponse()
            return result.status == 403 and result.read(256) == b"denied"
        finally:
            client.close()

    def http_status(self, port):
        client = http.client.HTTPConnection(self.host, port, timeout=1)
        try:
            client.request("GET", "/")
            return client.getresponse().status == 200
        finally:
            client.close()

    def blocked(self):
        # Either an explicit rejection or a silent drop is an allowed private binding.
        try:
            with socket.create_connection((self.host, self.private), timeout=0.55) as client:
                client.sendall(b"GET / HTTP/1.0\r\n\r\n")
                return not client.recv(1)
        except (ConnectionError, socket.timeout):
            return True

    def tcp(self):
        with socket.create_connection((self.host, 41002), timeout=0.65) as client:
            return self.echo(client)

    @staticmethod
    def echo(client):
        payload = os.urandom(16)
        client.sendall(payload)
        return client.recv(16, socket.MSG_WAITALL) == payload

    def persistent(self):
        if self.connection is None:
            self.connection = socket.create_connection((self.host, 41002), timeout=0.65)
        return self.echo(self.connection)

    def udp(self):
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(0.65)
            client.connect((self.host, 41003))
            payload = os.urandom(32)
            client.send(payload)
            return client.recv(128) == payload

    def run(self, name, check):
        while not self.stop.is_set():
            start, stage = time.monotonic(), self.stage
            gap = start - self.last.get(name, start)
            self.last[name] = start
            stats = self.data[stage]
            stats["expected"] += 1
            if gap > 1:
                stats["gaps"] += 1
                self.report(f"gap {time.time():.3f} {stage} {name} {gap:.3f}s")
            try:
                status = "success" if check() else "errors"
            except socket.timeout:
                status = "timeouts"
            except Exception:
                status = "errors"
            if status != "success":
                self.report(f"sample {time.time():.3f} {stage} {name} {status}")
                self.failure.setdefault(name, start)
                self.recovered.discard(name)
                if name == "persistent" and stage in REBOOTS and self.connection:
                    self.connection.close()
                    self.connection = None
            else:
                if name in self.failure:
                    self.outage[stage] = max(self.outage[stage], start - self.failure.pop(name))
                if stage in REBOOTS:
                    self.recovered.add(name)
            stats[status] += 1
            self.stop.wait(max(0, 0.75 - (time.monotonic() - start)))

    def __enter__(self):
        self.workers = [threading.Thread(target=self.run, args=pair, daemon=True) for pair in self.probes.items()]
        for worker in self.workers:
            worker.start()
        return self

    def valid(self):
        return all(worker.is_alive() for worker in self.workers) and all(
            not stats["gaps"] and (stage in REBOOTS or not stats["errors"] + stats["timeouts"])
            for stage, stats in self.data.items())

    def observe(self, stage, duration):
        self.stage = stage
        time.sleep(duration)
        if not self.valid() or self.data[stage]["success"] < duration * len(self.probes):
            raise AssertionError("Invalid availability evidence")

    def end_reboot(self):
        # Only samples taken on the new boot can establish recovery.
        self.recovered.clear()
        deadline = time.monotonic() + 180
        while set(self.probes) != self.recovered or self.failure:
            if time.monotonic() >= deadline:
                raise TimeoutError("Service recovery deadline")
            time.sleep(0.5)
        self.stage = "during"

    def __exit__(self, kind, value, trace):
        complete = self.valid()
        self.stop.set()
        for worker in self.workers:
            worker.join(3)
        if self.connection:
            self.connection.close()
        for stage, stats in self.data.items():
            summary = {k: stats[k] for k in ("expected", "success", "errors", "timeouts", "gaps")}
            self.report("Availability " + json.dumps(dict(stage=stage, longest=round(self.outage[stage], 3), **summary)))
            complete &= stats["expected"] == stats["success"] + stats["errors"] + stats["timeouts"]
            complete &= stage in REBOOTS or stats["expected"] == stats["success"]
        if not kind and (not complete or self.failure or any(w.is_alive() for w in self.workers)):
            raise AssertionError("Incomplete or failed external probes")
