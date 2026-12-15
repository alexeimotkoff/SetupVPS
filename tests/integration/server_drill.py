"""Two disposable guests. Only the encrypted generation and a random test passphrase survive the source."""

import base64
import contextlib
import os
import secrets
import socket
import subprocess
import threading
import time
from uuid import UUID

from setupvps import openssh
from setupvps.desktop import server_archive as archive
from setupvps.desktop.backend import DesktopBackend
from setupvps.server import provision, vps_client, vps_trojan
from setupvps.server.panel_api import Panel
from setupvps.server.standalone import generation

PORT = 29991
ECHO = b"""
import socket,threading
def listen(udp):
    s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(('127.0.0.1',29992))
    s.settimeout(45)
    if udp:
        data,peer=s.recvfrom(1024)
        s.sendto(data,peer)
    else:
        s.listen()
        conn,addr=s.accept()
        conn.sendall(conn.recv(1024))
        conn.close()
worker=threading.Thread(target=listen,args=(True,))
worker.start()
listen(False)
worker.join()
"""


@contextlib.contextmanager
def tunnel(vm, state):
    with subprocess.Popen(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                           "guest", "echo READY && cat >/dev/null"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc, openssh.ssh_deadline(proc, 150):
        vm.require(proc.stdout.readline().strip() == b"READY", "panel tunnel")
        endpoint = f"http://127.0.0.1:{state['ports']['local']}" + state["panel_path"]
        yield Panel(endpoint, state["username"], state["panel_password"], version=provision.VERSION)


def traffic(vm):
    code = base64.b64encode(ECHO).decode()
    vm.require(vm.console("echo " + code + " | base64 -d | docker exec -i 3xui_app "
                          "sh -c 'cat >/tmp/test-echo.py' && docker exec -d 3xui_app python3 /tmp/test-echo.py "
                          "&& echo OK") == "OK", "private echo service")
    time.sleep(2)
    for proto, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        vm.forward(PORT, proto)
        with socket.socket(type=kind) as client:
            client.settimeout(10)
            client.connect((vm.HOST, PORT))
            token = os.urandom(24)
            client.sendall(token)
            vm.require(client.recv(1024) == token, "Xray loopback echo over " + proto)
    vm.report("TCP and UDP data crossed QEMU, firewall, Docker and Xray")


def seed(vm, state, backend):
    vm.panel_snapshot(state, seed=True)
    with tunnel(vm, state) as panel:
        for port, protocol, settings in (
                (29102, "trojan", {"clients": [], "fallbacks": []}),
                (PORT, "tunnel", {"network": "tcp,udp", "address": "127.0.0.1", "port": 29992,
                                  "followRedirect": False})):
            panel.request("panel/api/inbounds/add", {
                "protocol": protocol, "tag": "probe-" + str(port), "enable": True, "port": port, "listen": "0.0.0.0",
                "remark": "probe-" + str(port), "settings": settings,
                "streamSettings": {"network": "tcp", "security": "none"}, "sniffing": {"enabled": False},
            })
        rows = [r for r in vps_client.inventory(panel)[0] if r["protocol"] == "trojan"]
        vm.require(len(rows) == 2, "two synthetic inbounds")
        vps_client.add_client(panel, rows, "second", {"fixture"}, notify=lambda _: None)
    # Allow exactly this guest-local test endpoint before the default private-network drop.
    sql = """UPDATE settings SET value=jsonb_insert(value::jsonb,'{routing,rules,0}',
        '{"type":"field","ip":["127.0.0.1"],"port":"29992","outboundTag":"direct"}'::jsonb)::text
        WHERE key='xrayTemplateConfig' RETURNING 1;"""
    vm.require(vm.console("echo " + base64.b64encode(sql.encode()).decode() +
                          " | base64 -d | docker exec -i 3xui_postgres psql -XAtq -U xui -d xui") == "1",
               "apply isolated route")
    vm.require(vm.console("cd /root/3x-ui/cert && openssl req -x509 -newkey rsa:2048 -nodes "
                          "-subj /CN=fixture.invalid -days 1 -keyout test.key -out test.crt && echo OK") == "OK",
               "temporary certificate")
    backend.connect("guest", lambda _: None)
    for proto in ("tcp", "udp"):
        backend.manage("guest", "port.add", port=PORT, protocol=proto)
    backend.disconnect("guest")


def reboot(vm, state):
    vm.require(vm.console("systemctl reboot --no-block && echo OK") == "OK", "reboot target")
    deadline = time.monotonic() + 200
    while time.monotonic() < deadline:
        try:
            boot = vm.login("guest", f"id -un && cat /etc/setup-vps-install-id {vm.BOOT}")
            if boot[:2] == [state["username"], state["installation"]] and UUID(boot[2]) != UUID(state["os_update_boot"]):
                if vm.console("docker top 3xui_app -eo comm | grep -q '^xray' && echo OK") == "OK":
                    return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(3)
    raise RuntimeError("reboot")


def drill(vm, role, shared):
    vm.require(shared.name.startswith("setupvps-transfer-") and shared.stat().st_mode & 0o077 == 0,
               "private exchange")
    path, key = shared / "test.svbackup", shared / "key"
    backend = DesktopBackend()
    try:
        state = backend.profile("guest")
        original = vm.identity(state)
        if role == "source":
            seed(vm, state, backend)
            key.write_text(secrets.token_hex(32))
        password = key.read_text()

        def run(action, preview=None, file=path):
            vm.report("Server drill " + role + " " + action)
            try:
                return archive.operate(backend, state, action, file, password, "", threading.Event(),
                                       lambda _: None, preview)
            except archive.BackupError as exc:
                for code in archive.ERRORS:
                    if str(exc) == str(archive.failure(code)):
                        vm.report("Server data error category " + code)
                raise

        vm.require(backend.recovery(state)["status"] == "clean", "initial inspection")
        if role == "source":
            before = vm.panel_snapshot(state)[:3]
            run("export")
            vm.require(vm.panel_snapshot(state)[:3] == before, "source credentials, assignments and routes after export")
        info = run("verify")
        vm.require(info["clients"] == 2 and info["inbounds"] == 3, "offline inventory")
        if role == "target":
            vm.require(info["source"] != state["installation"], "new installation")
            run("apply", run("plan"))
            reboot(vm, state)
        _, files, db, managed = generation.unpack(archive.read(path, password)[0])
        vm.require(vm.identity(backend.profile("guest")) == original, "target SSH credentials")
        with tunnel(vm, state) as panel:
            rows, clients = vps_client.inventory(panel)
            vm.require(len(rows) == 3 and sorted(len(c["inboundIds"]) for c in clients) == [1, 2], "assignments")
            for c in clients:
                source = next(row for row in db["rows"]["clients"] if row["email"] == c["email"])
                vm.require(c["id"] == source["id"] and c["password"] == source["password"], "client credentials")
                expected = sorted(r["inbound_id"] for r in db["rows"]["client_inbounds"] if r["client_id"] == c["id"])
                vm.require(sorted(c["inboundIds"]) == expected, "exact assignment")
            import json
            template = next(row["value"] for row in db["rows"]["settings"] if row["key"] == "xrayTemplateConfig")
            vm.require(vps_trojan.panel_template(panel)["routing"] == json.loads(template)["routing"], "routes")
        for name in ("test.crt", "test.key"):
            vm.require(vm.console("sha256sum /root/3x-ui/cert/" + name).split()[0] ==
                       generation.digest(files["cert/" + name]), "certificate and key")
        vm.verify_health(["3x-ui"])
        observed = backend.recovery(state)
        vm.require(observed["status"] == "clean" and
                   observed["docker"] == [f"{p}/{t}" for p, t in sorted(managed)], "exact publications")
        traffic(vm)
        snapshot = backend.connect("guest", lambda _: None)
        vm.require(len(snapshot["clients"]) == 2, "desktop snapshot")
        if role == "target":
            backend.manage("guest", "client.add", name="after-restore", ports=[29101])
            backend.disconnect("guest")
            vm.require(run("export", file=shared / "second.svbackup")["clients"] == 3, "backup after restore")
            run("keep")
            vm.require(backend.recovery(state)["status"] == "clean", "final inspection")
        vm.report("Server data " + role + " verified with fresh SSH and panel login")
    finally:
        backend.close()
