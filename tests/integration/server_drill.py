"""Restore a disposable guest while the original is suspended, then recheck both."""

import base64
import contextlib
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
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
    if not udp:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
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


def metadata_only(vm):
    backend = DesktopBackend()
    try:
        state = backend.profile("guest")
        before = vm.recovery_fingerprint(state)
        with tempfile.TemporaryDirectory(dir=vm.HOME) as folder:
            path = Path(folder) / "test.svbackup"
            password = secrets.token_hex(32)
            info = archive.operate(backend, state, "export", path, password, "", None, lambda _: None)
            data, checked = archive.read(path, password)
            vm.require(info == checked and info["apps"] == state["app_status"] and
                       generation.unpack(data)[1:] == ({}, None, set()), "metadata only")
        vm.require(vm.recovery_fingerprint(state) == before, "unchanged SSH-only or Speedtest guest")
        vm.report("Installation metadata exported and checked offline")
    finally:
        backend.close()


@contextlib.contextmanager
def tunnel(vm, state):
    with subprocess.Popen(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                           vm.ALIAS, "echo READY && cat >/dev/null"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc, openssh.ssh_deadline(proc, 150):
        vm.require(proc.stdout.readline().strip() == b"READY", "panel tunnel")
        endpoint = f"http://127.0.0.1:{state['ports']['local']}" + state["panel_path"]
        yield Panel(endpoint, state["username"], state["panel_password"], version=provision.VERSION)


def forward_traffic(vm):
    # Reuse one QEMU mapping per transport across suspend/resume. A second
    # forward to the same guest UDP socket leaves two possible return paths.
    endpoints = []
    for proto, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
        with socket.socket(type=kind) as reservation:
            reservation.bind((vm.HOST, 0))
            local = reservation.getsockname()[1]
        vm.forward(PORT, proto, host_port=local)
        endpoints.append((proto, kind, local))
    return endpoints


def traffic(vm, endpoints):
    code = base64.b64encode(ECHO).decode()
    vm.require(vm.console("echo " + code + " | base64 -d | docker exec -i 3xui_app "
                          "sh -c 'cat >/tmp/test-echo.py' && docker exec -d 3xui_app python3 /tmp/test-echo.py "
                          "&& echo OK") == "OK", "private echo service")
    time.sleep(2)
    for proto, kind, local in endpoints:
        vm.report("Checking Xray echo over " + proto)
        with socket.socket(type=kind) as client:
            client.settimeout(10)
            client.connect((vm.HOST, local))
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
    sql = """UPDATE settings SET value=jsonb_insert(jsonb_insert(value::jsonb,'{routing,rules,0}',
        '{"type":"field","ip":["127.0.0.1"],"port":"29992","outboundTag":"test-echo"}'::jsonb),
        '{outbounds,-1}', '{"tag":"test-echo","protocol":"freedom","settings":{"finalRules":[
        {"action":"allow","ip":["127.0.0.1"],"port":"29992"},{"action":"block"}]}}'::jsonb,true)::text
        WHERE key='xrayTemplateConfig' RETURNING 1;"""
    vm.require(vm.console("echo " + base64.b64encode(sql.encode()).decode() +
                          " | base64 -d | docker exec -i 3xui_postgres psql -XAtq -U xui -d xui") == "1",
               "apply isolated route")
    vm.require(vm.console("cd /root/3x-ui/cert && openssl req -x509 -newkey rsa:2048 -nodes "
                          "-subj /CN=fixture.invalid -days 1 -keyout test.key -out test.crt && echo OK") == "OK",
               "temporary certificate")
    backend.connect(vm.ALIAS, lambda _: None)
    for proto in ("tcp", "udp"):
        backend.manage(vm.ALIAS, "port.add", port=PORT, protocol=proto)
    backend.disconnect(vm.ALIAS)


def reboot(vm, state, *, interrupted=False):
    prior = UUID(vm.console(f"cat {vm.BOOT}"))
    vm.require(vm.console("systemctl reboot --no-block && echo OK") == "OK", "reboot target")
    deadline = time.monotonic() + 200
    while time.monotonic() < deadline:
        try:
            boot = vm.login(vm.ALIAS, f"id -un && cat /etc/setup-vps-install-id {vm.BOOT}")
            if boot[:2] == [state["username"], state["installation"]] and UUID(boot[2]) != prior:
                test = ("docker exec 3xui_postgres pg_isready -q -U xui -d postgres" if interrupted
                        else "docker top 3xui_app -eo pid,comm | grep -q ' xray'")
                if vm.console(test + " && echo OK") == "OK":
                    return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(3)
    raise RuntimeError("reboot")


def interrupted_restore(vm, backend, state, run):
    # Terminate only the in-memory test helper after both renames, before service startup.
    before = run("plan")
    loader = archive.server_script
    hook = """
restore = sys.modules['server_data'].Restore
checkpoint = restore.checkpoint
apply = restore.apply
def interrupt(self, phase):
    checkpoint(self, phase)
    if phase == 'verify':
        os._exit(73)
def trace_apply(self, *args):
    try:
        return apply(self, *args)
    except Exception as exc:
        import traceback
        # Record only source locations. No parameters, SQL, file contents or exception text.
        with open('/run/setupvps-test-restore', 'w') as stream:
            for frame in traceback.extract_tb(exc.__traceback__)[-5:]:
                stream.write(os.path.basename(frame.filename) + ' ' + str(frame.lineno) + '\\n')
        raise
restore.checkpoint = interrupt
restore.apply = trace_apply
"""
    with patch.object(archive, "server_script", lambda entry, names: loader(hook + entry, names)):
        try:
            run("apply", before)
        except archive.BackupError as error:
            for location in vm.console("cat /run/setupvps-test-restore").splitlines():
                if re.fullmatch(r"(server_data|generation|vps_ports|vps_state|records)\.py [0-9]{1,5}", location):
                    vm.report("Restore failure at " + location)
            vm.require(str(error) == str(archive.failure("transfer")), "lost SSH reply")
        else:
            raise AssertionError("Interrupted switch reported success")
    vm.require(backend.recovery(state)["status"] == "restore", "durable checkpoint")
    reboot(vm, state, interrupted=True)
    vm.require(backend.recovery(state)["status"] == "restore", "checkpoint after reboot")
    run("undo")
    vm.require(backend.recovery(state)["status"] == "clean", "rollback verification")
    with tunnel(vm, state) as panel:
        vm.require(vps_client.inventory(panel) == ([], []), "original target data")
    vm.report("Interrupted database switch, reboot, SSH and rollback verified")


def drill(vm, role, shared):
    vm.require(shared.name.startswith("setupvps-transfer-") and shared.stat().st_mode & 0o077 == 0,
               "private exchange")
    path, key = shared / "test.svbackup", shared / "key"
    backend = DesktopBackend()
    try:
        state = backend.profile(vm.ALIAS)
        original = vm.identity(state)
        endpoints = None
        is_source = role in ("source", "original", "maintenance")
        if is_source:
            seed(vm, state, backend)
            key.write_text(secrets.token_hex(32))
        password = key.read_text()

        def run(action, preview=None, file=path):
            vm.report("Server drill " + role + " " + action)
            try:
                if action in ("keep", "undo"):
                    preview = run("status")
                return archive.operate(backend, state, action, file, password, "", threading.Event(),
                                       lambda _: None, preview)
            except archive.BackupError as exc:
                for code in archive.ERRORS:
                    if str(exc) == str(archive.failure(code)):
                        vm.report("Server data error category " + code)
                raise

        vm.require(backend.recovery(state)["status"] == "clean", "initial inspection")
        if is_source:
            before = vm.panel_snapshot(state)[:3]
            if role == "original":
                from .wizard_drill import existing
                endpoints = existing(vm, state, path, password, before)
            else:
                run("export")
            vm.require(vm.panel_snapshot(state)[:3] == before, "source credentials, assignments and routes after export")
        if role == "maintenance":
            from .maintenance_drill import maintain
            from .key_drill import exercise
            state = exercise(reboot=False)
            endpoints = maintain(vm, backend, state, before, run, shared)
            original = vm.identity(state)
            run("export")
        info = run("verify")
        vm.require(info["clients"] == 2 and info["inbounds"] == 3, "offline inventory")
        if not is_source:
            vm.require(info["source"] != state["installation"], "new installation")
            if role == "target":
                interrupted_restore(vm, backend, state, run)
                run("apply", run("plan"))
            else:
                vm.require("server_recovery" not in state and run("status")["phase"] == "verified",
                           "wizard completed both import and verification")
            reboot(vm, state)
        _, files, db, managed = generation.unpack(archive.read(path, password)[0])
        vm.require(vm.identity(backend.profile(vm.ALIAS)) == original, "target SSH credentials")
        with tunnel(vm, state) as panel:
            rows, clients = vps_client.inventory(panel)
            vm.require(len(rows) == 3 and sorted(len(c["inboundIds"]) for c in clients) == [1, 2], "assignments")
            for c in clients:
                source = next(row for row in db["rows"]["clients"] if row["email"] == c["email"])
                vm.require(c["id"] == source["id"] and c["password"] == source["password"], "client credentials")
                expected = sorted(r["inbound_id"] for r in db["rows"]["client_inbounds"] if r["client_id"] == c["id"])
                vm.require(sorted(c["inboundIds"]) == expected, "exact assignment")
            if role == "fresh":
                from setupvps.server import vps_desktop
                # Both SSH peers use loopback. Exercise the real panel links with a documentation IP.
                record = panel.request(vps_client.CLIENTS + "get/fixture")
                links = vps_desktop.with_qr(vps_client.client_links(panel, record, rows, "192.0.2.47"))["links"]
                vm.require(links and all(link.get("qr") and vps_client.endpoint_link(link["url"])[0] == "192.0.2.47"
                                         for link in links), "updated synthetic endpoint and QR")
            template = next(row["value"] for row in db["rows"]["settings"] if row["key"] == "xrayTemplateConfig")
            vm.require(vps_trojan.panel_template(panel)["routing"] == json.loads(template)["routing"], "routes")
        for name in ("test.crt", "test.key"):
            vm.require(vm.console("sha256sum /root/3x-ui/cert/" + name).split()[0] ==
                       generation.digest(files["cert/" + name]), "certificate and key")
        vm.verify_health(["3x-ui"])
        observed = backend.recovery(state)
        vm.require(observed["status"] == "clean" and
                   observed["docker"] == [f"{p}/{t}" for p, t in sorted(managed)], "exact publications")
        endpoints = endpoints or forward_traffic(vm)
        traffic(vm, endpoints)
        snapshot = backend.connect(vm.ALIAS, lambda _: None)
        vm.require(len(snapshot["clients"]) == 2, "desktop snapshot")
        if not is_source:
            backend.manage(vm.ALIAS, "client.add", name="after-restore", ports=[29101])
            backend.disconnect(vm.ALIAS)
            vm.require(run("export", file=shared / "second.svbackup")["clients"] == 3, "backup after restore")
            vm.require(archive.read(shared / "second.svbackup", password)[1]["clients"] == 3, "second verification")
            run("keep")
            vm.require(not run("status"), "no remaining rollback")
            vm.require(backend.recovery(state)["status"] == "clean", "final inspection")
        else:
            backend.disconnect(vm.ALIAS)
            (shared / "ready").touch()
            deadline = time.monotonic() + 3000
            while not (shared / "restored").exists():
                vm.require(time.monotonic() < deadline, "target restore timeout")
                time.sleep(2)
            vm.require(vm.panel_snapshot(state)[:3] == before, "source after target restore")
            vm.require(backend.recovery(state)["status"] == "clean", "source final inspection")
            vm.require(info == run("verify"), "original backup unchanged")
            traffic(vm, endpoints)
        vm.report("Server data " + role + " verified with fresh SSH and panel login")
    finally:
        backend.close()
