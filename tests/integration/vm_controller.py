"""Controller for tests.integration.vm. Never point it at a workstation profile."""

import base64
import contextlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from setupvps import applications, installer, openssh, profiles
from setupvps.log import RunLog

HOME = Path.home()
SSH = HOME / ".ssh"
ALIAS = "vps-127-0-0-1" if sys.argv[-1:] == ["fresh"] else "guest"
STATE = SSH / "vps-setup" / (ALIAS + ".state")
DIRECT = sys.argv[-1] in ("docker", "preinstalled")
HOST = "198.18.52.2" if DIRECT else "127.0.0.1"
PENDING = "/var/lib/setup-vps/access-rollback/pending.json"
BOOT = "/proc/sys/kernel/random/boot_id"
HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
FIREWALL = ("{ grep -qx shared /var/lib/setup-vps/ingress-mode || ufw status | grep -qx 'Status: active'; } "
            "&& nft list table inet setup_vps >/dev/null")


class InterruptedHandoff(Exception):
    """Stop the installer before sending the firewall acknowledgement."""


def report(message):
    print(message, file=sys.__stdout__, flush=True)


def require(condition, label):
    if not condition:
        report("FAIL " + label)
        raise AssertionError(label)


def console(command, timeout=10, *, booting=False):
    # Frame responses even while the tty echoes input or the guest is booting.
    token = secrets.token_hex(8)
    query = f"""printf '\\n%s %s\\n' {token} "$( ( {command} ) 2>/dev/null | base64 -w0 )"\n"""
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(1)
        channel.connect(str(HOME / "console"))
        data = b""
        while time.monotonic() < deadline:
            # The serial port can lose the start of a line during boot. A partial
            # quoted command would leave bash waiting for its closing quote.
            # Start output on a fresh line after bash's terminal control sequences.
            channel.sendall(f"\necho; echo {token}\n".encode() if booting else query.encode())
            try:
                while time.monotonic() < deadline:
                    chunk = channel.recv(8192)
                    if not chunk:
                        raise ConnectionError("Guest console closed")
                    data += chunk
                    if booting and re.search(rb"\n" + token.encode() + rb"\r?\n", data):
                        booting = False
                        break
                    match = re.search(rb"\n" + token.encode() + rb" ([A-Za-z0-9+/=]*)\r?\n", data)
                    if match:
                        return base64.b64decode(match[1], validate=True).decode().strip()
            except socket.timeout:
                continue
    raise TimeoutError("Guest console unavailable")


def forward(port, proto="tcp", host_port=None):
    # Forward exactly the port the real provisioner allocated.
    require(type(port) is int and 10001 <= port <= 65535, "allocated port")
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        channel.connect(str(HOME / "monitor"))
        for command in ("", f"hostfwd_add lan {proto}:{HOST}:{host_port or port}-:{port}\n"):
            channel.sendall(command.encode())
            data = b""
            while b"(qemu) " not in data:
                chunk = channel.recv(4096)
                if not chunk:
                    raise ConnectionError("QEMU monitor closed")
                data += chunk
            require(b"error" not in data.lower() and b"could not" not in data.lower(), "SSH port mapping")


def mode(label):
    result = console("systemctl is-active ssh.service ssh.socket")
    require(result in ("active\ninactive", "active\nactive", "inactive\nactive"), "SSH activation")
    service, listener = result.splitlines()
    report(f"{label} ssh.service={service} ssh.socket={listener}")


def login(*args):
    return subprocess.run(["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
                           "-o", "ControlPath=none", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=12", *args],
                          capture_output=True, check=True, timeout=30, text=True).stdout.splitlines()


def identity(state):
    key = SSH / profiles.identity_relative(ALIAS, state)
    return (state["installation"], state["username"], state["root"], state["user_password"], state["key"],
            state["ports"], key.read_bytes(), key.with_name("known_hosts").read_bytes())


def verify(state, original, host_key, boot, selected):
    require(state["verified"] and state["base_verified"] and state["ssh_secured"], "verified base")
    require(identity(state) == original, "preserved identity, credentials and ports")
    mode("After reboot")
    require(console(f"cat {HOST_KEY}").split()[:2] == host_key.split()[:2], "guest host key")
    require(console(f"{FIREWALL} && test ! -e {PENDING} && echo OK") == "OK", "persistent firewall")
    effective = openssh.ssh_config(ALIAS)
    panel = "3x-ui" in selected
    require(len(effective.get("localforward", [])) == int(panel) and not effective.get("remoteforward")
            and not effective.get("dynamicforward"), "only requested forwards")
    require(effective.get("stricthostkeychecking") in (["true"], ["yes"]), "strict alias")
    require(login(ALIAS, f"id -un && cat /etc/setup-vps-install-id {BOOT}") ==
            [state["username"], state["installation"], state["os_update_boot"]], "fresh alias login")
    require(UUID(state["os_update_boot"]) != boot, "changed boot ID")
    report("Fresh alias login after reboot passed with the same installation and host key, changed boot ID")
    record = json.loads(console("cat /var/lib/setup-vps/applications.json"))
    require(record["base_verified"] and record["apps"] == state["apps"] == selected
            and record["app_status"] == state["app_status"] == dict.fromkeys(selected, "verified"),
            "verified initial applications")
    if not panel:
        require(state["ports"].keys() == {"ssh"} and console("test ! -e /root/3x-ui && echo OK") == "OK"
                and not {"db", "panel_path", "panel_password"}.intersection(state), "no panel or panel credentials")
        report("No panel or SSH forwarding")


def verify_health(selected):
    from setupvps.desktop.backend import DesktopBackend

    panel = "3x-ui" in selected
    inspect = ("sha256sum /var/lib/setup-vps/{installation,username,applications.json,ports.json} "
               "/etc/setup-vps-install-id")
    if panel:
        inspect += (" && sha256sum /root/3x-ui/{compose.yaml,.env} && "
                    "docker inspect -f '{{.Id}} {{.State.StartedAt}}' 3xui_app 3xui_postgres")
    before = console(inspect)
    require(len(before.splitlines()) == (9 if panel else 5), "state before health checks")
    backend = DesktopBackend()
    try:
        profile = backend.profile(ALIAS)
        for _ in range(2):
            started = time.monotonic()
            data, complete = backend.server_health(profile, threading.Event())
            report(f"Health sample over SSH took {time.monotonic() - started:.2f} s")
            require(complete and data["ssh"] == data.get("ingress", data["firewall"]) == "running"
                    and isinstance(data["cpu"], (int, float)) and isinstance(data["ram"], list)
                    and isinstance(data["disk"], list), "health over pinned SSH")
            require(("docker" in data) == (panel or "docker" in selected) and ("speedtest" in data) == ("speedtest" in selected),
                    "health uses only the verified plan")
            if panel:
                require(data["docker"] == data["postgres"] == data["panel"] == "running"
                        and data["isolation"] == "private" and data["tunnel"] == "closed", "stack health")
            if "speedtest" in selected:
                require(data["speedtest"] == "installed", "CLI presence")
            require(console(inspect) == before, "unchanged installation, configuration and container generation")
    finally:
        backend.close()
    report("Two passive SSH checks preserved the installed configuration and container generation")


def verify_password_changes(panel=None):
    """Use only the disposable guest and the installation created by this run."""
    from setupvps.desktop.backend import DesktopBackend

    backend = DesktopBackend()
    try:
        state = profiles.read_state(STATE)
        identity_before = identity(state)
        targets = ["user_password", "root"]
        if panel:
            targets.append("panel_password")
        for target in targets:
            password = profiles.password()
            backend.change_password(backend.profile("guest"), target, password)
            expected = dict(state, **{target: password})
            state = profiles.read_state(STATE)
            require(state == expected, "only the selected credential changed")
            if target == "root":
                values, complete = backend.server_health(backend.profile("guest"), threading.Event())
                require(complete and values["ssh"] == "running", "fresh root login with new password")
            if panel:
                require(panel_snapshot(state) == panel, "unchanged client, routes, ports, database and containers")
            report("Verified password change for " + target)
        require(identity(state)[4:] == identity_before[4:], "same SSH key, ports and pinned host")
        if panel:
            snapshot = backend.connect("guest", lambda _: None)
            require(snapshot["clients"], "signed inventory after root and panel password changes")
            report("Signed desktop inventory passed with the rotated credentials")
        return state
    finally:
        backend.close()


def panel_snapshot(state, *, seed=False):
    """Keep the synthetic client's actual credentials and routing in memory only."""
    from setupvps.server import provision, vps_client, vps_trojan
    from setupvps.server.panel_api import Panel, PanelRejected

    endpoint = f"http://127.0.0.1:{state['ports']['local']}" + state["panel_path"]
    with subprocess.Popen(["ssh", "-T", "-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes",
                           "guest", "echo READY && cat >/dev/null"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc, openssh.ssh_deadline(proc, 150):
        require(proc.stdout.readline().strip() == b"READY", "panel tunnel")
        require(state["panel_password"] not in (state["root"], state["user_password"], state["db"]),
                "independent administrator password")
        panel = Panel(endpoint, state["username"], state["panel_password"], version=provision.VERSION)
        if seed:
            try:
                Panel(endpoint, state["username"], state["user_password"])
            except PanelRejected:
                report("Panel login verified, OS password rejected")
            else:
                raise AssertionError("Panel accepted the OS password")
        if seed:
            panel.request("panel/api/inbounds/add", {
                "protocol": "trojan", "tag": "fixture", "enable": True, "port": 29101, "listen": "127.0.0.1",
                "remark": "fixture", "settings": {"clients": [], "fallbacks": []},
                "streamSettings": {"network": "tcp", "security": "none"}, "sniffing": {"enabled": False},
            })
            rows, _ = vps_client.inventory(panel)
            vps_client.add_client(panel, rows, "fixture", set(), notify=lambda _: None)
        record = panel.request(vps_client.CLIENTS + "get/fixture")
        require(record["inboundIds"] and record["client"]["email"] == "fixture", "client and assignment")
        stack = console("docker inspect -f '{{.Id}}' 3xui_app 3xui_postgres && "
                        "sha256sum /root/3x-ui/compose.yaml /root/3x-ui/.env")
        require(len(stack.splitlines()) == 4, "container identities and configuration digests")
        return (vps_client.saved_credentials(record["client"]), record["inboundIds"],
                vps_trojan.panel_template(panel).get("routing"), state["panel_path"], state["db"], stack)


def recovery_fingerprint(state):
    """Compare persistent state, excluding live counters, sessions and audit logs."""
    command = (
        "sha256sum /var/lib/setup-vps/{installation,username,applications.json,ports.json} "
        "/etc/setup-vps-install-id /home/vpsuser/.ssh/authorized_keys /etc/ssh/ssh_host_ed25519_key.pub "
        "/etc/ufw/user{,6}.rules /etc/ssh/sshd_config && "
        "nft -s list table inet setup_vps && "
        "find /usr/local/libexec/setup-vps -type f -name '*.py' -exec sha256sum {} + | sort"
    )
    if "speedtest" in state["apps"]:
        command += " && dpkg-query -W speedtest && sha256sum /usr/bin/speedtest"
    if "3x-ui" in state["apps"]:
        command += (
            " && sha256sum /root/3x-ui/{compose.yaml,.env} && "
            "docker inspect -f '{{.Id}} {{.Image}} {{.State.Status}} {{.State.StartedAt}} "
            "{{json .HostConfig.PortBindings}}' 3xui_app 3xui_postgres && "
            "docker exec 3xui_postgres psql -XAtq -v ON_ERROR_STOP=1 -U xui -d xui "
            "-c 'SELECT id, username, password FROM users ORDER BY id'"
        )
    digest = console("set -o pipefail; { " + command + "; } | sha256sum && echo OK", timeout=30)
    require(re.fullmatch(r"[0-9a-f]{64}  -\nOK", digest), "guest state fingerprint")
    return digest


def recovery_inspection():
    """Crash after the actual Compose update on this disposable VM only."""
    from setupvps.desktop.backend import DesktopBackend

    def fingerprint():
        live = console(
            "set -o pipefail; cd /var/lib/setup-vps && "
            "{ sha256sum /root/3x-ui/security/ports/published /etc/setup-vps/ingress.*; "
            "find . -maxdepth 1 -name '*.json' -exec sha256sum {} + | sort; "
            "docker exec 3xui_postgres psql -XAtq -U xui -d xui -c "
            "'SELECT * FROM clients ORDER BY id; SELECT * FROM client_inbounds ORDER BY client_id, inbound_id; "
            "SELECT conname FROM pg_constraint ORDER BY conname'; } | sha256sum", timeout=30)
        require(re.fullmatch(r"[a-f0-9]{64}  -", live), "journal and assignment fingerprint")
        return live, recovery_fingerprint(state)

    backend = DesktopBackend()
    try:
        state = backend.profile("guest")
        for action in ("clean", "add", "remove"):
            if action != "clean":
                code = f"""
from vps_ports import *
class Interrupted(Stack):
    def up(self):
        super().up()
        raise SystemExit(73)
with installation_lock(DATA):
    port = next(p for p in (29871,29872,29873,29874) if p not in port_roles(DATA).values())
    item = (port, 'udp') if '{action}' == 'add' else (port_roles(DATA)['inbound'], 'tcp')
    manage(PROJECT, DATA, Interrupted(PROJECT), '{action}', item)
"""
                command = ("cd /usr/local/libexec/setup-vps && echo " + base64.b64encode(code.encode()).decode()
                           + " | python3 -B -c 'import base64,sys;exec(base64.b64decode(sys.stdin.read()))'; echo $?")
                require(console(command, timeout=160) == "73", "interrupted " + action)
            before = fingerprint()
            result = backend.recovery(state)
            require(result["status"] == ("clean" if action == "clean" else "pending"), "inspection " + action)
            require(result == backend.recovery(state) and before == fingerprint(), "unchanged diagnostic state")
            if action != "clean":
                require(backend.recovery(state, True)["status"] == "recovered", "ordered recovery")
                require(backend.recovery(state, True)["status"] == "clean", "idempotent recovery")
            report("Pinned SSH inspection and state comparison passed for " + action)
    finally:
        backend.close()


def desktop_recovery(state, panel, baseline):
    from tests.integration.desktop_recovery import run_desktop
    from tests.integration.recovery import wait_for_tunnel

    for entry in ("old", "menu", "header"):
        if panel:
            wait_for_tunnel(state["ports"]["local"])
        path, password = HOME / (entry + ".setupvps"), profiles.password()
        before = recovery_fingerprint(state)
        saved = STATE.read_bytes()
        key = SSH / profiles.identity_relative("guest", state)
        original = key.read_bytes()
        run_desktop(SSH, entry, path, password, source=baseline if entry == "old" else None)
        require(not STATE.exists(), "desktop removal")
        if panel:
            wait_for_tunnel(state["ports"]["local"])
        run_desktop(SSH, "restore", path, password)
        require(key.read_bytes() == original and profiles.read_state(STATE)["installation"] == state["installation"],
                "recovered key and installation")
        require(any(p.read_bytes() == saved for p in (STATE.parent / "rollback").rglob("guest.state")),
                "preserved rollback")
        require(before == recovery_fingerprint(state), "unchanged VM after offline steps")
        run_desktop(SSH, "verify", path, password)
        require(before == recovery_fingerprint(state), "unchanged VM after explicit access verification")
        report(f"Qt {entry} backup, removal, restart, restore and separate access verification passed")
        run_desktop(SSH, "connect", path, password)
        if panel:
            require(panel_snapshot(state) == panel, "unchanged client, routing and containers after reconnect")
        report("Qt connect, server health, disconnect and reconnect passed" +
               (" with refreshed inbounds, clients, ports and tunnel" if panel else ""))
    return profiles.read_state(STATE)


def recovery_drill(state, panel=None, *, rotate=False):
    from setupvps.desktop import archive, restore
    from tests.integration.recovery import fresh_workstation, wait_for_tunnel

    path, password = HOME / "guest.setupvps", profiles.password()

    def export():
        archive.export_profile(SSH, dict(state, alias="guest"), path, password)
        saved = archive._open(path.read_bytes(), password)
        expected = state.copy()
        if "desktop" in state:
            expected["desktop"] = state["desktop"].copy()
            for field in ("bootstrap_key", *archive.OPTIONAL):
                expected["desktop"].pop(field, None)
            if "remember" in expected["desktop"]:
                expected["desktop"]["remember"] = False
        key = SSH / profiles.identity_relative("guest", state)
        require(saved["profile"] == expected and saved["private"].encode() == key.read_bytes()
                and saved["pins"] == archive._pins(key.with_name("known_hosts"), state),
                "backup matches original settings, identity and server key")
        check = restore.preview(SSH, path, password)
        require(check.alias == "guest" and check.conflict, "offline verification with source conflict")

    def recover(*, stale=False):
        if panel:
            wait_for_tunnel(state["ports"]["local"])
        before = recovery_fingerprint(state)
        original = identity(state), STATE.read_bytes(), (SSH / "config").read_bytes()
        expected = ("rejected" if stale else "panel") if panel else "ssh"
        fresh_workstation(path, password, expected)
        require(before == recovery_fingerprint(state), "unchanged guest after restore and access check")
        require(original == (identity(profiles.read_state(STATE)), STATE.read_bytes(), (SSH / "config").read_bytes()),
                "unchanged original workstation")
        require(login("guest", "id -un && cat /etc/setup-vps-install-id") ==
                [state["username"], state["installation"]], "working original after restore")
        if panel:
            require(panel_snapshot(state) == panel, "unchanged client, assignments and routing after restore")
        report("Recovery passed: clean keyring, restart, alias, " + expected +
               ", unchanged VM and original workstation" + (" (pre-rotation backup)" if stale else ""))

    export()
    if rotate:
        state = verify_password_changes(panel)
        recover(stale=True)
        export()
    recover()
    if rotate and "SETUPVPS_TEST_BASELINE" in os.environ:
        state = desktop_recovery(state, panel, os.environ["SETUPVPS_TEST_BASELINE"])
    return state


def verify_speedtest(state, *, failed=False):
    record = json.loads(console("cat /var/lib/setup-vps/applications.json"))
    require(state["verified"] and state["base_verified"] and record["base_verified"], "base still verified")
    require(record["app_status"] == state["app_status"] and record["apps"] == state["apps"]
            and state["app_status"]["speedtest"] == ("failed" if failed else "verified"),
            "matching application states")
    require(("speedtest" in applications.installed_apps(state)) != failed, "effective Speedtest status")
    require(console("dpkg --audit && echo OK") == "OK", "clean dpkg audit")
    require(login("guest", "cat /etc/setup-vps-install-id") == [state["installation"]], "fresh SSH login")
    if failed:
        require(state.get("speedtest_status") == "failed" and console("test ! -e /usr/bin/speedtest && echo OK")
                == "OK", "recoverable Speedtest failure")
        return
    version = login("guest", "/usr/bin/speedtest --version")
    require(version and version[0].startswith("Speedtest by Ookla 1.2.0.84 ") and "speedtest_status" not in state,
            "Ookla CLI version")
    require(console("dpkg-query -W -f='${db:Status-Status}' speedtest") == "installed", "package installed")
    binary = console("stat -c '%i %Y %Z' /usr/bin/speedtest")
    require(len(binary.split()) == 3, "Speedtest binary identity")
    return binary


def containerd_port_changed(before, after, low, high):
    # Ubuntu's containerd binds its streaming server to 127.0.0.1:0 at startup.
    removed, added = before - after, after - before
    if len(removed) != 1 or len(added) != 1:
        return False
    for endpoint, containerd in removed | added:
        host, port = endpoint.rsplit(":", 1)
        if not containerd or host != "127.0.0.1" or not low <= int(port) <= high:
            return False
    return True


def exercise_speedtest(scenario, state):
    def add(ids):
        with RunLog(HOME, "guest") as log:
            installer.add_applications("guest", ids, log, expected_installation=state["installation"])
        return profiles.read_state(STATE)

    def listeners():
        endpoints = {(line.split()[3], '("containerd",' in line) for line in console("ss -Hlntp").splitlines()}
        require(any(item.endswith(":" + str(state["ports"]["ssh"])) for item, _ in endpoints),
                "managed SSH listener")
        return endpoints

    original = identity(state)
    if scenario == "retry":
        # Fail only the package request inside this throwaway VM. No changes to the host resolver.
        require(console("cp /etc/hosts /run/original-hosts && "
                        "echo '127.0.0.1 packagecloud.io' >>/etc/hosts && echo OK") == "OK", "isolate source")
        try:
            failed = add(["speedtest"])
            verify_speedtest(failed, failed=True)
            require(identity(failed) == original, "identity after failed addition")
        finally:
            require(console("cp /run/original-hosts /etc/hosts && echo OK") == "OK", "restore source")
        report("Real package source failure left SSH available and the package manager clean")

    panel = panel_snapshot(state, seed=True) if scenario == "panel" else None
    if scenario == "panel":
        from setupvps.desktop.backend import DesktopBackend

        # Simulate the PC missing a successful save, then verify over pinned SSH.
        stale = dict(state, panel_path="/stale/", panel_password=secrets.token_hex(18))
        profiles.save_state(STATE, stale)
        backend = DesktopBackend()
        try:
            backend.update_panel_access(backend.profile("guest"), state["panel_password"], state["panel_path"])
            require(profiles.read_state(STATE) == state, "repair only the stale panel credentials")
            require(panel_snapshot(state) == panel, "panel unchanged by access recovery")
            report("Recovered panel details over SSH without changing the stack or client")
        finally:
            backend.close()
        state = recovery_drill(state, panel, rotate=True)
        original = identity(state)
    before = listeners()
    if scenario in ("panel", "retry"):
        state = add(["speedtest"])
        require(identity(state) == original and listeners() == before, "unchanged SSH identity and listeners")
    elif scenario in ("add-panel", "add-both"):
        binary = verify_speedtest(state) if scenario == "add-panel" else None
        state = add(["3x-ui"] if binary else ["speedtest", "3x-ui"])
        if binary:
            require(verify_speedtest(state) == binary, "panel addition did not replace Speedtest")
        updated = identity(state)
        require(updated[:5] == original[:5] and updated[6:] == original[6:]
                and updated[5]["ssh"] == original[5]["ssh"], "unchanged base after adding panel")
        original = updated
        before = listeners()
    if "3x-ui" in state["apps"]:
        if panel:
            require(panel_snapshot(state) == panel, "panel preserved on addition")
        else:
            panel = panel_snapshot(state, seed=True)
    elif "docker" in state["apps"]:
        require(console("test ! -d /root/3x-ui && docker info >/dev/null && echo OK") == "OK", "Docker without panel")
    else:
        require(console("test ! -d /root/3x-ui && ! command -v docker && echo OK") == "OK", "no panel or Docker")
    binary = verify_speedtest(state)
    state = add(["speedtest", "speedtest"])
    require(binary and verify_speedtest(state) == binary and identity(state) == original
            and listeners() == before, "repeat keeps binary, identity and listeners")
    if panel:
        require(panel_snapshot(state) == panel, "panel preserved on repeat")
    recovery_drill(state, panel)
    report("Verified Ookla package, retry, ports and credentials, rebooting guest")
    require(console("systemctl reboot --no-block && echo OK") == "OK", "schedule second reboot")
    deadline = time.monotonic() + 180
    while True:
        try:
            boot = login("guest", f"cat {BOOT}")
            if boot and UUID(boot[0]) != UUID(state["os_update_boot"]):
                break
        except (OSError, subprocess.SubprocessError):
            pass
        require(time.monotonic() < deadline, "second boot and SSH")
        time.sleep(3)
    require(verify_speedtest(state) == binary and console(f"{FIREWALL} && echo OK") == "OK",
            "persistent package and firewall")
    if panel:
        with RunLog(HOME, "guest") as log:
            installer.verify_panel_access("guest", HOST, state["ports"], state["panel_path"], log, retry=True)
        require(panel_snapshot(state) == panel, "panel, container IDs, client and routes survived reboot")
    after = listeners()
    if after != before:
        low, high = map(int, console("cat /proc/sys/net/ipv4/ip_local_port_range").split())
        require((panel or "docker" in state["apps"]) and containerd_port_changed(before, after, low, high), "unchanged listeners after reboot")
        report("Only the ephemeral loopback port owned by containerd changed")
    report("Post-install reboot passed with intact SSH, application state and listeners")


def guest_release():
    # QEMU can reset the initial serial socket while the guest is booting.
    # Only this read-only handshake is safe to repeat automatically.
    query = '. /etc/os-release && test "$(cat /proc/1/comm)" = systemd && echo "$ID $VERSION_ID"'
    deadline = time.monotonic() + 480
    try:
        return console(query, timeout=480, booting=True)
    except ConnectionResetError:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Guest console unavailable") from None
        report("QEMU reset the boot console. Retrying the OS check once")
        return console(query, timeout=remaining, booting=True)


def smoke(distro, port, scenario):
    import pwd

    require(HOME.name.startswith("setupvps-vm-") and pwd.getpwuid(os.getuid()).pw_dir == str(HOME)
            and (HOME / "monitor").is_socket() and not STATE.exists(), "isolated controller")
    release = {"debian": "debian 12", "debian13": "debian 13", "ubuntu": "ubuntu 24.04"}[distro]
    try:
        system = guest_release()
    except TimeoutError:
        boot_log = (HOME / "boot.log").read_bytes().lower()
        for marker in ("linux version", "kernel panic", "out of memory", "wait online", "cloud-init", "login:"):
            if marker.encode() in boot_log:
                report("Guest boot marker " + marker)
        raise
    require(system == release, "guest release and systemd")
    report(release + " systemd recovery console ready")
    mode("Before bootstrap")
    host_key = console(f"cat {HOST_KEY}")
    boot = UUID(console(f"cat {BOOT}"))
    openssh.remember_host(HOME, HOST, port, host_key)
    provider = ["-i", str(HOME / "provider"), "-p", str(port), "-o", f"UserKnownHostsFile={HOME}/known_hosts",
                "-o", "IdentitiesOnly=yes", f"{distro}@{HOST}", "id -un"]
    require(login(*provider) == [distro], "provider login")
    selected = list(applications.parse_app_ids({
        "ssh": "none", "speedtest": "speedtest", "retry": "none", "both": "speedtest,3x-ui",
        "panel": "3x-ui", "add-both": "none", "add-panel": "speedtest", "source": "3x-ui", "target": "3x-ui",
        "original": "3x-ui", "fresh": "3x-ui", "maintenance": "3x-ui",
        "docker": "docker", "preinstalled": "3x-ui,docker",
        "docker-speedtest": "docker,speedtest", "all": "docker,speedtest,3x-ui",
    }[scenario]))
    args = SimpleNamespace(host=HOST, alias="guest", initial_port=port, bootstrap_user=distro,
                           bootstrap_key=HOME / "provider", username="vpsuser", apps=selected, reboot="now")
    if scenario == "fresh" and os.environ.get("SETUPVPS_TEST_INSTALLED") == "1":
        from . import installed_wizard, server_drill

        vm = sys.modules[__name__]
        shared = Path(os.environ["SETUPVPS_DRILL"])
        original = installed_wizard.recover(vm, shared, distro, port)
        verify(profiles.read_state(STATE), original, host_key, boot, selected)
        verify_health(selected)
        return server_drill.drill(vm, scenario, shared)

    bootstrap = installer
    if scenario == "original" and os.environ.get("SETUPVPS_TEST_BASELINE"):
        # The old exporter must run against a real legacy deployment. It cannot
        # validate the newer bridge-scoped policy. Keep the target on this PR.
        from pre_docker.setupvps import installer as bootstrap
        report("Creating the legacy wizard source with 1e22bea")
    public_key, check_key = openssh.public_key, openssh.check_key
    original = None
    interrupt = scenario in ("ssh", "preinstalled")
    desktop = scenario == "ssh" and distro != "debian"
    if desktop:
        from setupvps.desktop.backend import DesktopBackend
        from setupvps.desktop.install import InstallRequest

        backend = DesktopBackend()
        request = InstallRequest(dict(vars(args), auth="key", resume=False))
    active_phase = None
    proved = False

    def prepare_key(path, *params, **options):
        openssh.remember_host(path.parent, HOST, port, host_key)
        if not path.exists():
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
        return public_key(path, *params, **options)

    def check(host, selected, key, *params, **options):
        nonlocal original, proved
        state = options["state"]
        if original is None:
            if not DIRECT:
                forward(selected)
            original = identity(profiles.read_state(STATE))
        if params:  # Existing-installation probes may legitimately fail after rollback.
            return check_key(host, selected, key, *params, **options)
        require(f"[{HOST}]:{selected} {' '.join(host_key.split()[:2])}" in
                key.with_name("known_hosts").read_text().splitlines(), "console matches SSH pin")
        firewall = active_phase == "firewall"
        if firewall:
            require(state["cutover"] and console(f"{FIREWALL} && test -f {PENDING} && echo OK") == "OK",
                    "active firewall and pending rollback")
            if interrupt:
                raise InterruptedHandoff("controlled interruption")
        ok = check_key(host, selected, key, **options)
        require(ok, "fresh key login")
        if firewall:
            require(console("cat /var/lib/setup-vps/installation") == state["installation"], "installation ID")
            proved = True
            report("Fresh SSH login through the active firewall passed")
        return ok

    def phase(name, checkpoint):
        nonlocal active_phase
        if name == "ask_reboot":
            return True  # Explicit authorization for this disposable guest only.
        active_phase = name
        if name in {"profile", "preflight", "ssh", "firewall", "packages", "reboot", "alias", "speedtest",
                    "build", "database", "panel", "tunnel"}:
            report("Installer phase " + name)

    def attempt():
        if scenario == "fresh":
            from .wizard_drill import fresh
            step = RunLog.step

            def observe(log, message, **kwargs):
                if kwargs.get("phase"):
                    phase(kwargs["phase"], None)
                return step(log, message, **kwargs)

            with patch.object(RunLog, "step", observe):
                return fresh(sys.modules[__name__], distro, port, Path(os.environ["SETUPVPS_DRILL"]))
        if desktop:
            return request.run(backend, lambda _: None, phase)
        with RunLog(HOME, "guest", on_phase=phase) as log:
            return bootstrap.install(args, log)

    # A new desktop must create its own key and record the provider pin.
    generate = public_key if scenario == "fresh" else prepare_key
    with patch.object(bootstrap.openssh, "public_key", generate), patch.object(bootstrap.openssh, "check_key", check), \
            contextlib.ExitStack() as cleanup:
        vm = sys.modules[__name__]
        if scenario in ("preinstalled", "docker"):
            from . import docker_drill
            preinstalled = scenario == "preinstalled"
            if not preinstalled:
                # Exercise the transition from an existing SSH-only firewall on
                # one image. The other guests still install Docker from scratch.
                adding = distro == "debian"
                if adding:
                    args.apps = []
                attempt()
                if adding:
                    verify(profiles.read_state(STATE), original, host_key, boot, [])
                    require(console("test ! -e /var/lib/setup-vps/ingress-mode && ! command -v docker && echo OK")
                            == "OK", "SSH-only installation with legacy firewall")
                    with RunLog(HOME, ALIAS) as log:
                        installer.add_applications(ALIAS, selected, log)
                    args.apps = selected
                    require(console("cat /var/lib/setup-vps/ingress-mode") == "managed", "managed ingress")
                    report("Standalone Docker added to existing SSH-only installation")
                verify(profiles.read_state(STATE), original, host_key, boot, selected)
                verify_health(selected)
                from .server_drill import metadata_only
                metadata_only(vm)
            else:
                args.vpn_port = docker_drill.PUBLIC
                args.check_tcp = [docker_drill.PUBLIC, 41002]
            monitor = cleanup.enter_context(docker_drill.prepare(vm, preinstalled))
            services = docker_drill.snapshot(vm)
            monitor.observe("before", 30)
            require(docker_drill.snapshot(vm) == services, "stable containers throughout baseline")
            report("Baseline verified before SSH and package changes")
            monitor.stage = "during"
        if interrupt:
            try:
                attempt()
            except (InterruptedHandoff, ValueError) as error:
                if str(error) != "controlled interruption":
                    raise
                report("Interrupted before firewall ACK, waiting for rollback")
            else:
                raise AssertionError("Missed interruption")
            deadline = time.monotonic() + 150
            while console(f"test ! -e {PENDING} && echo OK") != "OK":
                require(time.monotonic() < deadline, "rollback timeout")
                time.sleep(2)
            require(login(*provider) == [distro], "provider login after rollback")
            require(identity(profiles.read_state(STATE)) == original, "saved profile after rollback")
            if desktop:
                require(request.profile["resume"] and request.profile["expected_installation"] == original[0],
                        "desktop retry bound to the interrupted installation")
                report("Retrying the original desktop request")
            report("Rollback and fresh provider login passed, resuming the saved profile")
            interrupt = False
        if scenario in ("preinstalled", "docker"):
            state = docker_drill.paused_update(vm, args, attempt, monitor, preinstalled, services)
            verify(state, original, host_key, boot, selected)
            return docker_drill.finish(vm, state, monitor)
        if scenario == "maintenance":
            from .maintenance_drill import previous_release
            with previous_release(HOME):
                attempt()
        else:
            attempt()
    require(proved, "post-firewall proof")
    state = profiles.read_state(STATE)
    verify(state, original, host_key, boot, selected)
    if bootstrap is not installer:
        require(console("test ! -e /var/lib/setup-vps/ingress-mode && echo OK") == "OK", "legacy firewall")
    verify_health(selected)
    if scenario in ("source", "target", "original", "fresh", "maintenance"):
        from .server_drill import drill
        return drill(sys.modules[__name__], scenario, Path(os.environ["SETUPVPS_DRILL"]))
    if scenario in ("ssh", "speedtest", "docker-speedtest"):
        from .server_drill import metadata_only
        metadata_only(sys.modules[__name__])
    if scenario == "panel":
        recovery_inspection()
    if scenario == "ssh":
        recovery_drill(state, rotate=True)
    else:
        exercise_speedtest(scenario, state)
    if scenario in ("ssh", "panel"):
        # Debian's setgid ssh-agent clears LD_PRELOAD. Restore the disposable
        # passwd view only in the unprivileged client, so ~ resolves to this VM home.
        subprocess.run(["ssh-agent", "env", "LD_PRELOAD=" + os.environ["LD_PRELOAD"],
                        sys.executable, "-B", "-m", "tests.integration.key_drill"],
                       timeout=600, check=True)


if __name__ == "__main__":
    # Receipts and unfiltered guest output must never reach the Actions log.
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            smoke(sys.argv[1], int(sys.argv[2]), sys.argv[3])
        except Exception as error:
            report("Failed with " + type(error).__name__)
            # RunLog writes under the isolated controller home. Emit only known categories and locations.
            diagnostic = str(error)
            for path in [*HOME.glob("logs/guest-*.log"), *STATE.parent.glob("logs/*.install.log")]:
                lines = path.read_text(errors="replace").splitlines()
                for line in lines:
                    location = re.search(r"\] (provision(?:_3xui)?\.py):(\d{1,5}) ", line)
                    if location:
                        report(f"Guest {location[1]} line {location[2]}")
                diagnostic += "\n" + "\n".join(lines[-80:])
                # Identify a failing upstream build step without printing shell commands or output.
                for line in lines:
                    if "failed to solve:" in line.lower():
                        for step in ("apk ", "npm ci", "npm run", "go build", "DockerInit.sh", "COPY ", "exporting"):
                            if step in line:
                                report("Build step " + step.strip())
                        code = re.search(r"exit code: (\d{1,3})\b", line)
                        if code:
                            report("Build step exit " + code[1])
            for field in ("health", "status", "restarts", "ports", "configured", "networks", "started", "policy"):
                if f"({field})." in diagnostic:
                    report("Workload check " + field)
            for label in ("fail2ban-client", "apt-get", "docker inspect", "docker compose", "docker buildx",
                          "systemctl", "nft", "dpkg", "ufw", "python3", "ssh", "docker"):
                failure = re.search(re.escape(label) + r"(?: [a-z-]+)? (?:exited with code|завершился с кодом) (\d+)",
                                    diagnostic)
                if failure:
                    report(f"Guest command {label} exit {failure[1]}")
            for hint in ("APT", "certificate", "resolve", "timed out", "403 Forbidden", "host key",
                         "permission denied", "systemctl", "ufw", "sshd", "nft", "Secret Service",
                         "429", "toomanyrequests", "network is unreachable", "connection reset", "unexpected EOF",
                         "failed to fetch", "failed to solve", "no space left", "npm error", "proxy.golang.org",
                         "registry-1.docker.io", "auth.docker.io", "failed to authorize", "failed to resolve source metadata",
                         "failed to fetch anonymous token", "unexpected status", "unauthorized", "denied", "forbidden",
                         "no installation candidate", "unmet dependencies", "could not get lock", "not installable",
                         "blocked", "Protected service", "unable to correct", "unable to locate package",
                         "temporary error", "try again later", "unable to select packages", "temporary failure",
                         "alpinelinux.org", "registry.npmjs.org", "npm ERR!", "ECONNRESET", "EAI_AGAIN", "go: ",
                         "DockerInit.sh", "curl: (", "failed to resolve reference", "network error", "I/O timeout",
                         "bad gateway", "service unavailable", "rate limit", "checksum", "failed to copy", "no space",
                         "docker.io/library/", "no such host", "x509", "out of memory", "exit code: 137", "Docker Compose"):
                if hint.lower() in diagnostic.lower():
                    report("Diagnostic category " + hint)
            for frame in traceback.extract_tb(error.__traceback__)[-5:]:
                report(f"{Path(frame.filename).name} {frame.name} line {frame.lineno}")
            sys.exit(1)
