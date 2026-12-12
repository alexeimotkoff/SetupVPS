"""Controller for tests.integration.vm. Never point it at a workstation profile."""

import base64
import contextlib
import json
import os
import pwd
import re
import secrets
import socket
import subprocess
import sys
import time
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

from setupvps import installer, openssh, profiles
from setupvps.log import RunLog

HOME = Path.home()
SSH = HOME / ".ssh"
STATE = SSH / "vps-setup/guest.state"
HOST = "127.0.0.1"
PENDING = "/var/lib/setup-vps/access-rollback/pending.json"
BOOT = "/proc/sys/kernel/random/boot_id"
HOST_KEY = "/etc/ssh/ssh_host_ed25519_key.pub"
FIREWALL = "ufw status | grep -qx 'Status: active' && nft list table inet setup_vps >/dev/null"


class InterruptedHandoff(Exception):
    """Stop the installer before sending the firewall acknowledgement."""


def report(message):
    print(message, file=sys.__stdout__, flush=True)


def require(condition, label):
    if not condition:
        report("FAIL " + label)
        raise AssertionError(label)


def console(command, timeout=10):
    # Frame responses even while the tty echoes input or the guest is booting.
    token = secrets.token_hex(8)
    query = f"""printf '\\n%s %s\\n' {token} "$( ( {command} ) 2>/dev/null | base64 -w0 )"\n"""
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(1)
        channel.connect(str(HOME / "console"))
        data = b""
        while time.monotonic() < deadline:
            channel.sendall(query.encode())
            try:
                while time.monotonic() < deadline:
                    chunk = channel.recv(8192)
                    if not chunk:
                        raise ConnectionError("Guest console closed")
                    data += chunk
                    match = re.search(rb"\n" + token.encode() + rb" ([A-Za-z0-9+/=]*)\r?\n", data)
                    if match:
                        return base64.b64decode(match[1], validate=True).decode().strip()
            except socket.timeout:
                continue
    raise TimeoutError("Guest console unavailable")


def forward(port):
    # Forward exactly the port the real provisioner allocated.
    require(type(port) is int and 10001 <= port <= 65535, "allocated port")
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(5)
        channel.connect(str(HOME / "monitor"))
        for command in ("", f"hostfwd_add lan tcp:{HOST}:{port}-:{port}\n"):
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
                           "-o", "ControlPath=none", "-o", "ConnectTimeout=12", *args],
                          capture_output=True, check=True, timeout=30, text=True).stdout.splitlines()


def identity(state):
    key = SSH / profiles.identity_relative("guest", state)
    return (state["installation"], state["username"], state["root"], state["user_password"], state["key"],
            state["ports"], key.read_bytes(), key.with_name("known_hosts").read_bytes())


def verify(state, original, host_key, boot):
    require(state["verified"] and state["base_verified"] and state["ssh_secured"], "verified base")
    require(identity(state) == original, "preserved identity, credentials and ports")
    mode("After reboot")
    require(console(f"cat {HOST_KEY}").split()[:2] == host_key.split()[:2], "guest host key")
    require(console(f"{FIREWALL} && test ! -e {PENDING} && echo OK") == "OK", "persistent firewall")
    effective = openssh.ssh_config("guest")
    require(not any(effective.get(kind + "forward") for kind in ("local", "remote", "dynamic")), "no forwards")
    require(effective.get("stricthostkeychecking") in (["true"], ["yes"]), "strict alias")
    require(login("guest", f"id -un && cat /etc/setup-vps-install-id {BOOT}") ==
            [state["username"], state["installation"], state["os_update_boot"]], "fresh alias login")
    require(UUID(state["os_update_boot"]) != boot, "changed boot ID")
    report("Fresh alias login after reboot passed with the same installation and host key, changed boot ID")
    record = json.loads(console("cat /var/lib/setup-vps/applications.json"))
    require(record["base_verified"] and record["apps"] == state["apps"] == [] and not record["app_status"]
            and state["ports"].keys() == {"ssh"} and console("test ! -e /root/3x-ui && echo OK") == "OK",
            "empty application plan")
    report("No panel or SSH forwarding")


def smoke(distro, port):
    require(HOME.name.startswith("setupvps-vm-") and pwd.getpwuid(os.getuid()).pw_dir == str(HOME)
            and (HOME / "monitor").is_socket() and not STATE.exists(), "isolated controller")
    release = {"debian": "debian 12", "ubuntu": "ubuntu 24.04"}[distro]
    require(console('. /etc/os-release && test "$(cat /proc/1/comm)" = systemd && echo "$ID $VERSION_ID"',
                    timeout=180) == release, "guest release and systemd")
    report(release + " systemd recovery console ready")
    mode("Before bootstrap")
    host_key = console(f"cat {HOST_KEY}")
    boot = UUID(console(f"cat {BOOT}"))
    openssh.remember_host(HOME, HOST, port, host_key)
    provider = ["-i", str(HOME / "provider"), "-p", str(port), "-o", f"UserKnownHostsFile={HOME}/known_hosts",
                "-o", "IdentitiesOnly=yes", f"{distro}@{HOST}", "id -un"]
    require(login(*provider) == [distro], "provider login")
    args = SimpleNamespace(host=HOST, alias="guest", initial_port=port, bootstrap_user=distro,
                           bootstrap_key=HOME / "provider", username="vpsuser", apps=[], speedtest=False)
    public_key, check_key = openssh.public_key, openssh.check_key
    original = None
    interrupt = distro == "debian"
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
            forward(selected)
            original = identity(profiles.read_state(STATE))
        if params:  # Existing-installation probes may legitimately fail after rollback.
            return check_key(host, selected, key, *params, **options)
        require(f"[{HOST}]:{selected} {' '.join(host_key.split()[:2])}" in
                key.with_name("known_hosts").read_text().splitlines(), "console matches SSH pin")
        firewall = log.active_phase[0] == "firewall"
        if firewall:
            require(state["cutover"] and console(f"{FIREWALL} && test -f {PENDING} && echo OK") == "OK",
                    "active firewall and pending rollback")
            if interrupt:
                raise InterruptedHandoff
        ok = check_key(host, selected, key, **options)
        require(ok, "fresh key login")
        if firewall:
            require(console("cat /var/lib/setup-vps/installation") == state["installation"], "installation ID")
            proved = True
            report("Fresh SSH login through active UFW and nftables passed")
        return ok

    def phase(name, checkpoint):
        if name in {"profile", "preflight", "ssh", "firewall", "packages", "reboot", "alias"}:
            report("Installer phase " + name)

    with patch.object(openssh, "public_key", prepare_key), patch.object(openssh, "check_key", check):
        if interrupt:
            with RunLog(HOME, "guest", on_phase=phase) as log:
                try:
                    installer.install(args, log)
                except InterruptedHandoff:
                    report("Interrupted before firewall ACK, waiting for rollback")
                else:
                    raise AssertionError("Missed interruption")
            deadline = time.monotonic() + 150
            while console(f"test ! -e {PENDING} && echo OK") != "OK":
                require(time.monotonic() < deadline, "rollback timeout")
                time.sleep(2)
            require(login(*provider) == [distro], "provider login after rollback")
            require(identity(profiles.read_state(STATE)) == original, "saved profile after rollback")
            report("Rollback and fresh provider login passed, resuming the saved profile")
            interrupt = False
        with RunLog(HOME, "guest", on_phase=phase) as log:
            installer.install(args, log)
    require(proved, "post-firewall proof")
    verify(profiles.read_state(STATE), original, host_key, boot)


if __name__ == "__main__":
    # Receipts and unfiltered guest output must never reach the Actions log.
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            smoke(sys.argv[1], int(sys.argv[2]))
        except Exception as error:
            report("Failed with " + type(error).__name__)
            for path in (HOME / "logs").glob("guest-*.log"):
                for line in path.read_text(errors="replace").splitlines():
                    location = re.search(r"\] provision\.py:(\d{1,5}) ", line)
                    if location:
                        report("Guest provision.py line " + location[1])
            for hint in ("APT", "certificate", "resolve", "timed out", "403 Forbidden", "host key",
                         "permission denied", "systemctl", "ufw", "sshd", "nft", "Secret Service"):
                if hint.lower() in str(error).lower():
                    report("Diagnostic category " + hint)
            for frame in traceback.extract_tb(error.__traceback__)[-5:]:
                report(f"{Path(frame.filename).name} {frame.name} line {frame.lineno}")
            sys.exit(1)
