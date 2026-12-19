"""Boot an isolated provisioning guest. Only use on disposable, trusted Linux runners."""

import argparse
import hashlib
import json
import os
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

# Dated upstream cloud images and their published checksums.
IMAGES = {
    "debian": (
        "https://cloud.debian.org/images/cloud/bookworm/20261209-2687/debian-12-generic-amd64-20261209-2687.qcow2",
        "8798aa4d5fcda63ffe818fd6bc3b8ee5d8837fe2a7346bebc3bf21fc7ee39350"
        "94417e649bb08a5678fb9303b30b2bf18d147da56c2447563f2a21471c5a6adf",
    ),
    "debian13": (
        "https://cloud.debian.org/images/cloud/trixie/20261209-2687/debian-13-generic-amd64-20261209-2687.qcow2",
        "57c43b80ddfa1d097bbc97d4cade1b13e6804bbd292e529354a5abe492e43a4f"
        "9b215f38ec6229cd517621caa2970fba7905a3df5b7869de26faa42e5ad77795",
    ),
    "ubuntu": (
        "https://cloud-images.ubuntu.com/noble/20261017/noble-server-cloudimg-amd64.img",
        "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94",
    ),
}

# A root recovery terminal on an emulated serial line. Only the controller
# can reach its Unix socket inside the private temporary directory.
CONSOLE = """[Unit]
Description=Disposable guest recovery console
[Service]
ExecStart=/bin/bash --noprofile --norc
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS1
Restart=always
[Install]
WantedBy=multi-user.target
"""


TEST_LINK = """set -eu
for link in /sys/class/net/*; do
    if grep -qx 52:54:00:52:00:02 "$link/address"; then
        dev=$(basename "$link")
        ip link set dev "$dev" up
        ip address replace 198.18.52.2/29 dev "$dev"
        boot=$(cat /proc/sys/kernel/random/boot_id)
        grep -qsx "$boot" /root/test-boots || echo "$boot" >>/root/test-boots
        exit 0
    fi
done
exit 1
"""


def prepare(home, distro, panel, direct=False):
    url, digest = IMAGES[distro]
    disk = home / "disk"
    subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "2", "--max-time", "240",
                    "-o", disk, url], check=True, timeout=500)
    with disk.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512" if distro.startswith("debian") else "sha256").hexdigest() != digest:
            raise RuntimeError("Cloud image checksum mismatch")
    subprocess.run(["qemu-img", "resize", "-q", "-f", "qcow2", disk, "24G" if panel else "12G"], check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", home / "provider"], check=True)
    seed = {
        "users": [{"name": distro, "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL",
                   "ssh_authorized_keys": [(home / "provider.pub").read_text().strip()]}],
        "write_files": [{"path": "/etc/systemd/system/recovery.service", "content": CONSOLE}],
        "runcmd": ["systemctl daemon-reload", "systemctl enable --now recovery.service"],
    }
    if direct:
        seed["write_files"].append({"path": "/root/test-link", "content": TEST_LINK})
        seed["write_files"][0]["content"] = CONSOLE.replace(
            "[Service]", "After=network.target\n[Service]\nExecStartPre=/bin/bash /root/test-link")
    source = home / "user-data"
    source.write_text("#cloud-config\n" + json.dumps(seed))
    subprocess.run(["cloud-localds", home / "seed", source], check=True)


def environment(home):
    # OpenSSH expands ~ from getpwuid, independent of HOME. Give it a
    # process-local passwd entry and bypass all host SSH configuration.
    user = pwd.getpwuid(os.getuid())
    passwd = home / "passwd"
    passwd.write_text(f"{user.pw_name}:x:{user.pw_uid}:{user.pw_gid}::{home}:/bin/sh\n")
    (home / ".ssh").mkdir(mode=0o700)
    (home / ".ssh/config").touch(mode=0o600)
    ssh = home / "ssh"
    ssh.write_text('#!/bin/sh\nexec /usr/bin/ssh -F "$HOME/.ssh/config" -o GlobalKnownHostsFile=none "$@"\n')
    ssh.chmod(0o700)
    return dict(HOME=str(home), PATH=f"{home}:/usr/bin:/bin", LC_ALL="C.UTF-8",
                XDG_RUNTIME_DIR=str(home), GNOME_KEYRING_CONTROL=str(home / "keyring"),
                NSS_WRAPPER_PASSWD=str(passwd), NSS_WRAPPER_GROUP="/etc/group",
                LD_PRELOAD="/usr/lib/x86_64-linux-gnu/libnss_wrapper.so")


@contextmanager
def process(command, **options):
    child = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL, **options)
    try:
        yield child
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()


def cancel(*_):
    raise SystemExit(143)


def exercise(home, distro, cancellation, scenario, desktop_baseline=None, exchange=None, *, installed=False):
    panel = scenario in ("panel", "both", "add-both", "add-panel", "source", "target", "original", "fresh", "maintenance",
                         "docker", "preinstalled", "docker-speedtest", "all")
    direct = scenario in ("docker", "preinstalled")
    prepare(home, distro, panel, direct)
    if (scenario in ("target", "fresh") and os.environ.get("GITHUB_ACTIONS") == "true"
            and not os.access("/dev/kvm", os.R_OK | os.W_OK)):
        # A runner can recreate the device after the first guest boots. Renew the
        # same per-runner ACL as the workflow, keeping both guests unprivileged.
        subprocess.run(["sudo", "-n", "setfacl", "-m", f"u:{os.getuid()}:rw", "/dev/kvm"],
                       check=True, timeout=15)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    network = "user,id=lan" if direct else f"user,id=lan,hostfwd=tcp:127.0.0.1:{port}-:22"
    command = [
        "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-smp", "2", "-m", "5120" if panel else "3072",
        "-display", "none", "-serial", "file:boot.log", "-serial", "unix:console,server=on,wait=off",
        "-monitor", "unix:monitor,server=on,wait=off",
        "-drive", "file=disk,format=qcow2,if=virtio", "-drive", "file=seed,format=raw,if=virtio,readonly=on",
        "-netdev", network, "-device", "virtio-net-pci,netdev=lan",
    ]
    if direct:
        # Keep the outbound interface for packages. All inbound traffic, including
        # SSH and the TCP checks, goes directly to the second guest NIC.
        port = "22"
        command += ["-netdev", "tap,id=checks,ifname=svps-test,script=no,downscript=no",
                    "-device", "virtio-net-pci,netdev=checks,mac=52:54:00:52:00:02"]
    with process(command, cwd=home) as guest:
        deadline = time.monotonic() + 15
        while not (home / "console").is_socket():
            if guest.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("QEMU failed to start")
            time.sleep(0.1)
        if cancellation:
            time.sleep(2)
            if guest.poll() is not None:
                raise RuntimeError("No VM to cancel")
            os.kill(os.getpid(), signal.SIGTERM)
        session = """set -eu
head -c 32 /dev/urandom | base64 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
exec "$@" """
        if scenario == "maintenance":
            session = session.replace('exec "$@"', 'exec ssh-agent env "LD_PRELOAD=$LD_PRELOAD" "$@"')
        env = environment(home)
        if exchange:
            env["SETUPVPS_DRILL"] = str(exchange)
        if desktop_baseline:
            env["SETUPVPS_TEST_BASELINE"] = str(desktop_baseline.resolve(strict=True))
        display = []
        if installed and scenario == "fresh":
            env["SETUPVPS_TEST_INSTALLED"] = "1"
            display = ["xvfb-run", "-a"]
        with process(["dbus-run-session", "--", "sh", "-ec", session, "sh", *display, sys.executable, "-B", "-m",
                      "tests.integration.vm_controller", distro, port, scenario], env=env) as controller:
            if scenario in ("source", "original", "maintenance"):
                deadline = time.monotonic() + 2700
                while not (Path(exchange) / "ready").exists():
                    if controller.poll() is not None or guest.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Source verification failed")
                    time.sleep(1)
                # The target can only use the archive. Keep the original guest for a final check.
                guest.send_signal(signal.SIGSTOP)
                try:
                    with tempfile.TemporaryDirectory(prefix="setupvps-vm-") as directory:
                        target = "fresh" if installed or scenario in ("original", "maintenance") else "target"
                        exercise(Path(directory), distro, False, target, exchange=exchange, installed=installed)
                finally:
                    guest.send_signal(signal.SIGCONT)
                (Path(exchange) / "restored").touch()
            if controller.wait(timeout=3000 if panel else 1200) or guest.poll() is not None:
                raise RuntimeError("Guest verification failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guest", choices=IMAGES)
    parser.add_argument("--scenario", default="ssh",
                        choices=("ssh", "speedtest", "retry", "both", "panel", "add-both", "add-panel", "server", "wizard", "maintenance", "packaged",
                                 "docker", "preinstalled", "docker-speedtest", "all"))
    parser.add_argument("--cancel", action="store_true", help="Exercise SIGTERM cleanup with a live VM")
    parser.add_argument("--desktop-baseline", type=Path, help="Pre-fix source tree for the SSH and panel Qt drills")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("Use an unprivileged user with KVM access")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, cancel)
    if args.scenario in ("server", "wizard", "maintenance", "packaged"):
        # A completely new disk, SSH identity and keyring for each side.
        with tempfile.TemporaryDirectory(prefix="setupvps-transfer-") as shared:
            with tempfile.TemporaryDirectory(prefix="setupvps-vm-") as directory:
                source = {"wizard": "original", "maintenance": "maintenance"}.get(args.scenario, "source")
                exercise(Path(directory), args.guest, False, source, args.desktop_baseline, shared,
                         installed=args.scenario == "packaged")
        return
    with tempfile.TemporaryDirectory(prefix="setupvps-vm-") as directory:
        exercise(Path(directory), args.guest, args.cancel, args.scenario, args.desktop_baseline)


if __name__ == "__main__":
    main()
