"""Owner-only disposable KVM drill, run exclusively through vm_controller."""

import base64
import json
import secrets
import socket
import time
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

from setupvps import installer, profiles
from setupvps.desktop.backend import DesktopBackend
from setupvps.log import RunLog
from setupvps.server.provision import binding_snapshot
from . import server_drill
from .availability import Monitor, PUBLIC, containers


INSTALL = """set -eu
. /etc/os-release
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends ca-certificates curl
install -d -m755 /etc/apt/keyrings
base=https://download.docker.com/linux/$ID
curl -fsSL "$base/gpg" -o /etc/apt/keyrings/guest.asc
chmod 644 /etc/apt/keyrings/guest.asc
echo "deb [signed-by=/etc/apt/keyrings/guest.asc] $base $VERSION_CODENAME stable" >/etc/apt/sources.list.d/guest.list
apt-get update -qq
apt-get install -y --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin docker-buildx-plugin
systemctl enable --now docker
"""

ROLLBACK = """import sys
sys.path.insert(0, '/usr/local/libexec/setup-vps')
import vps_ports as v

def fail():
    raise RuntimeError('controlled failure')
with v.installation_lock(v.DATA):
    stack = v.Stack(v.PROJECT)
    before = v.manage(v.PROJECT, v.DATA, stack, 'list')
    try:
        v.manage(v.PROJECT, v.DATA, stack, 'add', (41999, 'tcp'), verify_ready=fail)
    except RuntimeError as error:
        assert 'controlled failure' in str(error)
    else:
        raise AssertionError
    assert not (v.DATA / v.JOURNAL).exists()
    assert v.manage(v.PROJECT, v.DATA, stack, 'list') == before
"""


CRASH = """import os, signal, sys
sys.path.insert(0, '/usr/local/libexec/setup-vps')
import ingress, vps_ports as v

class Interrupted(v.Stack):
    def ingress(self, action):
        if action != '--sync':
            return super().ingress(action)
        run = ingress.run
        def stop_after_commit(*args, **kwargs):
            result = run(*args, **kwargs)
            if args == ('nft', '-f', '-'):
                os.kill(os.getpid(), signal.SIGKILL)
            return result
        ingress.run = stop_after_commit
        ingress.main(action)

with v.installation_lock(v.DATA):
    stack = v.Stack(v.PROJECT)
    before = v.manage(v.PROJECT, v.DATA, stack, 'list')
    rules = ingress.live_rules()
    database = stack.database()['database']
    item = (41998, 'tcp') if action == 'add' else (v.port_roles(v.DATA)['inbound'], 'udp')
    assert (item in before) == (action == 'remove')
    pid = os.fork()
    if not pid:
        v.manage(v.PROJECT, v.DATA, Interrupted(v.PROJECT), action, item)
        os._exit(1)
    assert os.waitpid(pid, 0)[1] == signal.SIGKILL
    journal = v.DATA / v.JOURNAL
    assert journal.is_file() and ingress.SNAPSHOT.read_text() == rules != ingress.live_rules()
    # An unrelated operator change must survive even with an interrupted transaction.
    ingress.run('nft', 'add', 'chain', 'inet', 'setup_vps', 'operator_guard')
    changed = ingress.live_rules()
    try:
        v.manage(v.PROJECT, v.DATA, stack, 'list')
    except RuntimeError as error:
        assert 'firewall --sync' in str(error)
    else:
        raise AssertionError
    assert journal.is_file() and ingress.live_rules() == changed
    ingress.run('nft', 'delete', 'chain', 'inet', 'setup_vps', 'operator_guard')
    for _ in range(2):
        assert v.manage(v.PROJECT, v.DATA, stack, 'list') == before
    assert ingress.live_rules() == rules and stack.database()['database'] == database
    assert not journal.exists() and not ingress.SNAPSHOT.with_suffix('.pending').exists()
"""


def script(vm, source, timeout=300):
    # The serial terminal may repeat a command on read timeout. Start one unit only.
    path = "/run/drill-" + secrets.token_hex(5)
    data = base64.b64encode(("set -e\n" + source + "\ntouch " + path + ".ok\n").encode()).decode()
    for pos in range(0, len(data), 1800):
        part = path + str(pos // 1800).zfill(3)
        vm.require(vm.console("echo " + data[pos:pos + 1800] + " >" + part + " && echo OK") == "OK", "transfer")
    vm.require(vm.console(f"cat {path}??? | base64 -d >{path} && systemd-run --quiet --unit={Path(path).name} "
                          f"/bin/bash {path} && echo OK") == "OK", "guest drill unit")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = vm.console(f"if test -f {path}.ok; then echo OK; else systemctl is-active {Path(path).name}; fi")
        if status == "OK":
            return
        if status == "failed":
            # Only show the test line, never guest commands, data or credentials.
            line = vm.console(f"journalctl -u {Path(path).name} -o cat | "
                              """sed -n 's/.*File "<stdin>", line \\([0-9]*\\).*/\\1/p' | tail -1""")
            vm.require(False, "guest fixture command" + (" line " + line if line.isdigit() else ""))
        time.sleep(1)
    raise TimeoutError("Guest fixture deadline")


def snapshot(vm, *, later=False):
    names = ["test-echo", "test-denied"]
    if later:
        names.append("test-later")
    query = "docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.RestartCount}} {{.State.Status}} " \
            "{{.HostConfig.RestartPolicy.Name}} {{json .NetworkSettings.Ports}} {{json .NetworkSettings.Networks}}' "
    result = vm.console(query + " ".join(names)).splitlines()
    vm.require(len(result) == len(names), "independent services")
    # Container endpoint IDs may change at reboot. Network identity and bindings may not.
    data = []
    for name, line in zip(names, result):
        cid, started, count, status, policy, ports, networks = line.split(" ", 6)
        expected = "always" if name == "test-denied" else "unless-stopped"
        vm.require(status == "running", name + " is not running")
        vm.require(policy == expected, name + " restart policy changed")
        vm.require(count == "0", name + " unexpected restart")
        data.append((cid, count, policy, binding_snapshot(json.loads(ports)),
                     json.loads(networks)["test-net"]["NetworkID"], started))
    vm.require(vm.console("curl -fsS http://127.0.0.1:41004/") == vm.sentinel, "private local service and data")
    return data


def prepare(vm, preinstalled):
    vm.require((vm.HOME / "monitor").is_socket() and vm.HOME.name.startswith("setupvps-vm-"), "isolated KVM only")
    if preinstalled:
        script(vm, INSTALL, 600)
    else:
        script(vm, "command -v curl || apt-get install -y --no-install-recommends curl")
    vm.sentinel = secrets.token_hex(20)
    fixture = Path(__file__).with_name("service_fixture.py").read_bytes()
    script(vm, "echo " + base64.b64encode(fixture).decode() + " | base64 -d >/fixture.py\n" + containers(vm.sentinel))
    time.sleep(5)
    vm.require(vm.DIRECT, "private runner interface")
    monitor = Monitor(vm.HOST, vm.sentinel, vm.report)
    monitor.probes["restricted"] = monitor.source_denied
    return monitor


def lose_ssh(vm, attempt, original):
    """Kill the real client after the checkpoint, before sending a choice."""
    decide = installer.decide_reboot

    def interrupt(process, host, state, path, boot, choice, log):
        def disconnect(_):
            vm.require(profiles.read_state(path)["os_reboot_from"] == boot == original, "saved before disconnect")
            process.terminate()
            process.wait(timeout=10)
            raise ConnectionAbortedError("disconnected at consent")
        return decide(process, host, state, path, boot, disconnect, log)

    with patch.object(installer, "decide_reboot", interrupt):
        try:
            attempt()
        except ConnectionAbortedError as error:
            if str(error) != "disconnected at consent":
                raise
        else:
            raise AssertionError("Expected SSH interruption")
    vm.require(vm.console("flock -w 15 /var/lib/setup-vps/install.lock true && echo OK", timeout=20) == "OK",
               "release after losing SSH")
    vm.require(vm.console("test ! -e /run/systemd/shutdown/scheduled && cat " + vm.BOOT) == original,
               "unchanged boot after lost connection")
    vm.report("SSH disconnected after saved checkpoint. No reboot scheduled and lock released")


def unhealthy_at_consent(vm, args, attempt, original):
    def approve(_):
        script(vm, """docker run -d --name test-unhealthy --health-cmd 'exit 1' --health-interval=1s \
          --health-retries=1 python:3.12-alpine sleep 600
          for i in $(seq 1 20); do
            test "$(docker inspect -f '{{.State.Health.Status}}' test-unhealthy)" = unhealthy && break
            sleep 1
          done
          test "$(docker inspect -f '{{.State.Health.Status}}' test-unhealthy)" = unhealthy""")
        return True

    args.reboot = approve
    try:
        attempt()
    except ValueError as error:
        identifier = vm.console("docker inspect -f '{{.Id}}' test-unhealthy")[:12]
        vm.require(bool(identifier) and identifier in str(error) and
                   ("health check" in str(error) or "проверку здоровья" in str(error)), "specific health refusal")
    else:
        raise AssertionError("Reboot approved despite newly unhealthy workload")
    vm.require(vm.console("test ! -e /run/systemd/shutdown/scheduled && cat " + vm.BOOT) == original,
               "no reboot with an unhealthy service")
    script(vm, "docker rm -f test-unhealthy")
    vm.report("New unhealthy container during consent blocked the reboot. Boot ID unchanged")


def worker_network(vm):
    observed = vm.console("docker inspect -f '{{.Id}} {{.State.Running}} {{.NetworkSettings.Networks.bridge.NetworkID}}' "
                          "test-worker && docker network inspect -f '{{.Id}}' bridge").split()
    vm.require(len(observed) == 4 and observed[1] == "true" and len(observed[2]) == 64
               and observed[2] == observed[3], "worker attached to the current default bridge")
    return observed[0], observed[2]


def paused_update(vm, args, attempt, monitor, preinstalled, before):
    # Include the interrupted SSH handoff and rollback in the comparison.
    vm.require(snapshot(vm) == before, "unchanged workloads before update")
    vm.report("Pre-install container identities, start times, restart counts, policies and bindings preserved")
    # Reopen the encrypted state on every call. Exercise the configured updater by
    # simulating an older verified base with no OS update record on the guest.
    original = vm.console("cat " + vm.BOOT)
    boots = vm.console("cat /root/test-boots").splitlines()
    vm.require(boots[-1] == original and len(boots) == (1 if preinstalled else 2), "initial boot count")
    if not preinstalled:
        state = profiles.read_state(vm.STATE)
        state.pop("os_update_boot")
        profiles.save_state(vm.STATE, state)
        script(vm, "mv /etc/setup-vps-os-update-v1 /root/previous-update\n"
                   "docker run -d --name test-worker --restart always python:3.12-alpine sleep 7200")
    args.check_tcp = [PUBLIC, 41002]
    args.reboot = "defer"
    for index in range(2):
        attempt()
        saved = profiles.read_state(vm.STATE)
        vm.require(saved["os_reboot_from"] == original == vm.console("cat " + vm.BOOT)
                   and bool(saved.get("verified")) != preinstalled, "deferred without boot or completion")
        vm.require(vm.console("flock -n /var/lib/setup-vps/install.lock true && echo OK") == "OK", "released lock")
        vm.require(before == snapshot(vm), "no container restart on deferral")
        if not preinstalled and not index:
            query = "docker inspect -f '{{.State.StartedAt}}' test-worker"
            started = vm.console(query)
            script(vm, "docker restart -t 1 test-worker")
            vm.require(started and vm.console(query) != started, "operator restarted the separate worker")
    vm.report("Deferred twice. Same boot and unchanged services after reopening")
    lose_ssh(vm, attempt, original)
    vm.require(before == snapshot(vm), "uninterrupted after client disconnect")
    if preinstalled:
        monitor.stage = "reboot"
        vm.require(vm.console("systemctl reboot --no-block && echo OK") == "OK", "authorized external reboot")
        # A reboot may still be shutting down when the console next answers.
        # Do not stop timing until this guest has proved a different boot.
        deadline = time.monotonic() + 300
        while time.monotonic() < deadline:
            try:
                current = vm.console("cat " + vm.BOOT, timeout=5, booting=True)
                if UUID(current) != UUID(original):
                    break
            except (OSError, ValueError):
                pass
            time.sleep(2)
        else:
            raise TimeoutError("External boot transition")
        monitor.end_reboot()
        attempt()
    else:
        unhealthy_at_consent(vm, args, attempt, original)
        vm.require(before == snapshot(vm), "uninterrupted after health refusal")

        def reboot(_):
            monitor.stage = "reboot"
            return True
        args.reboot = reboot
        worker, network = worker_network(vm)
        attempt()
        monitor.end_reboot()
        resumed, current = worker_network(vm)
        vm.require(worker == resumed, "same worker after authorized reboot")
        vm.report("Worker running on verified default bridge. Bridge ID changed: " + str(network != current))
    after = snapshot(vm)
    vm.require([row[:-1] for row in before] == [row[:-1] for row in after], "same data, identities and policies")
    state = profiles.read_state(vm.STATE)
    vm.require(state["os_update_boot"] == vm.console("cat " + vm.BOOT) != original, "one boot transition")
    vm.require(vm.console("cat /root/test-boots").splitlines() == boots + [state["os_update_boot"]],
               "exactly one boot during update")
    vm.report("One boot transition. Restart counts zero. Published and private checks restored")
    return state


def finish(vm, state, monitor):
    before = snapshot(vm)
    with RunLog(vm.HOME, "guest") as log:
        for _ in range(2):
            state = installer.add_applications(vm.ALIAS, ["3x-ui", "docker"], log,
                                                app_settings={"3x-ui": {"vpn_port": PUBLIC}},
                                                check_tcp=[PUBLIC, 41002])
    ports = state["ports"]
    vm.require(ports["inbound"] != PUBLIC and state["vpn_port"] == ports["inbound"]
               and state["port_changes"][0][:2] == ["inbound", PUBLIC], "Docker port replacement")
    actual = json.loads(vm.console("cat /var/lib/setup-vps/ports.json"))
    vm.require(actual == {k: v for k, v in ports.items() if k != "local"}, "effective ports persisted")
    vm.require(before == snapshot(vm), "no restart during addition or retry")
    # All three addresses must be distinct even if Docker starts this service
    # before the two original static endpoints during the next boot.
    script(vm, "docker run -d --name test-later --restart unless-stopped --network test-net "
               "--ip 172.29.52.4 -p 41007:8000 python:3.12-alpine python -m http.server 8000")
    extended = snapshot(vm, later=True)
    vm.require(extended[:2] == before, "unchanged services after later publication")
    script(vm, "python3 -IB /usr/local/libexec/setup-vps/ingress.py --sync")
    time.sleep(2)
    vm.require(monitor.http_status(41007), "new third-party publication after sync")
    script(vm, "python3 -IB - <<'PYCODE'\n" + ROLLBACK + "\nPYCODE")
    vm.require(extended == snapshot(vm, later=True) and monitor.http_status(41007), "controlled rollback")
    vm.report("Controlled publication failure rolled back. Third-party services unchanged")
    backend = DesktopBackend()
    try:
        # Exercise the actual replacement with a test-only tunnel inbound and random payloads.
        server_drill.PORT = ports["inbound"]
        server_drill.seed(vm, state, backend)
        endpoints = [("tcp", socket.SOCK_STREAM, server_drill.PORT), ("udp", socket.SOCK_DGRAM, server_drill.PORT)]
        server_drill.traffic(vm, endpoints)
        for action in ("add", "remove"):
            script(vm, f"python3 -IB - <<'PYCODE'\naction = '{action}'\n" + CRASH + "\nPYCODE")
            vm.require(extended == snapshot(vm, later=True) and monitor.http_status(41007),
                       "other services after interrupted " + action)
            server_drill.traffic(vm, endpoints)
            vm.report("SIGKILL after nft " + action + ". Foreign rule preserved, two listings and traffic verified")
    finally:
        backend.close()
    vm.verify_health(state["apps"])
    vm.require(extended == snapshot(vm, later=True), "unchanged workloads after traffic")
    # Reboot the fully configured guest independently of the OS update.
    boots = vm.console("cat /root/test-boots").splitlines()
    monitor.stage = "reboot-after-panel"
    server_drill.reboot(vm, state)
    monitor.end_reboot()
    restored = snapshot(vm, later=True)
    vm.require([row[:-1] for row in extended] == [row[:-1] for row in restored], "services after later boot")
    vm.require(vm.console("cat /root/test-boots").splitlines() == boots + [vm.console("cat " + vm.BOOT)],
               "exactly one boot after installation")
    vm.require(actual == json.loads(vm.console("cat /var/lib/setup-vps/ports.json")), "ports after later boot")
    server_drill.traffic(vm, endpoints)
    vm.report("Additional authorized boot preserved replacement and traffic")
    monitor.observe("after", 60)
    vm.require(snapshot(vm, later=True) == restored and monitor.http_status(41007), "final service and data checks")
    vm.report("Final reachability, sentinel, original bindings and zero unintended restarts verified")
