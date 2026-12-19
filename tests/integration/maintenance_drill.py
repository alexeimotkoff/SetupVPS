"""One disposable source, a clean workstation and the normal fresh VPS wizard."""

import contextlib
import re
import secrets
import shutil
import time
from unittest.mock import patch

from setupvps import profiles, server
from setupvps.desktop import archive
from setupvps.desktop.maintenance import upgrade
from setupvps.server import provision, provision_3xui, vps_client
from setupvps.server.panel_api import PanelRejected, change_admin_password, check_panel_token, verify_login
from .recovery import fresh_workstation, wait_for_tunnel
from .server_drill import forward_traffic, reboot, traffic, tunnel


@contextlib.contextmanager
def previous_release(home):
    # Exercise the actual previous build recipe without introducing a release
    # override in the product. Only bootstrap reads this disposable payload.
    folder = shutil.copytree(server.DIRECTORY, home / "previous")
    script = folder / "provision.py"
    source = script.read_text()
    default = 'req.get("recovery", {}).get("version", VERSION)'
    assert source.count(default) == 1
    old = provision_3xui.PREVIOUS_IMAGE.split(":")[1]
    script.write_text(source.replace(default, repr(old)))
    template = folder / "compose.yaml"
    template.write_text(server.recovery_template(old, template.read_text()))
    with patch.object(server, "DIRECTORY", folder):
        yield


# Record only locations. Termination simulates loss of the server worker and
# the desktop's SSH reply between the last rename and the first start.
TRACE = """
module = sys.modules['upgrade']
checkpoint = module.Upgrade.checkpoint
execute = module.execute
def interrupt(self, phase):
    checkpoint(self, phase)
    if phase == 'starting':
        os._exit(73)
def trace(*args):
    try:
        return execute(*args)
    except Exception as exc:
        import traceback
        with open('/run/setupvps-test-upgrade', 'w') as stream:
            for frame in traceback.extract_tb(exc.__traceback__)[-6:]:
                stream.write(os.path.basename(frame.filename) + ' ' + str(frame.lineno) + '\\n')
        raise
module.execute = trace
"""


def change_access(vm, backend, state):
    """Make and verify both operator changes before simulating a panel outage."""
    port, path = state["ports"]["local"], state["panel_path"]
    username, old = state["username"], state["panel_password"]
    password, changed = secrets.token_hex(24), "/changed-" + secrets.token_hex(6) + "/"
    with tunnel(vm, state):
        change_admin_password(verify_login(port, path, username, old), username, old, password)
        panel, route = verify_login(port, path, username, password)
        settings = panel.request(route + "all", {})
        settings["webBasePath"] = changed
        panel.request(route + "update", settings)
    vm.require(vm.console("docker restart -t 10 3xui_app", timeout=45) == "3xui_app", "apply changed path")
    candidate = dict(state, panel_path=changed, panel_password=password)
    for _ in range(45):
        try:
            with tunnel(vm, candidate):
                verify_login(port, changed, username, password)
            break
        except (OSError, ValueError):
            time.sleep(1)
    else:
        raise AssertionError("Changed panel access unavailable")
    backend.update_panel_access(state, password, changed)
    state.update(backend.profile(vm.ALIAS))
    vm.require(state["panel_path"] == changed and state["panel_password"] == password, "saved verified access")
    return old


def maintain(vm, backend, state, before, run, shared):
    identity = vm.identity(state)
    endpoints = forward_traffic(vm)
    database = ("docker exec 3xui_postgres psql -XAtq -U xui -d postgres -c "
                "\"SELECT system_identifier, oid FROM pg_control_system(), pg_database WHERE datname='xui'\"")
    initial = vm.console(database)
    vm.require(re.fullmatch(r"-?\d+\|\d+", initial), "source database")
    vm.require(vm.console("cp /dev/null /run/setupvps-test-upgrade && echo OK") == "OK", "trace location")

    def operate(action, preview=None, *, interrupt=False):
        installation = state["installation"]
        session = backend._active_session(vm.ALIAS) if backend.is_connected(vm.ALIAS, installation) else None
        panel_port = backend.panel_tunnel_port(vm.ALIAS, installation)
        stages = {v: k for k, texts in {**upgrade.STEPS, **upgrade.SESSION_STEPS}.items() for v in texts}

        def progress(text):
            step = stages[text]
            if step in ("preparing", "rollback"):
                vm.require(not backend.is_connected(vm.ALIAS, installation), "offline during " + step)
            vm.report("Upgrade stage " + step)

        entry = "sys.modules['upgrade'].serve("
        source = upgrade.script()
        hook = TRACE + ("module.Upgrade.checkpoint = interrupt\n" if interrupt else "")
        traced = source.replace(entry.encode(), (hook + entry).encode())
        vm.require(traced != source, "drill instrumentation")
        with patch.object(upgrade, "script", return_value=traced), patch.object(backend, "_browse") as browse:
            try:
                return upgrade.operate(backend, state, action, expected=preview and preview["token"],
                                       progress=progress)
            except archive.BackupError:
                for line in vm.console("cat /run/setupvps-test-upgrade").splitlines():
                    if re.fullmatch(r"[a-z0-9_]+\.py [0-9]{1,5}", line):
                        vm.report("Upgrade failure at " + line)
                raise
            finally:
                browse.assert_not_called()
                if session is None:
                    vm.require(not backend.is_connected(vm.ALIAS, installation), "offline after " + action)
                else:
                    current = backend._active_session(vm.ALIAS)
                    vm.require((session is current) == (action in ("check", "keep")), "session after " + action)
                    vm.require(panel_port and panel_port == backend.panel_tunnel_port(vm.ALIAS, installation),
                               "panel tunnel after " + action)
                    check_panel_token(panel_port, state["panel_path"])
                    vm.require(len(backend.manage(vm.ALIAS, "snapshot")["clients"]) == 2, "clients after " + action)
                    vm.report("Verified live management and panel tunnel after " + action)

    def connect():
        backend.connect(vm.ALIAS, lambda _: None, expected_installation=state["installation"])
        with patch.object(backend, "_browse") as browse:
            backend.open_panel(vm.ALIAS)
            browse.assert_called_once()

    def verify(label, old):
        vm.require(vm.identity(backend.profile(vm.ALIAS)) == identity, "rotated key, pin, credentials and ports")
        vm.require(backend.verify_connection(state, None) == "panel", "fresh access after " + label)
        vm.require(vm.panel_snapshot(state)[:3] == before, "client, credentials and rules after " + label)
        actual = vm.console(database)
        vm.require((initial == actual) == old and initial.split("|")[0] == actual.split("|")[0], "database generation")
        vm.verify_health(["3x-ui"])
        vm.require(backend.recovery(state)["status"] == "clean", "clean after " + label)
        traffic(vm, endpoints)
        vm.require(len(backend.connect(vm.ALIAS, lambda _: None)["clients"]) == 2, "management after " + label)
        backend.manage(vm.ALIAS, "client.add", name="probe", ports=[29101])
        backend.disconnect(vm.ALIAS)
        vm.require(run("export", file=shared / (label + ".svbackup"))["clients"] == 3, "backup after " + label)
        with tunnel(vm, state) as panel:
            panel.request(vps_client.CLIENTS + "del/probe", {})
            vm.require(len(vps_client.inventory(panel)[1]) == 2, "remove temporary client")
        vm.report("Verified database, clients, access, ports, isolation, traffic and backup after " + label)

    plan = operate("check")
    vm.require(plan["phase"] == "ready" and plan["panel"] == "3.11.0" and
               plan["xray"] == provision_3xui.PREVIOUS_XRAY, "previous release")
    try:
        operate("apply", plan, interrupt=True)
    except archive.BackupError:
        vm.require(backend.recovery(state)["status"] == "upgrade", "interrupted upgrade diagnosis")
    else:
        raise AssertionError("Missing controlled outage")
    reboot(vm, state, interrupted=True)
    pending = operate("check")
    vm.require(pending["phase"] == "interrupted" and pending["step"] == "starting", "switched before reboot")
    vm.require(operate("undo", pending)["phase"] == "restored", "old generation recovered")
    verify("rollback", True)
    connect()
    with patch.object(upgrade, "proof", return_value=False) as refused:
        try:
            operate("apply", operate("check"))
        except archive.BackupError as error:
            vm.require(refused.called and str(error) in upgrade.ERRORS["reverted"], "automatic rollback at proof")
        else:
            raise AssertionError("Missing negative acknowledgement")
    backend.disconnect(vm.ALIAS)
    vm.require(initial == vm.console(database) and backend.verify_connection(state, None) == "panel",
               "rollback after first start")
    connect()
    result = operate("apply", operate("check"))
    vm.require(result["phase"] == "upgraded" and result["panel"] == provision.VERSION and
               result["xray"] == provision.XRAY_VERSION, "new release")
    retained = operate("check")
    vm.require(retained["phase"] == "retained" and operate("undo", retained)["phase"] == "restored",
               "manual rollback while connected")
    vm.require(initial == vm.console(database), "original database after manual rollback")
    backend.disconnect(vm.ALIAS)
    vm.require(operate("apply", operate("check"))["phase"] == "upgraded", "offline upgrade")
    old_password = change_access(vm, backend, state)
    vm.require(operate("check")["phase"] == "retained", "rollback available before outage")
    vm.require(vm.console("docker stop -t 10 3xui_app", timeout=45) == "3xui_app", "stop upgraded panel")
    pending = operate("check")
    vm.require(pending["phase"] == "interrupted" and pending["step"] == "unavailable",
               "only rollback offered while unavailable")
    vm.require(operate("undo", pending)["phase"] == "restored", "rollback with stopped panel")
    with tunnel(vm, state):
        login = state["ports"]["local"], state["panel_path"], state["username"]
        verify_login(*login, state["panel_password"])
        try:
            verify_login(*login, old_password)
        except PanelRejected:
            vm.report("Stopped upgraded panel rolled back. New path and password verified, old password rejected")
        else:
            raise AssertionError("Rollback restored an obsolete password")
    verify("offline-rollback", True)
    vm.require(operate("apply", operate("check"))["phase"] == "upgraded", "upgrade after offline rollback")
    reboot(vm, state)
    verify("upgrade", False)
    connect()
    retained = operate("check")
    vm.require(retained["phase"] == "retained" and operate("keep", retained)["phase"] == "kept", "verified acceptance")
    marker = vm.console(database)
    vm.require(operate("check")["phase"] == "current" and marker == vm.console(database), "no repeated migration")
    backend.disconnect(vm.ALIAS)
    profile = vm.HOME / "latest.setupvps"
    password = profiles.password()
    archive.export_profile(vm.SSH, state, profile, password, include=["key_passphrase"])
    wait_for_tunnel(state["ports"]["local"])
    fresh_workstation(profile, password, "rotated-panel")
    vm.report("Fresh workstation, rotated credentials and current release verified")
    return endpoints
