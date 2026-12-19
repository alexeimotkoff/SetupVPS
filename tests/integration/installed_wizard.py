"""Drive the installed Debian package via AT-SPI in a private Xvfb session."""

import os
import subprocess
import time


def walk(node):
    yield node
    for child in node:
        yield from walk(child)


def find(role, name, timeout=30):
    import pyatspi as at

    desktop = at.Registry.getDesktop(0)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for node in walk(desktop):
            if node.getRoleName() != role or not node.getState().contains(at.STATE_SHOWING):
                continue
            if node.getState().contains(at.STATE_ENABLED):
                if node.name == name:
                    return node
                if timeout > 30 and node.name == "Retry":
                    raise RuntimeError("Packaged wizard interrupted before " + name)
        time.sleep(0.25)
    raise TimeoutError("Expected control did not appear", name)


def click(name, timeout=30):
    if not find("push button", name, timeout).queryAction().doAction(0):
        raise AssertionError("Control did not respond", name)
    time.sleep(0.25)


def fill(name, value, role="text"):
    if not find(role, name).queryEditableText().setTextContents(str(value)):
        raise AssertionError("Field was not filled", name)


def enter_details(shared, address, distro, port, key):
    import pyatspi as at

    click("Restore from server backup")
    fill("", shared / "test.svbackup")
    fill("Backup password", (shared / "key").read_text(), "password text")
    click("Check")
    fill("VPS IP address *", address)
    fill("Provider username *", distro)
    find("spin button", "Current SSH port *").queryValue().currentValue = port
    size = find("combo box", "Provider password").queryComponent().getExtents(at.DESKTOP_COORDS)
    # The Qt combo does not implement AT-SPI's Selection interface.
    subprocess.run(["xdotool", "mousemove", str(size.x + size.width // 2), str(size.y + size.height // 2),
                    "click", "1", "sleep", "0.3", "key", "End", "Return"], check=True, timeout=10)
    find("combo box", "SSH key file")
    fill("", key)


def recover(vm, shared, distro, port):
    from setupvps import profiles

    vm.require(vm.HOME.name.startswith("setupvps-vm-") and (vm.HOME / "monitor").is_socket()
               and shared.name.startswith("setupvps-transfer-") and not list(vm.STATE.parent.glob("*.state")),
               "private workstation and transfer")
    vm.require(vm.console("test ! -e /root/3x-ui && test ! -e /var/lib/setup-vps && "
                          "test ! -e /etc/setup-vps-install-id && echo CLEAN") == "CLEAN", "clean packaged guest")
    env = dict(os.environ, QT_LINUX_ACCESSIBILITY_ALWAYS_ON="1", QT_QPA_PLATFORM="xcb")
    with subprocess.Popen(["/usr/bin/setupvps"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as app:
        try:
            enter_details(shared, vm.HOST, distro, port, vm.HOME / "provider")
            vm.report("Installed package opened the archive on the empty workstation")
            click("Check VPS")
            find("push button", "Install and restore", 1200)
            state = profiles.read_state(vm.STATE)
            vm.require(not state.get("cutover") and not state.get("verified"), "provider login before confirmation")
            vm.forward(state["ports"]["ssh"])
            click("Install and restore")
            deadline = time.monotonic() + 180
            while not profiles.read_state(vm.STATE).get("ssh_secured"):
                vm.require(time.monotonic() < deadline and app.poll() is None, "packaged SSH handoff")
                time.sleep(1)
            original = vm.identity(profiles.read_state(vm.STATE))
            vm.report("Installed package verified the managed SSH login")
            find("push button", "Reboot now", 1200)
            click("Reboot now")
            find("push button", "Keep new data", 2100)
            find("push button", "Undo restore")
            vm.require("server_recovery" not in profiles.read_state(vm.STATE), "final package checks")
            click("Cancel")
            vm.report("Installed package completed clean VPS recovery")
            return original
        finally:
            app.terminate()
