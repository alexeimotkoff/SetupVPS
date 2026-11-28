import contextlib
import io
import os
import select
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps import installer
from setupvps.server import provision


@unittest.skipUnless(sys.platform.startswith("linux"), "Requires Linux flock")
class PackageLockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.env = dict(os.environ, FIXTURE=str(self.root), PATH=str(self.root) + ":" + os.environ["PATH"])
        self.write("daily_lock", "")
        self.write("phase", "exited")
        self.write("unit", "guestfs-firstboot.service")
        self.write("release", "ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n")
        self.write("resolv.conf", "nameserver 192.0.2.53\n")
        source = Path(provision.__file__).read_text(encoding="utf8")
        self.write("provision.py", source.replace("/var/cache/debconf", str(self.root)))
        self.script("fixture-python", 'test -e "$FIXTURE/installed"')
        self.script("apt-config", """printf "StateDir='%s'\\n" "$FIXTURE" """)
        self.script("sleep", "exit 0")
        self.script("systemctl", r'''
test "$1" = list-jobs || exit 61
unit=$(cat "$FIXTURE/unit")
for pattern do
    case "$unit" in $pattern) break;; esac
done
case "$unit" in $pattern) ;; *) exit 0;; esac
phase=$(cat "$FIXTURE/phase")
echo "$phase" >> "$FIXTURE/states"
case "$phase" in
    waiting|running)
        flock -xn 8 8<"$FIXTURE/daily_lock" || { echo "installer holds daily_lock" >&2; exit 62; }
        echo "42 $unit start $phase"
        if [ "$phase" = waiting ]; then echo running; else echo exited; fi > "$FIXTURE/phase";;
esac''')
        self.script("apt-get", r'''
case " $* " in *' --download-only '*)
    [ ! -f "$FIXTURE/lock-on-download" ] || mv "$FIXTURE/lock-on-download" "$FIXTURE/$(cat "$FIXTURE/name")"
    exit 0;;
esac
case " $* " in *' --no-download '*) ;; *) exit 0;; esac
for option do
    case "$option" in
        DPkg::Pre-Invoke::=*)
            sh -ec "${option#*=}" || exit $?;;
    esac
done
echo apply >> "$FIXTURE/applies"
test "$(cat "$FIXTURE/phase")" = exited || { echo "firstboot still queued" >&2; exit 63; }
for db in "$FIXTURE"/*.dat; do
    [ ! -f "$db" ] || flock -xn 8 8<"$db" || { echo "$db is locked" >&2; exit 64; }
done
touch "$FIXTURE/installed"''')

    def write(self, name, content):
        path = self.root / name
        path.write_text(content)
        return path

    def script(self, name, body):
        self.write(name, "#!/bin/sh\n" + body + "\n").chmod(0o755)

    def installer(self, bootstrap):
        if not bootstrap:
            return [sys.executable, "-B", "-c",
                    'import provision\nwith provision.apt_daily_session(): provision.install_before_ssh("ufw")']
        script = installer.BOOTSTRAP_SH.replace("/var/cache/debconf", str(self.root))
        for src, dest in {"/etc/os-release": "release", "/run/systemd/system": ".", "/etc/resolv.conf": "resolv.conf",
                          "/usr/bin/python3": "fixture-python"}.items():
            script = script.replace(src, str(self.root / dest))
        return ["sh", str(self.write("bootstrap", script)), "loader"]

    def test_queued_and_running_first_boot_jobs_finish_before_the_installer_takes_daily_lock(self):
        for bootstrap in (False, True):
            for unit in ("guestfs-firstboot.service", "cloud-final.service"):
                with self.subTest(bootstrap=bootstrap, unit=unit):
                    self.write("phase", "waiting")
                    self.write("unit", unit)
                    self.write("states", "")
                    (self.root / "installed").unlink(missing_ok=True)
                    result = subprocess.run(self.installer(bootstrap), cwd=self.root, env=self.env,
                                            capture_output=True, timeout=8)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual((self.root / "states").read_text().splitlines(), ["waiting", "running", "exited"])
                    self.assertTrue((self.root / "installed").exists())

    def test_debconf_waits_for_the_locked_inode_and_its_replacement_before_one_apply(self):
        import fcntl

        for bootstrap, name, late in ((False, "config.dat", False), (True, "templates.dat", False),
                                      (False, "passwords.dat", True), (True, "config.dat", True)):
            with self.subTest(bootstrap=bootstrap, name=name, late=late):
                (self.root / "installed").unlink(missing_ok=True)
                self.write("applies", "")
                self.write("name", name)
                path = self.root / name
                original = self.write("lock-on-download" if late else name, "original database")
                replacement = self.write("replacement", "replacement database")
                with original.open("rb") as first, replacement.open("rb") as second:
                    for owner in (first, second):
                        fcntl.flock(owner, fcntl.LOCK_EX)
                    child = subprocess.Popen(self.installer(bootstrap), cwd=self.root, env=self.env, bufsize=0,
                                             stderr=subprocess.PIPE, stdout=subprocess.PIPE)
                    try:
                        for owner in (first, second):
                            while True:
                                self.assertTrue(select.select([child.stderr], [], [], 5)[0], "missing lock wait message")
                                line = child.stderr.readline().decode()
                                if line != "\n" and not line.startswith(("Preparing Python", "Подготовка Python")):
                                    break
                            self.assertRegex(line, r"^(Waiting for debconf to release|Ожидание освобождения) ")
                            self.assertIn(name, line)
                            self.assertEqual((self.root / "applies").read_text(), "")
                            if not late:
                                with (self.root / "daily_lock").open("rb") as daily:
                                    try:
                                        fcntl.flock(daily, fcntl.LOCK_EX | fcntl.LOCK_NB)
                                    except BlockingIOError:
                                        self.fail("debconf owner cannot take daily_lock to finish")
                            if owner is first:
                                replacement.replace(path)
                            fcntl.flock(owner, fcntl.LOCK_UN)
                        stdout, stderr = child.communicate(timeout=5)
                        self.assertEqual(child.returncode, 0, (stdout, stderr))
                    finally:
                        for owner in (first, second):
                            fcntl.flock(owner, fcntl.LOCK_UN)
                        if child.poll() is None:
                            child.kill()
                        child.communicate(timeout=5)
                self.assertEqual((self.root / "applies").read_text().splitlines(), ["apply"])
                self.assertEqual(path.read_text(), "replacement database")
                self.assertEqual(list(self.root.glob("*.dat")), [path])
                path.unlink()


class PackageFirewallTests(unittest.TestCase):
    def test_pending_unit_job_or_ineffective_guard_stops_before_dpkg(self):
        for status in ("LoadState=loaded\nActiveState=reloading\nJob=51",
                       "LoadState=loaded\nRefuseManualStart=yes\nRefuseManualStop=yes\nCanReload=yes"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                guard = root / "run/guard.conf"
                with patch.object(provision, "NFT_PACKAGE_GUARD", guard), \
                        patch.object(provision, "NFT_BOOT_ORDER", root / "etc/order.conf"), \
                        patch.object(provision, "command", return_value=status), \
                        self.assertRaisesRegex(RuntimeError, "nftables.service"), \
                        provision.protect_package_firewall():
                    self.fail("dpkg must wait until the existing service can be protected")
                self.assertFalse(guard.exists())

    def test_interrupted_guard_is_reused_and_removed_after_a_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guard = root / "run/guard.conf"
            guard.parent.mkdir()
            content = "[Unit]\nRefuseManualStart=yes\nRefuseManualStop=yes\n[Service]\nExecReload=\n"
            guard.write_bytes(content.encode())  # Installer killed before its finally block ran.
            status = "LoadState=loaded\nActiveState=active\nRefuseManualStart=yes\nRefuseManualStop=yes\nCanReload=no"
            with patch.object(provision, "NFT_PACKAGE_GUARD", guard), \
                    patch.object(provision, "NFT_BOOT_ORDER", root / "etc/order.conf"), \
                    patch.object(provision, "command", return_value=status) as system:
                with self.assertRaises(KeyboardInterrupt), provision.protect_package_firewall():
                    self.assertEqual(guard.read_bytes(), content.encode())
                    raise KeyboardInterrupt
                self.assertFalse(guard.exists())
                self.assertEqual(system.call_args.args, ("systemctl", "daemon-reload"))
                with provision.protect_package_firewall():
                    guard.write_bytes(b"# administrator settings\n")
                self.assertEqual(guard.read_bytes(), b"# administrator settings\n")
                with self.assertRaisesRegex(RuntimeError, "guard.conf"), provision.protect_package_firewall():
                    self.fail("cannot replace a foreign drop-in")
                self.assertEqual(guard.read_bytes(), b"# administrator settings\n")

    def test_stock_nftables_cannot_flush_rules_during_upgrade_or_failed_speedtest(self):
        installation, boot = str(uuid.uuid4()), str(uuid.uuid4())
        for legacy in (False, True):
            with self.subTest(legacy=legacy), patch.dict(os.environ), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                guard = root / "run/systemd/system/nftables.service.d/90-setup-vps-apt.conf"
                order = root / "etc/systemd/system/nftables.service.d/90-setup-vps-order.conf"
                record = root / "updated"
                (root / "installation").write_text(installation)
                rules = {"provider", "SSH 22100", "Docker"}
                expected = rules.copy()
                active_guard = ""
                attempts = []
                stages = []

                @contextlib.contextmanager
                def daily():
                    # The background updater may restart the unit before releasing daily_lock.
                    if "RefuseManualStop=yes" not in active_guard:
                        rules.clear()
                    self.assertNotIn("Обновление индексов APT", stages)
                    yield

                def command(*args, **kwargs):
                    nonlocal active_guard
                    if args[:2] == ("systemctl", "daemon-reload"):
                        active_guard = guard.read_text() if guard.exists() else ""
                    if args[:2] == ("systemctl", "show"):
                        return ("LoadState=loaded\nActiveState=active\nRefuseManualStart=yes\nRefuseManualStop=yes\n"
                                "CanReload=no" if active_guard else "LoadState=loaded")
                    if args[:2] == ("dpkg", "--print-architecture"):
                        return "amd64"
                    return 0

                def upgrade(*args):
                    self.assertEqual(args[-1], "upgrade")
                    attempts.append(active_guard)
                    if not all(value in active_guard.splitlines() for value in (
                        "RefuseManualStart=yes", "RefuseManualStop=yes", "ExecReload=",
                    )):
                        rules.clear()  # Stock service's ExecStop flushes the entire ruleset.

                with patch.multiple(provision, SYSTEM_UPDATE_RECORD=record, NFT_PACKAGE_GUARD=guard,
                               NFT_BOOT_ORDER=order, DATA=root), \
                        patch.object(provision, "Path", side_effect=lambda s: root / Path(s).name), \
                        patch.object(provision.os, "geteuid", return_value=0, create=True), \
                        patch.dict(sys.modules, {"fcntl": SimpleNamespace(flock=lambda *a: None, LOCK_EX=1, LOCK_NB=2)}), \
                        patch.object(provision, "boot_id", return_value=boot), \
                        patch.object(provision, "apt_daily_session", side_effect=daily), \
                        patch.object(provision, "update_apt_indexes"), \
                        patch.object(provision, "event", side_effect=lambda **e: stages.append(e.get("progress"))) as events, \
                        patch.object(provision, "command", side_effect=command), \
                        patch.object(provision, "change_packages", side_effect=upgrade), \
                        patch.object(provision, "speedtest_version", return_value="fixture"), \
                        patch.object(provision, "reboot_system") as reboot, \
                        patch.object(provision, "install_speedtest", side_effect=RuntimeError("lost download")), \
                        contextlib.redirect_stdout(io.StringIO()):
                    (root / "setup-vps-install-id").write_text(installation)
                    run = (lambda: provision.update_installed(installation)) if legacy else (
                        lambda: provision.prepare_system(installation, "amd64")
                    )
                    run()
                    events.assert_any_call(speedtest={"error": "lost download"})
                    self.assertFalse(active_guard)
                self.assertEqual(len(attempts), 1)
                self.assertTrue(all(attempts))
                self.assertEqual(rules, expected)
                self.assertFalse(guard.exists())
                self.assertIn("ufw.service", order.read_text())
                self.assertIn("setup-vps-ingress.service", order.read_text())
                self.assertEqual(record.read_text(), f"{installation}\n{boot}\n")
                self.assertEqual(reboot.called, legacy)
