import os
import select
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import provision
import setup_vps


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
        script = setup_vps.BOOTSTRAP_SH.replace("/var/cache/debconf", str(self.root))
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
