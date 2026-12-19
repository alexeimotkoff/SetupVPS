import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import provision
from setupvps import openssh


class SecureInstallTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "APT uses Linux file locks")
    def test_daily_updater_and_installer_share_lock_and_release_it_on_failure(self):
        import fcntl

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "daily_lock"
            exclusive = fcntl.LOCK_EX | fcntl.LOCK_NB
            with path.open("ab") as updater, \
                    patch.object(provision, "command", return_value=f"StateDir='{directory}/'"), \
                    patch.object(
                        provision, "event", side_effect=lambda **_: fcntl.flock(updater, fcntl.LOCK_UN)
                    ) as busy:
                fcntl.flock(updater, exclusive)
                with self.assertRaisesRegex(RuntimeError, "package failure"), \
                        provision.apt_daily_session():
                    self.assertEqual([entry.kwargs["info"] for entry in busy.call_args_list],
                                     ["Ожидание фонового обновления APT", "Блокировка фонового обновления APT освобождена."])
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(updater, exclusive)
                    raise RuntimeError("package failure")
                with provision.apt_daily_session():
                    self.assertEqual(busy.call_count, 2)
                fcntl.flock(updater, exclusive)

    def test_apt_reports_real_errors_without_retrying(self):
        for message in (
            "E: signatures could not be verified",
            "E: Could not open lock file /var/lib/apt/lists/lock - open (13: Permission denied)",
            "E: Could not get lock /var/lib/apt/lists/lock - open (13: Permission denied)",
        ):
            with self.subTest(message=message), \
                    patch.object(provision, "command", side_effect=RuntimeError(message)) as run, \
                    self.assertRaises(RuntimeError) as caught:
                provision.update_apt_indexes()
            self.assertEqual(str(caught.exception), message)
            run.assert_called_once()

    def test_system_upgrade_waits_for_another_apt_index_update(self):
        with tempfile.TemporaryDirectory() as directory:
            record = Path(directory) / "updated"
            locked = RuntimeError(
                "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 42 (apt-get)"
            )
            with contextlib.redirect_stderr(io.StringIO()) as stderr, \
                    patch.object(provision, "DATA", Path(directory)), \
                    patch.object(provision, "SYSTEM_UPDATE_RECORD", record), \
                    patch.object(provision, "boot_id", return_value="fixture-boot"), \
                    patch.object(provision, "command", side_effect=[locked, 0, 0, 0]) as command, \
                    patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "check_boot_space"), \
                    patch.object(provision, "wait_for_apt_lists") as wait, \
                    patch.object(provision, "install_speedtest"), \
                    patch.object(provision, "speedtest_version", return_value="fixture"), \
                    patch.object(provision, "event"), \
                    patch.object(provision.time, "monotonic", side_effect=[0, 601]):
                self.assertEqual(provision.prepare_system("fixture", "amd64"), "fixture-boot")
            self.assertEqual(
                [call.args[-1] for call in command.call_args_list], ["update", "update", "upgrade", "upgrade"]
            )
            self.assertIn("--download-only", command.call_args_list[-2].args)
            self.assertIn("--no-download", command.call_args.args)
            wait.assert_called_once_with("/var/lib/apt/lists/lock")
            self.assertIn("DPkg::Lock::Timeout=-1", command.call_args.args)
            self.assertIn(
                "Ожидание блокировки APT: Could not get lock /var/lib/apt/lists/lock",
                stderr.getvalue(),
            )

    def test_failed_upgrade_can_resume_from_the_same_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            record = Path(directory) / "updated"
            with patch.object(provision, "DATA", Path(directory)), \
                    patch.object(provision, "SYSTEM_UPDATE_RECORD", record), \
                    patch.object(provision, "boot_id", return_value="fixture-boot"), \
                    patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "update_apt_indexes"), \
                    patch.object(
                        provision, "change_packages", side_effect=[RuntimeError("disk full"), None]
                    ), \
                    patch.object(provision, "install_speedtest") as speedtest, \
                    patch.object(provision, "speedtest_version", return_value="fixture"), \
                    patch.object(provision, "event"):
                with self.assertRaisesRegex(RuntimeError, "disk full"):
                    provision.prepare_system("fixture", "amd64")
                self.assertFalse(record.exists())
                speedtest.assert_not_called()
                self.assertEqual(provision.prepare_system("fixture", "amd64"), "fixture-boot")
                self.assertEqual(record.read_text(), "fixture\nfixture-boot\n")

    def test_reports_blocked_services_on_scoped_ipv6_interfaces(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            publication = project / "security/ports/published"
            publication.parent.mkdir(parents=True)
            publication.write_text("443/tcp\n")
            rows = (
                "udp UNCONN 0 0 [fe80::12]%eth0:546 [::]:*\n"
                "tcp LISTEN 0 5 [fe80::12%eth0]:8888 [::]:*\n"
                "tcp LISTEN 0 5 [::1]:5555 [::]:*"
            )
            with patch.object(provision, "PROJECT", project), \
                    patch.object(provision, "command", side_effect=[rows, ""]), \
                    patch.object(provision, "event") as event:
                provision.report_ingress({"ssh": 22001})
            report = event.call_args.kwargs["info"]
            self.assertIn("8888/tcp", report)
            self.assertNotIn("5555", report)
            self.assertNotIn("546", report)

    def test_unexpected_container_publication_fails_final_check(self):
        roles = {"ssh": 22001, "panel": 22002, "inbound": 443}
        bindings = {
            "22002/tcp": [{"HostIp": "127.0.0.1", "HostPort": "22002"}],
            "443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "443"}],
            "80/tcp": [{"HostIp": "::", "HostPort": "8888"}],
        }
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(provision, "PROJECT", Path(directory)), \
                patch.object(provision, "compose", side_effect=["app", "db"]), \
                patch.object(provision, "command", side_effect=[json.dumps(bindings), "{}"]), \
                self.assertRaises(RuntimeError):
            provision.check_publications(roles)

    def test_completed_ssh_switch_does_not_claim_the_stack_is_installed(self):
        with tempfile.TemporaryDirectory() as directory:
            ssh = Path(directory) / "ssh-id"
            done = Path(directory) / "install-id"
            ssh.write_text("fixture-install\n")
            self.assertFalse(done.exists())
            # A sealed SSH connection is the authority to resume an unfinished build.
            with patch.object(provision, "SSH_READY", ssh):
                self.assertTrue(provision.ssh_secured("fixture-install"))
                with self.assertRaises(ValueError):
                    provision.ssh_secured("another-install")

    def test_resumption_uses_pinned_user_key_and_never_places_root_password_in_argv(self):
        state = {"username": "operator", "ports": {"ssh": 22001}, "root": "fixture-secret"}
        args = openssh.resume_connection("192.0.2.1", "identity", "known_hosts", state)
        self.assertIn("operator@192.0.2.1", args)
        self.assertIn("22001", args)
        for setting in (
            "UserKnownHostsFile=known_hosts",
            "StrictHostKeyChecking=yes",
            "ForwardAgent=no",
            "BatchMode=yes",
        ):
            self.assertIn(setting, args)
        self.assertNotIn(state["root"], " ".join(args))

    def test_only_key_session_can_advance_beyond_ssh_setup(self):
        req = {"state": {"username": "fixturevpn", "installation": "fixture-install"}}
        ports = {"ssh": 22001}
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "ssh-id"
            with patch.object(provision, "SSH_READY", marker):
                with self.assertRaises(RuntimeError):
                    provision.prepare_ssh(dict(req, resume=True), ports, set())
                with patch.object(provision, "account"), \
                        patch.object(provision.shutil, "which", return_value=None), \
                        patch.object(provision.Path, "read_text", return_value="host-key"), \
                        patch.object(provision, "probe_new_ssh"), \
                        patch.object(
                            provision,
                            "ssh_switch",
                            side_effect=lambda *_: marker.write_text("fixture-install"),
                        ), \
                        patch.object(provision, "event"):
                    self.assertFalse(provision.prepare_ssh(req, ports, set()))
                with self.assertRaises(RuntimeError):
                    provision.prepare_ssh(req, ports, set())
                self.assertTrue(provision.prepare_ssh(dict(req, resume=True), ports, set()))

    def test_timed_rollback_distinguishes_failed_and_committed_switch(self):
        for committed in (False, True):
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                marker = root / "ssh-id"
                if committed:
                    marker.write_text("fixture-install")
                record = {
                    "id": "transaction",
                    "installation": "fixture-install",
                    "files": {},
                    "socket": False,
                    "root_hash": "!",
                }
                (root / "manifest.json").write_text(json.dumps(record))
                with patch.object(provision, "SSH_READY", marker), \
                        patch.object(
                            provision, "transaction_lock", return_value=contextlib.nullcontext()
                        ), \
                        patch.object(provision, "reload_ssh"), \
                        patch.object(provision, "command") as command:
                    provision.restore_ssh(root, "transaction")
                self.assertEqual((root / "restored").exists(), not committed)
                if committed:
                    command.assert_not_called()
                else:
                    command.assert_called_once_with("chpasswd", "-e", data=b"root:!\n", quiet=True, timeout=8)
                    self.assertNotIn("root_hash", json.loads((root / "manifest.json").read_text()))


if __name__ == "__main__":
    unittest.main()
