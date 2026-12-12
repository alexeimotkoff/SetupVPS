import contextlib
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps.server import provision
from setupvps import installer, openssh, profiles


class AccessRecoveryTests(unittest.TestCase):
    def setUp(self):
        cleanup = contextlib.ExitStack()
        self.addCleanup(cleanup.close)
        stack = cleanup.enter_context
        self.root = Path(stack(tempfile.TemporaryDirectory()))
        self.data = self.root / "data"
        self.folder = self.data / "access-rollback"
        self.pending = self.folder / "pending.json"
        self.config = self.root / "sshd_config"
        self.config.write_bytes(b"provider ssh config\n")
        self.marker = self.root / "ssh-id"
        self.unit = self.root / "setup-vps-access-rollback.service"
        self.commands = []
        self.enabled = set()
        self.request = {"state": {"installation": "fixture"}, "server_assets": {"ingress.py": "# fixture"}}
        self.ports = {"ssh": 22100, "panel": 22200, "inbound": 22300}
        stack(patch.object(provision, "DATA", self.data))
        stack(patch.object(provision, "SSH_READY", self.marker))
        stack(patch.object(provision, "SSH_SOCKET_DROPIN", self.root / "socket.conf"))
        stack(patch.object(provision, "ACCESS_BOOT_UNIT", self.unit, create=True))
        stack(patch.object(provision, "NFT_BOOT_ORDER", self.root / "boot-order.conf"))
        stack(patch.object(provision, "BOOTSTRAP_SOURCE", b"# recovery source"))
        stack(patch.object(provision, "transaction_lock", lambda path, **kwargs: contextlib.nullcontext()))
        stack(patch.object(provision, "command", side_effect=self.command))
        stack(patch.object(provision, "event"))

    def command(self, *args, **kwargs):
        args = tuple(map(str, args))
        self.commands.append(args)
        if "--snapshot" in args:
            (self.folder / "firewall.json").touch()
        if args[:2] == ("systemctl", "enable"):
            self.enabled.add(args[-1])
        if args[:4] == ("systemctl", "show", "-p", "ActiveState"):
            return "inactive"
        if args[:4] == ("systemctl", "show", "-p", "UnitFileState"):
            return "enabled" if args[-1] == "ssh.service" else ""
        if args[:2] == ("systemctl", "list-dependencies"):
            return "default.target\nssh.service"
        if args[:2] == ("systemctl", "list-jobs"):
            return ""
        if args[0] == "systemd-run" and "--change-access" in args:
            provision.change_access(args[-2], args[-1], json.loads(kwargs["data"]))
            return "OK"
        return 0

    def stage_transition(self):
        token = provision.arm_access_rollback(self.request, (self.config, self.marker), False, {})
        self.assertTrue(self.pending.is_file())
        self.assertIn(self.unit.name, self.enabled)
        self.assertIn("ssh.socket", self.unit.read_text())
        self.assertIn("--restore-access-boot", self.unit.read_text())
        self.assertTrue(any("--on-active=4min" in args for args in self.commands))
        self.config.write_text("new ssh")
        self.marker.write_text("fixture")
        return token

    def test_reboot_restores_ssh_and_firewall_even_after_key_handoff(self):
        token = self.stage_transition()
        provision.restore_access(token + "-old")
        self.assertEqual(self.config.read_text(), "new ssh")
        provision.restore_access(boot=True)
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.pending.exists())
        self.assertTrue(any("--restore-boot" in args for args in self.commands))
        self.assertFalse(any(args[:2] == ("systemctl", "restart") for args in self.commands))
        called = len(self.commands)
        provision.restore_access(token)
        self.assertEqual(len(self.commands), called)

    def test_boot_recovery_runs_after_nftables_and_before_ssh_and_ufw(self):
        self.stage_transition()
        ordering = dict(
            line.split("=", 1)
            for line in self.unit.read_text().splitlines()
            if line.startswith(("Before=", "After="))
        )
        self.assertIn("nftables.service", ordering["After"].split())
        self.assertIn("systemd-sysctl.service", ordering["After"].split())
        for unit in ("ufw.service", "setup-vps-ingress.service", "ssh.socket", "ssh.service"):
            self.assertIn(unit, ordering["Before"].split())

    def test_recovery_units_bound_running_and_stopping_a_failed_rollback(self):
        self.stage_transition()
        service = self.unit.read_text()
        self.assertIn("TimeoutStartSec=", service)
        self.assertIn("TimeoutStopSec=", service)
        timer = next(cmd for cmd in self.commands if "--on-active=4min" in cmd)
        self.assertTrue(any(v.startswith("--property=RuntimeMaxSec=") for v in timer))
        self.assertTrue(any(v.startswith("--property=TimeoutStopSec=") for v in timer))

    def test_recovery_attempts_ssh_and_firewall_even_when_a_systemd_job_or_account_fails(self):
        for failure in ("stop", "list-jobs", "usermod"):
            with self.subTest(failure=failure):
                token = self.stage_transition()
                data = json.loads(self.pending.read_bytes())
                data["cloud_shells"] = {"debian": "/bin/bash"}
                self.pending.write_text(json.dumps(data))
                seen = []

                def fail(*args, **kwargs):
                    seen.append(tuple(map(str, args)))
                    if (args[:2] == ("systemctl", failure)) or args[0] == failure:
                        self.assertIsNotNone(kwargs.get("timeout"), f"unbounded {failure} during recovery")
                        raise RuntimeError("operation timed out")
                    return self.command(*args, **kwargs)

                with patch.object(provision, "command", side_effect=fail):
                    with self.assertRaisesRegex(RuntimeError, "operation timed out"):
                        provision.restore_access(token)
                self.assertTrue(self.pending.exists())
                self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
                self.assertIn(("systemctl", "restart", "ssh.service"), seen)
                self.assertTrue(any("--restore" in cmd for cmd in seen))
                provision.restore_access(token)
                self.assertFalse(self.pending.exists())

    def test_failed_watchdog_setup_can_be_retried_without_an_old_journal(self):
        def timer_unavailable(*args, **kwargs):
            if args[0] == "systemd-run":
                raise RuntimeError("timer unavailable")
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=timer_unavailable):
            with self.assertRaisesRegex(RuntimeError, "timer unavailable"):
                provision.arm_access_rollback(self.request, (self.config,), False)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
        self.stage_transition()

    def test_failed_firewall_confirmation_restores_provider_access(self):
        self.stage_transition()

        def fail_check(*args, **kwargs):
            self.assertTrue(self.pending.is_file())
            self.assertTrue(any("--install" in cmd for cmd in self.commands))
            raise RuntimeError("no external SSH")

        with patch.object(provision, "wait_key", side_effect=fail_check):
            with self.assertRaisesRegex(RuntimeError, "no external SSH"):
                provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
        self.assertFalse(self.marker.exists())
        self.assertTrue(any("--restore" in args for args in self.commands))
        self.assertFalse(self.pending.exists())

    def test_successful_firewall_confirmation_disarms_recovery(self):
        token = self.stage_transition()
        states = []

        def confirm(port, hostkey, final):
            states.append((port, hostkey, final, self.pending.exists()))

        with patch.object(provision, "wait_key", side_effect=confirm):
            provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        self.assertEqual(states, [(22100, "host-key", True, True)])
        provision.restore_access(token)
        provision.restore_access(boot=True)
        self.assertFalse(self.pending.exists())
        self.assertEqual(self.config.read_text(), "new ssh")
        self.assertTrue(self.marker.exists())

    def test_lost_secured_reply_keeps_confirmed_access_and_rejects_another_installation(self):
        token = self.stage_transition()
        journal = self.pending.read_bytes()
        with self.assertRaises(RuntimeError):
            provision.secure_ingress(dict(self.request, state={"installation": "other"}), self.ports,
                                     "host-key", install_assets=False)
        self.assertEqual(self.pending.read_bytes(), journal)
        proofs = []

        def fresh(port, hostkey, final):
            self.assertTrue(self.pending.exists())
            proofs.append((port, hostkey, final))

        def lost_reply(**event):
            if event.get("secured"):
                self.assertFalse(self.pending.exists())
                raise BrokenPipeError

        with patch.object(provision, "wait_key", side_effect=fresh), \
                patch.object(provision, "event", side_effect=lost_reply), self.assertRaises(BrokenPipeError):
            provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        provision.restore_access(token)
        self.assertEqual(proofs, [(22100, "host-key", True)])
        self.assertEqual(self.config.read_text(), "new ssh")
        self.assertEqual(self.marker.read_text(), "fixture")
        self.assertFalse(any("--restore" in args for args in self.commands))

    def test_watchdog_recovers_while_firewall_change_is_stuck(self):
        token = self.stage_transition()
        guard = threading.Lock()
        started, stopped, restored = (threading.Event() for _ in range(3))
        failures = []

        def system(*args, **kwargs):
            if "--install" in args:
                started.set()
                stopped.wait()
                raise RuntimeError("firewall change interrupted")
            if args[:2] == ("systemctl", "stop") and any(
                token in str(arg) and ".service" in str(arg) for arg in args[2:]
            ):
                stopped.set()
            return self.command(*args, **kwargs)

        def install():
            try:
                provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
            except RuntimeError as exc:
                failures.append(str(exc))

        def watchdog():
            provision.restore_access(token)
            restored.set()

        with patch.object(provision, "transaction_lock", lambda folder, **kwargs: guard), \
                patch.object(provision, "command", side_effect=system):
            installer = threading.Thread(target=install)
            timer = threading.Thread(target=watchdog)
            installer.start()
            try:
                self.assertTrue(started.wait(3))
                timer.start()
                self.assertTrue(restored.wait(5), "watchdog blocked behind the hung firewall")
            finally:
                stopped.set()
                installer.join(3)
                if timer.ident is not None:
                    timer.join(3)
        self.assertEqual(failures, ["firewall change interrupted"])
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
        self.assertFalse(self.pending.exists())

    def test_recovery_drains_a_firewall_job_before_restoring_the_snapshot(self):
        token = self.stage_transition()
        pending_jobs = "12 ufw.service start running\n15 unrelated.service start waiting"

        def system(*args, **kwargs):
            self.command(*args, **kwargs)
            return pending_jobs if args[:2] == ("systemctl", "list-jobs") else 0

        with patch.object(provision, "command", side_effect=system):
            provision.restore_access(token)
        stops = [i for i, args in enumerate(self.commands) if "stop" in args and "ufw.service" in args]
        self.assertTrue(stops, "a previously submitted start job could still reapply firewall rules")
        restored_at = next(i for i, args in enumerate(self.commands) if "--restore" in args)
        self.assertLess(stops[0], restored_at)
        self.assertFalse(any("unrelated.service" in args for args in self.commands))

    def test_old_destructive_ufw_job_is_cancelled_without_running_its_stop_hook(self):
        token = self.stage_transition()
        def system(*args, **kwargs):
            self.command(*args, **kwargs)
            if args[:2] == ("systemctl", "list-jobs"):
                return "12 ufw.service start running\n15 unrelated.service start waiting"
            if "--check-ufw" in args:
                raise RuntimeError("MANAGE_BUILTINS=yes")
            return 0
        with patch.object(provision, "command", side_effect=system):
            with self.assertRaisesRegex(RuntimeError, "MANAGE_BUILTINS"):
                provision.restore_access(token)
        self.assertIn(("systemctl", "cancel", "12"), self.commands)
        self.assertFalse(any("stop" in cmd and "ufw.service" in cmd for cmd in self.commands))
        self.assertTrue(any("--restore" in cmd for cmd in self.commands))
        self.assertTrue(self.pending.exists())

    def test_worker_terminated_without_completion_cannot_confirm_the_firewall(self):
        self.stage_transition()

        def system(*args, **kwargs):
            if "--change-access" in args:
                return ""  # systemd may treat a stop via SIGTERM as a clean service exit.
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=system), \
                patch.object(provision, "wait_key") as confirm:
            with self.assertRaisesRegex(RuntimeError, "прерван"):
                provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        confirm.assert_not_called()
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")

    def test_resume_from_older_installer_upgrades_the_armed_helper_before_applying(self):
        self.stage_transition()
        self.unit.write_text("[Service]\nType=oneshot\n")
        helper = self.folder / "recover.py"
        helper.write_bytes(b"# old helper without worker support")
        firewall = self.folder / "ingress.py"
        firewall.write_bytes(b"# old UFW rollback")

        def system(*args, **kwargs):
            if "--change-access" in args:
                self.assertEqual(helper.read_bytes(), b"# recovery source")
                self.assertEqual(firewall.read_bytes(), b"# fixture")
                self.assertIn("TimeoutStartSec=", self.unit.read_text())
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=system), patch.object(provision, "wait_key"):
            provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        self.assertFalse(self.pending.exists())

    def test_provider_retry_uses_the_current_firewall_recovery_with_the_original_journal(self):
        token = self.stage_transition()
        (self.folder / "ingress.py").write_bytes(b"# old unbounded firewall restore")
        (self.folder / "recover.py").write_bytes(b"# old watchdog")

        def system(*args, **kwargs):
            if "--restore" in args:
                self.assertEqual((self.folder / "ingress.py").read_bytes(), b"# fixture")
                self.assertEqual((self.folder / "recover.py").read_bytes(), b"# recovery source")
                self.assertEqual(json.loads(self.pending.read_bytes())["id"], token)
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=system):
            provision.restore_access(request=self.request)
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")
        self.assertFalse(self.pending.exists())

    def test_firewall_only_rollback_preserves_previously_committed_ssh(self):
        self.marker.write_text("fixture")
        with patch.object(provision, "wait_key", side_effect=RuntimeError("unreachable")):
            with self.assertRaises(RuntimeError):
                provision.secure_ingress(self.request, self.ports, "host-key", install_assets=False)
        self.assertEqual(self.marker.read_text(), "fixture")
        prepend = ("ufw", "prepend", "allow", "22100/tcp")
        self.assertIn(prepend, self.commands)
        snapshot = next(i for i, args in enumerate(self.commands) if "--snapshot" in args)
        self.assertLess(snapshot, self.commands.index(prepend))
        self.assertTrue(any("--restore" in args for args in self.commands))

    def test_failed_recovery_keeps_the_journal_for_retry(self):
        token = self.stage_transition()

        def fail_restore(*args, **kwargs):
            if "--restore-boot" in args:
                raise RuntimeError("firewall busy")
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=fail_restore):
            with self.assertRaisesRegex(RuntimeError, "firewall busy"):
                provision.restore_access(boot=True)
        self.assertEqual(json.loads(self.pending.read_bytes())["id"], token)
        with self.assertRaisesRegex(RuntimeError, "истекла"):
            provision.change_access(token, "allow-ssh", {"port": 22100})
        provision.restore_access(boot=True)
        self.assertFalse(self.pending.exists())

    def test_boot_retry_restarts_ssh_if_it_already_loaded_the_unconfirmed_configuration(self):
        self.stage_transition()

        def already_started(*args, **kwargs):
            if args[:4] == ("systemctl", "show", "-p", "ActiveState"):
                return "active" if args[-1] == "ssh.service" else "inactive"
            return self.command(*args, **kwargs)

        with patch.object(provision, "command", side_effect=already_started):
            provision.restore_access(boot=True)
        self.assertIn(("systemctl", "--job-mode=ignore-dependencies", "restart", "ssh.service"), self.commands)
        self.assertFalse(self.pending.exists())

    def test_rollback_is_armed_across_the_provider_and_key_sessions(self):
        self.request["state"].update(username="operator", root="new-password")
        provider = SimpleNamespace(pw_name="debian", pw_uid=1000, pw_shell="/bin/bash")

        def local_path(value):
            if str(value) == "/etc/ssh/sshd_config":
                return self.config
            if str(value).startswith("/etc/ssh/"):
                return self.root / Path(value).name
            return Path(value)

        def system(*args, **kwargs):
            if args[:2] == ("getent", "shadow"):
                return "root:!:19900:0:99999:7:::"
            if args[:2] == ("systemctl", "is-active"):
                return 3
            return self.command(*args, **kwargs)

        def probe(*args):
            self.assertTrue(self.pending.exists())
            self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")

        with patch.dict("sys.modules", {"pwd": SimpleNamespace(getpwall=lambda: [provider])}), \
                patch.object(provision, "Path", side_effect=local_path), \
                patch.object(provision, "command", side_effect=system), \
                patch.object(provision, "probe_new_ssh", side_effect=probe), \
                patch.object(provision, "auth_rules", return_value="PasswordAuthentication no\n"), \
                patch.object(provision, "validate_sshd"), \
                patch.object(provision, "wait_key"):
            provision.ssh_switch(self.request, self.ports, "host-key", {"debian"})
            self.assertEqual(self.marker.read_text().strip(), "fixture")
            self.assertEqual(json.loads(self.pending.read_bytes())["root_hash"], "!")
            provision.restore_access(boot=True)
        self.assertIn(("usermod", "--shell", "/bin/bash", "debian"), self.commands)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.config.read_bytes(), b"provider ssh config\n")

    def test_external_ssh_proof_cannot_use_an_existing_multiplexed_connection(self):
        state = {"username": "operator", "layout": 4}
        response = SimpleNamespace(stdout="operator\n", returncode=0)
        with patch.object(openssh.subprocess, "run", return_value=response) as ssh:
            self.assertTrue(
                openssh.check_key("192.0.2.1", 22100, "identity", state=state, secured=True)
            )
        self.assertIn("ControlPath=none", ssh.call_args.args[0])

    def test_workstation_keeps_provider_fallback_until_firewall_confirmation(self):
        args = SimpleNamespace(initial_port=22, bootstrap_user="root", bootstrap_key=None)
        state = {
            "installation": "fixture", "root": "fixture-root", "username": "operator",
            "user_password": "fixture-user", "db": "fixture-db", "panel_path": "/example/",
            "ports": self.ports, "cutover": True,
        }

        def session(resume, events):
            output = b"SETUPVPS-READY\n"
            for event in events:
                output += b"SETUPVPS " + json.dumps(event).encode() + b"\n"
            process = SimpleNamespace(
                stdin=io.BytesIO(), stdout=io.BytesIO(output), wait=lambda timeout=None: 0,
            )
            with patch.object(installer.subprocess, "Popen", return_value=process):
                installer.provision(
                    args, "192.0.2.1", self.root / "identity", "fixture-key", state,
                    self.root / "state", self.root / "config", "key", None, None, None,
                    resume=resume,
                )

        with patch.object(profiles, "save_state") as save:
            session(False, [{"handoff": True}])
            self.assertFalse(state.get("ssh_secured"))
            save.assert_not_called()
            session(True, [{"secured": True}, {"applied": True}])
            self.assertTrue(state["ssh_secured"])
            save.assert_called_once_with(self.root / "state", state)
