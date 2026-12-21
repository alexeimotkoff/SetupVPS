import contextlib
import importlib.util
import io
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from setupvps import installer, openssh, profiles, server
from setupvps.log import RunLog
from tests.profile_store import use_test_keyring


class DesktopProgressTests(unittest.TestCase):
    def test_apt_wait_reports_the_lock_and_restores_the_active_phase(self):
        phases = []
        with tempfile.TemporaryDirectory() as directory, \
                RunLog(Path(directory), "example", lambda _: None, on_phase=lambda *p: phases.append(p)) as log:
            log.step("Checking packages", phase="preflight")
            log.note("Ожидание фонового обновления APT")
            self.assertEqual(phases[-1], ("apt_wait", "preflight"))
            log.note("Блокировка фонового обновления APT освобождена.")
            self.assertEqual(phases[-1], ("preflight", "preflight"))

    def test_all_progress_and_errors_are_redacted_without_console(self):
        progress = []
        with tempfile.TemporaryDirectory() as directory, patch("sys.stderr", None):
            with RunLog(Path(directory), "example", progress.append) as log:
                log.hide("provider-secret")
                log.hide("root-secret")
                log.note("provider-secret root-secret")
                with log.ssh_stderr() as sink:
                    os.write(sink, b"SSH provider-secret\n")
                log.note("Ожидание фонового обновления APT")
                log.failed(ValueError("root-secret"))
            all_output = "\n".join(progress) + log.path.read_text(encoding="utf8")
        self.assertGreater(len(progress), 4)
        self.assertIn("SSH [скрыто]", all_output)
        self.assertNotIn("provider-secret", all_output)
        self.assertNotIn("root-secret", all_output)

    def test_legacy_update_authenticates_installation_before_sending_root_password_without_a_terminal(self):
        install_id = "00000000-0000-4000-8000-000000000024"
        state = {"installation": install_id, "root": "sample-root-pass", "username": "operator", "ports": {"ssh": 22101}}
        def replies(cmd, **kwargs):
            if "input" in kwargs:
                return subprocess.CompletedProcess(cmd, 0, b"/tmp/setup-vps-update-example24\n")
            return subprocess.CompletedProcess(cmd, 255, b"")
        for identity in (install_id, "another-installation"):
            phases = []
            state["apt_security_mirror"] = "regional" if identity == install_id else "configured"
            with self.subTest(identity=identity), tempfile.TemporaryDirectory() as temp, \
                    RunLog(Path(temp), "demo", lambda _: None, on_phase=lambda *phase: phases.append(phase)) as log, \
                    patch.object(subprocess, "run", side_effect=replies), \
                    patch.object(subprocess, "Popen") as launch:
                process = launch.return_value.__enter__.return_value
                process.stdout = io.BytesIO((f'SETUPVPS-SU {identity}\nSETUPVPS-ROOT-READY\n'
                                             'SETUPVPS {"phase":"reboot","progress":"checking SSH"}\n'
                                             'SETUPVPS {"error":"stop local test"}\n').encode())
                with self.assertRaisesRegex(ValueError, "stop local test" if identity == install_id else "подтвердить"):
                    installer.update_configured_system("192.0.2.24", Path("fixture"), None, state,
                                                       Path(temp) / "demo.state", log, unattended=True)
                if identity == install_id:
                    process.stdin.write.assert_called_once_with(b"sample-root-pass\n")
                    self.assertEqual(phases[-1], ("reboot", "configured_reboot"))
                else:
                    process.stdin.write.assert_not_called()
                command = launch.call_args.args[0]
                self.assertIn("-T", command)
                self.assertNotIn("-tt", command)
                self.assertIn("StrictHostKeyChecking=yes", command)
                self.assertNotIn(state["root"], " ".join(command))
                self.assertIn("--apt-security-mirror" if identity == install_id else "--no-apt-security-mirror",
                              command[-1])


@unittest.skipUnless(os.name == "nt" or sys.platform == "linux", "Requires desktop OpenSSH")
class DesktopInstallTests(unittest.TestCase):
    def setUp(self):
        use_test_keyring(self)
        from setupvps.desktop import install as desktop_install
        self.desktop = desktop_install
        temporary = tempfile.TemporaryDirectory(prefix="setupvps desktop ")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.state_path = self.home / ".ssh/vps-setup/demo.state"
        self.settings = dict(host="192.0.2.18", alias="demo", username="operator",
                             initial_port=2222, bootstrap_user="cloud", auth="password",
                             bootstrap_password="example-provider-pass", key_passphrase="",
                             panel_path="/work/", vpn_port=1443, remember=True)

    def bootstrap_attempt(self, settings, on_phase=None):
        # Real local state, Ed25519 key and OpenSSH tools. Only the remote peer is simulated.
        launch = subprocess.Popen
        wire = []
        progress = []
        def local_or_peer(args, *other, **kwargs):
            if args[0] == "ssh" and "-G" not in args:
                session = MagicMock()
                session.stdout = io.BytesIO(b'SETUPVPS-READY\nSETUPVPS {"phase":"ssh","progress":"fixture stage"}\n'
                                            b'SETUPVPS {"error":"fixture provider failure"}\n')
                session.wait.return_value = 1
                wire.append((args, dict(kwargs.get("env") or {}), session))
                return session
            return launch(args, *other, **kwargs)
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(subprocess, "Popen", side_effect=local_or_peer), \
                patch("builtins.input", side_effect=AssertionError("console input")), \
                contextlib.redirect_stdout(io.StringIO()) as stdout, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaisesRegex(ValueError, "fixture provider failure"):
                self.desktop.run_install(settings, progress.append, on_phase=on_phase)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), "")
        self.assertEqual(len(wire), 1)
        return (*wire[0], "\n".join(progress))

    def test_bootstrap_and_resume_use_auto_for_legacy_checkboxes_and_keep_cli_overrides(self):
        for attempt, (saved, expected) in enumerate(((None, None), (False, None), (True, None),
                                                    ("configured", False), ("regional", True))):
            settings = dict(self.settings, resume=attempt > 0)
            if attempt:
                state = profiles.read_state(self.state_path)
                state["apt_security_mirror"] = saved
                profiles.save_state(self.state_path, state)
            with self.subTest(attempt=attempt), patch.object(
                    installer, "bootstrap_command", wraps=installer.bootstrap_command) as bootstrap:
                _, _, peer, _ = self.bootstrap_attempt(settings)
                self.assertIs(bootstrap.call_args.args[1], expected)
                upload = io.BytesIO(peer.stdin.write.call_args.args[0])
                upload.read(int(upload.readline()))
                self.assertIs(json.loads(upload.readline())["apt_security_mirror"], expected)
                state = profiles.read_state(self.state_path)
                self.assertNotIn("apt_security_mirror", state["desktop"])

    def test_password_bootstrap_resume_keeps_identity_and_clears_unremembered_secrets(self):
        description = "Московский офис"
        phases = []
        command, env, proc, output = self.bootstrap_attempt(dict(self.settings, description=description, speedtest=True),
                                                             lambda *phase: phases.append(phase))
        self.assertEqual(phases[-2:], [("preflight", "preflight"), ("ssh", "ssh")])
        secret = self.settings["bootstrap_password"]
        self.assertIn("StrictHostKeyChecking=accept-new", command)
        self.assertIn("PreferredAuthentications=password", command)
        self.assertIn("NumberOfPasswordPrompts=1", command)
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "force")
        for target in (" ".join(command), repr(env), output, repr(proc.stdin.write.call_args_list)):
            self.assertNotIn(secret, target)
        first = profiles.read_state(self.state_path)
        panel = first["panel_password"]
        self.assertEqual(len(panel), 36)
        self.assertNotIn(panel, (first["root"], first["user_password"], first["db"], secret))
        for target in (" ".join(command), repr(env), output, self.state_path.read_bytes().decode(errors="ignore")):
            self.assertNotIn(panel, target)
        self.assertEqual(first.get("description"), description)
        self.assertNotIn("description", first["desktop"])
        self.assertIs(first.get("speedtest"), True)
        self.assertIs(first.get("strict_ssh"), True)
        self.assertEqual(first["desktop"]["initial_port"], 2222)
        self.assertEqual(first["desktop"]["bootstrap_password"], secret)
        header = b"DPAPI\n" if os.name == "nt" else b"SETUPVPS-FERNET-1\n"
        self.assertTrue(self.state_path.read_bytes().startswith(header))
        self.assertNotIn(secret.encode(), self.state_path.read_bytes())
        local_key = self.home / ".ssh" / profiles.identity_relative("demo", first)
        original = local_key.read_bytes()
        _, _, retry, _ = self.bootstrap_attempt(dict(self.settings, remember=False, resume=True, speedtest=False))
        resumed = profiles.read_state(self.state_path)
        self.assertEqual(resumed.get("description"), description)
        self.assertIs(resumed.get("speedtest"), False)
        for key in ("installation", "root", "user_password", "panel_password", "db", "key"):
            self.assertEqual(resumed[key], first[key])
        self.assertEqual(local_key.read_bytes(), original)
        self.assertNotIn("bootstrap_password", resumed["desktop"])
        upload = io.BytesIO(proc.stdin.write.call_args.args[0])
        upload.read(int(upload.readline()))
        request = json.loads(upload.readline())
        self.assertEqual(request["state"]["panel_password"], panel)
        self.assertEqual(request["state"]["user_password"], first["user_password"])
        self.assertIs(request["speedtest"], True)
        self.assertNotIn("description", request["state"])
        self.assertNotIn("description", request)
        upload = io.BytesIO(retry.stdin.write.call_args.args[0])
        upload.read(int(upload.readline()))
        self.assertIs(json.loads(upload.readline())["speedtest"], False)
        self.assertNotIn("desktop", request["state"])
        self.assertNotIn("desktop", request)
        self.assertNotIn(secret, "".join(p.read_text(encoding="utf8") for p in self.state_path.parent.glob("logs/*.log")))

    def test_provider_key_does_not_supply_its_phrase_as_a_password(self):
        key = self.home / "provider protected key"
        phrase = "проверка-Provider42"
        self.desktop.generate_key(key, phrase)
        command, env, _, _ = self.bootstrap_attempt(dict(
            self.settings, auth="key", bootstrap_key=str(key), bootstrap_key_passphrase=phrase,
        ))
        self.assertIn("PreferredAuthentications=publickey", command)
        self.assertIn("PasswordAuthentication=no", command)
        self.assertIn(str(key), command)
        self.assertNotIn(phrase, repr(env))
        self.assertNotIn(self.settings["bootstrap_password"], repr(env))
        with self.desktop._askpass("key", key, phrase) as env:
            def ask(prompt):
                return subprocess.run([env["SSH_ASKPASS"], prompt], env=env, stdin=subprocess.DEVNULL,
                                      capture_output=True, timeout=10)
            self.assertEqual(ask("Enter passphrase for key '" + str(key) + "': ").stdout.strip(), phrase.encode())
            for prompt in ("cloud@192.0.2.18's password: ", "Are you sure you want to continue connecting?"):
                reply = ask(prompt)
                self.assertNotEqual(reply.returncode, 0)
                self.assertEqual(reply.stdout, b"")

    @unittest.skipUnless(sys.platform == "linux", "Linux IPC")
    def test_linux_helper_declines_unrelated_prompts_and_dies_with_its_context(self):
        secret = "local-fixture-phrase"
        with self.assertRaisesRegex(RuntimeError, "fixture"):
            with self.desktop._askpass("password", "operator@127.0.0.1", secret) as live:
                env = live.copy()
                endpoint = Path(env["SETUPVPS_ASKPASS_SOCKET"])
                self.assertTrue(endpoint.is_socket())
                self.assertEqual(endpoint.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(endpoint.stat().st_mode & 0o777, 0o600)
                self.assertNotIn(secret, repr(env))
                self.assertNotIn("SETUPVPS_ASKPASS_DATA", env)
                prompt = "operator@127.0.0.1's password: "
                for request, flag, expected in ((prompt, "", secret.encode() + b"\n"),
                                                (prompt, "confirm", b""),
                                                ("root@127.0.0.1's password: ", "", b""),
                                                ("Enter operator@127.0.0.1's old password: ", "", b""),
                                                ("Enter operator@127.0.0.1's new password: ", "", b""),
                                                ("Retype operator@127.0.0.1's new password: ", "", b""),
                                                ("Enter passphrase for key 'other': ", "", b""),
                                                ("Continue connecting (yes/no)?", "", b"")):
                    command = [env["SSH_ASKPASS"], request]
                    reply = subprocess.run(command, env=dict(env, SSH_ASKPASS_PROMPT=flag),
                                           capture_output=True, timeout=5)
                    self.assertEqual(reply.stdout, expected)
                    self.assertEqual(reply.returncode == 0, bool(expected))
                raise RuntimeError("fixture")
        self.assertFalse(endpoint.parent.exists())
        late = subprocess.run([env["SSH_ASKPASS"], prompt], env=env, capture_output=True, timeout=5)
        self.assertNotEqual(late.returncode, 0)
        self.assertEqual(late.stdout, b"")

    @unittest.skipUnless(sys.platform == "linux", "Linux session ssh-agent")
    def test_unlock_uses_real_session_agent_and_handles_wrong_and_empty_phrases(self):
        address = str(self.home / "agent.sock")
        with subprocess.Popen(["ssh-agent", "-D", "-a", address], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as agent:
            try:
                with patch.dict(os.environ, SSH_AUTH_SOCK=address, SETUPVPS_LANGUAGE="en"):
                    for _ in range(100):
                        if openssh.ensure_agent():
                            break
                        threading.Event().wait(0.03)
                    self.assertTrue(openssh.ensure_agent())
                    key = self.home / "managed key"
                    self.desktop.generate_key(key, "fixture passphrase")
                    public = Path(str(key) + ".pub").read_text()
                    state = {"key": public, "desktop": {"key_passphrase": "wrong phrase"}}
                    with self.assertRaises(self.desktop.KeyUnlockRequired):
                        self.desktop.unlock_profile(state, key)
                    self.desktop.unlock_profile(state, key, passphrase="fixture passphrase")
                    self.desktop.unlock_profile(state, key)
                with patch.dict(os.environ, SSH_AUTH_SOCK=address + ".missing", SETUPVPS_LANGUAGE="en"):
                    with self.assertRaisesRegex(ValueError, "SSH_AUTH_SOCK"):
                        self.desktop.unlock_profile(state, key, passphrase="fixture passphrase")
                    plain = self.home / "unprotected"
                    self.desktop.generate_key(plain, "")
                    self.desktop.unlock_profile({"key": Path(str(plain) + ".pub").read_text()}, plain)
            finally:
                agent.terminate()

    @unittest.skipUnless(sys.platform == "linux", "POSIX private key permissions")
    def test_unlock_reports_bad_key_permissions_without_asking_for_a_passphrase(self):
        key = self.home / "restored key"
        self.desktop.generate_key(key, "")
        state = {"key": Path(str(key) + ".pub").read_text()}
        with patch.dict(os.environ, SSH_AUTH_SOCK=str(self.home / "unavailable.sock")):
            key.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "chmod 600") as raised:
                self.desktop.unlock_profile(state, key)
            self.assertNotIsInstance(raised.exception, self.desktop.KeyUnlockRequired)
            key.chmod(0o600)
            self.desktop.unlock_profile(state, key)

    @unittest.skipUnless(sys.platform == "linux", "Linux Secret Service profiles")
    def test_locked_keyring_stops_install_before_key_generation_and_provisioning(self):
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(profiles, "_secret_tool", side_effect=ValueError("Secret Service locked")), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "public_key") as key, patch.object(installer, "provision") as remote:
            with self.assertRaisesRegex(ValueError, "Secret Service"):
                self.desktop.run_install(self.settings, lambda _: None)
        self.assertFalse(self.state_path.exists())
        key.assert_not_called()
        remote.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "POSIX directory permissions")
    def test_first_desktop_install_creates_private_ssh_and_profile_directories(self):
        old_mask = os.umask(0o022)
        try:
            with patch.object(Path, "home", return_value=self.home), patch.object(installer, "install"):
                self.desktop.run_install(self.settings, lambda _: None)
        finally:
            os.umask(old_mask)
        for directory in (self.home / ".ssh", self.state_path.parent):
            with self.subTest(directory=directory.name):
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)

    def test_stale_resume_form_preserves_replacement_profile_and_skips_ssh(self):
        self.bootstrap_attempt(self.settings)
        previous = self.state_path.read_bytes()
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(installer, "provision", side_effect=AssertionError("unexpected SSH attempt")), \
                patch.dict(os.environ, SETUPVPS_LANGUAGE="en"), self.assertRaisesRegex(ValueError, "installation"):
            self.desktop.run_install(dict(self.settings, resume=True, expected_installation="previous"), lambda _: None)
        self.assertEqual(self.state_path.read_bytes(), previous)

    def test_stale_new_install_form_cannot_overwrite_an_existing_profile(self):
        self.bootstrap_attempt(self.settings)
        previous = self.state_path.read_bytes()
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(installer, "provision", side_effect=AssertionError("unexpected SSH attempt")), \
                self.assertRaisesRegex(ValueError, "уже существует"):
            self.desktop.run_install(dict(self.settings, remember=False), lambda _: None)
        self.assertEqual(self.state_path.read_bytes(), previous)

    def test_key_generation_protects_the_native_ed25519_key_and_unlock_never_recreates_it(self):
        key = self.home / "managed-файл"
        phrase = "фраза α c пробелом!"
        self.desktop.generate_key(key, phrase)
        public = Path(str(key) + ".pub").read_bytes().split()[:2]
        self.assertEqual(public[0], b"ssh-ed25519")
        self.assertNotEqual(openssh.key_tool("ssh-keygen", "-y", "-P", "", "-f", str(key)).returncode, 0)
        data = key.read_bytes()
        state = {"key": b" ".join(public).decode(), "desktop": {}}
        with patch.object(openssh, "agent_identity", return_value=None), \
                patch.object(openssh, "ensure_agent") as ensure, \
                self.assertRaises(self.desktop.KeyUnlockRequired):
            self.desktop.unlock_profile(state, key)
        ensure.assert_not_called()
        self.assertEqual(data, key.read_bytes())
        with self.assertRaisesRegex(ValueError, "ключ"):
            self.desktop.unlock_profile(state, self.home / "missing")
        self.assertFalse((self.home / "missing").exists())

    def test_keygen_read_accepts_old_and_path_specific_prompts_only(self):
        key = self.home / "managed key"
        phrase = "local-fixture-phrase"
        with self.desktop._askpass("read", key, phrase) as env:
            for prompt, accepted in (("Enter passphrase: ", True),
                                     (f'Enter passphrase for "{key}": ', True),
                                     (f'Enter passphrase for "{key}.other": ', False),
                                     ("operator@127.0.0.1's password: ", False),
                                     ("Enter same passphrase again: ", False)):
                with self.subTest(prompt=prompt):
                    result = subprocess.run([env["SSH_ASKPASS"], prompt], env=env, stdin=subprocess.DEVNULL,
                                            capture_output=True, timeout=10)
                    self.assertEqual(result.returncode == 0, accepted)
                    self.assertEqual(result.stdout, phrase.encode() + b"\n" if accepted else b"")

    def test_initial_console_key_uses_one_phrase_without_starting_an_agent(self):
        key = self.home / "managed"
        phrase = "фраза нового ключа"
        with patch.object(openssh, "agent_available", return_value=False), \
                patch.object(openssh, "agent_identity", return_value=None), \
                patch.object(openssh, "ensure_agent", side_effect=AssertionError("unexpected elevation")), \
                patch("getpass.getpass", return_value=phrase) as prompt:
            with contextlib.ExitStack() as stack:
                public = openssh.public_key(key, desktop=self.desktop.InstallKey(stack, lambda _: None, None))
                prompt.assert_called_once()
                self.assertEqual(public, " ".join(Path(str(key) + ".pub").read_text().split()[:2]))
                cmd = ["ssh", "-o", "BatchMode=yes", "demo"]
                env = openssh.install_key_env(cmd)
                self.assertIn("IdentityAgent=none", cmd)
                self.assertIn("PasswordAuthentication=no", cmd)
                self.assertNotIn(phrase, repr((cmd, env)))
            self.assertFalse(env)
            self.assertIsNone(openssh.install_key_env(["ssh"]))
            with contextlib.ExitStack() as stack, self.assertRaisesRegex(ValueError, "SSH"):
                openssh.public_key(key, desktop=self.desktop.InstallKey(stack, lambda _: None, "wrong"))
            prompt.assert_called_once()

    def test_stale_saved_key_phrase_can_be_replaced_for_the_agent_session(self):
        key = self.home / "managed"
        correct = "фраза действующего ключа"
        self.desktop.generate_key(key, correct)
        public = b" ".join(Path(str(key) + ".pub").read_bytes().split()[:2])
        state = {"key": public.decode(), "desktop": {"key_passphrase": "устаревшая фраза"}}
        loaded = None
        attempts = []
        native_run = subprocess.run

        def run(command, **kwargs):
            nonlocal loaded
            if command[0] != "ssh-add":
                return native_run(command, **kwargs)
            env = kwargs["env"]
            answer = native_run([env["SSH_ASKPASS"], f"Enter passphrase for {key}: "], env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, check=True)
            accepted = answer.stdout.rstrip(b"\r\n") == correct.encode()
            attempts.append(accepted)
            if accepted:
                loaded = public
            return subprocess.CompletedProcess(command, 0 if accepted else 1, b"", b"")

        with patch.object(openssh, "agent_identity", side_effect=lambda _: loaded), \
                patch.object(openssh, "ensure_agent", return_value=True) as service, \
                patch.object(subprocess, "run", side_effect=run):
            with self.assertRaises(self.desktop.KeyUnlockRequired):
                self.desktop.unlock_profile(state, key)
            with self.assertRaisesRegex(ValueError, "фразу") as wrong:
                self.desktop.unlock_profile(state, key, passphrase="другая неверная фраза")
            self.assertNotIsInstance(wrong.exception, self.desktop.KeyUnlockRequired)
            service.return_value = False
            with self.assertRaisesRegex(ValueError, "ssh-agent") as offline:
                self.desktop.unlock_profile(state, key)
            self.assertNotIsInstance(offline.exception, self.desktop.KeyUnlockRequired)
            service.return_value = True
            self.desktop.unlock_profile(state, key, passphrase=correct)
            self.desktop.unlock_profile(state, key)
        self.assertEqual(attempts, [False, False, True])

    def test_resume_requires_saved_alias(self):
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                self.assertRaisesRegex(ValueError, "сохран"):
            self.desktop.run_install(dict(self.settings, resume=True), lambda _: None)
        self.assertFalse(self.state_path.exists())

    def test_resuming_after_ssh_was_secured_preserves_hidden_provider_fields(self):
        self.bootstrap_attempt(self.settings)
        state = profiles.read_state(self.state_path)
        state.update(cutover=True, ssh_secured=True, ports={"ssh": 24400, "inbound": 1443})
        profiles.save_state(self.state_path, state)
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(openssh, "check_key", return_value=False), \
                self.assertRaisesRegex(ValueError, "SSH-доступ"):
            self.desktop.run_install(dict(self.settings, bootstrap_password="", resume=True), lambda _: None)
        self.assertEqual(profiles.read_state(self.state_path)["desktop"]["bootstrap_password"],
                         self.settings["bootstrap_password"])

    def test_completed_desktop_install_rechecks_pinned_access_and_finishes_without_printing_receipt(self):
        self.bootstrap_attempt(self.settings)
        state = profiles.read_state(self.state_path)
        state.update(cutover=True, ports={"ssh": 22001, "panel": 22002, "local": 22003, "inbound": 1443},
                     os_update_boot="confirmed-boot", speedtest=True)
        profiles.save_state(self.state_path, state)
        effective = {"hostname": [self.settings["host"]], "user": ["operator"], "port": ["22001"],
                     "localforward": ["22003 127.0.0.1:22002"]}
        progress = []
        phases = []
        with patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", side_effect=[{}, effective]), \
                patch.object(openssh, "check_key", return_value=True) as check, \
                patch.object(installer, "update_configured_system", side_effect=AssertionError("already confirmed")), \
                patch.object(installer, "verify_tunnel") as tunnel, \
                patch.object(installer, "check_private_panel", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as stdout, \
                contextlib.redirect_stderr(io.StringIO()) as stderr:
            self.desktop.run_install(dict(self.settings, resume=True), progress.append,
                                     on_phase=lambda active, checkpoint: phases.append((active, checkpoint)))
        self.assertIn(("profile", "packages"), phases)
        self.assertIn(("ssh", "ssh"), phases)
        self.assertEqual(phases[-2:], [("alias", "alias"), ("tunnel", "tunnel")])
        self.assertTrue(check.call_args.kwargs["strict"])
        self.assertEqual(tunnel.call_args.kwargs["pinfile"].parent.name, state["installation"])
        self.assertTrue(profiles.read_state(self.state_path)["verified"])
        self.assertEqual(stdout.getvalue() + stderr.getvalue(), "")
        for value in ("ДАННЫЕ ДЛЯ ВХОДА", state["root"], state["user_password"], self.settings["bootstrap_password"]):
            self.assertNotIn(value, "\n".join(progress))

    @unittest.skipUnless(importlib.util.find_spec("paramiko"), "Для локального стенда SSH нужен Paramiko")
    def test_native_password_and_protected_key_authentication_and_host_replacement(self):
        import paramiko
        key = self.home / "provider — test key"
        phrase = "фраза провайдера α"
        self.desktop.generate_key(key, phrase)
        public = Path(str(key) + ".pub").read_bytes().split()[1].decode("ascii")
        original_host = paramiko.RSAKey.generate(2048)
        replacement_host = paramiko.RSAKey.generate(2048)
        password = self.settings["bootstrap_password"]
        class Server(paramiko.ServerInterface):
            def __init__(self):
                self.methods = set()
                self.command = threading.Event()

            def get_allowed_auths(self, username):
                return "password,publickey"

            def check_auth_password(self, username, offered):
                self.methods.add("password")
                return paramiko.AUTH_SUCCESSFUL if (username, offered) == ("cloud", password) else paramiko.AUTH_FAILED

            def check_auth_publickey(self, username, offered):
                self.methods.add("key")
                return paramiko.AUTH_SUCCESSFUL if (username, offered.get_base64()) == ("cloud", public) else paramiko.AUTH_FAILED

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

            def check_channel_exec_request(self, channel, command):
                self.command.set()
                return True

        with socket.socket() as listener, patch.object(Path, "home", return_value=self.home), \
                patch.object(openssh, "ssh_config", return_value={}), \
                patch.object(logging.getLogger("setupvps.test.ssh"), "disabled", True):
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(10)
            settings = dict(self.settings, host="127.0.0.1", initial_port=listener.getsockname()[1])
            launch = subprocess.Popen
            def isolated_ssh(args, *rest, **kwargs):
                if args[0] == "ssh":
                    self.assertTrue(any(arg.startswith('UserKnownHostsFile="' + self.home.as_posix())
                                        for arg in args), "Тест может записывать known_hosts только во временный профиль.")
                return launch(args, *rest, **kwargs)
            for mode, host_key in (("password", original_host), ("key", original_host),
                                   ("managed", original_host), ("changed", replacement_host)):
                with self.subTest(mode=mode):
                    server = Server()
                    errors = []
                    def serve():
                        try:
                            peer, _ = listener.accept()
                            with paramiko.Transport(peer) as transport:
                                transport.set_log_channel("setupvps.test.ssh")
                                transport.add_server_key(host_key)
                                transport.start_server(server=server)
                                channel = transport.accept(8)
                                if channel is not None and server.command.wait(5):
                                    channel.sendall(b"SETUPVPS-ERROR local SSH authenticated\n")
                                    channel.send_exit_status(1)
                                    channel.shutdown_write()
                                    channel.settimeout(2)
                                    channel.recv(1)
                                    channel.close()
                        except (EOFError, OSError, paramiko.SSHException) as exc:
                            errors.append(str(exc))
                    worker = threading.Thread(target=serve, daemon=True)
                    worker.start()
                    progress = []
                    if mode == "managed":
                        with contextlib.ExitStack() as stack, \
                                patch.object(openssh, "agent_available", return_value=False), \
                                patch.object(openssh, "agent_identity", return_value=None):
                            openssh.public_key(key, desktop=self.desktop.InstallKey(stack, progress.append, phrase))
                            state = profiles.read_state(self.state_path)
                            pin = profiles.installed_known_hosts(profiles.trust_option(
                                profiles.identity_relative("demo", state), state))
                            command = openssh.resume_connection("127.0.0.1", key, profiles.ssh_file_value(pin),
                                                                dict(username="cloud", ports={"ssh": settings["initial_port"]}))
                            command[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none"]
                            command.append("true")
                            result = subprocess.run(command, env=openssh.install_key_env(command),
                                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
                        worker.join(12)
                        self.assertIn(b"local SSH authenticated", result.stdout, result.stderr)
                        self.assertEqual(server.methods, {"key"})
                        continue
                    auth = dict(auth="key", bootstrap_key=str(key), bootstrap_key_passphrase=phrase) if mode == "key" else {}
                    with self.assertRaises(ValueError) as raised, patch.object(subprocess, "Popen", side_effect=isolated_ssh):
                        self.desktop.run_install(dict(settings, resume=mode != "password", **auth), progress.append)
                    worker.join(12)
                    self.assertFalse(worker.is_alive())
                    symptoms = "\n".join([str(raised.exception), *progress, *errors])
                    if mode == "changed":
                        self.assertEqual(server.methods, set(), symptoms)
                        self.assertIn("HOST IDENTIFICATION HAS CHANGED", symptoms)
                    else:
                        self.assertEqual(str(raised.exception), "local SSH authenticated", symptoms)
                        self.assertEqual(server.methods, {mode}, symptoms)


if __name__ == "__main__":
    unittest.main()
