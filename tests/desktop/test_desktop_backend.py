import io
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from time import monotonic, sleep
from unittest.mock import patch

import setup_vps
from tests.profile_store import use_test_keyring
from setupvps import applications, installer, openssh, profiles
from setupvps.server import provision
from setupvps.server.vps_desktop import desktop_proof


SNAPSHOT = {"inbounds": [], "clients": [], "ports": []}
SSH_FIXTURE = """
import hashlib, json, pathlib, sys
installation, status, mode, signal = sys.argv[1:5]
remote = sys.argv[-1]
if mode in ('manual', 'missing', 'base-manual'):
    print('SETUPVPS-SPEEDTEST ' + ('missing' if mode == 'missing' else 'verified'), flush=True)
if 'SETUPVPS-TOOLS-READY' in remote:
    print('SETUPVPS-SU ' + installation, flush=True)
    assert sys.stdin.buffer.readline() == b'root-demo\\n'
    pathlib.Path(signal).touch()
    if mode == 'stall-update':
        sys.stdin.buffer.read()
    print('SETUPVPS-TOOLS-READY', flush=True)
    r = sys.stdin.buffer
    r.read(int(r.readline()))
    request = json.loads(r.readline())
    assert request['observed'] == 'ab' * 32
    assert ('desktop_access_key' in request) == status.endswith('missing')
    hashes = {n: hashlib.sha256(s.encode()).hexdigest() for n, s in request['tools'].items()}
    print('SETUPVPS ' + json.dumps({'tools_before': dict.fromkeys(hashes)}))
    if mode == 'unconfirmed-update':
        sys.exit(1)
    print('SETUPVPS ' + json.dumps({'tools_after': hashes}))
elif 'SETUPVPS-SSH' in remote:
    if mode in ('base', 'base-manual'):
        print('SETUPVPS-SSH ' + installation, flush=True)
        sys.stdin.buffer.read()
    else:
        print('SETUPVPS-SSH invalid', flush=True)
elif 'SETUPVPS-TUNNEL' in remote:
    if mode != 'failed-panel':
        print('SETUPVPS-TUNNEL', flush=True)
        sys.stdin.buffer.read()
else:
    if mode == 'stall-login':
        pathlib.Path(signal).touch()
        sys.stdin.buffer.read()
    elif mode != 'no-login':
        marker = '331818cd-213a-412b-b55e-1dc401ef0601' if mode == 'wrong-install' else installation
        digest = 'invalid' if mode == 'bad-digest' else 'ab' * 32
        print('SETUPVPS-DESKTOP ' + marker + ' ' + status + ' ' + digest, flush=True)
        sys.stdin.buffer.read()
"""


class DesktopBackendFixture:
    """Temporary encrypted profiles and a signed loopback service for backend and Qt tests."""
    def setup_backend(self, case):
        use_test_keyring(case)
        from setupvps.desktop import backend as desktop_backend

        self.module = desktop_backend
        self.folder = tempfile.TemporaryDirectory()
        case.addCleanup(self.folder.cleanup)
        self.sshdir = Path(self.folder.name) / ".ssh"
        self.store = self.sshdir / "vps-setup"
        self.store.mkdir(parents=True)
        self.state = {
            "installation": str(uuid.uuid4()), "username": "operator", "host": "192.0.2.18",
            "verified": True, "layout": 4, "root": "root-demo", "user_password": "panel-demo",
            "db": "db-demo", "panel_path": "/desk/",
            "ports": {"ssh": 12221, "inbound": 24443, "panel": 13881, "local": 23115},
            "desktop": {"remember": True, "initial_port": 2022, "bootstrap_user": "provider-old",
                        "bootstrap_password": "provider-demo"},
        }
        profiles.save_state(self.store / "demo.state", self.state)
        self.backend = desktop_backend.DesktopBackend(self.sshdir)
        case.addCleanup(self.backend.close)

    @contextmanager
    def transport(self, status="current socket", *, mode="", challenge=True, reply=None, alias="demo"):
        state = self.backend.profile(alias)
        key = bytes.fromhex(provision.desktop_access_key(state["root"], state["installation"]))
        requests, processes, commands = [], [], []
        started = threading.Event()
        signal = self.store / "handshake"

        class Endpoint(socketserver.StreamRequestHandler):
            def handle(self):
                if mode == "lost-channel":
                    return
                nonce = "a2" * 32
                proof = desktop_proof(key, nonce) if challenge else "00" * 32
                try:
                    self.wfile.write(json.dumps({"nonce": nonce, "proof": proof}).encode() + b"\n")
                    line = self.rfile.readline()
                    if line:
                        envelope = json.loads(line)
                        requests.append(envelope)
                        request = envelope["request"]
                        if envelope["proof"] != desktop_proof(key, nonce, request):
                            return
                        try:
                            payload = {"ok": True, "result": reply(request) if reply else SNAPSHOT}
                        except ValueError as error:
                            payload = {"ok": False, "error": str(error)}
                        self.wfile.write(json.dumps(payload).encode() + b"\n")
                except OSError:
                    pass  # A disconnect may close a request before the response arrives.

        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Endpoint) as listener:
            listener.daemon_threads = True
            thread = threading.Thread(target=listener.serve_forever, kwargs={"poll_interval": .02}, daemon=True)
            thread.start()
            port = listener.server_address[1]
            real_start = subprocess.Popen

            def start(command, **kwargs):
                child = real_start(command, **kwargs)
                processes.append(child)
                commands.append(command)
                started.set()
                return child

            ssh = [sys.executable, "-uBc", SSH_FIXTURE, state["installation"], status, mode,
                   str(signal), "operator@192.0.2.18"]
            try:
                with patch.object(self.backend, "_connection", side_effect=lambda *a, **k: ssh.copy()), \
                        patch.object(self.module, "_available_port", side_effect=lambda p: p or port), \
                        patch.object(subprocess, "Popen", side_effect=start):
                    yield requests, processes, commands, started
            finally:
                self.backend.disconnect(alias)
                listener.shutdown()
                thread.join(2)


class DesktopBackendTests(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)

    @unittest.skipUnless(sys.platform == "linux", "Linux Secret Service profiles")
    def test_connect_protects_legacy_before_any_ssh_and_keeps_offline_reads_available(self):
        path = self.store / "demo.state"
        original = json.dumps(self.state).encode()
        path.write_bytes(original)
        self.assertEqual(self.backend.profile("demo")["installation"], self.state["installation"])
        self.assertEqual(path.read_bytes(), original)
        def locked(*_):
            with self.assertRaises(BlockingIOError), profiles.alias_lock(self.store, "demo"):
                self.fail("Legacy migration must hold the alias lock")
            raise ValueError("Secret Service locked")

        with patch.object(profiles, "_secret_tool", side_effect=locked), \
                patch.object(self.backend, "_connection") as ssh, self.assertRaisesRegex(ValueError, "Secret Service"):
            self.backend.connect("demo", lambda _: None, expected_installation=self.state["installation"])
        self.assertEqual(path.read_bytes(), original)
        ssh.assert_not_called()
        with patch.object(self.backend, "_connection", side_effect=ValueError("fixture SSH stop")):
            with self.assertRaisesRegex(ValueError, "fixture SSH stop"):
                self.backend.connect("demo", lambda _: None, expected_installation=self.state["installation"])
        self.assertTrue(path.read_bytes().startswith(profiles.LINUX_PROFILE_HEADER))
        self.assertEqual(profiles.read_state(path), self.state)

    def test_profiles_and_credentials_work_offline_and_isolate_corrupt_state(self):
        (self.store / "broken.state").write_bytes(b"damaged")
        (self.sshdir / "config").write_text("Host unrelated\n  HostName other.example\n")
        with patch("subprocess.Popen", side_effect=AssertionError("Unexpected SSH process")):
            summaries = self.backend.profiles()
            self.assertEqual([row["alias"] for row in summaries], ["broken", "demo"])
            self.assertTrue(summaries[0]["error"])
            self.assertNotIn("root", summaries[1])
            self.assertEqual(summaries[1]["description"], "")
            profiles.save_state(self.store / "demo.state", dict(self.state, description="Сервер в Омске"))
            self.assertEqual(self.backend.profiles()[1]["description"], "Сервер в Омске")
            profile = self.backend.profile("DEMO")
            values = {value: secret for _, value, secret in self.backend.credentials(profile)}
            for value in ("root-demo", "panel-demo", "db-demo", "provider-demo"):
                self.assertTrue(values[value])
            self.assertNotIn("2022", values)
            self.assertNotIn("provider-old", values)
            self.assertIn("12221", values)
            self.assertIn("operator", values)
            self.assertEqual(profile["desktop"]["initial_port"], 2022)
            self.assertIn("http://127.0.0.1:23115/desk/", values)
            with self.assertRaises(ValueError):
                self.backend.profile("../demo")

    def test_copyable_text_matches_the_cli_for_ready_and_interrupted_profiles_offline(self):
        unfinished = dict(self.state, verified=False)
        del unfinished["ports"]
        shared = dict(self.state, layout=3, key="ssh-ed25519 Zml4dHVyZQ==")
        (self.sshdir / "legacy-key.pub").write_text(shared["key"] + " fixture")
        for state in (self.state, unfinished, shared):
            for language, title in (("ru", "ДАННЫЕ ДЛЯ ВХОДА"), ("en", "LOGIN DETAILS")):
                with self.subTest(layout=state["layout"], verified=state["verified"], language=language):
                    profiles.save_state(self.store / "demo.state", state)
                    argv = ["setup_vps.py", "--lang", language, "--credentials-by-alias", "DEMO"]
                    with patch("subprocess.Popen", side_effect=AssertionError("unexpected SSH")), \
                            patch.object(sys, "argv", argv), patch.dict(os.environ), \
                            redirect_stdout(io.StringIO()) as console:
                        with patch.object(Path, "home", return_value=self.sshdir.parent):
                            self.assertEqual(setup_vps.main(), 0)
                        copied = self.backend.credential_text(self.backend.profile("DEMO"))
                    self.assertEqual(copied + "\n", console.getvalue())
                    self.assertIn(title, copied)
                    self.assertIn(state["root"], copied)
                    self.assertIn(state["user_password"], copied)
        self.assertFalse((self.store / "logs").exists())

    def test_interrupted_legacy_installation_keeps_saved_recovery_credentials(self):
        state = dict(self.state, alias="demo", verified=False)
        values = [value for _, value, _ in self.backend.credentials(state)]
        self.assertIn("db-demo", values)
        self.assertIn("http://127.0.0.1:23115/desk/", values)

    def test_base_connection_verifies_identity_without_probing_tools_or_forwarding(self):
        profiles.save_state(self.store / "demo.state", dict(self.state, apps=[], base_verified=True))
        with self.transport(mode="base") as (requests, processes, commands, _):
            self.assertIsNone(self.backend.connect("demo", lambda _: None))
            self.assertTrue(self.backend.is_connected("demo"))
            self.assertIsNone(self.backend.connect("demo", lambda _: None))
            self.assertEqual(len(processes), 1)
            self.assertNotIn("-L", commands[0])
            self.assertIn("/etc/setup-vps-install-id", commands[0][-1])
            self.assertEqual(requests, [])
            profile = self.backend.profile("demo")
            values = [value for _, value, _ in self.backend.credentials(profile)]
            self.assertNotIn("db-demo", values)
            self.assertNotIn("xui", values)
            self.assertNotIn("24443", values)
            self.assertIn("12221", values)
        with self.transport(mode="wrong-install"):
            with self.assertRaises(ValueError):
                self.backend.connect("demo", lambda _: None)

    def test_connected_catalog_uses_version_only_and_does_not_change_legacy_preferences(self):
        path = self.store / "demo.state"
        for mode, fields, expected in (
            ("base-manual", {"apps": [], "speedtest": False}, ("speedtest",)),
            ("manual", {"speedtest": True, "speedtest_status": "failed"}, ("3x-ui", "speedtest")),
            ("missing", {"speedtest": True, "app_status": {"speedtest": "verified"}}, ("3x-ui",)),
        ):
            with self.subTest(mode=mode):
                profiles.save_state(path, dict(self.state, **fields))
                before = path.read_bytes()
                state = self.backend.profile("demo")
                with self.transport(mode=mode) as (_, processes, commands, _):
                    self.backend.connect("demo", lambda _: None)
                    self.assertTrue(self.backend.is_connected("demo"))
                    self.assertEqual(len(processes), 1)
                    self.assertIn("--version", commands[0][-1])
                    self.assertNotIn("apt-get", commands[0][-1])
                    self.assertNotIn("accept-license", commands[0][-1])
                    self.assertEqual(self.backend.connected_apps(state), expected)
                    self.assertEqual(path.read_bytes(), before)
                self.assertEqual(self.backend.connected_apps(state), applications.installed_apps(state))

    def test_external_addition_reconnects_with_management_on_the_same_installation(self):
        path = self.store / "demo.state"
        base = dict(self.state, apps=[], base_verified=True)
        profiles.save_state(path, base)
        with self.transport(mode="base") as (requests, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            profiles.save_state(path, dict(base, apps=["3x-ui"], app_status={"3x-ui": "verified"}))
            self.assertFalse(self.backend.is_connected("demo"))
            self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
            self.assertEqual(len(processes), 2)
            self.assertEqual([request["request"]["action"] for request in requests], ["snapshot"])

    def test_signed_management_uses_separate_password_only_for_the_panel(self):
        profiles.save_state(self.store / "demo.state", dict(self.state, panel_password="separate-fixture"))
        with self.transport() as (requests, _, commands, _):
            self.backend.connect("demo", lambda _: None)
            self.assertEqual(requests[0]["request"]["panel_password"], "separate-fixture")
            self.assertNotIn(self.state["user_password"], repr(requests))
            self.assertNotIn("separate-fixture", repr(commands))

    def test_management_language_is_signed_per_request_and_does_not_reconnect(self):
        with self.transport() as (requests, processes, _, _):
            with patch.dict(os.environ, SETUPVPS_LANGUAGE="ru"):
                self.backend.connect("demo", lambda _: None)
            with patch.dict(os.environ, SETUPVPS_LANGUAGE="en"):
                self.backend.manage("demo", "snapshot")
                with self.assertRaisesRegex(ValueError, "parameters conflict"):
                    self.backend.manage("demo", "snapshot", language="ru")
            self.assertEqual(len(requests), 2)
            self.assertNotIn("language", requests[0]["request"])
            self.assertEqual(requests[1]["request"]["language"], "en")
            self.assertEqual(len(processes), 1)

    def test_delete_profile_archives_its_files_and_closes_only_its_panel_tunnel(self):
        state = dict(self.state, config_existed=True)
        profiles.save_state(self.store / "demo.state", state)
        other = dict(state, installation=str(uuid.uuid4()))
        profiles.save_state(self.store / "second.state", other)
        relative = profiles.identity_relative("demo", state)
        key = self.sshdir / relative
        key.parent.mkdir(parents=True)
        files = {key: b"private fixture", Path(str(key) + ".pub"): b"public fixture",
                 key.parent / "known_hosts": b"host key fixture"}
        for path, value in files.items():
            path.write_bytes(value)
        unrelated = b"Host user-owned\n    HostName 192.0.2.34\n"
        owned = profiles.alias_block("demo", state["host"], relative, state["ports"], state).encode()
        config = self.sshdir / "config"
        config.write_bytes(unrelated + owned)
        with self.transport(alias="second") as second:
            self.backend.connect("second", lambda _: None)
            with self.transport() as first:
                self.backend.connect("demo", lambda _: None)
                with patch.object(self.module, "check_panel_token"), patch.object(self.module.webbrowser, "open"):
                    self.backend.open_panel("demo")
                archive = self.backend.delete_profile(self.backend.profile("DEMO"), lambda _: None)
                self.assertTrue(all(proc.poll() is not None for proc in first[1]))
                self.assertIsNone(second[1][0].poll())
        self.assertEqual([row["alias"] for row in self.backend.profiles()], ["second"])
        self.assertEqual(archive, self.store / "rollback" / ("demo-" + state["installation"]))
        self.assertEqual(profiles.read_state(archive / "demo.state"), state)
        self.assertEqual((archive / "ssh-config-block").read_bytes(), owned)
        self.assertEqual(config.read_bytes(), unrelated)
        for path, value in files.items():
            self.assertFalse(path.exists())
            self.assertEqual((archive / "ssh" / path.name).read_bytes(), value)

    def test_delete_rejects_a_replacement_installation_with_the_same_alias_and_ip(self):
        selected = self.backend.profile("demo")
        replacement = dict(self.state, installation=str(uuid.uuid4()))
        profiles.save_state(self.store / "demo.state", replacement)
        with self.transport() as (_, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            with self.assertRaises(ValueError):
                self.backend.delete_profile(selected, lambda _: None)
            self.assertIsNone(processes[0].poll())
        self.assertEqual(self.backend.profile("demo")["installation"], replacement["installation"])
        self.assertFalse((self.store / "rollback").exists())

    def test_management_reuses_one_ssh_and_requires_an_explicit_connection(self):
        with self.transport(reply=lambda r: SNAPSHOT if r["action"] == "snapshot" else {"links": []}) as fixture:
            requests, processes, commands, _ = fixture
            with self.assertRaises(ValueError):
                self.backend.manage("demo", "snapshot")
            self.assertFalse(processes)
            self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
            self.assertTrue(self.backend.is_connected("DEMO"))
            self.assertEqual(self.backend.manage("DEMO", "client.attach", name="phone", ports=[24443]), {"links": []})
            self.assertEqual(len(processes), 1)
            self.assertIsNone(processes[0].poll())
            self.assertIn(provision.DESKTOP_SOCKET, " ".join(commands[0][-6:]))
            self.assertIn("/etc/setup-vps-install-id", commands[0][-1])
            for secret in ("root-demo", "panel-demo", "provider-demo", "phone"):
                self.assertNotIn(secret, commands[0][-1])
            self.assertEqual(requests[-1]["request"], {"installation": self.state["installation"],
                             "action": "client.attach", "panel_password": "panel-demo", "name": "phone", "ports": [24443]})
            self.backend.disconnect("DEMO")
            self.backend.disconnect("demo")
            self.assertFalse(self.backend.is_connected("demo"))
            self.assertIsNotNone(processes[0].poll())
            with self.assertRaises(ValueError):
                self.backend.manage("demo", "snapshot")
            self.assertEqual(len(processes), 1)
            self.assertEqual(self.backend.connect("DEMO", lambda _: None), SNAPSHOT)
            self.assertEqual(len(processes), 2)

    def test_invalid_inventory_and_rejection_are_private_and_recoverable(self):
        bad = dict(SNAPSHOT, clients=[{"name": "phone", "inbound_ids": [5], "ports": None}])
        for lang, invalid, rejected in (("ru", "неполный", "отклонила"), ("en", "incomplete", "rejected")):
            answers = iter([bad, bad, SNAPSHOT, ValueError("private command output"), bad, SNAPSHOT])

            def reply(request):
                result = next(answers)
                if isinstance(result, ValueError):
                    raise result
                return result

            with self.subTest(lang=lang), patch.dict(os.environ, SETUPVPS_LANGUAGE=lang), \
                    patch.object(self.module, "SNAPSHOT_RETRY_DELAY", 0), self.transport(reply=reply) as fixture:
                with self.assertRaisesRegex(ValueError, invalid):
                    self.backend.connect("demo", lambda _: None)
                self.assertFalse(self.backend.is_connected("demo"))
                self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
                for reason in (rejected, invalid):
                    with self.assertRaisesRegex(ValueError, reason) as error:
                        self.backend.manage("demo", "snapshot")
                    self.assertNotIn("private", str(error.exception))
                    self.assertTrue(self.backend.is_connected("demo"))
                self.assertEqual(self.backend.manage("demo", "snapshot"), SNAPSHOT)
                self.assertEqual([e["request"]["action"] for e in fixture[0]], ["snapshot"] * 6)

    def test_incomplete_snapshot_can_be_read_again_over_the_authenticated_session(self):
        answers = iter((SNAPSHOT, {"inbounds": [], "clients": []}, SNAPSHOT))
        with self.transport(reply=lambda request: next(answers)) as (_, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            with self.assertRaisesRegex(ValueError, "неполный"):
                self.backend.manage("demo", "snapshot")
            self.assertTrue(self.backend.is_connected("demo"))
            self.assertEqual(self.backend.manage("demo", "snapshot"), SNAPSHOT)
            self.assertEqual(len(processes), 1)

    def test_unusable_result_allows_reconciliation_without_repeating_the_command(self):
        with self.transport(reply=lambda r: SNAPSHOT if r["action"] == "snapshot" else None) as fixture:
            requests, processes, _, _ = fixture
            self.backend.connect("demo", lambda _: None)
            with self.assertRaises(ValueError):
                self.backend.manage("demo", "port.add", port=31000, protocol="tcp")
            self.assertTrue(self.backend.is_connected("demo"))
            self.assertEqual(self.backend.manage("demo", "snapshot"), SNAPSHOT)
            self.assertEqual([item["request"]["action"] for item in requests], ["snapshot", "port.add", "snapshot"])
            self.assertEqual(len(processes), 1)

    def test_connect_retries_only_the_first_snapshot_when_the_service_is_temporarily_incomplete(self):
        for first in ({"ports": []}, ValueError("Панель занята.")):
            answers = iter((first, SNAPSHOT))

            def reply(request):
                value = next(answers)
                if isinstance(value, ValueError):
                    raise value
                return value

            with self.subTest(first=first), self.transport(reply=reply) as (requests, processes, _, _):
                self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
                self.assertEqual([item["request"]["action"] for item in requests], ["snapshot", "snapshot"])
                self.assertEqual(len(processes), 1)

    def test_automatic_sync_or_socket_repair_finishes_once_before_inventory(self):
        for status in ("stale socket", "stale missing", "current missing"):
            with self.subTest(status=status), self.transport(status) as (requests, processes, _, _):
                self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
                self.assertEqual(len(processes), 2)
                self.assertEqual(processes[1].poll(), 0)
                self.assertIsNone(processes[0].poll())
                self.assertEqual([e["request"]["action"] for e in requests], ["snapshot"])
                self.assertTrue(self.backend.is_connected("demo"))

    def test_interrupted_sync_never_sends_management_commands_and_reconnect_can_retry(self):
        with self.transport("stale socket", mode="unconfirmed-update") as (requests, processes, _, _):
            with self.assertRaises(ValueError):
                self.backend.connect("demo", lambda _: None)
            self.assertEqual(len(processes), 2)
            self.assertFalse(self.backend.is_connected("demo"))
            self.assertFalse(requests)
        with self.transport("stale socket") as (requests, processes, _, _):
            self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
            self.assertEqual(len(processes), 2)
            self.assertEqual([e["request"]["action"] for e in requests], ["snapshot"])

    def test_unverified_ssh_or_challenge_never_updates_and_never_receives_secrets(self):
        cases = (("current socket", "no-login", True), ("stale missing", "no-login", True),
                 ("current socket", "", False), ("stale socket", "", False), ("invalid missing", "", True),
                 ("stale socket", "lost-channel", True), ("stale missing", "wrong-install", True),
                 ("stale socket", "bad-digest", True))
        for status, mode, valid in cases:
            with self.subTest(status=status, mode=mode), self.transport(status, mode=mode, challenge=valid) as fixture:
                with self.assertRaises(ValueError):
                    self.backend.connect("demo", lambda _: None)
                requests, processes, _, _ = fixture
                self.assertFalse(requests)
                self.assertEqual(len(processes), 1)
                self.assertIsNotNone(processes[0].poll())
                self.assertFalse(self.backend.is_connected("demo"))

    def test_management_ssh_must_still_be_alive_to_start_the_privileged_update(self):
        with self.transport("current missing") as (requests, processes, _, _):
            def progress(text):
                if "Обновление серверных утилит" in text and processes[0].poll() is None:
                    processes[0].kill()
                    processes[0].wait()
            with self.assertRaises(ValueError):
                self.backend.connect("demo", progress)
            self.assertFalse(requests)
            self.assertEqual(len(processes), 1)

    def test_replacing_a_saved_alias_never_uses_the_previous_installation(self):
        with self.transport() as (requests, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            replacement = dict(self.state, installation=str(uuid.uuid4()))
            profiles.save_state(self.store / "demo.state", replacement)
            self.assertFalse(self.backend.is_connected("demo"))
            with self.assertRaises(ValueError):
                self.backend.manage("DEMO", "snapshot")
            self.assertEqual(len(requests), 1)
            self.assertFalse(self.backend.is_connected("demo", self.state["installation"]))
            self.assertIsNotNone(processes[0].poll())
            with self.transport() as (_, current, _, _):
                with self.assertRaises(ValueError):
                    self.backend.connect("demo", lambda _: None, expected_installation=self.state["installation"])
                self.assertFalse(current)
                self.backend.connect("DEMO", lambda _: None)
                self.assertIsNotNone(processes[0].poll())
                self.backend.disconnect("demo", self.state["installation"])
                self.assertIsNone(current[0].poll())
                self.assertTrue(self.backend.is_connected("demo", replacement["installation"]))

    def test_disconnect_interrupts_login_and_the_privileged_update(self):
        signal = self.store / "handshake"
        for mode, expected in (("stall-login", 1), ("stall-update", 2)):
            signal.unlink(missing_ok=True)
            with self.subTest(mode=mode), self.transport("current missing", mode=mode) as fixture, \
                    ThreadPoolExecutor(1) as worker:
                pending = worker.submit(self.backend.connect, "demo", lambda _: None)
                limit = monotonic() + 4
                while not signal.exists() and monotonic() < limit:
                    sleep(.01)
                self.assertTrue(signal.exists())
                self.backend.disconnect("demo")
                with self.assertRaises((ValueError, OSError)):
                    pending.result(timeout=2)
                self.assertEqual(len(fixture[1]), expected)
                self.assertTrue(all(p.poll() is not None for p in fixture[1]))
                self.assertFalse(fixture[0])

    def test_disconnect_wakes_a_request_waiting_for_the_vps_and_stops_the_panel(self):
        received, release = threading.Event(), threading.Event()

        def reply(request):
            if request["action"] != "snapshot":
                received.set()
                release.wait(4)
            return SNAPSHOT

        with self.transport(reply=reply) as (_, processes, _, _), ThreadPoolExecutor(1) as worker:
            self.backend.connect("demo", lambda _: None)
            with patch.object(self.module, "check_panel_token"), patch.object(self.module.webbrowser, "open"):
                self.backend.open_panel("demo")
            pending = worker.submit(self.backend.manage, "demo", "client.show", name="phone")
            try:
                self.assertTrue(received.wait(2))
                self.backend.disconnect("demo")
                with self.assertRaises(ValueError):
                    pending.result(timeout=2)
                self.assertEqual(len(processes), 2)
                self.assertTrue(all(p.poll() is not None for p in processes))
            finally:
                release.set()

    def test_cancelled_queued_connect_never_starts_ssh(self):
        stop = threading.Event()
        stop.set()
        with self.transport() as fixture, self.assertRaises(ValueError):
            self.backend.connect("demo", lambda _: None, cancel_event=stop)
        self.assertFalse(fixture[1])

    def test_app_close_waits_until_a_concurrent_disconnect_reaps_its_processes(self):
        entered, resume = threading.Event(), threading.Event()
        close_tunnel = self.module._close_tunnel

        def delayed(proc, **kwargs):
            entered.set()
            resume.wait(3)
            close_tunnel(proc, **kwargs)

        with self.transport() as (_, processes, _, _), ThreadPoolExecutor(2) as pool:
            self.backend.connect("demo", lambda _: None)
            with patch.object(self.module, "_close_tunnel", delayed):
                disconnect = pool.submit(self.backend.disconnect, "demo")
                try:
                    self.assertTrue(entered.wait(2))
                    closing = pool.submit(self.backend.close)
                    with self.assertRaises(FutureTimeoutError):
                        closing.result(timeout=.1)
                finally:
                    resume.set()
                disconnect.result(timeout=2)
                closing.result(timeout=2)
            self.assertIsNotNone(processes[0].poll())

    def test_lost_management_ssh_closes_its_panel_and_rejects_future_requests(self):
        with self.transport() as (requests, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            with patch.object(self.module, "check_panel_token"), patch.object(self.module.webbrowser, "open"):
                self.backend.open_panel("demo")
            processes[0].kill()
            processes[1].wait(timeout=3)
            self.assertFalse(self.backend.is_connected("demo"))
            with self.assertRaises(ValueError):
                self.backend.manage("demo", "snapshot")
            self.assertEqual(len(requests), 1)
            self.assertEqual(len(processes), 2)

    def test_replacement_keeps_old_process_owned_until_app_shutdown_finishes(self):
        entered, resume = threading.Event(), threading.Event()
        close_tunnel = self.module._close_tunnel
        with self.transport() as (_, old, _, _):
            self.backend.connect("demo", lambda _: None)
            profiles.save_state(self.store / "demo.state", dict(self.state, installation=str(uuid.uuid4())))
            def delayed(proc, **kw):
                if proc is old[0]:
                    entered.set()
                    resume.wait(3)
                close_tunnel(proc, **kw)
            with self.transport(), ThreadPoolExecutor(2) as pool, patch.object(self.module, "_close_tunnel", delayed):
                change = pool.submit(self.backend.connect, "demo", lambda _: None)
                try:
                    self.assertTrue(entered.wait(2))
                    closing = pool.submit(self.backend.close)
                    with self.assertRaises(FutureTimeoutError):
                        closing.result(timeout=.1)
                finally:
                    resume.set()
                closing.result(timeout=3)
                with self.assertRaises(ValueError):
                    change.result(timeout=3)
                self.assertIsNotNone(old[0].poll())

    def test_probe_reads_current_installed_bytes_in_stock_and_versioned_layouts(self):
        root = Path(self.folder.name) / "vps"
        assets = installer.server.read_assets(provision.SERVER_ASSETS)
        with patch.object(provision, "PROJECT", root / "stack"):
            provision.install_server_assets(assets, {"inbound": 443}, system_root=root)
        wanted = {name: assets[name] for name in provision.TOOL_FILES}
        def probe():
            args = self.module.tool_probe_args(self.state["installation"], wanted, system_root=str(root))
            status, digest = subprocess.check_output([sys.executable, *args[1:]], text=True).strip().rsplit(" ", 1)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            return status
        prefix = "SETUPVPS-DESKTOP " + self.state["installation"] + " "
        self.assertEqual(probe(), prefix + "current missing")
        lib = root / "usr/local/libexec/setup-vps"
        (lib / "vps_ports.py").write_text("pass\n", encoding="utf8")
        self.assertEqual(probe(), prefix + "stale missing")
        with patch.object(provision, "check_tool_requirements"), patch.object(provision, "event"):
            provision.update_tool_files(wanted, system_root=root)
        self.assertEqual(probe(), prefix + "current missing")
        active = lib / (lib / ".tools-current").read_text().strip()
        (active / "extra.py").write_bytes(b"pass\n")
        self.assertEqual(probe(), prefix + "stale missing")
        (active / "extra.py").unlink()
        (active / "panel_api.py").write_text("pass\n", encoding="utf8")
        self.assertEqual(probe(), prefix + "stale missing")
        (active / "panel_api.py").write_bytes(wanted["panel_api.py"].encode())
        (root / "usr/local/sbin/vps-trojan").unlink()
        self.assertEqual(probe(), prefix + "stale missing")

    def test_console_and_tunnel_isolate_forwards_and_check_pinned_host(self):
        key = self.sshdir / "identity"
        pin = self.sshdir / "folder with spaces" / "known_hosts"
        for mode, expected in (({"terminal":True}, "yes"), ({"forwarding":True}, "no")):
            args = openssh.pinned_connection(self.state["host"], key, pin, self.state, **mode)
            self.assertIn("ClearAllForwardings=" + expected, args)
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertIn("ForwardAgent=no", args)
            self.assertIn("GlobalKnownHostsFile=none", args)
            self.assertIn("none", args)
            self.assertIn("-t" if mode.get("terminal") else "-T", args)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop launchers")
    def test_linux_desktop_launches_pinned_ssh_in_a_terminal_and_opens_the_log(self):
        from setupvps.log import RunLog
        ssh = ["ssh", "-t", "-i", "/home/operator/my key", "operator@192.0.2.18"]
        with patch.object(self.backend, "_connection", return_value=ssh), \
                patch.object(subprocess, "Popen") as launch:
            self.backend.open_console("demo")
            self.assertEqual(launch.call_args.args[0], ["x-terminal-emulator", "-e", *ssh])
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            with RunLog(self.store, "demo", lambda _: None, installation=True) as log:
                self.backend.open_log("demo")
                self.assertEqual(launch.call_args.args[0], ["xdg-open", str(log.path)])

    def test_console_is_an_independent_interactive_ssh_process(self):
        ssh = ["ssh", "-t", "operator@192.0.2.18"]
        with patch.object(self.module, "sys", platform="win32"), \
                patch.object(self.backend, "_connection", return_value=ssh) as connect, \
                patch.object(self.module.subprocess, "CREATE_NEW_CONSOLE", 16, create=True), \
                patch.object(self.module.subprocess, "Popen") as spawn:
            self.backend.open_console("demo")
            self.backend.close()
        self.assertEqual(connect.call_args.kwargs, {"terminal": True})
        spawn.assert_called_once_with(ssh, creationflags=16)
        spawn.return_value.terminate.assert_not_called()

    def test_new_gui_alias_and_direct_command_pin_the_host_for_future_shells(self):
        state = dict(self.state, strict_ssh=True)
        key = profiles.identity_relative("demo", state)
        alias = profiles.alias_block("demo", state["host"], key, state["ports"], state)
        command = installer.direct_ssh_command(state["host"], key, state)
        for option, value in (("StrictHostKeyChecking", "yes"), ("ForwardAgent", "no"),
                              ("GlobalKnownHostsFile", "none")):
            self.assertIn(f"    {option} {value}\n", alias)
            self.assertIn(f"{option}={value}", command)
        cli = profiles.alias_block("demo", state["host"], key, state["ports"], self.state)
        self.assertIn("    StrictHostKeyChecking no\n", cli)
        self.assertIn("    ForwardAgent yes\n", cli)

    def test_tunnel_is_owned_verified_reused_and_closed_independently(self):
        with self.transport() as (_, processes, commands, _), \
                patch.object(self.module, "check_panel_token") as check, \
                patch.object(self.module.webbrowser, "open", return_value=True) as browser:
            self.backend.connect("demo", lambda _: None)
            self.backend.open_panel("demo")
            self.backend.open_panel("demo")
            self.assertEqual(len(processes), 2)
            self.assertIn("127.0.0.1:23115:127.0.0.1:13881", commands[1])
            self.assertEqual(check.call_count, 2)
            self.assertEqual(browser.call_count, 2)
            browser.assert_called_with("http://127.0.0.1:23115/desk/")
            self.backend.close()
            self.assertTrue(all(proc.poll() is not None for proc in processes))

    def test_failed_ssh_bind_never_opens_an_unrelated_browser_service(self):
        with self.transport(mode="failed-panel") as (_, processes, _, _), \
                patch.object(self.module, "check_panel_token") as check, \
                patch.object(self.module.webbrowser, "open") as browser:
            self.backend.connect("demo", lambda _: None)
            with self.assertRaises(ValueError):
                self.backend.open_panel("demo")
            self.assertIsNone(processes[0].poll())
            self.assertIsNotNone(processes[1].poll())
        browser.assert_not_called()
        check.assert_not_called()

    def test_log_selection_uses_latest_legacy_install_for_exact_alias_after_management(self):
        logs = self.store / "logs"
        logs.mkdir()
        install = "ПК · Проверка адреса, алиаса и локального состояния"
        for name, stage in (
            ("demo-20261125-100000-aaaaaaaa.log", install),
            ("Demo-20261126-100000-bbbbbbbb.log", install),
            ("demo-20261127-100000-aaaaaaaa.log", "VPS · Обновление серверных утилит для demo"),
            ("demo-20261128-100000-aaaaaaaa.log", "ПК · Откат локальной установки demo"),
            ("demo-old-20261201-100000-cccccccc.log", install),
        ):
            (logs / name).write_text(f"time [ИНФО] Журнал {name}\ntime [ЭТАП] {stage}\n", encoding="utf8")
        with patch.object(self.module.subprocess, "Popen") as spawn:
            self.backend.open_log("demo")
        self.assertEqual(Path(spawn.call_args.args[0][-1]).name, "Demo-20261126-100000-bbbbbbbb.log")

    def test_only_maintenance_logs_never_open_as_an_installation(self):
        from setupvps.log import RunLog
        with RunLog(self.store, "demo", lambda _: None) as log:
            log.step("VPS · Обновление серверных утилит для demo")
        with patch.object(self.module.subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(ValueError, "журнала установки"):
                self.backend.open_log("demo")
            spawn.assert_not_called()

    def test_installation_log_is_available_while_running_and_after_operations(self):
        from setupvps.log import RunLog
        with RunLog(self.store, "demo", lambda _: None, installation=True) as install:
            with patch.object(self.module.subprocess, "Popen") as spawn:
                self.backend.open_log("demo")
                self.assertEqual(Path(spawn.call_args.args[0][-1]), install.path)
        with RunLog(self.store, "demo", lambda _: None) as operation:
            operation.step("ПК · Откат локальной установки demo")
        with patch.object(self.module.subprocess, "Popen") as spawn:
            self.backend.open_log("demo")
            self.assertEqual(Path(spawn.call_args.args[0][-1]), install.path)
