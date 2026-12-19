"""Access recovery over an isolated SSH peer, without a desktop inventory."""

import io
import json
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.error import HTTPError

from setupvps import profiles
from setupvps.server import panel_api, provision_3xui
from tests.desktop.test_desktop_backend import DesktopBackendFixture, SNAPSHOT


PEER = r"""
import json, os, sys
mode, port, installation, command = sys.argv[1:]
path, password = os.environ["FIXTURE_PATH"], os.environ["FIXTURE_PASSWORD"]
assert 'setup-vps-install-id' in command and 'id -un' in command and '/var/lib/setup-vps/username' in command
assert password not in command and path not in command and 'root-demo' not in command
if mode == 'identity':
    print('SETUPVPS-SU 00000000-0000-4000-8000-000000000022')
    sys.exit(1)
r = sys.stdin.buffer
print('SETUPVPS-SU', installation, flush=True)
assert r.readline() == b'root-demo\n'
print('SETUPVPS-READY', installation, flush=True)
assert b'def recover_access' in r.read(int(r.readline()))
p, base, old, new = json.loads(r.readline())
assert (p, base) == (int(port), path) and len(old) == len(new) == 64
if mode in ('path', 'unavailable', 'unknown', 'conflict'):
    print(mode, flush=True)
    sys.exit(0)
print('password', flush=True)
assert json.loads(r.readline()) == password
if mode == 'lost':
    sys.exit(255)
if mode == 'rejected':
    print('rejected', flush=True)
    sys.exit(0)
print('verified', flush=True)
if r.readline() == b'save\n' and mode != 'lost-save':
    print('saved', flush=True)
"""


class PanelAccessTests(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)
        self.file = self.store / "demo.state"
        self.language = patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
        self.language.start()
        self.addCleanup(self.language.stop)

    def verify(self, password="", path="", mode="ok", selected=None):
        state = selected or self.backend.profile("demo")
        expected = password or provision_3xui.panel_password(state)
        base = "/" + path.strip("/") + "/" if path else state["panel_path"]
        # Keep synthetic credentials out of the peer's command line too.
        peer = [sys.executable, "-c", PEER, mode, str(state["ports"]["panel"]), state["installation"]]
        with patch.object(self.backend, "_connection", return_value=peer), \
                patch.dict(os.environ, FIXTURE_PATH=base, FIXTURE_PASSWORD=expected):
            self.backend.update_panel_access(state, password, path)

    def test_legacy_path_only_keeps_shared_credential_and_closes_old_session(self):
        with self.transport() as (_, processes, _, _):
            self.backend.connect("demo", lambda _: None)
            self.verify(path="new")
            self.assertIsNotNone(processes[0].poll())
            self.assertFalse(self.backend.is_connected("demo"))
        state = profiles.read_state(self.file)
        self.assertNotIn("panel_password", state)
        self.assertEqual(state["user_password"], self.state["user_password"])
        self.assertEqual(state["panel_path"], "/new/")

    def test_password_path_both_restart_and_reconnect(self):
        for password, path in (("different", ""), ("", "new/desk"), ("both", "/changed/")):
            with self.subTest(path=bool(path), password=bool(password)):
                original = self.backend.profile("demo")
                self.verify(password, path)
                fresh = self.module.DesktopBackend(self.sshdir).profile("demo")
                wanted = password or original["panel_password"]
                self.assertEqual(fresh["panel_password"], wanted)
                self.assertEqual(fresh["panel_path"], "/" + path.strip("/") + "/" if path else original["panel_path"])
                self.assertEqual(fresh["app_settings"]["3x-ui"]["panel_path"], fresh["panel_path"])
                for key in ("username", "installation", "root", "user_password", "desktop", "db", "ports", "host"):
                    self.assertEqual(fresh[key], original[key])
                with self.transport() as (requests, _, _, _):
                    self.assertEqual(self.backend.connect("demo", lambda _: None), SNAPSHOT)
                    self.assertEqual(requests[0]["request"]["panel_password"], wanted)

    def test_failure_retains_original_ciphertext_and_does_not_echo_input(self):
        original = self.file.read_bytes()
        for mode, reason in (("identity", "installation"), ("path", "path"), ("unavailable", "unavailable"),
                             ("lost", "SSH"), ("lost-save", "SSH"), ("rejected", "password"),
                             ("conflict", "changed"), ("unknown", "verify")):
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, reason) as error:
                self.verify("private-pass", "private-path", mode=mode)
            self.assertNotIn("private-", str(error.exception))
            self.assertEqual(self.file.read_bytes(), original)
        self.verify("private-pass", "private-path")

    def test_cancel_before_dispatch_wrong_alias_and_conflicting_replacement(self):
        selected = self.backend.profile("demo")
        with patch.object(self.backend, "_connection") as start, self.assertRaises(ValueError):
            self.backend.update_panel_access(selected, "", "../private")
        start.assert_not_called()
        replacement = dict(self.state, installation="00000000-0000-4000-8000-000000000022")
        original = self.module._panel_reply

        def replace(proc, expected):
            original(proc, expected)
            if expected == b"verified":
                profiles.save_state(self.file, replacement)

        with patch.object(self.module, "_panel_reply", replace), self.assertRaisesRegex(ValueError, "changed"):
            self.verify("private-pass")
        with patch.object(self.backend, "_connection") as start, self.assertRaises(ValueError):
            self.verify("private-pass", selected=selected)
        start.assert_not_called()
        self.assertEqual(profiles.read_state(self.file), replacement)

    def test_secure_storage_and_final_replace_failures_allow_retry(self):
        before = self.file.read_bytes()
        for operation in ("protected_state", "atomic"):
            with patch.object(profiles, operation, side_effect=OSError("private-pass")), \
                    self.assertRaisesRegex(ValueError, "save the profile") as error:
                self.verify("private-pass")
            self.assertNotIn("private-pass", str(error.exception))
            self.assertEqual(self.file.read_bytes(), before)
        self.verify("private-pass")
        self.assertEqual(profiles.read_state(self.file)["panel_password"], "private-pass")

    def test_interrupted_database_switch_blocks_panel_changes_before_login(self):
        from types import SimpleNamespace

        (self.store / "install.lock").touch()
        (self.store / "ports.json").write_text('{"panel":2053}')
        (self.store / "server-restore.json").write_text('{"phase":"verify"}')
        lock = SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=lambda *_: None)
        with patch.dict(sys.modules, fcntl=lock), patch.object(subprocess, "check_output", return_value=b"{}") as run:
            for rotate in (False, True):
                stream = io.BytesIO(b'[2053,"/desk/","old","new"]\n')
                self.assertEqual(panel_api.recover_access(self.store, "operator", stream, self.fail,
                                                          rotate=rotate), "pending")
            run.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "The server uses flock")
    def test_remote_digest_changes_only_after_login_and_commit_and_accepts_replay(self):
        (self.store / "install.lock").touch()
        (self.store / "ports.json").write_text('{"panel":2053}')
        record = self.store / "applications.json"
        plan = {"app_status": {"3x-ui": "verified"}, "settings_digests": {"3x-ui": "old"}, "untouched": 1}
        record.write_text(json.dumps(plan))
        bindings = b'{"2053/tcp":[{"HostIp":"127.0.0.1","HostPort":"2053"}]}'
        with patch.object(subprocess, "check_output", return_value=bindings), \
                patch.object(panel_api, "matches_path", return_value=True) as matches, \
                patch.object(panel_api, "check_panel_token"), patch.object(panel_api, "verify_login") as login:
            def recover(commit=True):
                stream = io.BytesIO(b'[2053,"/desk/","old","new"]\n"fixture"\n' + b"save\n" * commit)
                return panel_api.recover_access(self.store, "operator", stream, lambda _: None)

            matches.return_value = False
            self.assertEqual(recover(), "path")
            login.assert_not_called()
            matches.return_value = True
            login.side_effect = panel_api.PanelRejected("private")
            self.assertEqual(recover(), "rejected")
            login.side_effect = None
            self.assertEqual(recover(False), "cancelled")
            self.assertEqual(json.loads(record.read_text()), plan)
            self.assertEqual(recover(), "saved")
            login.assert_called_with(2053, "/desk/", "operator", "fixture")
            plan["settings_digests"]["3x-ui"] = "new"
            self.assertEqual(json.loads(record.read_text()), plan)
            with patch.object(os, "replace", side_effect=AssertionError("unexpected rewrite")):
                self.assertEqual(recover(), "saved")
                record.unlink()
                self.assertEqual(recover(), "saved")
                self.assertFalse(record.exists())

    def test_login_never_follows_a_redirect(self):
        seen = []

        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
                self.end_headers()

            def log_message(self, *_):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Redirect) as server:
            worker = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
            worker.start()
            try:
                with self.assertRaises(HTTPError):
                    panel_api.verify_login(server.server_port, "/test/", "operator", "fixture")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(seen, ["/test/csrf-token"])
