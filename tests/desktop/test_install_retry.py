"""Exercise the actual progress page, worker and installer with a disposable SSH peer."""

import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import weakref
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from setupvps import profiles
from tests.desktop.test_desktop_ui import DesktopUiCase, QT_AVAILABLE
from tests.profile_store import use_test_keyring

if QT_AVAILABLE:
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    from PySide6.QtWidgets import QLineEdit, QPushButton, QSpinBox

    from setupvps.desktop.backend import DesktopBackend
    from setupvps.desktop.install import KeyUnlockRequired
    from setupvps.desktop.ui import InstallProgress, ProfilePage


class InstallRetryTests(DesktopUiCase):
    def start(self, apps=(), *, key=None, remember=False, managed="managed-fixture"):
        self.button(self.window, "newVps")
        self.button(self.window.page, "installScratch")
        form = self.window.page
        form.host.setText("203.0.113.10")
        form.alias.setText("my-vps")
        field = form.password
        if key:
            form.auth.setCurrentIndex(form.auth.findData("key"))
            form.key_path.setText(str(key))
            field = form.provider_phrase
        self.entries = []
        field.textChanged.connect(lambda _: self.entries.append(1))
        field.setText("provider-fixture")
        self.button(form, "nextStep")
        form.username.setText("operator")
        form.key_phrase.setText(managed)
        form.remember.setChecked(remember)
        self.button(form, "nextStep")
        for app in apps:
            form.applications.checks[app].click()
        if "3x-ui" in apps:
            form.findChild(QLineEdit, "setting-3x-ui-panel_path").setText("/demo/")
            form.findChild(QSpinBox, "setting-3x-ui-vpn_port").setValue(24443)
        self.button(form, "startInstall")
        self.finish_attempt()
        return self.window.page

    def finish_attempt(self):
        if not isinstance(self.window.backend, DesktopBackend):
            return self.until(lambda: not self.window.busy)
        # Allow real ssh-keygen, ssh -G and the Windows helper to finish. Yield the
        # GIL between Qt event batches while the worker runs Python and child processes.
        deadline = time.monotonic() + 30
        while self.window.busy:
            self.assertLess(time.monotonic(), deadline, "Desktop installer did not finish")
            self.app.processEvents()
            time.sleep(0.01)

    def retry(self, page):
        self.assertIs(self.window.page, page)
        self.assertIsInstance(page, InstallProgress)
        retry = page.findChild(QPushButton, "retryInstallation")
        self.assertIsNotNone(retry)
        self.assertTrue(retry.isVisible() and retry.isEnabled() and retry.property("primary"))
        self.assertIsNone(self.app.activeModalWidget())
        QTest.mouseClick(retry, Qt.MouseButton.LeftButton)
        return retry

    def test_three_attempts_one_entry_for_each_auth_method_and_plan(self):
        for apps, key, remember in (([], None, False), (["3x-ui"], __file__, False),
                                    (["speedtest"], None, True), (["3x-ui", "speedtest"], __file__, True)):
            with self.subTest(apps=apps), patch.object(self.window, "show_system_message") as notify:
                calls = []

                def install(settings, progress, *, on_phase, **kwargs):
                    calls.append(dict(settings))
                    on_phase("apt_wait", "preflight")
                    progress(f"APT {len(calls)}")
                    if len(calls) < 3:
                        raise ConnectionError("APT unavailable")
                    self.backend.states["my-vps"] = dict(alias="my-vps", host=settings["host"], apps=apps,
                                                         username="operator", verified=True, panel_path="/demo/")

                with patch.object(self.backend, "install", install):
                    page = self.start(apps, key=key, remember=remember)
                    for attempt in (1, 2):
                        self.assertEqual(len(calls), attempt)
                        self.assertIn("APT unavailable", page.history.toPlainText())
                        self.assertIn("APT", page.current.text())
                        self.assertGreater(page.indicator.value(), 0)
                        retry = self.retry(page)
                        self.assertTrue(retry.isHidden())
                        self.assertEqual(page.indicator.value(), 0)
                        self.until(lambda: not self.window.busy)
                self.assertEqual(self.entries, [1])
                self.assertEqual(len(calls), 3)
                self.assertEqual(calls, [calls[0]] * 3)
                self.assertEqual(calls[0]["apps"], apps)
                self.assertEqual(calls[0]["remember"], remember)
                field = "bootstrap_key_passphrase" if key else "bootstrap_password"
                self.assertEqual(calls[0][field], "provider-fixture")
                self.assertEqual(calls[0]["key_passphrase"], "managed-fixture")
                self.assertEqual(notify.call_count, 3)
                self.assertNotIn("fixture", repr(notify.call_args_list))
                self.assertIsInstance(self.window.page, ProfilePage)
                self.assertIsNone(self.window.page.findChild(QPushButton, "retryInstallation"))
                del self.backend.states["my-vps"]
                self.window.reload_profiles()
                self.until(lambda: not self.window.busy)

    def test_retry_ignores_double_click_and_stale_events_and_waits_for_shutdown(self):
        attempts = []

        def install(settings, progress, *, on_phase, **kwargs):
            attempts.append((progress, on_phase))
            if len(attempts) == 1:
                raise ValueError("first")
            on_phase("apt_wait", "preflight")
            progress("current")
            self.backend.release.wait(4)

        with patch.object(self.backend, "install", install), patch.object(self.window, "show_system_message") as notify:
            page = self.start()
            self.backend.release.clear()
            retry = self.retry(page)
            for _ in range(3):
                retry.click()
            self.until(lambda: "current" in page.history.toPlainText())
            attempts[0][1]("alias", "alias")
            self.app.processEvents()
            self.assertEqual(page.phase, "apt_wait")
            self.assertNotIn("first", page.history.toPlainText())
            self.assertTrue(retry.isHidden())
            self.assertFalse(self.window.close())
            retry.click()
            self.backend.release.set()
            self.until(lambda: self.window.closed)
            self.assertEqual(len(attempts), 2)
            self.assertEqual(notify.call_count, 2)

    def test_back_drops_secrets_and_allows_correcting_bad_password(self):
        self.backend.failure = ValueError("Authentication failed")
        page = self.start()
        self.assertIn("Authentication failed", page.history.toPlainText())
        self.button(page, "retryInstall")
        self.until(lambda: not self.window.busy)
        form = self.window.page
        self.assertEqual((form.password.text(), form.key_phrase.text()), ("", ""))
        self.assertEqual(form.alias.text(), "my-vps")
        form.password.setText("fixed")
        self.button(form, "nextStep")
        self.button(form, "nextStep")
        self.backend.failure = None
        self.button(form, "startInstall")
        self.until(lambda: not self.window.busy)
        self.assertEqual(self.backend.installed["bootstrap_password"], "fixed")

    def test_switching_profile_or_closing_releases_retry_data(self):
        class Secret(str):
            pass

        def fail(settings, progress, **kwargs):
            raise ValueError("interrupted")

        with patch.object(self.backend, "install", fail):
            for leave in (lambda: self.window.profiles.setCurrentRow(1), self.window.close):
                self.window.new_wizard()
                secret = Secret("unique")
                ref = weakref.ref(secret)
                self.window.install(dict(alias="my-vps", host="203.0.113.10", username="operator",
                                         resume=False, bootstrap_password=secret))
                del secret
                self.until(lambda: not self.window.busy)
                self.assertIsNotNone(ref())
                leave()
                self.until(lambda: not self.window.busy)
                self.assertIsNone(ref())

    def test_direct_add_retry_keeps_request_and_optional_warning(self):
        state = self.backend.states["demo"]
        state.update(installation=str(uuid4()), apps=[], base_verified=True)
        state.pop("panel_path")
        self.window.reload_profiles()
        self.until(lambda: not self.window.busy)
        self.button(self.window.page, "addApplications")
        picker = self.app.activeModalWidget()
        for app in ("3x-ui", "speedtest"):
            picker.applications.checks[app].click()
        picker.findChild(QSpinBox, "setting-3x-ui-vpn_port").setValue(24443)
        calls = []

        def add(profile, selected, options, progress, *, on_phase, **kwargs):
            calls.append((profile["installation"], selected, options))
            if len(calls) == 1:
                raise ConnectionError("lost reply")
            return dict(profile, speedtest_status="failed")

        with patch.object(self.backend, "add_applications", add), patch.object(self.window, "show_system_message") as notify:
            self.button(picker, "submit")
            self.until(lambda: not self.window.busy)
            self.retry(self.window.page)
            self.until(lambda: not self.window.busy)
            self.assertEqual(calls, [(state["installation"], ["3x-ui", "speedtest"],
                                      {"3x-ui": {"vpn_port": 24443}, "speedtest": {}})] * 2)
            self.assertEqual(notify.call_count, 2)
            self.assertIsNone(self.app.activeModalWidget())
            self.assertIn("Speedtest", self.window.message.text())
            self.assertIsInstance(self.window.page, ProfilePage)

    def test_cancelled_unlock_does_not_loop_or_reuse_passphrase(self):
        state = self.backend.states["demo"]
        with patch.object(self.backend, "add_applications", side_effect=KeyUnlockRequired("missing")) as add:
            self.window.add_applications(state, ["speedtest"], {})
            self.until(lambda: self.app.activeModalWidget() is not None)
            dialog = self.app.activeModalWidget()
            dialog.findChild(QLineEdit).setText("discarded")
            dialog.reject()
            self.until(lambda: not self.window.busy)
            self.assertEqual(add.call_count, 1)
            self.assertFalse(hasattr(self.backend, "unlocked"))
            self.assertTrue(self.window.page.findChild(QPushButton, "retryInstall").isEnabled())

    def peer(self):
        # Only replace the SSH peer. The desktop creates and reloads real profiles and keys.
        use_test_keyring(self)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        home = Path(directory.name)
        backend = self.window.backend = DesktopBackend(home / ".ssh")
        self.profile = backend.store / "my-vps.state"
        self.connections = []
        self.probes = []
        self.boot = str(uuid4())
        run, popen = subprocess.run, subprocess.Popen

        def command(args, *rest, **kwargs):
            if args[0] != "ssh":
                return run(args, *rest, **kwargs)
            if "-G" in args:
                config = backend.sshdir / "config"
                config.touch(exist_ok=True)
                return run(["ssh", "-F", str(config), *args[1:]], **kwargs)
            self.probes.append(args[-1])
            state = profiles.read_state(self.profile)
            uid = state["installation"]
            reply = "operator"
            if "cat" in args[-1]:
                reply += f"\n{uid}"
            if "boot_id" in args[-1]:
                reply += f"\n{self.boot}\n{uid}\n{uuid4()}"
            return subprocess.CompletedProcess(args, 0, reply if "encoding" in kwargs else reply.encode())

        def session(args, *rest, **kwargs):
            if args[0] != "ssh" or "-G" in args:
                return popen(args, *rest, **kwargs)
            state = profiles.read_state(self.profile)
            self.connections.append((args, state))
            events = self.replies.pop(0)
            output = b"SETUPVPS-READY\n" + b"".join(b"SETUPVPS " + json.dumps(e).encode() + b"\n" for e in events or [])
            if state.get("verified"):
                output = f"SETUPVPS-SU {state['installation']}\n".encode() + output
            if events is None:
                os.write(kwargs["stderr"], b"root@203.0.113.10: Permission denied (password).\n")
                output = b""
            code = 0 if events and (events[-1].get("applied") or events[-1].get("handoff")) else 255
            return SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(output), wait=lambda timeout=None: code)

        for fixture in (patch.object(Path, "home", return_value=home),
                        patch.object(subprocess, "run", command), patch.object(subprocess, "Popen", session)):
            fixture.start()
            self.addCleanup(fixture.stop)

    def lost_reply(self):
        return [{"ports": {"ssh": 24521}}, {"check_port": 24521, "final": True, "host_key": "ssh-ed25519 AAAA"},
                {"secured": True}, {"system_ready": self.boot}]

    def test_start_installation_reboots_and_verifies_without_another_click(self):
        self.check_automatic_reboot(managed="")

    def test_protected_key_without_agent_needs_no_input_after_start(self):
        with patch("setupvps.openssh.agent_available", return_value=False), \
                patch("setupvps.openssh.agent_identity", return_value=None), \
                patch("getpass.getpass", side_effect=AssertionError("unexpected passphrase prompt")):
            self.check_automatic_reboot(managed="managed-fixture")

    def check_automatic_reboot(self, managed):
        self.peer()
        old = str(uuid4())
        self.replies = [self.lost_reply()[:2] + [{"handoff": True}],
                        [{"secured": True}, {"reboot": old}],
                        [{"system_ready": self.boot}, {"applied": True}]]
        begin = InstallProgress.begin

        def no_reboot_prompt(page):
            phase = begin(page)

            def report(name, checkpoint):
                self.assertNotIn(name, ("ask_reboot", "confirm"))
                return phase(name, checkpoint)

            return report

        with patch("setupvps.openssh.wait_ssh_banner") as wait, \
                patch("setupvps.reboot.prompt_reboot", side_effect=AssertionError("unexpected terminal prompt")), \
                patch.object(InstallProgress, "begin", no_reboot_prompt):
            self.start(managed=managed)
        wait.assert_called_once_with("203.0.113.10", 24521, just_rebooted=True)
        self.assertEqual(self.connections[-1][1]["os_reboot_from"], old)
        result = profiles.read_state(self.profile)
        self.assertTrue(result["verified"])
        self.assertEqual(result["os_update_boot"], self.boot)
        self.assertNotIn("os_reboot_from", result)

    def test_real_profile_retries_after_apt_and_lost_post_reboot_reply(self):
        self.peer()
        self.replies = [[{"phase": "preflight", "progress": "APT"}, {"error": "APT failed provider-fixture"}],
                        self.lost_reply()]
        page = self.start(managed="")
        self.assertIn("APT failed", page.history.toPlainText())
        first = profiles.read_state(self.profile)
        key = self.profile.parent.parent / profiles.identity_relative("my-vps", first)
        original = key.read_bytes()
        self.retry(page)
        self.finish_attempt()
        second = profiles.read_state(self.profile)
        self.assertTrue(second["ssh_secured"])
        self.assertEqual(second["os_update_boot"], self.boot)
        self.assertNotIn("bootstrap_password", page.request.profile)
        pin = key.with_name("known_hosts").read_bytes()
        self.retry(page)
        self.finish_attempt()
        final = profiles.read_state(self.profile)
        self.assertTrue(final["verified"])
        self.assertEqual(self.entries, [1])
        self.assertEqual(len(self.connections), 2)
        self.assertEqual(len(self.probes), 3)  # handoff, installed marker, alias
        self.assertIn("/etc/setup-vps-install-id", self.probes[1])
        for name in ("installation", "username", "root", "user_password", "key"):
            self.assertEqual(first[name], second[name])
            self.assertEqual(first[name], final[name])
        self.assertEqual(final["ports"], second["ports"])
        self.assertEqual(key.read_bytes(), original)
        self.assertEqual(key.with_name("known_hosts").read_bytes(), pin)
        logs = list(self.profile.parent.glob("logs/*.install.log"))
        self.assertEqual(len(logs), 3)
        self.assertNotIn("provider-fixture", repr(self.connections) + repr(final) +
                         "".join(path.read_text(encoding="utf-8") for path in logs))

    def test_remember_survives_handoff_and_addition_retries_only_with_managed_identity(self):
        self.peer()
        self.replies = [self.lost_reply(), [], [{"speedtest": {"version": "Speedtest by Ookla 1.2.0.84"}},
                                                {"applied": True}]]
        page = self.start(remember=True, managed="")
        self.retry(page)
        self.finish_attempt()
        base = profiles.read_state(self.profile)
        self.assertTrue(base["verified"])
        self.assertEqual(base["desktop"]["bootstrap_password"], "provider-fixture")
        self.button(self.window.page, "addApplications")
        dialog = self.app.activeModalWidget()
        dialog.applications.checks["speedtest"].click()
        self.button(dialog, "submit")
        self.finish_attempt()
        page = self.window.page
        pending = self.profile.read_bytes()
        self.assertEqual(profiles.read_state(self.profile)["speedtest_status"], "pending")
        profiles.save_state(self.profile, dict(base, installation=str(uuid4())))
        self.retry(page)
        self.finish_attempt()
        self.assertEqual(len(self.connections), 2)
        self.profile.write_bytes(pending)
        self.retry(page)
        self.finish_attempt()
        self.assertEqual(len(self.connections), 3)
        for args, state in self.connections[1:]:
            self.assertIn("operator@203.0.113.10", args)
            self.assertIn("StrictHostKeyChecking=yes", args)
            self.assertNotIn("provider-fixture", repr(args))
            self.assertEqual(state["installation"], base["installation"])
        self.assertEqual(profiles.read_state(self.profile)["app_status"], {"speedtest": "verified"})

    def test_replaced_damaged_missing_or_ambiguous_profile_never_reconnects(self):
        self.peer()
        self.replies = [[{"error": "offline"}]]
        page = self.start(managed="")
        saved = self.profile.read_bytes()
        original = profiles.read_state(self.profile)
        for changes in ({"installation": str(uuid4())}, {"host": "203.0.113.11"},
                        {"key": "other"}, {"username": "other"}, {"desktop": {"bootstrap_user": "other"}}):
            with self.subTest(changes=changes):
                profiles.save_state(self.profile, dict(original, **changes))
                self.retry(page)
                self.finish_attempt()
                self.assertEqual(len(self.connections), 1)
                self.assertEqual(profiles.read_state(self.profile), dict(original, **changes))
        self.profile.write_bytes(b"damaged")
        self.retry(page)
        self.finish_attempt()
        self.profile.unlink()
        self.retry(page)
        self.finish_attempt()
        self.assertFalse(self.profile.exists())
        if sys.platform == "linux":
            self.profile.write_bytes(saved)
            self.profile.with_name("MY-VPS.state").write_bytes(saved)
            self.retry(page)
            self.finish_attempt()
        self.assertEqual(len(self.connections), 1)
        self.assertEqual(self.probes, [])

    def test_pre_profile_retry_only_starts_when_the_alias_is_free(self):
        self.peer()
        self.replies = [None]
        self.profile.parent.mkdir(parents=True)
        with profiles.alias_lock(self.profile.parent, "my-vps"):
            page = self.start(managed="")
            self.assertFalse(self.profile.exists())
        self.profile.write_bytes(b"unexpected profile")
        self.retry(page)
        self.finish_attempt()
        self.assertEqual(self.connections, [])
        self.assertEqual(self.profile.read_bytes(), b"unexpected profile")
        self.profile.unlink()
        self.retry(page)
        self.finish_attempt()
        self.assertEqual(len(self.connections), 1)
        self.assertIn("SSH отклонил вход", page.history.toPlainText())
        self.assertEqual(self.entries, [1])

    @unittest.skipUnless(sys.platform == "linux", "Isolated Linux ssh-agent")
    def test_protected_provider_and_managed_keys_with_real_agent_and_temporary_profile(self):
        from setupvps.desktop.install import generate_key

        self.peer()
        self.replies = [[{"error": "connection failed"}]] * 3
        provider = self.profile.parents[2] / "provider"
        generate_key(provider, "provider-fixture")
        address = str(provider.with_name("agent.sock"))
        with subprocess.Popen(["ssh-agent", "-D", "-a", address], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as agent, patch.dict(os.environ, SSH_AUTH_SOCK=address):
            try:
                self.until(lambda: Path(address).exists())
                page = self.start(key=provider)
                self.assertEqual(len(self.connections), 1)
                first = profiles.read_state(self.profile)
                key = self.profile.parent.parent / profiles.identity_relative("my-vps", first)
                pins = key.with_name("known_hosts")
                original_key, original_provider = key.read_bytes(), provider.read_bytes()
                for path, saved in ((provider, original_provider), (key, original_key), (pins, None)):
                    path.write_bytes(b"replacement")
                    self.retry(page)
                    self.finish_attempt()
                    self.assertEqual(len(self.connections), 1)
                    if saved:
                        path.write_bytes(saved)
                    else:
                        path.unlink()
                for _ in range(2):
                    subprocess.run(["ssh-add", "-D"], check=True, capture_output=True)
                    self.retry(page)
                    self.finish_attempt()
                    self.assertIsNone(self.app.activeModalWidget())
                self.assertEqual(len(self.connections), 3)
                for command, state in self.connections:
                    self.assertEqual(first["installation"], state["installation"])
                    self.assertIn(str(provider), command)
                    self.assertEqual(state["key"], first["key"])
                self.assertEqual(self.entries, [1])
                for path in self.profile.parents[2].rglob("*"):
                    if path.is_file():
                        self.assertNotIn(b"provider-fixture", path.read_bytes())
                        self.assertNotIn(b"managed-fixture", path.read_bytes())
                self.assertNotIn("fixture", repr(self.connections) + page.history.toPlainText())
            finally:
                agent.terminate()
