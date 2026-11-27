import contextlib
import io
import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import setup_vps


INSTALLATION = "00000000-0000-4000-8000-000000000001"
OLD_BOOT = "00000000-0000-4000-8000-000000000002"
NEW_BOOT = "00000000-0000-4000-8000-000000000003"


def server_output(ready, events):
    lines = [ready] + ["SETUPVPS " + json.dumps(event) for event in events]
    return io.BytesIO(("\n".join(lines) + "\n").encode())


class SshRebootTests(unittest.TestCase):
    def setUp(self):
        self.state = {
            "installation": INSTALLATION, "root": "fixture", "username": "operator",
            "user_password": "fixture", "db": "fixture", "panel_path": "/example/",
            "ports": {"ssh": 22001},
        }
        self.log = MagicMock()
        self.args = SimpleNamespace(initial_port=22, bootstrap_user="root", bootstrap_key=None)
        self.session = MagicMock()
        self.session.__enter__.return_value = self.session
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(subprocess, "Popen", return_value=self.session))
        stack.enter_context(patch.object(setup_vps, "save_state"))

    def provision(self, events, code, expect_new_boot=None):
        self.session.stdout = server_output("SETUPVPS-READY", events)
        self.session.wait.return_value = code
        return setup_vps.provision(
            self.args, "192.0.2.1", Path("identity"), "fixture-key", self.state, Path("state"),
            Path("config"), "key", None, self.log, None, expect_new_boot=expect_new_boot, resume=True,
        )

    def test_announced_reboot_is_pending_until_a_different_boot_is_confirmed(self):
        for code in (0, 255, 4294967295):
            with self.subTest(code=code):
                self.session.stdin.reset_mock()
                self.assertEqual(self.provision([{"reboot": OLD_BOOT}], code), OLD_BOOT)
                self.session.stdin.write.assert_any_call(b"REBOOT OK\n")
                self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
                self.assertNotIn("os_update_boot", self.state)

        with self.assertRaisesRegex(ValueError, "прежним идентификатором загрузки"):
            self.provision([{"system_ready": OLD_BOOT}], 0, expect_new_boot=OLD_BOOT)
        self.assertEqual(self.state["os_reboot_from"], OLD_BOOT)
        self.provision([{"system_ready": NEW_BOOT}, {"applied": True}], 0, expect_new_boot=OLD_BOOT)
        self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
        self.assertNotIn("os_reboot_from", self.state)

    def test_unannounced_disconnect_and_remote_command_failure_are_errors(self):
        for events, code in (([], 255), ([], 4294967295), ([{"reboot": OLD_BOOT}], 1)):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"SSH завершился с кодом {code}"):
                self.provision(events, code)

    def test_optional_failure_survives_reboot_without_downloading_again(self):
        self.state["speedtest"] = True
        self.provision([{"speedtest": {"error": "read timed out"}}, {"reboot": OLD_BOOT}], 255)
        self.assertEqual(self.state.get("speedtest_status"), "failed")
        self.assertIn("read timed out", self.log.write.call_args.args[1])
        self.session.stdin.reset_mock()
        self.provision([{"system_ready": NEW_BOOT}, {"applied": True}], 0, expect_new_boot=OLD_BOOT)
        sent = io.BytesIO(self.session.stdin.write.call_args.args[0])
        sent.read(int(sent.readline()))
        self.assertIs(json.loads(sent.readline())["speedtest"], False)
        self.assertEqual(self.state["speedtest_status"], "failed")
        self.assertTrue(self.state["speedtest"])
        self.assertEqual(self.state["os_update_boot"], NEW_BOOT)

    def test_successful_speedtest_retry_clears_the_saved_warning(self):
        self.state.update(speedtest=True, speedtest_status="failed")
        self.provision([{"speedtest": {"version": "Speedtest by Ookla 1.2"}}, {"applied": True}], 0)
        self.assertNotIn("speedtest_status", self.state)
        self.log.note.assert_any_call("Speedtest by Ookla 1.2")

    def configured_update(self, events, code, probes):
        self.session.stdout = server_output("SETUPVPS-ROOT-READY", events)
        self.session.wait.return_value = code
        replies = [subprocess.CompletedProcess("ssh", rc, out.encode()) for rc, out in probes]
        with patch.object(setup_vps, "staged_system_update", return_value=contextlib.nullcontext("update")), \
                patch.object(subprocess, "run", side_effect=replies), patch.object(setup_vps.time, "sleep"):
            setup_vps.update_configured_system("192.0.2.1", "identity", None, self.state, Path("state"), self.log)

    def test_configured_update_retries_disconnected_probes_and_waits_for_a_new_boot(self):
        initial = f"{INSTALLATION}\n{OLD_BOOT}\n"
        marker = f"{INSTALLATION}\n{OLD_BOOT}\nSpeedtest by Ookla\n"
        for session_code, probe_code in ((4294967295, 255), (255, 4294967295)):
            with self.subTest(session_code=session_code, probe_code=probe_code):
                probes = [(0, initial), (probe_code, ""), (0, initial + marker),
                          (0, f"{INSTALLATION}\n{NEW_BOOT}\n" + marker)]
                self.configured_update([{"reboot": OLD_BOOT}], session_code, probes)
                self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
                self.assertNotIn("os_reboot_from", self.state)

    def test_configured_update_rejects_a_disconnect_before_the_reboot_event(self):
        with self.assertRaisesRegex(ValueError, "кодом 4294967295"):
            self.configured_update([], 4294967295, [(0, f"{INSTALLATION}\n{OLD_BOOT}\n")])

    def test_configured_update_accepts_new_boot_even_if_speedtest_fails(self):
        marker = f"{INSTALLATION}\n{OLD_BOOT}\n"
        probes = [(0, marker), (0, f"{INSTALLATION}\n{NEW_BOOT}\n{marker}")]
        for events in ([{"speedtest": {"error": "package failed"}}], []):
            with self.subTest(events=events):
                self.state.pop("speedtest_status", None)
                self.configured_update([*events, {"reboot": OLD_BOOT}], 255, probes)
                self.assertEqual(self.state["os_update_boot"], NEW_BOOT)
                self.assertEqual(self.state.get("speedtest_status"), "failed")
