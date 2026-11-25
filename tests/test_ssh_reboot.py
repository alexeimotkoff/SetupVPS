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
        self.session = MagicMock()
        self.session.__enter__.return_value = self.session
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(subprocess, "Popen", return_value=self.session))
        stack.enter_context(patch.object(setup_vps, "save_state"))

    def provision(self, events, code, expect_new_boot=None):
        self.session.stdout = server_output("SETUPVPS-READY", events)
        self.session.wait.return_value = code
        args = SimpleNamespace(initial_port=22, bootstrap_user="root", bootstrap_key=None)
        return setup_vps.provision(
            args, "192.0.2.1", Path("identity"), "fixture-key", self.state, Path("state"),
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
