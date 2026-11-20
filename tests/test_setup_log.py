import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import setup_vps
from setup_log import RunLog

LOCK = (
    "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 42 (unattended-upgr)..."
)


class Terminal(io.StringIO):
    def isatty(self):
        return True


class AptProgressTests(unittest.TestCase):
    def test_ssh_wait_redraws_one_row_and_preserves_the_following_error(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stderr(Terminal()) as out:
            with RunLog(Path(temp), "fixture") as log:
                out.seek(0)
                out.truncate()
                with log.ssh_stderr() as stream:
                    data = ((LOCK + "\r\n") * 12 + "E: cache failed\n").encode()
                    os.write(stream, data[:25])
                    os.write(stream, data[25:])
            saved = log.path.read_text(encoding="utf-8")
        screen = out.getvalue()
        frames = {row.split()[0] for row in screen.split("\r")[1:-1]}
        self.assertGreater(len(frames), 1)
        self.assertEqual(screen.count("\n"), 2)
        self.assertTrue(screen.endswith("E: cache failed\n"))
        self.assertEqual(saved.count("/var/lib/dpkg/lock-frontend"), 1)
        self.assertIn("00:00", saved)
        self.assertIn("E: cache failed", saved)
        self.assertNotIn("\r", saved)

    def test_redirected_wait_prints_only_start_and_duration_even_at_eof(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            contextlib.redirect_stderr(io.StringIO()) as out,
        ):
            with (
                patch("time.monotonic", return_value=10) as clock,
                RunLog(Path(temp), "fixture") as log,
            ):
                for _ in range(8):
                    log.write("SSH", LOCK, show=True)
                clock.return_value = 75
            saved = log.path.read_text(encoding="utf-8")
        screen = out.getvalue()
        self.assertNotIn("\r", screen)
        self.assertEqual(screen.count("\n"), 3)  # log path, start, duration
        self.assertIn("01:05", screen)
        self.assertIn("01:05", saved)
        self.assertEqual(saved.count("process 42"), 1)

    def test_password_prompt_starts_on_a_fresh_line_after_a_wait(self):
        with (
            tempfile.TemporaryDirectory() as temp,
            contextlib.redirect_stderr(Terminal()) as out,
            RunLog(Path(temp), "fixture") as log,
            log.ssh_stderr() as stream,
        ):
            os.write(stream, (LOCK + "\r" + "Password: ").encode())
        self.assertIn("\nPassword: ", out.getvalue())
        self.assertIn("\r", out.getvalue())

    def test_remote_pty_redraw_does_not_hide_the_next_protocol_event(self):
        state = {
            "installation": "00000000-0000-4000-8000-000000000000",
            "username": "fixture",
            "ports": {"ssh": 22001},
        }
        session = MagicMock()
        session.stdout = io.BytesIO(
            ("SETUPVPS-ROOT-READY\r\n" + LOCK + '\rSETUPVPS {"error":"after lock"}\r\n').encode()
        )
        with (
            tempfile.TemporaryDirectory() as temp,
            contextlib.redirect_stderr(Terminal()) as out,
            RunLog(Path(temp), "fixture") as log,
            patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 255)),
            patch.object(subprocess, "Popen") as launch,
            self.assertRaisesRegex(ValueError, "after lock"),
        ):
            launch.return_value.__enter__.return_value = session
            session.wait.return_value = 1
            setup_vps.update_configured_system("192.0.2.1", "fixture", None, state, None, log)
        self.assertIn("\r", out.getvalue())
