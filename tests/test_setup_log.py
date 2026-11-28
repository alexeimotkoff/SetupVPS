import contextlib
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from setupvps import installer
from setupvps.log import RunLog

LOCK = (
    "Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend. "
    "It is held by process 42 (unattended-upgr)..."
)


class Terminal(io.StringIO):
    def isatty(self):
        return True


class AptProgressTests(unittest.TestCase):
    def test_background_update_displays_elapsed_time_while_the_server_is_silent(self):
        tick = threading.Event()

        class ClockTerminal(Terminal):
            def write(self, text):
                result = super().write(text)
                if "00:01" in text:
                    tick.set()
                return result

        # Thread scheduling can skip the real 00:01 interval. Exercise the real redraw
        # thread with a controlled elapsed time so the expected output is deterministic.
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stderr(ClockTerminal()) as out, \
                patch("setupvps.log.time") as clock:
            clock.monotonic.return_value = 10
            with RunLog(Path(temp), "fixture") as log:
                log.note("Ожидание фонового обновления APT")
                clock.monotonic.return_value = 11
                self.assertTrue(tick.wait(3), "ожидание не обновляется без новых сообщений SSH")
                log.note("Блокировка фонового обновления APT освобождена.")
                log.step("VPS · Обновление индексов APT")
            saved = log.path.read_text(encoding="utf-8")
        self.assertIn("Ожидание фонового обновления APT 00:01", out.getvalue())
        self.assertIn("Ожидание фонового обновления APT заняло", saved)
        self.assertNotIn("\r", saved)
        self.assertLess(saved.index("заняло"), saved.index("Обновление индексов"))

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
        with tempfile.TemporaryDirectory() as temp, \
                contextlib.redirect_stderr(io.StringIO()) as out:
            with patch("time.monotonic", return_value=10) as clock, \
                    RunLog(Path(temp), "fixture") as log:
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
        with tempfile.TemporaryDirectory() as temp, \
                contextlib.redirect_stderr(Terminal()) as out, \
                RunLog(Path(temp), "fixture") as log, \
                log.ssh_stderr() as stream:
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
        with tempfile.TemporaryDirectory() as temp, \
                contextlib.redirect_stderr(Terminal()) as out, \
                RunLog(Path(temp), "fixture") as log, \
                patch.object(subprocess, "run", side_effect=update_ssh), \
                patch.object(subprocess, "Popen") as launch, \
                self.assertRaisesRegex(ValueError, "after lock"):
            launch.return_value.__enter__.return_value = session
            session.wait.return_value = 1
            installer.update_configured_system("192.0.2.1", "fixture", None, state, None, log)
        self.assertIn("\r", out.getvalue())


def update_ssh(args, **kwargs):
    if "input" in kwargs:
        return subprocess.CompletedProcess(args, 0, b"/tmp/setup-vps-update-a8hz2k19-test\n")
    return subprocess.CompletedProcess(args, 255, b"")


class SystemUpdateTransferTests(unittest.TestCase):
    def test_large_update_source_keeps_windows_ssh_command_short_and_uses_the_native_terminal(self):
        session = MagicMock()
        session.stdout = io.BytesIO(b'SETUPVPS-ROOT-READY\nSETUPVPS {"error":"fixture stop"}\n')
        state = {"installation": "00000000-0000-4000-8000-000000000000", "username": "fixture",
                 "ports": {"ssh": 22001}}
        with tempfile.TemporaryDirectory() as temp, \
                contextlib.redirect_stderr(io.StringIO()), \
                RunLog(Path(temp), "fixture") as log, \
                patch.object(installer.server, "DIRECTORY", Path(temp)), \
                patch.object(subprocess, "run", side_effect=update_ssh) as transfer, \
                patch.object(subprocess, "Popen") as terminal, \
                self.assertRaisesRegex(ValueError, "fixture stop"):
            source = b"#" + os.urandom(128 * 1024).hex().encode("ascii") + b"\n"
            (Path(temp) / "provision.py").write_bytes(source)
            terminal.return_value.__enter__.return_value = session
            installer.update_configured_system("192.0.2.1", "fixture", None, state, None, log)
        for call in [*transfer.call_args_list, terminal.call_args]:
            cmdline = subprocess.list2cmdline(call.args[0])
            self.assertLess(len(cmdline.encode("utf-16-le")) // 2 + 1, 32767)
        self.assertEqual([c.kwargs["input"] for c in transfer.call_args_list if "input" in c.kwargs], [source])
        self.assertIn("-tt", terminal.call_args.args[0])
        self.assertIsNone(terminal.call_args.kwargs.get("stdin"))
        self.assertIn(hashlib.sha256(source).hexdigest(), terminal.call_args.args[0][-1])

    def test_changed_source_of_the_same_size_cannot_execute_as_root(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "upload"
            sentinel = Path(temp) / "ran"
            source = f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n".encode()
            path.write_bytes(source)
            expected = hashlib.sha256(b"#" * len(source)).hexdigest()
            with patch.object(sys, "argv", ["-c", str(path), str(len(source)), expected, "fixture"]), \
                    patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True), \
                    patch.object(os, "O_NONBLOCK", getattr(os, "O_NONBLOCK", 0), create=True), \
                    self.assertRaises(SystemExit):
                exec(installer.STAGED_UPDATE_LOADER, {})
            self.assertFalse(sentinel.exists())

    def test_verified_bytes_execute_with_original_update_arguments_and_are_removed(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "upload"
            result = Path(temp) / "args"
            source = (
                "import sys\nfrom pathlib import Path\n"
                f"Path({str(result)!r}).write_text(' '.join(sys.argv[1:]))\n"
            ).encode()
            path.write_bytes(source)
            with patch.object(sys, "argv", ["-c", str(path), str(len(source)),
                                       hashlib.sha256(source).hexdigest(), "fixture"]), \
                    patch.object(os, "O_NOFOLLOW", getattr(os, "O_NOFOLLOW", 0), create=True), \
                    patch.object(os, "O_NONBLOCK", getattr(os, "O_NONBLOCK", 0), create=True):
                exec(installer.STAGED_UPDATE_LOADER, {})
            self.assertEqual(result.read_text(), "--update-installed fixture")
            self.assertFalse(path.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NOFOLLOW"), "Требуется POSIX")
    def test_symlinks_and_pipes_are_rejected_without_waiting_or_reading_the_target(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            target = folder / "target"
            target.write_bytes(b"raise SystemExit(0)")
            (folder / "linked").symlink_to(target)
            os.mkfifo(folder / "pipe")
            for name in ("linked", "pipe"):
                with self.subTest(name=name):
                    result = subprocess.run(
                        [sys.executable, "-IB", "-c", installer.STAGED_UPDATE_LOADER, str(folder / name),
                         str(target.stat().st_size), hashlib.sha256(target.read_bytes()).hexdigest(), "fixture"],
                        capture_output=True, timeout=3,
                    )
                    self.assertNotEqual(result.returncode, 0)
            self.assertTrue(target.exists())

    @unittest.skipUnless(os.name == "posix", "Требуются POSIX, sh и su")
    def test_ordinary_user_upload_and_su_cleanup_with_a_harmless_update(self):
        import pwd
        import stat

        user = pwd.getpwuid(os.geteuid()).pw_name
        installation = "00000000-0000-4000-8000-000000000000"
        marker = f'cat() {{ printf "%s\\n" {installation}; }}\n'
        real_run = subprocess.run
        paths = []
        source = b"import sys\nprint(' '.join(sys.argv[1:]))\n"

        def local_ssh(args, **kwargs):
            result = real_run(["/bin/sh", "-c", marker + args[-1]], **kwargs)
            if "input" in kwargs:
                path = Path(result.stdout.decode().strip())
                self.addCleanup(path.unlink, missing_ok=True)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.read_bytes(), source)
                paths.append(path)
            return result

        with tempfile.TemporaryDirectory() as temp, \
                patch.object(installer.server, "DIRECTORY", Path(temp)), \
                patch.object(subprocess, "run", side_effect=local_ssh):
            (Path(temp) / "provision.py").write_bytes(source)
            for reject in (False, True):
                with self.subTest(reject=reject), installer.staged_system_update(
                    ["ssh", "fixture"], user, installation, subprocess.DEVNULL,
                ) as command:
                    su = ""
                    if reject:
                        su = "su() { return 15; }\n"
                    elif os.geteuid() != 0:
                        su = 'su() { /bin/sh -c "$3"; }\n'
                    # Root test environments run the native su with the harmless uploaded program.
                    result = real_run(
                        ["/bin/sh", "-c", marker + su + command], stdin=subprocess.DEVNULL,
                        capture_output=True, timeout=10,
                    )
                    self.assertEqual(result.returncode, 15 if reject else 0, result.stderr)
                    if not reject:
                        self.assertIn(f"--update-installed {installation}".encode(), result.stdout)
                    self.assertFalse(paths[-1].exists())
