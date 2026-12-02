import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from setupvps.server import provision


class AptTransferTests(unittest.TestCase):
    def test_exact_connection_failure_is_retryable_unless_invalid(self):
        self.assertTrue(provision.transient_transfer("Connection failed [IP: 203.0.113.10 80]"))
        self.assertFalse(provision.transient_transfer("NO_PUBKEY; Connection failed [IP: 203.0.113.10 80]"))

    def test_unchanged_pulses_and_etas_do_not_extend_deadline(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(provision, "event") as events:
            progress = provision.AptAcquireProgress()
            progress.line("0% [Connecting to security.ubuntu.com (203.0.113.10)]", 0)
            progress.line("dlstatus:1:0.0000:Retrieving file 1 of 4", 0)
            for now in (2, 60, 120, 179):
                # An estimate changing as APT discovers more files is not a download.
                progress.line(f"dlstatus:1:0.{now:04d}:Retrieving file 1 of 4 ({now}s remaining)", now)
                progress.tick(now)
            with self.assertRaisesRegex(TimeoutError, "security.ubuntu.com"):
                progress.tick(180)
            self.assertLessEqual(events.call_count, 6)
            self.assertIn("security.ubuntu.com", str(events.call_args_list))

    def test_one_byte_in_partial_file_keeps_slow_mirror_alive(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(provision, "event") as events:
            progress = provision.AptAcquireProgress()
            source = "https://user:password@mirror.example/private/token?secret=query"
            progress.line(f"Fetching {source}", 0)
            progress.line(f"to {Path(folder) / 'item'}", 0)
            progress.line(f"Get:1 {source} stable/main amd64 Packages [32 MB]", 0)
            progress.line("dlstatus:1:0.0000:Retrieving file 1 of 2", 0)
            for now in (100, 200, 300):
                with (Path(folder) / "item").open("ab") as item:
                    item.write(b"x")
                progress.tick(now)
            messages = str(events.call_args_list)
            self.assertIn("mirror.example", messages)
            self.assertRegex(messages, r"3 (bytes|байт)")
            for secret in ("user:", "password", "private", "token", "query"):
                self.assertNotIn(secret, messages)

    def test_native_byte_growth_alone_keeps_download_alive(self):
        with patch.object(provision, "event"):
            progress = provision.AptAcquireProgress()
            progress.line("dlstatus:1:0.0000:Retrieving file 1 of 8", 0)
            for when, amount in ((100, "1250"), (200, "12.7 k"), (300, "2.2 M")):
                progress.line(f"[0.000] Bytes: {amount} / 48 M # Files: 0 / 8", when)
                progress.tick(when)
            progress.line("[0.000] Bytes: 2.2 M / 48 M # Files: 0 / 8", 479)
            with self.assertRaises(TimeoutError):
                progress.tick(480)

    def test_mixed_legacy_index_warnings_preserve_signature_error_and_skip_retry(self):
        warning = ("W: Failed to fetch https://security.ubuntu.com/dists/noble-security/ Connection failed\n"
                   "W: GPG error: signature could not be verified: NO_PUBKEY")
        with patch.object(provision, "command", return_value=warning) as command, patch.object(provision.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "NO_PUBKEY") as error:
                provision.update_apt_indexes()
            self.assertNotIn("--apt-security-mirror", str(error.exception))
            command.assert_called_once()
            sleep.assert_not_called()

    def test_lock_preparation_and_completed_transfer_have_no_network_deadline(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(provision, "event") as events:
            progress = provision.AptAcquireProgress()
            progress.line("Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend.", 0)
            progress.tick(1800)
            self.assertRegex(str(events.call_args_list).lower(), "lock|блокиров")
            progress.line("dlstatus:1:0.0000:Retrieving file 1 of 1", 1900)
            progress.line("Fetched 524 kB in 2s (222 kB/s)", 1910)
            progress.tick(4000)

    def test_only_safe_download_operations_select_the_monitor(self):
        with patch.object(provision, "command", return_value="") as command:
            provision.update_apt_indexes()
            provision.change_packages("install", "curl", local_deb=Path("/tmp/curl.deb"))
        self.assertEqual([call.kwargs.get("apt_progress", False) for call in command.call_args_list],
                         [True, True, False])

    @unittest.skipUnless(os.name == "posix" and shutil.which("perl"), "Requires a POSIX shell and Perl")
    def test_early_bootstrap_shows_only_safe_progress_and_retries_connection_failed_once(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            apt = root / "apt-get"
            apt.write_text("""#!/bin/sh
printf '%s\\n' "$*" >> attempts
echo 'Fetching http://private:secret@security.ubuntu.com/hidden?query=token'
echo '[0.000] Bytes: 8192  / 9000  # Files: 0 / 2'
echo 'E: Failed to fetch http://private:secret@security.ubuntu.com/hidden?query=token Connection failed'
exit 100
""")
            apt.chmod(0o755)
            script = provision.APT_FETCH_SH + """
sleep() { echo "$1" >> waits; }
apt_fetch -q update
code=$?
echo "$result"
exit "$code"
"""
            env = dict(os.environ, PATH=folder + os.pathsep + os.environ["PATH"], SETUPVPS_LANGUAGE="en",
                       SETUPVPS_APT_SECURITY_MIRROR="0")
            result = subprocess.run(["sh", "-c", script], cwd=root, env=env, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 100, result.stderr)
            self.assertIn(b"8192B", result.stderr)
            self.assertNotIn(b"--apt-security-mirror", result.stderr)
            self.assertIn(b"security.ubuntu.com", result.stderr)
            self.assertNotRegex((result.stderr + result.stdout).decode(), "private|secret|hidden|query|token")
            attempts = (root / "attempts").read_text().splitlines()
            self.assertEqual(len(attempts), 2)
            for attempt in attempts:
                self.assertIn("Acquire::http::Timeout=180", attempt)
                self.assertIn("Acquire::https::Timeout=180", attempt)
            self.assertEqual((root / "waits").read_text().splitlines(), ["60"])

    @unittest.skipUnless(os.name == "posix", "APT runs on POSIX")
    def test_stalled_subprocess_stops_and_warning_and_errors_are_redacted(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(provision, "APT_ACQUIRE_IDLE", 0.15), \
                patch.object(provision, "event"):
            marker = Path(folder) / "unreaped-worker"
            script = f"""import os, signal, time
if not os.fork():
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(0.6)
    open({str(marker)!r}, 'w').close()
    os._exit(0)
print('Get:1 https://user:secret@security.ubuntu.com/hidden?token=private noble-security InRelease', flush=True)
print('dlstatus:1:0.0000:Retrieving file 1 of 3', flush=True)
time.sleep(10)
"""
            with self.assertRaisesRegex(TimeoutError, "security.ubuntu.com"):
                provision.run_apt_acquire([sys.executable, "-c", script])
            time.sleep(0.65)
            self.assertFalse(marker.exists())
            warn = "W: Failed to fetch https://user:secret@deb.debian.org/debian-security/hidden?token=private 404 Not Found"
            result = provision.run_apt_acquire([sys.executable, "-c", "print(" + repr(warn) + ")"])
            self.assertEqual(result.returncode, 0)
            detail = result.stdout.decode()
            self.assertIn("W: Failed to fetch https://deb.debian.org/debian-security/", detail)
            self.assertNotRegex(detail, "user|secret|hidden|token|private")

    @unittest.skipUnless(os.name == "posix" and shutil.which("apt-get"), "Requires APT on Linux")
    def test_loopback_mirror_stalls_before_headers(self):
        release = threading.Event()
        requested = threading.Event()

        class Mirror(BaseHTTPRequestHandler):
            def do_GET(self):
                requested.set()
                release.wait(10)

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Mirror) as server:
            root = Path(folder)
            root.chmod(0o755)
            lists = root / "lists"
            lists.mkdir()
            sources = root / "sources.list"
            sources.write_text(f"deb http://127.0.0.1:{server.server_port}/private stable main\n")
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                args = ["apt-get", "-o", "Dir::Etc::sourcelist=" + str(sources), "-o", "Dir::Etc::sourceparts=-",
                        "-o", "Dir::State::lists=" + str(lists), "-o", "Acquire::http::Proxy=DIRECT", "update",
                        *provision.APT_PROGRESS_OPTIONS]
                with patch.object(provision, "APT_ACQUIRE_IDLE", 2), patch.object(provision, "event") as events:
                    with self.assertRaisesRegex(TimeoutError, "127.0.0.1"):
                        provision.run_apt_acquire(args)
                self.assertTrue(requested.is_set())
                self.assertIn("127.0.0.1", str(events.call_args_list))
                self.assertNotIn("private", str(events.call_args_list))
            finally:
                release.set()
                server.shutdown()
                worker.join()

    @unittest.skipUnless(os.name == "posix" and shutil.which("apt-get"), "Requires APT on Linux")
    def test_download_only_finishes_while_a_slow_loopback_mirror_sends_bytes(self):
        payload = b"x" * 131072
        index = ("Package: setupvps-transfer-fixture\nVersion: 1\nArchitecture: all\n"
                 "Maintainer: Fixture <fixture@example.invalid>\nFilename: fixture.deb\n"
                 f"Size: {len(payload)}\nSHA256: {hashlib.sha256(payload).hexdigest()}\n"
                 "Description: Test package for download only.\n\n").encode()

        class Mirror(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.endswith("/Packages"):
                    body = index
                elif self.path.endswith("/fixture.deb"):
                    body = payload
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                for start in range(0, len(body), 8192):
                    self.wfile.write(body[start:start + 8192])
                    if body is payload:
                        time.sleep(0.2)

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as folder, HTTPServer(("127.0.0.1", 0), Mirror) as server:
            root = Path(folder)
            root.chmod(0o755)
            lists, archives = root / "lists", root / "archives"
            lists.mkdir()
            archives.mkdir()
            status = root / "status"
            status.touch()
            sources = root / "sources.list"
            sources.write_text(f"deb [trusted=yes] http://127.0.0.1:{server.server_port}/ ./\n")
            config = root / "apt.conf"
            config.write_text(f'Dir::Etc::sourcelist "{sources}";\nDir::Etc::sourceparts "-";\n'
                              f'Dir::State::lists "{lists}";\nDir::Cache::Archives "{archives}";\n'
                              f'Dir::State::status "{status}";\n'
                              'Acquire::http::Proxy "DIRECT";\n')
            worker = threading.Thread(target=server.serve_forever)
            worker.start()
            try:
                with patch.dict(os.environ, APT_CONFIG=str(config)), patch.object(provision, "event") as events:
                    indexes = subprocess.run(["apt-get", "update"], capture_output=True, timeout=10)
                    self.assertEqual(indexes.returncode, 0, indexes.stderr)
                    with patch.object(provision, "APT_ACQUIRE_IDLE", 1.5):
                        provision.command("apt-get", "--download-only", "-yq", "install",
                                          "setupvps-transfer-fixture", quiet=True, apt_progress=True)
                    self.assertIn("127.0.0.1", str(events.call_args_list))
                    self.assertEqual(next(archives.glob("*.deb")).read_bytes(), payload)
            finally:
                server.shutdown()
                worker.join()
