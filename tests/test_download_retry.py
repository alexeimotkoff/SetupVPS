import hashlib
import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import provision


RESET = "E: Failed to fetch http://mirror.example/pigz.deb  Error reading from server - read (104: Connection reset by peer)"


class DownloadRetryTests(unittest.TestCase):
    def setUp(self):
        sleep = patch.object(provision.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)
        events = patch.object(provision, "event")
        self.events = events.start()
        self.addCleanup(events.stop)

    def test_preflight_retries_reset_once_then_returns_the_second_error(self):
        for action in ((), ("install", "pigz")):
            with self.subTest(action=action), patch.object(provision, "command", side_effect=[
                    RuntimeError(RESET), RuntimeError("second mirror error")]) as apt:
                self.sleep.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "second mirror error"):
                    provision.preflight_apt("debian", "bullseye", *action)
                self.assertEqual(apt.call_count, 2)
                self.assertEqual(apt.call_args_list[0], apt.call_args_list[1])
                self.assertIn("Acquire::Retries=0", apt.call_args.args)
                self.sleep.assert_called_once_with(60)
                self.assertTrue(any("60" in str(c.kwargs) for c in self.events.call_args_list))

    def test_package_changes_replay_only_the_download_and_apply_once(self):
        operations = []
        def apt(*args, **_):
            operations.append(args)
            if len(operations) == 1:
                raise RuntimeError(RESET)
            if "--no-download" in args:
                raise RuntimeError("dpkg maintainer script failed: connection reset by peer")
        with patch.object(provision, "command", side_effect=apt):
            with self.assertRaisesRegex(RuntimeError, "maintainer script"):
                provision.install_before_ssh("ufw")
        self.assertEqual(len(operations), 3)
        self.assertEqual(operations[0], operations[1])
        self.assertIn("--download-only", operations[0])
        self.assertIn("--no-download", operations[2])
        self.assertIn("NEEDRESTART_SUSPEND=1", operations[2])
        self.sleep.assert_called_once_with(60)

    def test_index_warning_on_old_apt_does_not_silently_use_stale_indexes(self):
        warning = "W: Failed to fetch http://mirror.example/InRelease  503  Service Unavailable"
        with patch.object(provision, "command", side_effect=[warning, warning]) as apt:
            with self.assertRaisesRegex(RuntimeError, "503  Service Unavailable"):
                provision.update_apt_indexes()
        self.assertEqual(apt.call_count, 2)
        self.sleep.assert_called_once_with(60)

    def test_truncated_http_body_is_discarded_before_second_get(self):
        attempts = []
        class Mirror(BaseHTTPRequestHandler):
            def do_GET(self):
                attempts.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "7")
                self.end_headers()
                self.wfile.write(b"pa" if len(attempts) == 1 else b"package")

            def log_message(self, *args):
                pass
        with HTTPServer(("127.0.0.1", 0), Mirror) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/pigz.deb"
                self.assertEqual(provision.fetch_bytes(url, 100, 3, "mirror"), b"package")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(attempts, ["/pigz.deb", "/pigz.deb"])
        self.sleep.assert_called_once_with(60)

    def test_speedtest_http_status_and_read_failures(self):
        pkg = b"complete deb"
        broken = HTTPError("https://mirror.example", 403, "Forbidden", {}, None)
        busy = HTTPError("https://mirror.example", 503, "Service Unavailable", {}, None)
        class BrokenBody(io.BytesIO):
            def read(self, count):
                raise ConnectionResetError("truncated transfer")
        for first, second, expected in (
                (busy, io.BytesIO(pkg), None), (BrokenBody(), io.BytesIO(pkg), None),
                (broken, None, "403"), (URLError(TimeoutError()), busy, "503")):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(provision, "DATA", Path(tmp)), \
                    patch.dict(provision.SPEEDTEST_HASH, {"amd64": hashlib.sha256(pkg).hexdigest()}), \
                    patch.object(provision, "urlopen", side_effect=[first, second]) as fetch:
                self.sleep.reset_mock()
                if expected:
                    with self.assertRaisesRegex(RuntimeError, expected):
                        provision.speedtest_package("amd64")
                    self.assertEqual(list(Path(tmp).iterdir()), [])
                else:
                    path, _ = provision.speedtest_package("amd64")
                    self.assertEqual(path.read_bytes(), pkg)
                self.assertEqual(fetch.call_count, 2 if second is not None else 1)
                self.assertEqual([c.args for c in self.sleep.call_args_list], [(60,)] if second is not None else [])

    def test_clone_does_not_reuse_a_partial_checkout(self):
        attempts = []
        def git(*args, **_):
            if "clone" in args:
                path = Path(args[-1])
                self.assertFalse(path.exists())
                path.mkdir()
                attempts.append(path)
                if len(attempts) == 1:
                    (path / "partial").touch()
                    raise RuntimeError("fatal: early EOF")
                (path / "Dockerfile").touch()
            return provision.COMMIT if "rev-parse" in args else 0
        with tempfile.TemporaryDirectory() as tmp, patch.object(provision, "PROJECT", Path(tmp)), \
                patch.object(provision, "command", side_effect=git):
            src = provision.panel_source()
            self.assertTrue((src / "Dockerfile").is_file())
            self.assertFalse((src / "partial").exists())
            self.assertEqual(list(Path(tmp).iterdir()), [src])
        self.sleep.assert_called_once_with(60)

    def test_docker_repository_retries_only_the_key_request_and_validates_the_result(self):
        with patch.object(provision, "command", return_value=""), patch.object(provision, "installed", return_value=True), \
                patch.object(provision, "urlopen", side_effect=[
                    io.BytesIO(), TimeoutError("read timed out"), io.BytesIO(b"invalid key")]) as fetch, \
                patch.object(provision, "atomic") as publish:
            with self.assertRaisesRegex(RuntimeError, "Некорректный открытый ключ"):
                provision.add_docker_repository("debian", "bullseye", "amd64")
        head, first, second = fetch.call_args_list
        self.assertEqual(head.args[0].get_method(), "HEAD")
        self.assertTrue(first.args[0].endswith("/gpg"))
        self.assertEqual(first, second)
        self.sleep.assert_called_once_with(60)
        publish.assert_not_called()

    def test_xray_read_retries_without_cloning_panel_again(self):
        with patch.object(provision, "installed", return_value=True), patch.object(provision, "panel_source") as clone, \
                patch.object(provision, "urlopen", side_effect=[TimeoutError(), io.BytesIO(b"P")]) as fetch:
            provision.preflight_external_sources("amd64", speedtest=False)
        self.assertEqual(fetch.call_count, 2)
        clone.assert_called_once_with()
        self.sleep.assert_called_once_with(60)
