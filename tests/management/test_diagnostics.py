import sys
import unittest
from unittest.mock import patch

from tests.desktop.test_desktop_backend import DesktopBackendFixture
from tests.desktop.test_desktop_ui import DesktopUiCase

PENDING = {"status": "pending", "before": ["443/tcp"], "after": ["443/tcp", "5300/udp"],
           "compose": ["443/tcp", "5300/udp"], "published": ["443/tcp", "5300/udp"],
           "docker": ["443/tcp", "5300/udp"], "firewall": ["443/tcp"], "deletions": [],
           "conflicts": ["firewall"]}


class DiagnosticsUi(DesktopUiCase):
    def test_explicit_recovery_only_and_scroll(self):
        calls = []

        def check(state, recover, cancel, phrase):
            calls.append((state["alias"], recover))
            return {"status": "recovered"} if recover else PENDING

        self.backend.recovery = check
        for language, theme in (("ru", "light"), ("en", "dark"), ("ru", "dark"), ("en", "light")):
            next(a for a in self.window.language_menu.actions() if a.data() == language).trigger()
            self.window.set_theme(theme)
            self.window.resize(730, 480)
            self.button(self.window.page, "inspectRecovery")
            dialog = self.window.active_file_dialog
            dialog.submit.click()
            dialog.submit.click()
            self.until(lambda: not self.window.busy)
            self.assertEqual(calls, [("demo", False)])
            self.assertIn("5300/udp", dialog.report.text())
            self.assertTrue(dialog.confirm.isVisible())
            self.assertFalse(dialog.confirm.isChecked())
            dialog.resize(391, 300)
            self.app.processEvents()
            self.assertEqual(dialog.scroll.horizontalScrollBar().maximum(), 0)
            self.assertTrue(dialog.rect().contains(dialog.submit.geometry()))
            dialog.confirm.click()
            dialog.submit.click()
            self.until(lambda: not self.window.busy)
            self.assertEqual(calls.pop(), ("demo", True))
            calls.clear()
            self.assertFalse(dialog.confirm.isVisible())
            self.assertFalse(self.backend.network)
            dialog.reject()


class DiagnosticsTransport(DesktopBackendFixture, unittest.TestCase):
    def setUp(self):
        self.setup_backend(self)

    def test_stream_without_snapshot_update_or_tunnel(self):
        from setupvps.desktop.archive import BackupError

        state = self.backend.profile("demo")
        peer = r"""
import sys
uid, mode, command = sys.argv[1:]
assert 'setup-vps-install-id' in command and 'root-demo' not in command and '--inspect' in command
print('SETUPVPS-SU', uid, flush=True)
r = sys.stdin.buffer
assert r.readline() == b'root-demo\n'
print('SETUPVPS-READY', uid, flush=True)
source = r.read(int(r.readline()))
assert b'vps_ports' in source and b'vps_desktop' not in source
exec(source.split(b'print(json.dumps(sys.modules')[0])
if mode == 'private':
    print('{"status":"pending","docker":["private"]}')
else:
    print('{"status":"clean"}')
sys.exit(255 if mode == 'lost' else 0)
"""
        for mode in ("ok", "lost", "private"):
            args = [sys.executable, "-B", "-c", peer, state["installation"], mode]
            with patch.object(self.backend, "_connection", return_value=args), \
                    patch.object(self.backend, "connect", side_effect=AssertionError), \
                    patch.object(self.backend, "_update_tools", side_effect=AssertionError):
                if mode == "ok":
                    self.assertEqual(self.backend.recovery(state), {"status": "clean"})
                else:
                    with self.assertRaises(BackupError) as error:
                        self.backend.recovery(state)
                    self.assertNotIn("private", str(error.exception))
