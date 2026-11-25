import contextlib
import io
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import provision


class PackageFirewallTests(unittest.TestCase):
    def test_pending_unit_job_or_ineffective_guard_stops_before_dpkg(self):
        for status in ("LoadState=loaded\nActiveState=reloading\nJob=51",
                       "LoadState=loaded\nRefuseManualStart=yes\nRefuseManualStop=yes\nCanReload=yes"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                guard = root / "run/guard.conf"
                with patch.object(provision, "NFT_PACKAGE_GUARD", guard), \
                        patch.object(provision, "NFT_BOOT_ORDER", root / "etc/order.conf"), \
                        patch.object(provision, "command", return_value=status), \
                        self.assertRaisesRegex(RuntimeError, "nftables.service"), \
                        provision.protect_package_firewall():
                    self.fail("dpkg must wait until the existing service can be protected")
                self.assertFalse(guard.exists())

    def test_interrupted_guard_is_reused_and_removed_after_a_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guard = root / "run/guard.conf"
            guard.parent.mkdir()
            content = "[Unit]\nRefuseManualStart=yes\nRefuseManualStop=yes\n[Service]\nExecReload=\n"
            guard.write_bytes(content.encode())  # Installer killed before its finally block ran.
            status = "LoadState=loaded\nActiveState=active\nRefuseManualStart=yes\nRefuseManualStop=yes\nCanReload=no"
            with patch.object(provision, "NFT_PACKAGE_GUARD", guard), \
                    patch.object(provision, "NFT_BOOT_ORDER", root / "etc/order.conf"), \
                    patch.object(provision, "command", return_value=status) as system:
                with self.assertRaises(KeyboardInterrupt), provision.protect_package_firewall():
                    self.assertEqual(guard.read_bytes(), content.encode())
                    raise KeyboardInterrupt
                self.assertFalse(guard.exists())
                self.assertEqual(system.call_args.args, ("systemctl", "daemon-reload"))
                with provision.protect_package_firewall():
                    guard.write_bytes(b"# administrator settings\n")
                self.assertEqual(guard.read_bytes(), b"# administrator settings\n")
                with self.assertRaisesRegex(RuntimeError, "guard.conf"), provision.protect_package_firewall():
                    self.fail("cannot replace a foreign drop-in")
                self.assertEqual(guard.read_bytes(), b"# administrator settings\n")

    def test_stock_nftables_cannot_flush_rules_during_upgrade_or_failed_speedtest(self):
        installation, boot = str(uuid.uuid4()), str(uuid.uuid4())
        for legacy in (False, True):
            with self.subTest(legacy=legacy), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                guard = root / "run/systemd/system/nftables.service.d/90-setup-vps-apt.conf"
                order = root / "etc/systemd/system/nftables.service.d/90-setup-vps-order.conf"
                record = root / "updated"
                (root / "installation").write_text(installation)
                rules = {"provider", "SSH 22100", "Docker"}
                expected = rules.copy()
                active_guard = ""
                attempts = []
                stages = []

                @contextlib.contextmanager
                def daily():
                    # The background updater may restart the unit before releasing daily_lock.
                    if "RefuseManualStop=yes" not in active_guard:
                        rules.clear()
                    self.assertNotIn("Обновление индексов APT", stages)
                    yield

                def command(*args, **kwargs):
                    nonlocal active_guard
                    if args[:2] == ("systemctl", "daemon-reload"):
                        active_guard = guard.read_text() if guard.exists() else ""
                    if args[:2] == ("systemctl", "show"):
                        return ("LoadState=loaded\nActiveState=active\nRefuseManualStart=yes\nRefuseManualStop=yes\n"
                                "CanReload=no" if active_guard else "LoadState=loaded")
                    if args[:2] == ("dpkg", "--print-architecture"):
                        return "amd64"
                    return 0

                def upgrade(*args):
                    self.assertEqual(args[-1], "upgrade")
                    attempts.append(active_guard)
                    if not all(value in active_guard.splitlines() for value in (
                        "RefuseManualStart=yes", "RefuseManualStop=yes", "ExecReload=",
                    )):
                        rules.clear()  # Stock service's ExecStop flushes the entire ruleset.

                with patch.multiple(provision, SYSTEM_UPDATE_RECORD=record, NFT_PACKAGE_GUARD=guard,
                               NFT_BOOT_ORDER=order, DATA=root), \
                        patch.object(provision, "Path", side_effect=lambda s: root / Path(s).name), \
                        patch.object(provision.os, "geteuid", return_value=0, create=True), \
                        patch.dict(sys.modules, {"fcntl": SimpleNamespace(flock=lambda *a: None, LOCK_EX=1, LOCK_NB=2)}), \
                        patch.object(provision, "boot_id", return_value=boot), \
                        patch.object(provision, "apt_daily_session", side_effect=daily), \
                        patch.object(provision, "update_apt_indexes"), \
                        patch.object(provision, "event", side_effect=lambda **e: stages.append(e.get("progress"))), \
                        patch.object(provision, "command", side_effect=command), \
                        patch.object(provision, "change_packages", side_effect=upgrade), \
                        patch.object(provision, "speedtest_version", return_value="fixture"), \
                        patch.object(provision, "reboot_system") as reboot, \
                        patch.object(provision, "install_speedtest", side_effect=[RuntimeError("lost download"), None]), \
                        contextlib.redirect_stdout(io.StringIO()):
                    (root / "setup-vps-install-id").write_text(installation)
                    run = (lambda: provision.update_installed(installation)) if legacy else (
                        lambda: provision.prepare_system(installation, "amd64")
                    )
                    with self.assertRaisesRegex(RuntimeError, "lost download"):
                        run()
                    self.assertEqual(rules, expected)
                    self.assertFalse(record.exists())
                    self.assertFalse(guard.exists())
                    self.assertFalse(active_guard)
                    reboot.assert_not_called()
                    stages.clear()
                    run()
                self.assertEqual(len(attempts), 2)
                self.assertTrue(all(attempts))
                self.assertEqual(rules, expected)
                self.assertFalse(guard.exists())
                self.assertIn("ufw.service", order.read_text())
                self.assertIn("setup-vps-ingress.service", order.read_text())
                self.assertEqual(record.read_text(), f"{installation}\n{boot}\n")
                self.assertEqual(reboot.called, legacy)
