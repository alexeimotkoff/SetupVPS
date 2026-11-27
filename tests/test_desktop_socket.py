import configparser
import hashlib
import hmac
import os
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import Mock, patch

import provision


INSTANCE = "74ebcf51-0050-45e6-b816-6d45edfb8991"


class DesktopSocketInstallation(unittest.TestCase):
    def test_access_key_is_scoped_to_canonical_uuid_and_root_password(self):
        domain = b"SetupVPS/desktop-access/v1\0"
        expected = hmac.new(b"example-root", domain + INSTANCE.encode("ascii"), hashlib.sha256).hexdigest()
        self.assertEqual(provision.desktop_access_key("example-root", INSTANCE.upper()), expected)
        self.assertNotEqual(provision.desktop_access_key("different", INSTANCE), expected)
        self.assertNotEqual(provision.desktop_access_key("example-root", INSTANCE[:-1] + "2"), expected)
        with self.assertRaises(ValueError):
            provision.desktop_access_key("example-root", "invalid")

    def test_installs_only_a_local_socket_and_retries_failed_activation(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            helper = root / "usr/local/sbin/vps-desktop"
            helper.parent.mkdir(parents=True)
            helper.write_bytes(b"fixture")
            pwd = Mock()
            pwd.getpwnam.return_value.pw_gid = 1203
            pwd.getpwnam.return_value.pw_uid = 1200
            calls = []

            def systemctl(*args, **kwargs):
                calls.append(args)
                if args[:2] == ("systemctl", "restart") and calls.count(args) == 1:
                    raise RuntimeError("activation failed")
                return 0

            key = "37" * 32
            with patch.dict(sys.modules, pwd=pwd), patch.object(provision, "command", side_effect=systemctl):
                with self.assertRaisesRegex(RuntimeError, "activation"):
                    provision.install_desktop_access("operator", key, system_root=root)
                provision.install_desktop_access("operator", key, system_root=root)
            units = root / "etc/systemd/system"
            socket = configparser.ConfigParser(interpolation=None)
            socket.read(units / "setup-vps-desktop.socket", encoding="utf8")
            self.assertEqual(socket["Socket"]["ListenStream"], "/run/setup-vps-desktop.sock")
            self.assertEqual(socket["Socket"]["SocketUser"], "root")
            self.assertEqual(socket["Socket"]["SocketGroup"], "1203")
            self.assertEqual(socket["Socket"]["SocketMode"], "0660")
            self.assertTrue(socket["Socket"].getboolean("Accept"))
            self.assertLessEqual(socket["Socket"].getint("MaxConnections"), 8)
            service = configparser.ConfigParser(interpolation=None)
            service.read(units / "setup-vps-desktop@.service", encoding="utf8")
            self.assertEqual(service["Service"]["ExecStart"], "/usr/local/sbin/vps-desktop --socket")
            self.assertEqual(service["Service"]["StandardInput"], "socket")
            self.assertIn(service["Service"]["StandardOutput"], ("socket", "inherit"))
            self.assertEqual(service["Service"]["StandardError"], "null")
            self.assertTrue(service["Service"]["RuntimeMaxSec"])
            keyfile = root / "var/lib/setup-vps/desktop-access.key"
            self.assertEqual(keyfile.read_text("ascii").strip(), key)
            if os.name == "posix":
                self.assertEqual(keyfile.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(key, str(calls))
            self.assertIn(("systemctl", "enable", "setup-vps-desktop.socket"), calls)
            self.assertEqual(calls.count(("systemctl", "restart", "setup-vps-desktop.socket")), 2)

    def test_verified_upgrade_with_an_unchanged_bundle_reports_completion_after_socket_activation(self):
        with ExitStack() as ctx:
            root = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
            data = root / "var/lib/setup-vps"
            data.mkdir(parents=True)
            (data / "install.lock").touch()
            (data / "installation").write_text(INSTANCE)
            (data / "username").write_text("operator")
            (data / "public-ip").write_text("192.0.2.40")
            for name in ("etc/systemd/system/setup-vps-ingress.service", "etc/setup-vps/ingress.nft",
                         "etc/setup-vps/ingress.active", "etc/setup-vps-install-id"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(INSTANCE)
            qr = root / "usr/bin" / ("qrencode.exe" if os.name == "nt" else "qrencode")
            qr.parent.mkdir(parents=True)
            qr.touch()
            qr.chmod(0o755)
            assets = {n: "pass\n" for n in provision.TOOL_FILES}
            request = {"username": "operator", "installation": INSTANCE, "tools": assets}
            pwd = Mock()
            pwd.getpwnam.return_value.pw_uid = pwd.getpwnam.return_value.pw_gid = 1100
            ctx.enter_context(patch.dict(sys.modules, pwd=pwd, fcntl=Mock(LOCK_EX=2, LOCK_NB=4)))
            ctx.enter_context(patch.object(os, "geteuid", return_value=0, create=True))
            event = ctx.enter_context(patch.object(provision, "event"))
            systemctl = ctx.enter_context(patch.object(provision, "command"))
            provision.update_server_tools(request, system_root=root)
            self.assertFalse((data / "desktop-access.key").exists())
            systemctl.assert_not_called()
            key = provision.desktop_access_key("fresh-example-root", INSTANCE)
            request["desktop_access_key"] = key
            event.reset_mock()
            systemctl.side_effect = RuntimeError("mock systemd unavailable")
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                provision.update_server_tools(request, system_root=root)
            self.assertFalse(any("tools_after" in c.kwargs for c in event.call_args_list))
            systemctl.side_effect = None
            provision.update_server_tools(request, system_root=root)
            self.assertEqual((data / "desktop-access.key").read_text().strip(), key)
            self.assertIn("tools_after", event.call_args.kwargs)
            self.assertNotIn(key, str(event.call_args_list))
            self.assertNotIn(key, str(systemctl.call_args_list))


if __name__ == "__main__":
    unittest.main()
