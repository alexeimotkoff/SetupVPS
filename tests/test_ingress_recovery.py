import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ingress


class RecoveryTests(unittest.TestCase):
    def test_first_snapshot_restores_files_units_and_only_the_managed_nft_table(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            backup = root / "rollback"
            backup.mkdir()
            user_rules = root / "etc/ufw/user.rules"
            user_rules.parent.mkdir(parents=True)
            user_rules.write_bytes(b"# original\n")
            unit = root / "etc/systemd/system/setup-vps-ingress.service"
            unit.parent.mkdir(parents=True)
            calls = []
            old_table = "table inet setup_vps { chain original { } }\n"
            live = {"table": old_table, "ufw": False, "service": False}

            def run(*args, data=None):
                calls.append(args)
                if args == ("iptables", "-w", "-S"):
                    return "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
                if args[:3] == ("iptables", "-w", "-P"):
                    return ""
                if args[:2] == ("systemctl", "show"):
                    if args[-1] == "ufw.service":
                        return "LoadState=loaded\nActiveState=active\n"
                    active = "active" if live["service"] else "inactive"
                    loaded = "loaded" if unit.exists() or live["service"] else "not-found"
                    return f"LoadState={loaded}\nActiveState={active}\n"
                if args == ("ufw", "status"):
                    return "Status: " + ("active" if live["ufw"] else "inactive")
                if args == ("nft", "list", "tables"):
                    return "table ip foreign\ntable inet setup_vps\n"
                if args[:2] == ("nft", "-n") and args[-1] == "setup_vps":
                    return live["table"]
                if args == ("nft", "-f", "-"):
                    self.assertNotIn("flush ruleset", data)
                    self.assertNotIn("foreign", data)
                    self.assertIn("delete table inet setup_vps", data)
                    self.assertIn(old_table.strip(), data)
                    live["table"] = old_table
                elif args == ("/lib/ufw/ufw-init", "force-stop"):
                    live["ufw"] = False
                elif "stop" in args and args[-1] == "setup-vps-ingress.service":
                    live["service"] = False
                elif args != ("systemctl", "daemon-reload"):
                    self.fail(f"Unexpected mutation {args}")
                return ""

            with patch.object(ingress, "RECOVERY_ROOT", root, create=True), patch.object(ingress, "run", run):
                ingress.main("--snapshot", backup)
                user_rules.write_bytes(b"changed")
                unit.write_text("newly installed")
                live.update(table="replacement", ufw=True, service=True)
                ingress.main("--snapshot", backup)
                ingress.main("--restore", backup)
                ingress.main("--restore-boot", backup)
            self.assertEqual(user_rules.read_bytes(), b"# original\n")
            self.assertFalse(unit.exists())
            self.assertEqual(live, {"table": old_table, "ufw": False, "service": False})
            self.assertIn(("iptables", "-w", "-P", "FORWARD", "DROP"), calls)

    def test_boot_restores_active_ufw_and_its_original_boot_preference(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "etc/ufw/ufw.conf"
            conf.parent.mkdir(parents=True)
            conf.write_bytes(b"ENABLED=no\n")
            mask = root / "run/systemd/system/ufw.service"
            mask.parent.mkdir(parents=True)
            mask.write_bytes(b"")
            live = {"ufw": True, "unit": True}

            def run(*args, data=None):
                if args == ("iptables", "-w", "-S"):
                    return "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n"
                if args[:3] == ("iptables", "-w", "-P"):
                    return ""
                if args[:2] == ("systemctl", "show"):
                    if args[-1] == "ufw.service":
                        state = "active" if live["unit"] else "inactive"
                        load = "masked" if mask.exists() else "loaded"
                        return f"LoadState={load}\nActiveState={state}\n"
                    load = "not-found"
                    return f"LoadState={load}\nActiveState=inactive\n"
                if args == ("nft", "list", "tables"):
                    return "table inet unrelated\n"
                if args == ("nft", "-f", "-"):
                    self.assertEqual(data.splitlines(), ["add table inet setup_vps", "delete table inet setup_vps"])
                elif args == ("ufw", "status"):
                    return "Status: " + ("active" if live["ufw"] else "inactive")
                elif args == ("ufw", "--force", "enable"):
                    live["ufw"] = True
                    conf.write_text("ENABLED=yes\n")
                elif args == ("systemctl", "--job-mode=ignore-dependencies", "start", "ufw.service"):
                    self.assertFalse(mask.exists(), "systemd cannot start a masked unit")
                    live["unit"] = True
                elif args not in (("systemctl", "daemon-reload"), ("ufw", "reload")):
                    self.fail(f"Unexpected operation on missing/masked service {args}")
                return ""

            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                ingress.main("--snapshot", root)
                mask.unlink()
                live["ufw"] = False
                live["unit"] = False
                conf.write_text("changed")
                ingress.main("--restore-boot", root)
            self.assertTrue(live["ufw"])
            self.assertTrue(live["unit"])
            self.assertEqual(conf.read_bytes(), b"ENABLED=no\n")
            self.assertEqual(mask.read_bytes(), b"")

    def test_installer_prepends_ssh_for_both_families_after_enabling_ipv6(self):
        with tempfile.TemporaryDirectory() as directory:
            defaults = Path(directory) / "default-ufw"
            defaults.write_text("IPV6=no\n")
            calls = []
            with (
                patch.object(ingress, "Path", return_value=defaults),
                patch.object(ingress, "ufw_files", return_value=[]),
                patch.object(ingress, "replace", side_effect=lambda p, c, *rest: p.write_text(c)),
                patch.object(ingress, "CONFIG", Path(directory) / "rules"),
                patch.object(ingress, "SNAPSHOT", Path(directory) / "active"),
                patch.object(ingress, "run", side_effect=lambda *args, **kw: calls.append((args, defaults.read_text())) or ""),
                patch.object(ingress, "verify"),
            ):
                ingress.apply(22001, set(), True)
            sequence = [args for args, _ in calls]
            allow = ("ufw", "prepend", "allow", "22001/tcp")
            self.assertIn((allow, "IPV6=yes\n"), calls)
            self.assertLess(sequence.index(allow), sequence.index(("ufw", "--force", "enable")))
            self.assertIn(("systemctl", "--runtime", "unmask", "ufw.service"), sequence)
