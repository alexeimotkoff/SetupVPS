import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ingress


class RecoveryTests(unittest.TestCase):
    def test_ufw_failure_still_restores_the_ssh_firewall_and_can_be_retried(self):
        for active in (True, False):
            with self.subTest(active=active), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                conf = root / "etc/ufw/ufw.conf"
                conf.parent.mkdir(parents=True)
                conf.write_bytes(b"ENABLED=no\n")
                old_table = "table inet setup_vps {\n chain access { tcp dport 22 accept; }\n}\n"
                # Also exercise a journal written by an installer without sysctl snapshots.
                (root / "firewall.json").write_text(json.dumps({
                    "files": {str(conf): ingress.file_record(conf)},
                    "units": dict.fromkeys(ingress.FIREWALL_UNITS, False),
                    "ufw": active, "table": old_table, "policies": {"iptables": {"INPUT": "ACCEPT"}},
                }))
                state = {"table": "new port only", "input": "DROP", "fail": True}

                def run(*args, data=None):
                    if args[:2] == ("systemctl", "show"):
                        return "LoadState=not-found\nActiveState=inactive\n"
                    if args == ("ufw", "--force", "enable"):
                        conf.write_bytes(b"ENABLED=yes\n")
                    elif args in (("ufw", "reload"), ("/lib/ufw/ufw-init", "force-stop")):
                        if state["fail"]:
                            raise RuntimeError("UFW rules failed")
                    elif args == ("nft", "-f", "-"):
                        state["table"] = data.split("delete table inet setup_vps\n", 1)[1]
                    elif args[:4] == ("iptables", "-w", "-P", "INPUT"):
                        state["input"] = args[4]
                    elif args == ("ufw", "status"):
                        return "Status: " + ("active" if active else "inactive")
                    return ""

                with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                    with self.assertRaisesRegex(RuntimeError, "UFW rules failed"):
                        ingress.main("--restore", root)
                    self.assertEqual(state["table"], old_table)
                    self.assertEqual(state["input"], "ACCEPT")
                    self.assertEqual(conf.read_bytes(), b"ENABLED=no\n")
                    state["fail"] = False
                    ingress.main("--restore-boot", root)

    def test_failed_ufw_reload_restores_working_chains_without_flushing_other_filters(self):
        original = (
            "-P INPUT DROP\n-P OUTPUT ACCEPT\n-P FORWARD DROP\n"
            "-N ufw-user-input\n-N f2b-sshd\n-A INPUT -j f2b-sshd\n"
            "-A INPUT -j ufw-user-input\n-A INPUT -j DROP\n"
            "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n"
        )
        partial = (
            "-P INPUT DROP\n-P OUTPUT ACCEPT\n-P FORWARD DROP\n"
            "-N ufw-extra\n-N f2b-sshd\n-N other\n-A INPUT -j other\n"
            "-A INPUT -j f2b-sshd\n-A INPUT -j ufw-extra\n-A INPUT -j DROP\n"
            "-A f2b-sshd -s 192.0.2.2/32 -j DROP\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live = original
            transactions = []

            def run(*args, data=None):
                if args == ("iptables", "-w", "-S"):
                    return live
                if args[:2] == ("systemctl", "show"):
                    return "LoadState=not-found\nActiveState=inactive\n"
                if args == ("ufw", "status"):
                    return "Status: active"
                if args == ("ufw", "reload"):
                    raise RuntimeError("broken UFW hook")
                if args[0] == "iptables-restore":
                    self.assertIn("--noflush", args)
                    transactions.extend(data.splitlines())
                return ""

            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                ingress.main("--snapshot", root)
                live = partial
                with self.assertRaisesRegex(RuntimeError, "broken UFW hook"):
                    ingress.main("--restore", root)
            self.assertIn("-A ufw-user-input -p tcp --dport 22 -j ACCEPT", transactions)
            self.assertIn("-I INPUT 3 -j ufw-user-input", transactions)
            self.assertIn("-D INPUT -j ufw-extra", transactions)
            self.assertIn("-X ufw-extra", transactions)
            self.assertFalse(any("f2b-sshd" in line or "other" in line for line in transactions))

    def test_existing_ufw_hook_regains_priority_over_original_drop(self):
        saved = ingress.ufw_filter("-N ufw-user-input\n-A INPUT -j ufw-user-input\n-A INPUT -j DROP")
        current = "-N ufw-user-input\n-A INPUT -j new-ban\n-A INPUT -j DROP\n-A INPUT -j ufw-user-input"
        with patch.object(ingress, "run", return_value=current) as firewall:
            ingress.restore_ufw_filter("iptables", saved)
        self.assertEqual(firewall.call_args.kwargs.get("data", "").splitlines(), [
            "*filter", "-D INPUT -j ufw-user-input", "-I INPUT 2 -j ufw-user-input", "COMMIT",
        ])

    def test_rollback_restores_live_ufw_sysctls_and_preserves_unrelated_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            defaults = root / "etc/default/ufw"
            defaults.parent.mkdir(parents=True)
            defaults.write_text('IPT_SYSCTL="/etc/ufw/network.conf"\n')
            conf = root / "etc/ufw/ufw.conf"
            conf.parent.mkdir(parents=True)
            conf.write_bytes(b"ENABLED=no\n")
            settings = conf.with_name("network.conf")
            settings.write_text(
                "# network settings\nnet.ipv4.conf.all.rp_filter=1\n"
                "-net/ipv4/conf/uplink.10/accept_redirects = 0\nnet.ipv6.conf.all.forwarding=1\n"
            )
            kernel = root / "proc/sys/net/ipv4/conf"
            rp_filter = kernel / "all/rp_filter"
            redirects = kernel / "uplink.10/accept_redirects"
            unrelated = kernel / "all/log_martians"
            for knob in (rp_filter, redirects, unrelated):
                knob.parent.mkdir(parents=True, exist_ok=True)
                knob.write_bytes(b"2\n")

            def run(*args, data=None):
                if args[0] in ("sh", "/bin/sh"):
                    return "/etc/ufw/network.conf"
                if args[:2] == ("systemctl", "show"):
                    return "LoadState=not-found\nActiveState=inactive\n"
                if args == ("iptables", "-w", "-S"):
                    return "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD DROP\n"
                if args == ("ufw", "status"):
                    return "Status: inactive"
                return ""

            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                ingress.main("--snapshot", root)
                rp_filter.write_bytes(b"1\n")
                redirects.write_bytes(b"0\n")
                unrelated.write_bytes(b"1\n")
                ingress.main("--snapshot", root)
                ingress.main("--restore-boot", root)
                ingress.main("--restore", root)
            self.assertEqual(rp_filter.read_bytes(), b"2\n")
            self.assertEqual(redirects.read_bytes(), b"2\n")
            self.assertEqual(unrelated.read_bytes(), b"1\n")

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
