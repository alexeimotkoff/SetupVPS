import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import ingress


class IngressTests(unittest.TestCase):
    def test_interrupted_shared_update_can_roll_back_only_its_own_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "ingress.nft"
            snapshot = config.with_suffix(".active")
            roles = Path(directory) / "ports.json"
            roles.write_text('{"panel": 22002}')
            roles.with_name("ingress-mode").write_text("shared")
            active = ""
            stop = None

            def run(*args, data=None):
                nonlocal active
                if args[0] == "unshare":
                    return data.split("delete table inet setup_vps\n", 1)[1]
                if args[:2] == ("nft", "-f"):
                    if stop == "before":
                        raise SystemExit
                    active = data.split("delete table inet setup_vps\n", 1)[1]
                    if stop == "after":
                        raise SystemExit
                elif args[0] == "nft":
                    return active

            replace = ingress.replace

            def interrupted(path, content):
                if path == snapshot:
                    raise OSError("snapshot unavailable")
                return replace(path, content)

            with patch.multiple(ingress, CONFIG=config, SNAPSHOT=snapshot, PORTS=roles, run=run):
                ingress.apply(22001, set(), False)
                previous = active
                # Die immediately after the kernel accepted the change, then again
                # just before a retry can restore the original table.
                stop = "after"
                with self.assertRaises(SystemExit):
                    ingress.apply(22001, {(443, "tcp")}, False)
                attempted = active
                self.assertNotEqual(attempted, previous)
                self.assertEqual(snapshot.read_text(), previous)
                active += "foreign"
                stop = "before"
                with self.assertRaises(RuntimeError):
                    ingress.apply(22001, set(), False)
                self.assertEqual(active, attempted + "foreign")
                active = attempted
                with self.assertRaises(SystemExit):
                    ingress.apply(22001, set(), False)
                stop = None
                ingress.apply(22001, set(), False)
                self.assertEqual(active, previous)
                self.assertFalse(snapshot.with_suffix(".pending").exists())
                with patch.object(ingress, "replace", side_effect=OSError), self.assertRaises(OSError):
                    ingress.apply(22001, {(443, "tcp")}, False)
                self.assertEqual(active, previous)
                for error in (subprocess.CalledProcessError(1, "nft"), KeyboardInterrupt()):
                    with patch.object(ingress, "live_rules", side_effect=[previous, error]), \
                            self.assertRaises(type(error)):
                        ingress.apply(22001, {(443, "tcp")}, False)
                    self.assertEqual(active, previous)
                with patch.object(ingress, "replace", interrupted), self.assertRaises(OSError):
                    ingress.apply(22001, {(443, "tcp")}, False)
                current = active
                self.assertNotEqual(previous, current)
                active += "foreign change"
                with self.assertRaises(RuntimeError):
                    ingress.apply(22001, set(), False)
                self.assertEqual(active, current + "foreign change")
                active = current
                ingress.apply(22001, set(), False)
                self.assertEqual(active, previous)
                self.assertEqual(snapshot.read_text(), previous)
                self.assertFalse(snapshot.with_suffix(".pending").exists())

    def test_install_enables_ufw_on_an_image_with_a_masked_unit(self):
        masked = {"ufw.service"}
        active = set()

        def run(*args, **kwargs):
            if args[:2] == ("systemctl", "unmask"):
                masked.difference_update(args[2:])
            if args[:3] == ("systemctl", "enable", "--now"):
                units = set(args[3:])
                if units & masked:
                    raise RuntimeError("ufw.service is masked")
                active.update(units)
            return ""

        with tempfile.TemporaryDirectory() as directory:
            defaults = Path(directory) / "ufw"
            defaults.write_text("IPV6=yes\n")
            with patch.object(ingress, "run", side_effect=run), \
                    patch.object(ingress, "CONFIG", Path(directory) / "setup-vps/ingress.nft"), \
                    patch.object(ingress, "Path", return_value=defaults), \
                    patch.object(ingress, "ufw_files", return_value=[]), \
                    patch.object(ingress, "ufw_settings"), \
                    patch.object(ingress, "replace"), \
                    patch.object(ingress, "verify"):
                ingress.apply(22001, set(), install=True)
        self.assertEqual(active, {"ufw.service", "setup-vps-ingress.service"})

    def test_stale_allow_removed_from_both_ufw_families_without_duplicate_blocks(self):
        for chain in ("ufw", "ufw6"):
            original = f"*filter\n:{chain}-after-input - [0:0]\n-A {chain}-after-input -i lo -j ACCEPT\nCOMMIT\n"
            old = ingress.ufw_rules(original, chain, 22001, {(443, "tcp"), (5300, "udp")})
            new = ingress.ufw_rules(old, chain, 22001, {(443, "tcp")})
            self.assertEqual(new, ingress.ufw_rules(new, chain, 22001, {(443, "tcp")}))
            self.assertIn(f"-A {chain}-after-input -p tcp --dport 22001 -j ACCEPT", new)
            self.assertNotIn("5300", new)
            self.assertIn("-i lo -j ACCEPT", new)

    def test_firewall_uses_only_managed_protocols_and_rejects_panel_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            published = Path(directory) / "published"
            published.write_text("443/tcp\n5300/udp\n")
            roles = {"ssh": 22001, "panel": 22002, "inbound": 443}
            self.assertEqual(ingress.vpn_ports(roles, published), {(443, "tcp"), (5300, "udp")})
            published.write_text("22002/tcp\n")
            with self.assertRaises(ValueError):
                ingress.vpn_ports(roles, published)

    def test_deny_policy_precedes_dnat_and_covers_ipv6_and_empty_vpn_list(self):
        rules = ingress.nft_rules(22001, set())
        self.assertIn("table inet setup_vps", rules)
        self.assertIn("hook prerouting priority -150; policy drop;", rules)
        self.assertIn("tcp dport { 22001 } accept", rules)
        self.assertIn("hook forward priority -10; policy drop;", rules)
        self.assertNotIn("ct original proto-dst", rules)


class RecoveryTests(unittest.TestCase):
    def test_resumed_snapshot_adds_original_boot_order_without_recapturing_live_firewall(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            order = root / "etc/systemd/system/nftables.service.d/90-setup-vps-order.conf"
            manifest = root / "firewall.json"
            manifest.write_text(json.dumps({"files": {"provider-file": None}, "table": "old live rules"}))
            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run") as run:
                ingress.save_firewall(root)
                saved = json.loads(manifest.read_bytes())
                self.assertIsNone(saved["files"][str(order)])
                order.parent.mkdir(parents=True)
                order.write_text("new installer order")
                ingress.save_firewall(root)
            run.assert_not_called()
            self.assertEqual(json.loads(manifest.read_bytes()), saved)
            self.assertEqual(saved["table"], "old live rules")

    def test_recovery_from_older_unsafe_snapshot_never_flushes_foreign_chains(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "etc/ufw/ufw.conf"
            conf.parent.mkdir(parents=True)
            conf.write_bytes(b"MANAGE_BUILTINS=yes\n")
            (root / "firewall.json").write_text(json.dumps({
                "files": {str(conf): ingress.file_record(conf)},
                "units": dict.fromkeys(ingress.FIREWALL_UNITS, False),
                "ufw": False, "table": "", "policies": {},
            }))
            calls = []

            def run(*args, **kwargs):
                calls.append(args)
                if args[0] == "/bin/sh":
                    return "yes\0"
                if args[:2] == ("systemctl", "show"):
                    return "LoadState=loaded\nActiveState=active\n"
                return "Status: inactive" if args == ("ufw", "status") else ""

            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                with self.assertRaisesRegex(ValueError, "MANAGE_BUILTINS"):
                    ingress.main("--restore", root)
            self.assertIn(("nft", "-f", "-"), calls)
            self.assertFalse(any(cmd[-1] == "ufw.service" and "stop" in cmd for cmd in calls))
            self.assertFalse(any(cmd[0] == "/lib/ufw/ufw-init" for cmd in calls))

    def test_hung_systemd_ufw_job_is_killed_before_replaying_kernel_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "etc/ufw/ufw.conf"
            conf.parent.mkdir(parents=True)
            conf.write_bytes(b"ENABLED=no\n")
            (root / "firewall.json").write_text(json.dumps({
                "files": {str(conf): ingress.file_record(conf)},
                "units": dict.fromkeys(ingress.FIREWALL_UNITS, False),
                "ufw": False, "table": "", "policies": {},
            }))
            calls = []

            def run(*args, **kwargs):
                calls.append(args)
                if args[:2] == ("systemctl", "show"):
                    return ("LoadState=loaded\nActiveState=active" if args[-1] == "ufw.service"
                            else "LoadState=not-found\nActiveState=inactive")
                if "stop" in args:
                    raise subprocess.CalledProcessError(124, args)
                if args[0] == "/bin/sh":
                    return "no\0"
                return "Status: inactive" if args == ("ufw", "status") else ""

            with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                with self.assertRaises(subprocess.CalledProcessError):
                    ingress.main("--restore", root)
            kill = next(i for i, args in enumerate(calls) if "kill" in args and args[-1] == "ufw.service")
            self.assertLess(kill, calls.index(("nft", "-f", "-")))

    def test_snapshot_uses_effective_ufw_configuration_before_any_firewall_operation(self):
        shell = shutil.which("sh")
        if not shell or not Path(shell).is_file():
            self.skipTest("a POSIX shell is required for UFW configuration files")
        for base, override, unsafe in (
            ("no", 'choice=yes\nMANAGE_BUILTINS="$choice"', True),
            ("yes", 'export MANAGE_BUILTINS="no"', False),
        ):
            with self.subTest(base=base), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                conf = root / "etc/ufw/ufw.conf"
                defaults = root / "etc/default/ufw"
                for path, content in ((defaults, "MANAGE_BUILTINS=" + base), (conf, override)):
                    path.parent.mkdir(parents=True)
                    path.write_bytes((content + "\n").encode())
                commands = []

                def run(*args, **kwargs):
                    if args[0] == "/bin/sh":
                        return subprocess.check_output([shell, *args[1:]], text=True)
                    commands.append(args[0])
                    if args[:2] == ("systemctl", "show"):
                        return "LoadState=loaded\nActiveState=inactive\n"
                    if args[0] == "iptables":
                        return "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P FORWARD DROP\n"
                    if args == ("ufw", "status"):
                        return "Status: inactive"
                    return ""

                with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(ingress, "run", run):
                    if unsafe:
                        with self.assertRaisesRegex(ValueError, "MANAGE_BUILTINS"):
                            ingress.save_firewall(root)
                        self.assertEqual(commands, [])
                    else:
                        ingress.save_firewall(root)
                self.assertEqual((root / "firewall.json").exists(), not unsafe)

    def test_hanging_rollback_commands_leave_time_for_file_and_kernel_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            conf = root / "etc/ufw/ufw.conf"
            conf.parent.mkdir(parents=True)
            conf.write_bytes(b"ENABLED=no\n")
            old = ingress.file_record(conf)
            conf.write_bytes(b"ENABLED=yes\n")
            (root / "firewall.json").write_text(json.dumps({
                "files": {str(conf): old}, "units": dict.fromkeys(ingress.FIREWALL_UNITS, False),
                "ufw": False, "table": "table inet setup_vps { }",
                "policies": {"iptables": {"INPUT": "ACCEPT"}}, "ufw_filter": {},
            }))
            for busy in ("systemctl", "/lib/ufw/ufw-init", "iptables"):
                with self.subTest(busy=busy):
                    conf.write_bytes(b"ENABLED=yes\n")
                    seen = []

                    def execute(argv, **kwargs):
                        args = list(argv)
                        bounded = any(Path(str(v)).name == "timeout" for v in args[:1])
                        if bounded:
                            # A hook child may ignore TERM after its parent exits.
                            self.assertIn("--signal=KILL", args)
                            args = args[3:]
                        seen.append(args[0])
                        if args[0] == busy:
                            self.assertTrue(bounded, f"{busy} would block the rollback indefinitely")
                            raise subprocess.CalledProcessError(124, args)
                        if args[:2] == ["systemctl", "show"]:
                            out = "LoadState=loaded\nActiveState=inactive\n"
                        elif args[0] == "/bin/sh":
                            out = "no\0"
                        else:
                            out = "Status: inactive" if args == ["ufw", "status"] else ""
                        return subprocess.CompletedProcess(args, 0, out)

                    with patch.object(ingress, "RECOVERY_ROOT", root), patch.object(subprocess, "run", execute):
                        with self.assertRaises(subprocess.CalledProcessError):
                            ingress.main("--restore", root)
                    self.assertEqual(conf.read_bytes(), b"ENABLED=no\n")
                    self.assertIn("nft", seen)
                    self.assertIn("iptables", seen)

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
                    if args[0] == "/bin/sh":
                        return "no\0"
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
                if args[0] == "/bin/sh":
                    return "no\0"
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
                    return "no\0/etc/ufw/network.conf"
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
                if args[0] == "/bin/sh":
                    return "no\0"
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
                if args[0] == "/bin/sh":
                    return "no\0"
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
            with patch.object(ingress, "Path", return_value=defaults), \
                    patch.object(ingress, "ufw_files", return_value=[]), \
                    patch.object(ingress, "ufw_settings"), \
                    patch.object(ingress, "replace", side_effect=lambda p, c, *rest: p.write_text(c)), \
                    patch.object(ingress, "CONFIG", Path(directory) / "rules"), \
                    patch.object(ingress, "SNAPSHOT", Path(directory) / "active"), \
                    patch.object(ingress, "run", side_effect=lambda *args, **kw: calls.append((args, defaults.read_text())) or ""), \
                    patch.object(ingress, "verify"):
                ingress.apply(22001, set(), True)
            sequence = [args for args, _ in calls]
            allow = ("ufw", "prepend", "allow", "22001/tcp")
            self.assertIn((allow, "IPV6=yes\n"), calls)
            self.assertLess(sequence.index(allow), sequence.index(("ufw", "--force", "enable")))
            self.assertIn(("systemctl", "--runtime", "unmask", "ufw.service"), sequence)


if __name__ == "__main__":
    unittest.main()
