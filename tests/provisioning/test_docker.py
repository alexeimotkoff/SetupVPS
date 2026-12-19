"""Non-destructive planning, availability and reboot protocol regressions."""
import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from setupvps import availability
from setupvps.server import ingress, provision as server


class DockerTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, SETUPVPS_LANGUAGE="en")
        env.start()
        self.addCleanup(env.stop)

    def test_idle_running_and_vendor_engines_do_not_start_or_fetch_docker(self):
        for version in ("29.1", "vendor", ""):
            with patch.object(server.shutil, "which", return_value="/usr/bin/docker"), \
                    patch.object(server, "command", return_value=0) as run, \
                    patch.object(server, "engine_version", return_value=version), \
                    patch.object(server, "apt_candidate", side_effect=AssertionError), \
                    patch.object(server, "find_compose", side_effect=AssertionError):
                plan, engine, cli = server.select_docker_packages(
                    "debian", "trixie", "amd64", None, start_service=True, standalone=True)
                self.assertEqual(plan, [])
                self.assertTrue(engine)
                self.assertIsNone(cli)
                self.assertFalse(any(c.args[1] in ("start", "restart") for c in run.call_args_list))

    def test_stopped_engine_starts_once_and_probe_failure_never_reinstalls(self):
        def command(*args, **kwargs):
            return 3 if args[1] == "is-active" else 0
        with patch.object(server.shutil, "which", return_value="/usr/bin/docker"), \
                patch.object(server, "command", side_effect=command) as run, \
                patch.object(server, "engine_version", side_effect=RuntimeError("probe")), \
                patch.object(server, "docker_packages", side_effect=AssertionError):
            with self.assertRaisesRegex(RuntimeError, "probe"):
                server.select_docker_packages("debian", "trixie", "amd64", None,
                                              start_service=True, standalone=True)
            self.assertEqual(sum("start" in c.args for c in run.call_args_list), 1)

    def test_missing_plugins_cannot_replace_distro_engine(self):
        with patch.object(server, "installed", side_effect=lambda n: n == "docker.io"), \
                patch.object(server, "apt_candidate", return_value=None), \
                patch.object(server, "add_docker_repository", side_effect=AssertionError):
            with self.assertRaises(RuntimeError):
                server.docker_packages("debian", "trixie", "amd64", "29", None, False)
        for plan in ("Remv docker.io", "Inst containerd [1] (2 repo)", "Inst docker-ce [1] (2 repo)"):
            with self.assertRaises(RuntimeError):
                server.check_docker_replacements(plan, ["docker-buildx"], "29")

    def test_runtime_changes_include_port_health_restart_and_container_loss(self):
        base = {"id": dict(status="running", health="healthy", restarts=0, ports={"80/tcp": [1234]})}
        for change in (dict(health="unhealthy"), dict(status="exited"), dict(restarts=1), dict(ports={}), None):
            after = {} if change is None else {"id": dict(base["id"], **change)}
            with self.assertRaises(RuntimeError):
                server.compare_workloads(base, after)
        base["id"]["health"] = "unhealthy"
        server.compare_workloads(base, base)

    def test_baseline_failed_unverified_and_service_loss_are_distinct(self):
        self.assertIsNone(availability.check_reachability({}, {}))
        self.assertIsNone(availability.check_reachability({80: False}, {80: False}))
        for result in ({80: False}, {80: None}, {}):
            with self.assertRaises(ValueError):
                availability.check_reachability({80: True}, result)

    def test_shared_ingress_restricts_only_managed_bridge(self):
        rules = ingress.scoped_rules(22222, {(443, "tcp"), (123, "udp")}, panel=27890)
        self.assertNotIn("policy drop", rules)
        self.assertNotIn("docker0", rules)
        self.assertIn('oifname "svps3xui0" drop', rules)
        self.assertIn("ct status dnat", rules)
        self.assertIn("27890", rules)

    def test_exact_consent_requires_saved_state_and_choice(self):
        for data in (b"", b"REBOOT OK\n", b"STATE SAVED\n", b"STATE SAVED\nDEFER\n",
                     b"STATE SAVED\nOK\n", b"REBOOT NOW\n"):
            self.assertFalse(server.reboot_consent(io.BytesIO(data)))
        self.assertTrue(server.reboot_consent(io.BytesIO(b"STATE SAVED\nREBOOT NOW\n")))

    def test_running_listener_loss_latches_until_setup_stops(self):
        with socket.socket() as service:
            service.bind(("127.0.0.1", 0))
            service.listen(2)
            port = service.getsockname()[1]
            with self.assertRaisesRegex(ValueError, "became unreachable|Missing check"):
                with availability.ServiceChecks("127.0.0.1", [port], Mock()) as checks:
                    self.assertTrue(checks.baseline[port])
                    service.close()
                    checks.workers[0].join(4)
                    self.assertFalse(checks.workers[0].is_alive())
                    checks.check()
        self.assertIsNone(availability.CURRENT.get())

    def test_no_approval_no_network_and_stale_sample_stops_before_acknowledgement(self):
        with patch.object(socket, "create_connection", side_effect=AssertionError):
            with availability.ServiceChecks("192.0.2.1", [], Mock()) as checks:
                checks.check()
                self.assertIsNone(availability.CURRENT.get())
        process = Mock()
        with patch.object(availability.ServiceChecks, "probe", return_value=True):
            with self.assertRaisesRegex(ValueError, "Missing check"):
                with availability.ServiceChecks("192.0.2.1", [443], Mock()) as checks:
                    checks.last[443] = -1
                    availability.respond(process)
        process.stdin.write.assert_not_called()

    def test_reassignment_requires_a_pending_role_and_contiguous_history(self):
        old = {"ssh": 22001, "panel": 22002, "inbound": 443}
        state = {"ports": dict(old, local=22003), "app_status": {"3x-ui": "pending"}}
        request = {"vpn_port": 443, "app_modules": {"3x-ui": "source"}}
        new = dict(old, inbound=24001)
        history = [["inbound", 443, 24001]]
        for changes in (None, [["ssh", 22001, 24001]], [["inbound", 1443, 24001]], [["inbound", 443, 22003]]):
            with self.assertRaises(ValueError):
                availability.verify_port_changes(state, new, request, changes, Mock())
        for unsafe in (dict(request, recovery={"version": "3.12.0"}), dict(request, app_modules={})):
            with self.assertRaises(ValueError):
                availability.verify_port_changes(state, new, unsafe, history, Mock())
        with self.assertRaises(ValueError):
            availability.verify_port_changes(dict(state, app_status={"3x-ui": "verified"}), new, request, history, Mock())
        log = Mock()
        availability.verify_port_changes(state, new, request, history, log)
        state["ports"].update(new)
        availability.verify_port_changes(state, new, request, history, log)
        log.note.assert_called_once()
        with self.assertRaises(ValueError):
            availability.verify_port_changes(state, dict(new, ssh=24555), request, history, log)

    def test_lost_port_acknowledgement_replays_same_choice_before_publishing(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(server, "DATA", Path(folder)), patch.object(server, "PROJECT", Path(folder) / "panel"), \
                patch.object(server, "event"), patch.object(server, "probe_port"), \
                patch.object(server, "docker_reserved_ports", return_value={443}), \
                patch.object(server.secrets, "randbelow", side_effect=[1000, 1001, 1002]) as rng:
            request = {"state": {"apps": ["3x-ui"]}, "vpn_port": 443}
            record = {"apps": ["3x-ui"], "app_status": {"3x-ui": "pending"}}
            roles = ["ssh", "panel", "inbound"]
            with patch.object(server.sys, "stdin", SimpleNamespace(buffer=io.BytesIO())):
                with self.assertRaisesRegex(RuntimeError, "confirm"):
                    server.reserve_ports(request, record, roles, 22)
            journal = server.DATA / "applications.json"
            record = json.loads(journal.read_text())
            self.assertEqual(record["port_update"]["new"]["inbound"], 11001)
            with patch.object(server.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n"))):
                result = server.reserve_ports(request, record, roles, 22)
            self.assertEqual(rng.call_count, 3)
            self.assertEqual(result, json.loads((server.DATA / "ports.json").read_text()))
            self.assertNotIn("port_update", json.loads(journal.read_text()))

    def test_late_docker_race_is_bounded_and_never_renumbers_a_started_panel(self):
        from setupvps.server import provision_3xui
        ports = {"ssh": 21111, "panel": 23333, "inbound": 24444}
        host = server.ProvisionHost(provision_3xui)
        with tempfile.TemporaryDirectory() as directory:
            host.PROJECT = Path(directory)
            host.command = Mock(side_effect=["other", '{"80/tcp":[{"HostPort":"24444"}]}'] * 4)
            host.reassign = Mock()
            with self.assertRaisesRegex(ValueError, "already publishes"):
                host.check_stack_ports(ports)
            self.assertEqual(host.reassign.call_count, 3)
        handler = SimpleNamespace(request={}, configured=lambda: True)
        with patch.object(server, "command", return_value=""), patch.object(server, "commit_ports") as save:
            with self.assertRaisesRegex(ValueError, "saved port"):
                server.repair_publication(handler, {}, ports, True, {24444})
            save.assert_not_called()

    def test_boot_allows_reordered_bindings_but_not_new_exposure(self):
        loopback = {"HostIp": "127.0.0.1", "HostPort": "9000"}
        ipv6 = {"HostIp": "::1", "HostPort": "9000"}
        def bindings(*rows):
            return server.binding_snapshot({"8000/tcp": list(rows)})
        self.assertEqual(bindings(loopback, ipv6), bindings(ipv6, loopback))
        self.assertNotEqual(bindings(loopback), bindings(dict(loopback, HostIp="0.0.0.0")))

    def test_only_the_default_bridge_id_can_change_across_a_verified_boot(self):
        row = dict(status="running", health="healthy", policy="always", ports={}, configured={},
                   networks={"bridge": "old", "services": "fixed"})
        before = {"worker": row}
        after = {"worker": dict(row, networks={"bridge": "new", "services": "fixed"})}
        server.compare_workloads(before, after, rebooted=True)
        with self.assertRaisesRegex(RuntimeError, "networks"):
            server.compare_workloads(before, after)
        for networks in ({"bridge": "new"}, {"services": "fixed"}, {"bridge": "", "services": "fixed"},
                         {"bridge": "new", "services": "other"}, {**row["networks"], "extra": "other"}):
            with self.subTest(networks=networks), self.assertRaisesRegex(RuntimeError, "networks"):
                server.compare_workloads(before, {"worker": dict(row, networks=networks)}, rebooted=True)
        for change in (dict(status="exited"), dict(health="unhealthy"), dict(ports={"80/tcp": []}), dict(policy="no")):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                server.compare_workloads(before, {"worker": dict(after["worker"], **change)}, rebooted=True)

    def test_host_dnat_without_sockets_is_not_a_docker_reassignment(self):
        rule = {"rule": {"expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                       "right": {"set": [443, 8443]}}}, {"dnat": {"addr": "192.0.2.2"}}]}}
        ipv6 = "-A PREROUTING -p udp -m udp --dport 443 -j DNAT --to-destination [2001:db8::1]:443"
        with patch.object(server.shutil, "which", return_value="tool"), \
                patch.object(server, "command", side_effect=[json.dumps({"nftables": [rule]}), "", ipv6]):
            self.assertEqual(server.firewall_state(), (True, {"tcp": {443, 8443}, "udp": {443}}))
        with tempfile.TemporaryDirectory() as folder, patch.object(server, "event"), \
                patch.object(server, "docker_reserved_ports", return_value=set()), \
                patch.object(server, "forwarded_ports", return_value={443}), patch.object(server, "probe_port"):
            with self.assertRaisesRegex(ValueError, "reserve VPN port"):
                server.assigned_ports(Path(folder) / "ports.json", 22, 443)

    def test_foreign_compose_project_and_network_stop_before_mutation(self):
        host = {"Name": "/3xui_app", "Config": {"Labels": {}}, "Id": "foreign"}
        net = {"Name": "3x-ui_default", "Labels": {}, "Options": {}}
        with tempfile.TemporaryDirectory() as directory, patch.object(server, "PROJECT", Path(directory)):
            for replies, rows in ((["foreign"], [[host]]), (["", "network"], [[], [net]])):
                with patch.object(server, "command", side_effect=replies) as run, \
                        patch.object(server, "inspect_objects", side_effect=rows):
                    with self.assertRaisesRegex(RuntimeError, "Unrelated 3x-ui"):
                        server.workload_snapshot(True)
                    self.assertTrue(all(call.args[1] in ("ps", "network") for call in run.call_args_list))
