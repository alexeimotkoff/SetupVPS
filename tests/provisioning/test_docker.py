"""Non-destructive planning, availability and reboot protocol regressions."""
import io
import os
import unittest
from unittest.mock import patch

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
