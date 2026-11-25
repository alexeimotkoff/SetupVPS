import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import provision


class StackNetworkTests(unittest.TestCase):
    template = (Path(__file__).resolve().parents[1] / "compose.yaml").read_text(encoding="utf8")

    def test_build_retries_only_a_layer_that_has_stopped_downloading(self):
        def transfer(size, seconds):
            return f"#8 sha256:{'a' * 64} {size} / 71.22MB {seconds:.1f}s\n"

        stalled = transfer("6.29MB", 12) + transfer("6.29MB", 193)
        stalled_again = transfer("6.29MB", 3) + transfer("6.29MB", 605)
        slow = (transfer("0B", 0) + transfer("0B", 900) + transfer("6.29MB", 901)
                + transfer("8.10MB", 1050) + transfer("9.13MB", 1200)
                + "#8 DONE 1400.2s\n#22 3500.0 compiling modules\n")
        cases = (([(slow, 0)], True, 0), ([(stalled, -15), (slow, 0)], True, 1),
                 ([(slow, 1)], False, 0), ([(stalled, -15), (stalled_again, -15)], False, 2))
        for attempts, success, stopped in cases:
            processes = []
            for output, code in attempts:
                process = MagicMock()
                process.__enter__.return_value = process
                process.stdout = io.StringIO(output)
                process.wait.return_value = code
                processes.append(process)
            with self.subTest(success=success, stopped=stopped), patch.object(provision, "event"), \
                    patch.object(provision.sys, "stderr", new_callable=io.StringIO), \
                    patch.object(provision, "COMPOSE_CLI", ("docker", "compose")), \
                    patch.object(provision.os, "killpg", create=True) as kill, \
                    patch.object(provision.subprocess, "Popen", side_effect=processes) as start:
                if success:
                    provision.build_panel_image(no_cache=True)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Docker"):
                        provision.build_panel_image(no_cache=True)
                self.assertEqual(kill.call_count, stopped)
                self.assertEqual(start.call_count, len(attempts))
                self.assertEqual(start.call_args.args[0][-3:], ("build", "--no-cache", "3xui"))

    def test_database_start_retries_a_timed_out_pull_but_reports_other_errors(self):
        for statuses, recreate, success in (([0], False, True), ([124, 0], True, True),
                                           ([137, 124], False, False), ([1], True, False)):
            with self.subTest(statuses=statuses), patch.object(provision, "event"), \
                    patch.object(provision, "wait_database") as health, \
                    patch.object(provision, "compose", side_effect=statuses) as compose:
                if success:
                    provision.start_database(recreate=recreate)
                    health.assert_called_once_with()
                else:
                    with self.assertRaisesRegex(RuntimeError, "PostgreSQL"):
                        provision.start_database(recreate=recreate)
                    health.assert_not_called()
                self.assertEqual(compose.call_count, len(statuses))
                for attempt, call in enumerate(compose.call_args_list):
                    expected = ("up", "-d", "--force-recreate", "postgres") if recreate else ("up", "-d", "postgres")
                    self.assertEqual(call.args, expected)
                    self.assertEqual(call.kwargs["timeout"], (600, 3600)[attempt])
                    self.assertEqual(call.kwargs["kill_after"], 15)

    def build(self, original):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "src").mkdir()
        (root / "src/Dockerfile").write_text("FROM node:26-alpine\nRUN npm ci\nRUN go build ./...\n")
        (root / "built").write_text(provision.COMMIT)
        path = root / "compose.yaml"
        path.write_text(original)
        def command(*args, **_):
            return provision.COMMIT if "rev-parse" in args else 0

        def compose(*args, **_):
            if "--format" in args:
                config = {}
                if "networks:\n" in path.read_text():
                    interface = "svps3xui0" if "svps3xui0" in path.read_text() else "custom-admin"
                    config = {"driver": "bridge", "driver_opts": {"com.docker.network.bridge.name": interface}}
                config["name"] = "3x-ui_ingress" if "name: 3x-ui_ingress" in path.read_text() else "3x-ui_default"
                config["ipam"] = {}
                service = {"networks": {"default": None}}
                return json.dumps({"networks": {"default": config},
                                   "services": {"3xui": service, "postgres": service}})
            return ""

        with patch.object(provision, "PROJECT", root), \
                patch.object(provision, "DATA", root), \
                patch.object(provision, "command", side_effect=command), \
                patch.object(provision, "compose", side_effect=compose), \
                patch.object(provision, "event"), \
                patch.object(provision, "start_panel"):
            provision.build_stack(self.template, {"db": "fixture"}, {"panel": 21001, "inbound": 21002})
        return path.read_text()

    def test_resumed_legacy_compose_gets_fixed_bridge_and_keeps_added_ports(self):
        legacy = self.template.partition("\nnetworks:\n")[0]
        legacy = legacy.replace("      # END", '      - "24443:24443/tcp"\n      # END')
        migrated = self.build(legacy)
        self.assertIn("com.docker.network.bridge.name: svps3xui0", migrated)
        self.assertIn('      - "24443:24443/tcp"', migrated)
        self.assertEqual(self.build(migrated), migrated)

    def test_custom_conflicting_bridge_is_reported(self):
        with self.assertRaisesRegex(RuntimeError, "svps3xui0"):
            self.build(self.template.replace("svps3xui0", "custom-admin"))

    def test_port_publications_cannot_confirm_an_unrelated_bridge(self):
        roles = {"ssh": 21000, "panel": 21001, "inbound": 21002}
        ports = {"21001/tcp": [{"HostIp": "127.0.0.1","HostPort": "21001"}],
                 "21002/tcp": [{"HostIp": "0.0.0.0","HostPort": "21002"}]}
        def command(*args, **_):
            if ".NetworkSettings.Ports" in str(args):
                return json.dumps(ports if args[-1] == "app" else {})
            if ".NetworkSettings.Networks" in str(args):
                return '{"3x-ui_default":{"NetworkID":"legacy"}}'
            return '{"Driver":"bridge","Options":{}}'
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(provision, "PROJECT", Path(tmp)), \
                patch.object(provision, "compose", side_effect=["app", "db"]), \
                patch.object(provision, "command", side_effect=command):
            with self.assertRaisesRegex(RuntimeError, "svps3xui0"):
                provision.check_publications(roles)
