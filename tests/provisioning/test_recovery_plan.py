"""Recovery must select an exact known build before changing provider access."""

import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import provision as host, provision_3xui as panel


class RecoveryPlanTests(unittest.TestCase):
    def test_release_selection_is_local_to_this_deployment(self):
        previous = host.ProvisionHost(panel, "3.11.0")
        self.assertEqual(previous.COMMIT, "c621ba9014a6aa21fd7c9ecf45655e44e24ebf13")
        self.assertEqual(previous.XRAY_VERSION, "26.10.21")
        self.assertEqual(previous.TAG, "v3.11.0")
        self.assertEqual(host.ProvisionHost(panel).VERSION, "3.12.0")
        with self.assertRaises(ValueError):
            host.ProvisionHost(panel, "latest")

    def test_recovery_checks_all_publications_and_preserves_provider_port(self):
        with patch.object(host, "docker_reserved_ports", return_value=set()), \
                socket.socket(type=socket.SOCK_DGRAM) as busy:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                busy.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            busy.bind(("0.0.0.0", 0))
            port = busy.getsockname()[1]
            plan = dict(ports=[[port, "udp"]], avoid=[port])
            with self.assertRaisesRegex(ValueError, str(port)):
                host.check_recovery_ports(plan, 22)
            with self.assertRaisesRegex(ValueError, "2222"):
                host.check_recovery_ports(dict(ports=[[2222, "tcp"]], avoid=[]), 2222)
        with patch.object(host, "docker_reserved_ports", return_value={port}):
            with self.assertRaisesRegex(ValueError, str(port)):
                host.check_recovery_ports(plan, 22)

    def test_automatic_management_ports_cannot_shadow_archived_inbounds(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(host, "docker_reserved_ports", return_value=set()), \
                patch.object(host.secrets, "randbelow", side_effect=[2, 3, 4, 5]):
            path = Path(folder) / "ports.json"
            result = host.assigned_ports(path, 22, 443, avoid={10003, 10004}, save=False)
            self.assertTrue({10003, 10004}.isdisjoint(result.values()))
            self.assertFalse(path.exists())

    def test_pinned_dependencies_do_not_need_the_latest_release_api(self):
        recipe = (b'FROM node\nRUN npm ci\nRUN go build -o build/x-ui main.go\n'
                  b'RUN ./DockerInit.sh "$TARGETARCH" "$TARGETVARIANT"\n')
        for version, tag in (("3.11.0", "1.16.1"), ("3.12.0", "1.17.0")):
            with self.subTest(version=version):
                services = host.ProvisionHost(panel, version)
                generated = services.panel_dockerfile(recipe).decode()
                self.assertIn("MTG_MULTI_VER=v" + tag, generated)
                self.assertIn("sha256sum -c -", generated)
                for arch in ("amd64", "arm64"):
                    with patch.object(services, "fetch_bytes", return_value=b"x") as fetch, \
                            patch.object(services, "preflight_build_resources"), \
                            patch.object(services, "preflight_external_sources"):
                        app = panel.Application(services, {"state": {}, "recovery": {"version": version}},
                                                "debian", "bookworm", arch)
                        app.preflight_sources()
                        self.assertEqual(fetch.call_args.args[0].full_url,
                                         f"https://github.com/mhsanaei/mtg-multi/releases/download/v{tag}/"
                                         f"mtg-multi-{tag}-linux-{arch}.tar.gz")
                        self.assertEqual(fetch.call_args.args[0].get_header("Range"), "bytes=0-0")
