import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ingress


class IngressTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
