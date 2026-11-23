import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import provision
import setup_vps


class OsCompatibilityTests(unittest.TestCase):
    def test_bootstrap_checks_full_python_before_deciding_to_install(self):
        before_install = setup_vps.BOOTSTRAP_SH.split("apt-get -q update", 1)[0]
        probe = re.search(r"/usr/bin/python3 -I -c '([^']+)'", before_install)
        self.assertIsNotNone(probe, "Bootstrap must detect the minimal interpreter")
        minimal = "import sys; sys.modules['secrets'] = None; " + probe[1]
        result = subprocess.run([sys.executable, "-IB", "-c", minimal], capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"secrets", result.stderr)
        subprocess.run([sys.executable, "-IB", "-c", probe[1]], check=True)

    def test_ubuntu_enables_distribution_component_only_when_needed(self):
        candidates = {"fail2ban": None, "qrencode": None}
        calls = []

        def command(*args, **kwargs):
            calls.append(args)
            if args[0] == "add-apt-repository":
                candidates.update(fail2ban="1.0", qrencode="4.0")
            return ""

        with (
            patch.object(provision, "update_apt_indexes"),
            patch.object(provision, "event"),
            patch.object(provision, "apt_candidate", side_effect=lambda p: candidates.get(p, "1")),
            patch.object(provision, "command", side_effect=command),
            patch.object(provision.shutil, "which", return_value="/usr/bin/tool"),
        ):
            for _ in range(2):
                provision.preflight_os_packages("ubuntu", "noble")
        self.assertEqual(
            [c for c in calls if c[0] == "add-apt-repository"],
            [("add-apt-repository", "-y", "-n", "universe")],
        )

    def test_missing_universe_packages_after_enabling_stop_preflight(self):
        with (
            patch.object(provision, "update_apt_indexes"),
            patch.object(provision, "event"),
            patch.object(provision, "apt_candidate", return_value=None),
            patch.object(provision, "command", return_value=0),
            patch.object(provision.shutil, "which", return_value="/usr/bin/tool"),
            self.assertRaisesRegex(RuntimeError, "qrencode"),
        ):
            provision.preflight_os_packages("ubuntu", "jammy")

    def test_clean_focal_preflight_simulates_matching_suite_docker_packages(self):
        version = "5:28.1.1-1~ubuntu.20.04~focal"
        with (
            patch.object(provision, "update_apt_indexes"),
            patch.object(provision, "event") as event,
            patch.object(provision, "apt_candidate", side_effect=lambda p: version if p == "docker-ce" else "1"),
            patch.object(provision, "installed", return_value=True),
            patch.object(provision.shutil, "which", return_value=None),
            patch.object(provision, "docker_packages", return_value=["docker-ce"]) as choose,
            patch.object(provision, "command", side_effect=lambda *a, **k: (
                "arm64" if a[0] == "dpkg" else ""
            )) as run,
        ):
            provision.preflight_os_packages("ubuntu", "focal")
        choose.assert_called_once_with("ubuntu", "focal", "arm64", "", None, False)
        self.assertTrue(any(version in c.kwargs.get("info", "") for c in event.call_args_list))
        self.assertTrue(any(c.args[:3] == ("apt-get", "-s", "install") and "docker-ce" in c.args
                            for c in run.call_args_list))

    def test_existing_swap_device_of_two_gib_skips_new_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with (
                patch.object(provision, "DATA", root),
                patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")),
                patch.object(provision, "command", return_value=str(2 * 1024**3 - 65536)),
            ):
                provision.create_swap()
            self.assertEqual(list(root.iterdir()), [])

    def test_inactive_unowned_file_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            swap = root / "swapfile"
            swap.write_bytes(b"provider file")
            with (
                patch.object(provision, "DATA", root),
                patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")),
                patch.object(provision, "command", return_value=""),
                self.assertRaisesRegex(RuntimeError, "not active"),
            ):
                provision.create_swap()
            self.assertEqual(swap.read_bytes(), b"provider file")

    def test_btrfs_retry_sets_nocow_on_empty_owned_file_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            swap = root / "swapfile"
            swap.write_bytes(b"previous failed attempt")
            stat = swap.stat()
            (root / "swap-owned.json").write_text(json.dumps({"id": [stat.st_dev, stat.st_ino]}))
            (root / "etc").mkdir()
            (root / "etc/fstab").write_text("")
            calls = []

            def command(*args, **kwargs):
                if args[0] == "findmnt":
                    return "btrfs"
                if args[0] == "chattr":
                    self.assertEqual(swap.stat().st_size, 0)
                calls.append(args[0])
                return ""

            def dd(*args, **kwargs):
                self.assertIn("chattr", calls)
                raise RuntimeError("simulated interruption")

            with (
                patch.object(provision, "DATA", root),
                patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")),
                patch.object(provision, "command", side_effect=command),
                patch.object(provision.subprocess, "run", side_effect=dd),
                self.assertRaisesRegex(RuntimeError, "simulated interruption"),
            ):
                provision.create_swap()
