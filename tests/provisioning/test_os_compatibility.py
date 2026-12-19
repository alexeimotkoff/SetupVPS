import contextlib
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps.server import provision
from setupvps import installer


class OsCompatibilityTests(unittest.TestCase):
    def test_bootstrap_checks_full_python_before_deciding_to_install(self):
        before_install = installer.BOOTSTRAP_SH.split("if ! python_ready 2>/dev/null; then", 1)[0]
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

        with patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "event"), \
                patch.object(provision, "select_docker_packages", return_value=([], "", None)), \
                patch.object(provision, "apt_candidate", side_effect=lambda p: candidates.get(p, "1")), \
                patch.object(provision, "command", side_effect=command), \
                patch.object(provision.shutil, "which", return_value="/usr/bin/tool"):
            for _ in range(2):
                provision.preflight_os_packages("ubuntu", "noble")
        self.assertEqual(
            [c for c in calls if c[0] == "add-apt-repository"],
            [("add-apt-repository", "-y", "-n", "universe")],
        )

    def test_missing_universe_packages_after_enabling_stop_preflight(self):
        with patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "event"), \
                patch.object(provision, "apt_candidate", return_value=None), \
                patch.object(provision, "command", return_value=0), \
                patch.object(provision.shutil, "which", return_value="/usr/bin/tool"), \
                self.assertRaisesRegex(RuntimeError, "qrencode"):
            provision.preflight_os_packages("ubuntu", "jammy")

    def test_clean_focal_preflight_simulates_matching_suite_docker_packages(self):
        version = "5:28.1.1-1~ubuntu.20.04~focal"
        with patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "event") as event, \
                patch.object(provision, "apt_candidate", side_effect=lambda p: version if p == "docker-ce" else "1"), \
                patch.object(provision, "installed", return_value=True), \
                patch.object(provision.shutil, "which", return_value=None), \
                patch.object(provision.Path, "exists", return_value=False), \
                patch.object(provision, "docker_packages", return_value=["docker-ce"]) as choose, \
                patch.object(provision, "command", side_effect=lambda *a, **k: (
                    "arm64" if a[0] == "dpkg" else ""
                )) as run:
            provision.preflight_os_packages("ubuntu", "focal")
        choose.assert_called_once_with("ubuntu", "focal", "arm64", "", None, False)
        self.assertTrue(any(version in c.kwargs.get("info", "") for c in event.call_args_list))
        self.assertTrue(any(c.args[:3] == ("apt-get", "-s", "install") and "docker-ce" in c.args
                            for c in run.call_args_list))

    def test_installed_project_chooses_compose_by_reading_it_without_a_version_command(self):
        for plugin_works in (True, False):
            calls = []

            def command(*args, **kwargs):
                calls.append(args)
                self.assertIn(provision.PROJECT / "compose.yaml", args)
                self.assertIn(args[-1], ("json", "-q"))
                if args[0] == "docker" and not plugin_works:
                    raise RuntimeError("unusable plugin")

            with self.subTest(plugin_works=plugin_works), patch.dict(os.environ), \
                    patch.object(provision, "COMPOSE_CLI", ()), patch.object(provision, "event"), \
                    patch.object(provision.shutil, "which", return_value="/usr/bin/tool"), \
                    patch.object(provision, "command", side_effect=command):
                provision.use_installed_compose()
                expected = ("docker", "compose") if plugin_works else ("docker-compose",)
                self.assertEqual(provision.COMPOSE_CLI, expected)
                self.assertEqual([cmd[-1] for cmd in calls], (["json"] if not plugin_works else []) + ["json", "-q"])

    def test_working_compose_with_no_release_metadata_needs_no_replacement_package(self):
        def command(*args, **kwargs):
            if args[:2] == ("docker", "version"):
                return "29.0.0"
            if args[:3] == ("docker", "compose", "version"):
                raise RuntimeError("no release metadata")
            return 0

        with patch.dict(os.environ), patch.object(provision, "event"), \
                patch.object(provision.shutil, "which", side_effect=lambda name: name if name == "docker" else None), \
                patch.object(provision, "command", side_effect=command), \
                patch.object(provision, "apt_candidate", side_effect=AssertionError("unexpected package lookup")), \
                patch.object(provision, "installed", return_value=False):
            packages, _, _ = provision.select_docker_packages("debian", "trixie", "amd64", "services: {}",
                                                              start_service=False)
            self.assertEqual(packages, [])

    def test_client_only_preflight_plans_missing_engine_compose_and_buildx(self):
        parsed = []

        def command(*args, **kwargs):
            if args[0] == "systemctl":
                self.assertIn(args[1], ("cat", "is-active"))
                return 0 if args[1] == "cat" else 3
            if args[:3] == ("docker", "compose", "version"):
                return "2.0.0"
            if args[:2] == ("docker", "compose"):
                self.assertIn("config", args)
                self.assertEqual(args[args.index("-f") + 1].read_text(), "services: {}")
                parsed.append(True)
                raise RuntimeError("unknown flag: --format")
            if args[:2] == ("docker", "buildx"):
                return 1
            if args[0] == "dpkg":
                return "amd64"
            if args[0] == "apt-get":
                return ""
            self.fail(f"Unexpected command: {args}")

        candidates = {"docker.io": "28.2.2", "docker-compose-v2": "2.38", "docker-buildx": "0.21"}
        with patch.dict(os.environ), \
                patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "event"), \
                patch.object(provision, "installed", side_effect=lambda p: p == "ca-certificates"), \
                patch.object(provision, "apt_candidate", side_effect=candidates.get), \
                patch.object(provision.shutil, "which", side_effect=lambda t: "/usr/bin/docker" if t == "docker" else None), \
                patch.object(provision.Path, "exists", return_value=False), \
                patch.object(provision, "command", side_effect=command) as run:
            provision.preflight_os_packages("debian", "trixie", template="services: {}")
        self.assertEqual(parsed, [True])
        self.assertTrue(any(c.args[0] == "apt-get" and "-s" in c.args and
                            set(candidates).issubset(c.args) for c in run.call_args_list))

    def test_preflight_checks_running_local_engine_and_installer_compose_template(self):
        template = (Path(provision.__file__).parent / "compose.yaml").read_text(encoding="utf-8")
        probed = []

        def command(*args, **kwargs):
            if args[0] == "systemctl":
                self.assertIn(args[1], ("cat", "is-active"))
                return 0
            if args[:2] == ("docker", "version"):
                self.assertEqual(os.environ.get("DOCKER_HOST"), "unix:///var/run/docker.sock")
                self.assertNotIn("DOCKER_CONTEXT", os.environ)
                return "28.4.0"
            if args[:3] == ("docker", "compose", "version"):
                return "2.39.0"
            if args[:2] == ("docker", "compose"):
                self.assertEqual(args[args.index("-f") + 1].read_text(), template)
                probed.append("config" if "config" in args else args[-2])
                return 0
            if args[:2] == ("docker", "buildx"):
                return 0
            if args[0] == "dpkg":
                return "amd64"
            if args[0] == "apt-get":
                self.assertTrue("-s" in args or "--download-only" in args)
                return ""
            self.fail(f"Unexpected command: {args}")

        with patch.dict(os.environ, {"DOCKER_CONTEXT": "foreign", "DOCKER_HOST": "tcp://example.test"}), \
                patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "event"), \
                patch.object(provision, "apt_candidate", side_effect=AssertionError("unneeded package")), \
                patch.object(provision, "installed", return_value=True), \
                patch.object(provision.shutil, "which", side_effect=lambda t: t if t == "docker" else None), \
                patch.object(provision, "command", side_effect=command):
            provision.preflight_os_packages("debian", "trixie", template=template)
        self.assertEqual(probed, ["config", "ps"])

    def test_stopped_compatible_engine_does_not_require_archived_packages_or_use_the_socket(self):
        parsed = []

        def command(*args, **kwargs):
            if args[:2] == ("systemctl", "cat"):
                return 0
            if args[:2] == ("systemctl", "is-active"):
                return 3
            if args == ("dockerd", "--version"):
                return "Docker version 28.1.1, build 4eba377"
            if args[:3] == ("docker", "compose", "version"):
                return "2.35.1"
            if args[:2] == ("docker", "compose"):
                self.assertIn("config", args)
                self.assertNotEqual(os.environ.get("DOCKER_HOST"), "unix:///var/run/docker.sock")
                parsed.append(args[args.index("-f") + 1].read_text())
                return 0
            if args[:2] == ("docker", "buildx"):
                return 0
            if args[0] == "apt-get":
                self.assertTrue("-s" in args or "--download-only" in args)
                self.assertNotIn("docker-ce", args)
                return ""
            self.fail(f"Unexpected command while docker.service is stopped: {args}")

        with patch.dict(os.environ), \
                patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "apt_candidate", side_effect=AssertionError("unneeded APT package")), \
                patch.object(provision, "event"), \
                patch.object(provision.shutil, "which", side_effect=lambda t: t if t in ("docker", "dockerd") else None), \
                patch.object(provision, "command", side_effect=command):
            provision.preflight_os_packages("debian", "trixie", "amd64", "services: {}")
        self.assertEqual(parsed, ["services: {}"])

    def test_firewall_bootstrap_requests_only_missing_tools(self):
        cases = (({"nft"}, ("ufw",), True), ({"ufw"}, ("nftables",), True),
                 (set(), ("ufw", "nftables"), True), ({"nft", "ufw"}, (), True),
                 ({"nft"}, ("ufw",), False))
        for tools, packages, provide_tools in cases:
            with self.subTest(tools=tools, provide_tools=provide_tools), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                (root / "etc").mkdir()
                (root / "etc/os-release").write_text("ID=debian\nVERSION_CODENAME=trixie\n")
                (root / "proc").mkdir()
                (root / "proc/meminfo").write_text("MemTotal: 8388608 kB\n")
                (root / "run/systemd/system").mkdir(parents=True)
                req = {"state": {"username": "operator", "root": "s" * 36, "user_password": "p" * 36,
                                 "installation": "test"}, "bootstrap_user": "root", "initial_port": 22,
                       "pub": "ssh-ed25519 AAAA", "compose_yaml": "services: {}"}
                linux = {"pwd": SimpleNamespace(getpwall=list), "grp": SimpleNamespace(getgrall=list),
                         "fcntl": SimpleNamespace(flock=lambda *_: None, LOCK_EX=2, LOCK_NB=4)}
                available = tools | {"apt-get", "dpkg", "systemctl"}

                def command(*args, **kwargs):
                    if args[0] == "dpkg":
                        return "amd64"
                    if "apt-get" in args and "--no-download" in args and "install" in args and provide_tools:
                        available.update("nft" if p == "nftables" else p for p in args[args.index("install") + 1:])
                    return ""

                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.dict(sys.modules, linux))
                    stack.enter_context(patch.dict(os.environ))
                    stack.enter_context(patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")))
                    stack.enter_context(patch.multiple(provision, DATA=root / "state", PROJECT=root / "stack"))
                    stack.enter_context(patch.object(provision.os, "geteuid", return_value=0, create=True))
                    stack.enter_context(patch.object(provision.os, "umask"))
                    stack.enter_context(patch.object(provision, "event"))
                    stack.enter_context(patch.object(provision, "assigned_ports", return_value={}))
                    stack.enter_context(patch.object(provision.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n"))))
                    stack.enter_context(patch.object(provision.shutil, "which", side_effect=available.__contains__))
                    stack.enter_context(patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext))
                    dns = stack.enter_context(patch.object(provision, "ensure_resolved"))
                    preflight = stack.enter_context(patch.object(
                        provision, "preflight_os_packages", side_effect=lambda *_: dns.assert_called_once_with(),
                    ))
                    stack.enter_context(patch.object(provision, "preflight_external_sources"))
                    switch = stack.enter_context(patch.object(provision, "prepare_ssh", return_value=False))
                    run = stack.enter_context(patch.object(provision, "command", side_effect=command))
                    if not provide_tools:
                        stack.enter_context(self.assertRaisesRegex(RuntimeError, "ufw"))
                    provision.deploy(req)
                self.assertEqual(switch.called, provide_tools)
                for flag in ("--download-only", "--no-download"):
                    calls = [c.args for c in run.call_args_list if "apt-get" in c.args and flag in c.args]
                    self.assertEqual([cmd[cmd.index("install") + 1:] for cmd in calls], [packages] if packages else [])
                self.assertIn(req["compose_yaml"], (*preflight.call_args.args, *preflight.call_args.kwargs.values()))

    def test_apt_hook_checks_actual_transitive_firewall_change_before_dpkg(self):
        with patch.object(provision, "command") as run:
            provision.install_before_ssh("ufw")
        args = run.call_args.args
        self.assertIn("NEEDRESTART_SUSPEND=1", args)
        self.assertIn("--no-remove", args)
        self.assertIn("--no-upgrade", args)
        guard = next(arg.split("=", 1)[1] for arg in args if arg.startswith("DPkg::Pre-Install-Pkgs::="))
        cases = (("installed", True, ["ufw"], True),
                 ("installed", True, ["ufw", "nftables"], False),
                 ("config-files", True, ["nftables"], False),
                 ("not-installed", False, ["ufw", "nftables"], True))
        for status, active, packages, allowed in cases:
            def command(argv, **kwargs):
                if argv[0] == "dpkg-query":
                    return subprocess.CompletedProcess(argv, 1, f"nftables {status}\n")
                self.assertEqual(argv, ["systemctl", "is-active", "--quiet", "nftables.service"])
                return subprocess.CompletedProcess(argv, 0 if active else 3)

            archives = "".join(f"/var/cache/apt/archives/{p}_1.1_all.deb\n" for p in packages)
            with self.subTest(status=status, active=active, packages=packages), \
                    patch.object(sys, "stdin", io.StringIO(archives)), \
                    patch.object(subprocess, "run", side_effect=command), \
                    patch.object(subprocess, "check_output", side_effect=packages), \
                    contextlib.nullcontext() if allowed else self.assertRaisesRegex(SystemExit, "nftables"):
                exec(shlex.split(guard)[-1], {})

    def test_existing_swap_device_of_two_gib_skips_new_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(provision, "DATA", root), \
                    patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                    patch.object(provision, "command", return_value=f"/dev/vdb {2 * 1024**3 - 65536}"), \
                    patch.object(provision.mmap, "PAGESIZE", 65536), \
                    patch.object(provision, "physical_memory", return_value=1024**3):
                provision.create_swap()
            self.assertEqual(list(root.iterdir()), [])

    def test_occupied_or_reserved_swapfile_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            swap = root / "swapfile"
            swap.write_bytes(b"provider file")
            (root / "etc").mkdir()
            fstab = root / "etc/fstab"
            fstab.write_text("")
            with patch.object(provision, "DATA", root), \
                    patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                    patch.object(provision, "command", return_value=""), \
                    patch.object(provision.shutil, "disk_usage", return_value=SimpleNamespace(free=4 * 1024**3)), \
                    patch.object(provision, "physical_memory", return_value=1024**3):
                self.assertEqual(provision.planned_swap(), "/swapfile.setup-vps")
                self.assertEqual(swap.read_bytes(), b"provider file")
                swap.unlink()
                fstab.write_text("/swapfile none swap sw 0 0\n")
                self.assertEqual(provision.planned_swap(), "/swapfile.setup-vps")

    def test_small_provider_swap_is_supplemented_and_only_ours_is_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            provider = root / "swapfile"
            provider.write_bytes(b"provider-owned")
            (root / "etc").mkdir()
            fstab = root / "etc/fstab"
            fstab.write_text("/swapfile none swap sw 0 0\n")
            active = {"/swapfile": 256 * 1024}
            size = 2 * 1024**2
            def command(*args, **kwargs):
                if "--show=NAME" in args:
                    return "\n".join(active)
                if "--show=SIZE" in args:
                    return "\n".join(map(str, active.values()))
                if args[0] == "swapon" and str(args[1]).startswith("--show="):
                    return "\n".join(f"{k} {v}" for k, v in active.items())
                if args[0] == "findmnt":
                    return "ext4"
                if args[0] == "swapon":
                    self.assertEqual(args[1].stat().st_size, size)
                    active["/" + args[1].name] = size - 4096
                if args[0] == "swapoff":
                    del active["/" + args[1].name]
                return ""
            with patch.object(provision, "DATA", root), \
                    patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                    patch.object(provision, "SWAP_SIZE", size), \
                    patch.object(provision, "physical_memory", return_value=512 * 1024**2, create=True), \
                    patch.object(provision, "command", side_effect=command), \
                    patch.object(provision.subprocess, "run") as dd:
                provision.create_swap()
                self.assertEqual(len(active), 2)
                provision.create_swap()
                dd.assert_called_once()
                provision.remove_swap()
            self.assertEqual(active, {"/swapfile": 256 * 1024})
            self.assertEqual(provider.read_bytes(), b"provider-owned")
            self.assertEqual(fstab.read_text(), "/swapfile none swap sw 0 0\n")
            self.assertFalse((root / "swap-owned.json").exists())

    def test_small_ram_enforces_disk_budget_and_sufficient_ram_needs_no_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc").mkdir()
            (root / "etc/fstab").write_text("")
            (root / "proc").mkdir()
            meminfo = root / "proc/meminfo"
            for kib in (1024 * 1024, 4 * 1024 * 1024):
                meminfo.write_text(f"MemTotal: {kib} kB\n")
                with self.subTest(kib=kib), \
                        patch.object(provision, "DATA", root), \
                        patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                        patch.object(provision.shutil, "disk_usage", return_value=SimpleNamespace(free=2 * 1024**3 - 1)), \
                        patch.object(provision, "command", return_value=""):
                    if kib < 4 * 1024 * 1024:
                        with self.assertRaisesRegex(RuntimeError, "2 ГиБ"):
                            provision.create_swap()
                    else:
                        provision.create_swap()
                    self.assertFalse((root / "swap-owned.json").exists())

    def test_finished_swap_cleanup_can_resume_after_reboot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "swap-owned.json"
            marker.write_text(json.dumps({"path": "/swapfile.setup-vps", "id": [1, 2], "cleanup": True}))
            with patch.object(provision, "DATA", root), \
                    patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                    patch.object(provision, "physical_memory", return_value=8 * 1024**3):
                self.assertIsNone(provision.planned_swap())
                self.assertTrue(marker.is_file())
                provision.create_swap()
                self.assertFalse(marker.exists())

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

            with patch.object(provision, "DATA", root), \
                    patch.object(provision, "physical_memory", return_value=1024**3), \
                    patch.object(provision, "Path", side_effect=lambda p: root / p.lstrip("/")), \
                    patch.object(provision, "command", side_effect=command), \
                    patch.object(provision.subprocess, "run", side_effect=dd), \
                    self.assertRaisesRegex(RuntimeError, "simulated interruption"):
                provision.create_swap()
