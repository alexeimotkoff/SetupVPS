import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps.server import provision


GIB = 1024**3


class StoragePreflightTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.data = self.root / "state"
        self.data.mkdir()
        self.project = self.root / "project" / "stack"
        self.project.parent.mkdir()
        self.fstab = self.write("/etc/fstab", "")
        self.write("/proc/meminfo", "MemTotal: 8388608 kB\n")
        self.write("/etc/os-release", "ID=debian\nVERSION_CODENAME=trixie\n")
        (self.root / "run/systemd/system").mkdir(parents=True)
        self.active = {}
        self.commands = []
        self.free = {}
        self.filesystems = {}
        self.units = {}
        self.planned_snapshotter = None
        self.upgrade_plan = ""
        self.info = None
        self.activation_error = ""
        self.fstype = "ext4"
        self.size = 2 * 1024**2
        self.patch(provision, "DATA", self.data)
        self.patch(provision, "PROJECT", self.project)
        self.patch(provision, "Path", side_effect=lambda p: self.root / str(p).lstrip("/"))
        self.patch(provision, "command", side_effect=self.command)
        self.patch(provision, "event")
        self.patch(provision.shutil, "which", side_effect=lambda name: name != "docker" or self.info is not None)
        self.patch(provision.shutil, "disk_usage", side_effect=lambda path: SimpleNamespace(
            free=self.free.get(path, 30 * GIB)))
        self.patch(provision.subprocess, "run")

    def patch(self, target, attribute, *args, **kwargs):
        return self.stack.enter_context(patch.object(target, attribute, *args, **kwargs))

    def write(self, path, content):
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        return target

    def command(self, *args, **kwargs):
        self.commands.append(args)
        if args[0] == "git" and "clone" in args:
            self.fail("source checkout started before the space check")
        if args[0] == "dpkg":
            return "amd64"
        if args[0] == "apt-get" and "-s" in args:
            return self.upgrade_plan
        if args[0] == "systemctl":
            if "ExecStart" in args:
                service = next(arg for arg in args if str(arg).endswith(".service"))
                return self.units.get(service, "")
            return 0 if self.info else 3
        if args[0] == "docker" and "info" in args:
            return json.dumps(self.info)
        if args[0] == "findmnt":
            if "UUID" in args:
                return self.filesystems.get(args[-1], "")
            return self.fstype
        if args[0] == "swapon":
            if str(args[1]).startswith("--show"):
                return "\n".join(f"{name} {size}" for name, size in self.active.items())
            if self.activation_error:
                raise RuntimeError(self.activation_error)
            self.active["/" + args[1].name] = self.size - provision.mmap.PAGESIZE
        if args[0] == "swapoff":
            self.active.pop("/" + args[1].name)
        return ""

    def deploy_until_ssh(self):
        req = {"state": {"username": "operator", "root": "a" * 36, "user_password": "b" * 36,
                         "installation": "example"}, "bootstrap_user": "root", "initial_port": 22,
               "pub": "ssh-ed25519 AAAA", "compose_yaml": "services: {}"}
        linux = {"pwd": SimpleNamespace(getpwall=list), "grp": SimpleNamespace(getgrall=list),
                 "fcntl": SimpleNamespace(flock=lambda *_: None, LOCK_EX=2, LOCK_NB=4)}
        self.stack.enter_context(patch.dict(sys.modules, linux))
        self.stack.enter_context(patch.dict(os.environ))
        self.patch(provision.os, "geteuid", return_value=0, create=True)
        self.patch(provision.os, "umask")
        self.patch(provision, "assigned_ports", return_value={"ssh": 22001, "panel": 22002, "inbound": 22003})
        self.patch(provision.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"PORTS OK\n")))
        self.patch(provision, "apt_daily_session", side_effect=contextlib.nullcontext)
        self.patch(provision, "preflight_os_packages", return_value=self.planned_snapshotter)
        self.patch(provision, "preflight_external_sources")
        self.switch = self.patch(provision, "prepare_ssh", return_value=False)
        provision.deploy(req)

    def test_full_boot_blocks_before_ssh_even_when_only_an_initramfs_trigger_is_updated(self):
        self.write("/boot/initrd.img-6.1-cloud", "old initrd")
        self.free[self.root / "boot"] = 0
        self.upgrade_plan = "Inst xfsprogs [old] (new Debian:stable [amd64])"
        with self.assertRaisesRegex(RuntimeError, "/boot"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_first_kernel_planned_without_an_existing_initrd_still_requires_boot_space(self):
        (self.root / "boot").mkdir()
        self.free[self.root / "boot"] = 1024**2
        self.upgrade_plan = "Inst linux-image-unsigned-6.8.0-1-generic (1 Ubuntu:noble [amd64])"
        with self.assertRaisesRegex(RuntimeError, "/boot"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_full_boot_does_not_prevent_an_upgrade_with_no_work(self):
        self.write("/boot/initrd.img-6.1-cloud", "old initrd")
        self.free[self.root / "boot"] = 0
        self.deploy_until_ssh()
        self.switch.assert_called_once()

    def test_boot_budget_covers_each_new_kernel_flavour_and_existing_initrd(self):
        for name, size in (("initrd.img-6.1-cloud", 20), ("vmlinuz-6.1-cloud", 4)):
            with self.write("/boot/" + name, "").open("wb") as f:
                f.truncate(size * 1024**2)
        self.free[self.root / "boot"] = 64 * 1024**2
        self.upgrade_plan = "Inst linux-image-6.2-cloud (new Debian:stable [amd64])"
        provision.check_boot_space()
        self.upgrade_plan += "\nInst linux-image-6.2-rt-amd64 (new Debian:stable [amd64])"
        with self.assertRaisesRegex(RuntimeError, "/boot"):
            provision.check_boot_space()

    def test_upgrade_rechecks_boot_space_after_background_updates(self):
        self.write("/boot/initrd.img-6.1-cloud", "old initrd")
        self.upgrade_plan = "Inst initramfs-tools [old] (new Debian:stable [all])"
        self.patch(provision, "SYSTEM_UPDATE_RECORD", self.root / "updated")
        self.patch(provision, "boot_id", return_value="fixture")
        self.patch(provision, "apt_daily_session", side_effect=contextlib.nullcontext)
        self.patch(provision, "protect_package_firewall", side_effect=contextlib.nullcontext)
        self.patch(provision, "update_apt_indexes", side_effect=lambda *_: self.free.update({self.root / "boot": 0}))
        upgrade = self.patch(provision, "change_packages")
        self.patch(provision, "install_speedtest")
        self.patch(provision, "speedtest_version")
        with self.assertRaisesRegex(RuntimeError, "/boot"):
            provision.prepare_system("fixture", "amd64")
        upgrade.assert_not_called()

    def test_rejected_swap_is_cleaned_before_any_ssh_switch(self):
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        self.patch(provision, "SWAP_SIZE", self.size)
        self.fstype = "btrfs"
        self.activation_error = "swapon: Invalid argument (RAID1)"
        provider = self.write("/swapfile", "provider data")
        self.fstab.write_text("/swapfile none swap sw 0 0\n")
        self.active["/swapfile"] = 1024
        with self.assertRaisesRegex(RuntimeError, "swapon"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()
        self.assertEqual(provider.read_text(), "provider data")
        self.assertEqual(self.active, {"/swapfile": 1024})
        self.assertEqual(self.fstab.read_text(), "/swapfile none swap sw 0 0\n")
        self.assertFalse((self.data / "swap-owned.json").exists())
        self.assertFalse((self.root / "swapfile.setup-vps").exists())
        self.assertFalse(list(self.root.glob(".*swap*")))

    def test_cgroup_v2_parent_memory_limit_applies_to_host_memtotal(self):
        self.write("/proc/self/cgroup", "0::/tenant/session\n")
        self.write("/sys/fs/cgroup/tenant/session/memory.max", "max\n")
        self.write("/sys/fs/cgroup/tenant/memory.max", str(2 * GIB))
        self.assertEqual(provision.planned_swap(), "/swapfile")

    def test_v1_memory_and_memsw_limits_override_visible_host_swap(self):
        self.write("/proc/self/cgroup", "5:cpu,cpuacct:/\n4:memory:/tenant\n")
        self.write("/sys/fs/cgroup/memory/tenant/memory.limit_in_bytes", str(GIB))
        self.write("/sys/fs/cgroup/memory/tenant/memory.memsw.limit_in_bytes", str(GIB))
        self.active["/dev/vdb"] = 8 * GIB
        with self.assertRaisesRegex(RuntimeError, "cgroup"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_v2_zero_swap_limit_overrides_visible_host_swap(self):
        self.write("/proc/self/cgroup", "0::/tenant\n")
        self.write("/sys/fs/cgroup/memory.max", str(2 * GIB))
        self.write("/sys/fs/cgroup/memory.swap.max", "0\n")
        self.active["/dev/vdb"] = 8 * GIB
        with self.assertRaisesRegex(RuntimeError, "cgroup"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_custom_running_docker_root_without_build_space_blocks_ssh(self):
        data = self.root / "srv/docker-data"
        data.mkdir(parents=True)
        self.info = {"DockerRootDir": "/srv/docker-data", "DriverStatus": []}
        self.free[data] = GIB // 2
        with self.assertRaisesRegex(RuntimeError, "docker-data"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_containerd_snapshotter_on_full_filesystem_blocks_with_existing_swap(self):
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        self.active["/dev/vdb"] = 2 * GIB
        data = self.root / "var/lib/containerd"
        data.mkdir(parents=True)
        self.info = {"DockerRootDir": "/srv/docker-data",
                     "DriverStatus": [["driver-type", "io.containerd.snapshotter.v1"]]}
        self.free[data] = GIB // 2
        with self.assertRaisesRegex(RuntimeError, "containerd"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()
        self.assertEqual(self.active, {"/dev/vdb": 2 * GIB})

    def test_inactive_docker_uses_configured_data_root_without_starting_service(self):
        self.write("/etc/docker/daemon.json", '{"data-root":"/srv/custom-docker"}')
        data = self.root / "srv/custom-docker"
        data.mkdir(parents=True)
        self.free[data] = 128 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "custom-docker"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()
        self.assertFalse(any("info" in args or "start" in args for args in self.commands))

    def test_inactive_dockerd_service_overrides_data_root(self):
        self.units["docker.service"] = "{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd --data-root=/srv/layers ; }"
        data = self.root / "srv/layers"
        data.mkdir(parents=True)
        self.free[data] = GIB
        with self.assertRaisesRegex(RuntimeError, "layers"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()

    def test_cold_classic_engine_skips_containerd_image_budget(self):
        self.planned_snapshotter = False
        data = self.root / "var/lib/containerd"
        data.mkdir(parents=True)
        self.free[data] = GIB // 2
        self.deploy_until_ssh()
        self.switch.assert_called_once()

    def test_full_project_filesystem_rejected_before_checkout_on_resume(self):
        self.free[self.project.parent] = 64 * 1024**2
        with self.assertRaisesRegex(RuntimeError, "ГиБ"):
            provision.build_stack("services: {}", {"db": "a"}, {"panel": 12345, "inbound": 23456})
        self.assertFalse(self.project.exists())
        self.assertFalse(any("clone" in args for args in self.commands))

    def test_legacy_owned_file_can_be_removed_after_btrfs_device_number_changes(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.fstype = "btrfs"
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        swap = self.write("/swapfile", "unfinished")
        st = swap.stat()
        marker = self.write("/state/swap-owned.json", json.dumps({"id": [st.st_dev, st.st_ino]}))
        provision.create_swap()
        # The major/minor from the previous boot differs for this Btrfs subvolume.
        real_stat = Path.stat

        def remounted(path, *args, **kwargs):
            info = real_stat(path, *args, **kwargs)
            fields = list(info)
            fields[2] = info.st_dev + 1
            return os.stat_result(fields)

        with patch.object(Path, "stat", remounted):
            provision.remove_swap()
        self.assertFalse(swap.exists())
        self.assertFalse(marker.exists())
        self.assertEqual(self.active, {})
        self.assertEqual(self.fstab.read_text(), "")

    def test_replaced_swap_path_is_never_removed(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        provision.create_swap()
        self.active.clear()
        replacement = self.write("/foreign", "provider data")
        replacement.replace(self.root / "swapfile")
        with self.assertRaises(RuntimeError):
            provision.remove_swap()
        self.assertEqual((self.root / "swapfile").read_text(), "provider data")

    def test_unusable_filesystem_cleans_own_preparation_files(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        self.patch(provision.os, "link", side_effect=OSError("unsupported link"))
        with self.assertRaisesRegex(OSError, "unsupported link"):
            provision.create_swap()
        self.assertFalse((self.data / "swap-owned.json").exists())
        self.assertFalse((self.root / "swapfile").exists())
        self.assertFalse(list(self.root.glob(".*swap*")))

    def test_v1_parent_combined_limit_leaves_room_above_child_ram_limit(self):
        self.write("/proc/self/cgroup", "4:memory:/tenant/session\n")
        self.write("/sys/fs/cgroup/memory/tenant/memory.limit_in_bytes", str(6 * GIB))
        self.write("/sys/fs/cgroup/memory/tenant/memory.memsw.limit_in_bytes", str(6 * GIB))
        self.write("/sys/fs/cgroup/memory/tenant/session/memory.limit_in_bytes", str(GIB))
        self.active["/dev/vdb"] = 2 * GIB
        self.deploy_until_ssh()
        self.switch.assert_called_once()

    def test_subtree_mount_limits_a_nested_cgroup(self):
        self.write("/proc/self/cgroup", "0::/containers/example/tenant/session\n")
        self.write("/proc/self/mountinfo", "36 25 0:32 /containers/example /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
        self.write("/sys/fs/cgroup/tenant/memory.max", str(GIB))
        self.assertEqual(provision.planned_swap(), "/swapfile")

    def test_disjoint_project_and_image_mounts_each_cover_their_own_requirement(self):
        images = self.root / "var/lib/docker"
        images.mkdir(parents=True)
        self.info = {"DockerRootDir": "/var/lib/docker", "DriverStatus": []}
        self.filesystems = {self.project.parent: "project-fs", images: "image-fs"}
        self.free = {self.project.parent: GIB, images: 6 * GIB}
        self.deploy_until_ssh()
        self.switch.assert_called_once()

    def test_build_space_stays_available_after_activating_swap(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        self.patch(provision.shutil, "disk_usage", side_effect=lambda _: SimpleNamespace(
            free=7 * GIB if not self.active else 7 * GIB - 1))
        with self.assertRaisesRegex(RuntimeError, "7 ГиБ"):
            self.deploy_until_ssh()
        self.switch.assert_not_called()
        self.assertEqual(self.active, {})
        self.assertFalse((self.root / "swapfile").exists())
        self.assertEqual(self.fstab.read_text(), "")

    def test_two_small_swap_devices_do_not_replace_one_two_gib_device(self):
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        self.active = {"/dev/vdb": GIB, "/dev/vdc": GIB}
        self.assertEqual(provision.planned_swap(), "/swapfile")

    def test_short_owned_active_swap_can_be_repaired_after_a_crash(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        provision.create_swap()
        self.active["/swapfile"] = self.size // 2
        provision.create_swap()
        self.assertEqual(self.active, {"/swapfile": self.size - provision.mmap.PAGESIZE})
        provision.remove_swap()
        self.assertEqual(self.active, {})

    def test_ram_upgrade_releases_inactive_owned_swap_without_trying_to_reactivate_it(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        provision.create_swap()
        self.active.clear()
        self.write("/proc/meminfo", "MemTotal: 8388608 kB\n")
        self.activation_error = "swapon now forbidden"
        provision.create_swap()
        self.assertEqual(self.active, {})
        self.assertFalse((self.root / "swapfile").exists())
        self.assertFalse((self.data / "swap-owned.json").exists())

    def test_swapoff_cannot_cause_a_replacement_file_to_be_unlinked(self):
        self.patch(provision, "SWAP_SIZE", self.size)
        self.write("/proc/meminfo", "MemTotal: 1048576 kB\n")
        provision.create_swap()
        path = self.root / "swapfile"
        replacement = self.write("/replacement", "new provider file")

        def command(*args, **kwargs):
            result = self.command(*args, **kwargs)
            if args[0] == "swapoff":
                replacement.replace(path)
            return result

        self.patch(provision, "command", side_effect=command)
        with self.assertRaises(RuntimeError):
            provision.remove_swap()
        self.assertEqual(path.read_text(), "new provider file")
