import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext, redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

import setup_vps
from setupvps import installer, openssh, profiles, server
from setupvps.server import provision
from tests.profile_store import use_test_keyring


NAMES = provision.TOOL_FILES
PRE_DESKTOP_FILES = ("vps_ports.py", "vps_trojan.py", "vps_client.py", "panel_api.py", "ingress.py")
COMMANDS = {"vps-port": "vps_ports.py", "vps-trojan": "vps_trojan.py", "vps-client": "vps_client.py"}


class ToolUpdateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lib = self.root / "usr/local/libexec/setup-vps"
        self.sbin = self.root / "usr/local/sbin"
        self.lib.mkdir(parents=True)
        self.sbin.mkdir(parents=True)
        self.public_ip = self.root / "var/lib/setup-vps/public-ip"
        self.public_ip.parent.mkdir(parents=True)
        self.public_ip.write_text("192.168.10.5\n", encoding="ascii")
        self.qrencode = self.root / "usr/bin" / ("qrencode.exe" if os.name == "nt" else "qrencode")
        self.qrencode.parent.mkdir(parents=True)
        self.qrencode.touch()
        self.qrencode.chmod(0o755)
        self.ingress_files = [
            self.root / "etc/systemd/system/setup-vps-ingress.service",
            self.root / "etc/setup-vps/ingress.nft",
            self.root / "etc/setup-vps/ingress.active",
        ]
        for path in self.ingress_files:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"configured\n")
        self.old = self.sources("old", PRE_DESKTOP_FILES)
        self.new = self.sources("new")
        for name, source in self.old.items():
            (self.lib / name).write_bytes(source.encode())
        for command, module in COMMANDS.items():
            (self.sbin / command).write_bytes(
                f'#!/bin/sh\nexec /usr/bin/python3 -EsB /usr/local/libexec/setup-vps/{module} "$@"\n'.encode()
            )
            (self.sbin / command).chmod(0o755)

    @staticmethod
    def sources(version, names=NAMES):
        return {
            "panel_api.py": f"VERSION = '{version}'\n",
            **{name: f"from panel_api import VERSION\nprint('{version}', VERSION)\n"
               for name in names if name != "panel_api.py"},
        }

    def command_output(self, name="vps_client.py"):
        return subprocess.check_output(
            [sys.executable, "-EsB", str(self.lib / name)], text=True
        ).strip()

    def apply(self):
        return provision.update_tool_files(self.new, system_root=self.root)

    def test_shipped_commands_run_from_the_updated_release_outside_the_checkout(self):
        with patch.object(provision, "event"):
            provision.update_tool_files(server.read_assets(NAMES), system_root=self.root)
        for command, module in provision.TOOL_COMMANDS.items():
            with self.subTest(command=command):
                result = subprocess.run(
                    [sys.executable, "-X", "utf8", "-EsB", str(self.lib / module), "--help"],
                    cwd=self.root, env=dict(os.environ, SETUPVPS_LANGUAGE="en"),
                    capture_output=True, encoding="utf8", timeout=10,
                )
                if command == "vps-desktop":
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(json.loads(result.stdout), {"ok": False, "error": "Unknown vps-desktop mode."})
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("usage: " + command, result.stdout)

    def test_updates_running_code_and_reports_hashes_without_touching_configuration(self):
        sentinel = self.lib / "operator.txt"
        sentinel.write_bytes(b"keep")
        with patch.object(provision, "event") as event:
            self.apply()
            first = event.call_args_list.copy()
            event.reset_mock()
            self.apply()
        for name in NAMES:
            old_hash = hashlib.sha256(self.old[name].encode()).hexdigest() if name in self.old else None
            new_hash = hashlib.sha256(self.new[name].encode()).hexdigest()
            self.assertEqual(first[0].kwargs["tools_before"][name], old_hash)
            self.assertEqual(first[-1].kwargs["tools_after"][name], new_hash)
            self.assertEqual(event.call_args_list[0].kwargs["tools_before"][name], new_hash)
        self.assertEqual(self.command_output(), "new new")
        self.assertEqual(self.command_output("vps_desktop.py"), "new new")
        self.assertTrue((self.sbin / "vps-desktop").is_file())
        self.assertEqual(self.command_output("vps_delete.py"), "new new")
        self.assertEqual((self.sbin / "vps-delete").read_bytes(), provision.tool_wrapper("vps_delete.py"))
        self.assertEqual(sentinel.read_bytes(), b"keep")
        self.assertFalse((self.root / "root/3x-ui").exists())

    def probe(self):
        from setupvps.desktop.backend import tool_probe_args

        args = tool_probe_args("fixture", self.new, system_root=str(self.root))
        result = subprocess.check_output([sys.executable, *args[1:]], text=True).split()
        self.assertRegex(result[-1], r"^[0-9a-f]{64}$")
        return result[-1]

    def test_automatic_sync_leaves_the_running_stack_and_socket_alone(self):
        files = ("root/3x-ui/compose.yaml", "root/3x-ui/.env", "root/3x-ui/security/ports/published",
                 "var/lib/setup-vps/ports.json", "var/lib/setup-vps/vps-port-transaction.json",
                 "var/lib/setup-vps/desktop-access.key", "etc/systemd/system/setup-vps-desktop.socket")
        for name in files:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"existing settings\n")
        with patch.object(provision, "event"), patch.object(provision, "command", side_effect=AssertionError):
            provision.update_tool_files(self.new, system_root=self.root, observed=self.probe())
            self.assertEqual(self.command_output(), "new new")
            self.new = self.sources("next")
            provision.update_tool_files(self.new, system_root=self.root, observed=self.probe())
            self.assertEqual(self.command_output(), "next next")
        for name in files:
            self.assertEqual((self.root / name).read_bytes(), b"existing settings\n")

    def test_automatic_sync_cannot_replace_a_bundle_changed_since_probe(self):
        with patch.object(provision, "event"):
            self.apply()
            observed = self.probe()
            provision.update_tool_files(self.sources("future"), system_root=self.root)
            before = {p: p.read_bytes() for p in self.lib.rglob("*") if p.is_file()}
            with self.assertRaises(ValueError):
                provision.update_tool_files(self.new, system_root=self.root, observed=observed)
            self.assertEqual({p: p.read_bytes() for p in self.lib.rglob("*") if p.is_file()}, before)
            self.apply()  # Explicit maintenance still activates the requested tools.
            self.assertEqual(self.command_output(), "new new")

    def test_socket_appearing_after_probe_cannot_be_reconfigured_without_proof(self):
        observed = self.probe()
        endpoint = self.root / provision.DESKTOP_SOCKET.lstrip("/")
        endpoint.parent.mkdir()
        endpoint.touch()
        with patch.object(provision, "event"), patch.object(provision, "install_desktop_access") as install:
            with self.assertRaises(ValueError):
                provision.update_tool_files(self.new, system_root=self.root, observed=observed,
                                            desktop_access=("operator", "37" * 32))
            install.assert_not_called()
        self.assertFalse((self.lib / ".tools-current").exists())
        self.assertEqual(self.command_output(), "old old")

    def test_automatic_sync_cannot_drop_an_unknown_active_module(self):
        with patch.object(provision, "event"):
            self.apply()
            pointer = self.lib / ".tools-current"
            previous = pointer.read_bytes()
            (self.lib / pointer.read_text().strip() / "extra.py").write_bytes(b"pass\n")
            self.new = self.sources("other")
            with self.assertRaises(ValueError):
                provision.update_tool_files(self.new, system_root=self.root, observed=self.probe())
            self.assertEqual(pointer.read_bytes(), previous)
            self.assertEqual(self.command_output(), "new new")

    def test_import_failure_in_candidate_keeps_working_commands_and_pointer(self):
        with patch.object(provision, "event"):
            self.apply()
            pointer = self.lib / ".tools-current"
            previous = pointer.read_bytes()
            self.new["vps_desktop.py"] = "import missing_setupvps_dependency\n"
            with self.assertRaises(ValueError):
                provision.update_tool_files(self.new, system_root=self.root, observed=self.probe())
            self.assertEqual(pointer.read_bytes(), previous)
            self.assertEqual(self.command_output("vps_desktop.py"), "new new")

    def test_interrupted_first_migration_keeps_old_tools_and_retry_completes(self):
        real_atomic = provision.atomic

        def interrupt(path, data, *args):
            if path == self.lib / "vps_trojan.py":
                raise OSError("disk full")
            real_atomic(path, data, *args)

        with patch.object(provision, "event"), patch.object(provision, "atomic", side_effect=interrupt):
            with self.assertRaisesRegex(OSError, "disk full"):
                self.apply()
        for name in ("vps_ports.py", "vps_trojan.py", "vps_client.py"):
            self.assertEqual(self.command_output(name), "old old")
        previous = (self.lib / ".tools-current").read_bytes()
        self.public_ip.unlink()
        with patch.object(provision, "event"), self.assertRaisesRegex(ValueError, "public-ip"):
            self.apply()
        self.assertEqual((self.lib / ".tools-current").read_bytes(), previous)
        self.assertEqual(self.command_output(), "old old")
        self.public_ip.write_text("192.168.10.5\n", encoding="ascii")
        with patch.object(provision, "event"):
            self.apply()
        self.assertEqual(self.command_output(), "new new")

    def test_interrupted_upgrade_from_the_five_module_release_keeps_its_pointer_and_commands(self):
        previous = provision.stage_tools(self.lib, {n: s.encode() for n, s in self.old.items()})
        pointer = self.lib / ".tools-current"
        pointer.write_bytes(previous)
        for name in self.old:
            (self.lib / name).write_bytes(provision.TOOL_LOADER)
        real_atomic = provision.atomic

        def interrupt_switch(path, value, *args):
            if path == pointer and (self.lib / value.decode().strip() / "vps_desktop.py").exists():
                raise OSError("interrupted before activation")
            real_atomic(path, value, *args)

        with patch.object(provision, "event"), patch.object(provision, "atomic", side_effect=interrupt_switch):
            with self.assertRaisesRegex(OSError, "interrupted"):
                self.apply()
        self.assertEqual(pointer.read_bytes(), previous)
        self.assertFalse((self.sbin / "vps-desktop").exists())
        self.assertFalse((self.sbin / "vps-delete").exists())
        self.assertEqual(self.command_output(), "old old")
        with patch.object(provision, "event") as event:
            self.apply()
        self.assertIsNone(event.call_args_list[0].kwargs["tools_before"]["vps_desktop.py"])
        self.assertEqual(self.command_output("vps_desktop.py"), "new new")
        self.assertTrue((self.sbin / "vps-desktop").is_file())

    def test_running_command_keeps_its_imports_when_another_release_activates(self):
        self.new["vps_client.py"] = (
            "print('ready', flush=True)\ninput()\nfrom panel_api import VERSION\nprint(VERSION)\n"
        )
        with patch.object(provision, "event"):
            self.apply()
            with subprocess.Popen(
                [sys.executable, "-EsB", str(self.lib / "vps_client.py")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            ) as running:
                try:
                    self.assertEqual(running.stdout.readline().strip(), "ready")
                    self.new = self.sources("next")
                    self.apply()
                    output, _ = running.communicate("\n", timeout=10)
                finally:
                    if running.poll() is None:
                        running.kill()
            self.assertEqual(output.strip(), "new")
            self.assertEqual(self.command_output(), "next next")

    def test_port_command_invokes_the_ingress_helper_from_its_own_release(self):
        from setupvps.server import vps_ports

        stack = Mock()
        vps_ports.Stack.ingress(stack, "--verify")
        called = Path(stack.run.call_args.args[0][2])
        self.assertEqual(called, Path(vps_ports.__file__).resolve().with_name("ingress.py"))

    def test_bad_or_incomplete_payload_and_foreign_launcher_leave_old_command_running(self):
        for bad in (dict(self.new, **{"ingress.py": "if"}), {"vps_client.py": "pass"},
                    dict(self.new, **{"../../unrelated": "pass"})):
            self.new, previous = bad, self.new
            with self.assertRaises((ValueError, SyntaxError)):
                self.apply()
            self.new = previous
            self.assertEqual(self.command_output(), "old old")
        (self.sbin / "vps-client").write_bytes(b"#!/bin/sh\necho custom\n")
        with self.assertRaisesRegex(ValueError, "vps-client"):
            self.apply()
        self.assertEqual((self.sbin / "vps-client").read_bytes(), b"#!/bin/sh\necho custom\n")

    def standalone_port(self):
        old_command = (b'#!/usr/bin/python3\n'
                       b'"""Manage the VPN port publications of the local SetupVPS Compose project."""\n'
                       b'print("legacy")\n')
        for module in ("vps_ports.py", "vps_client.py", "vps_trojan.py", "panel_api.py"):
            (self.lib / module).unlink()
        for name in ("vps-client", "vps-trojan"):
            (self.sbin / name).unlink()
        (self.sbin / "vps-port").write_bytes(old_command)
        return old_command

    def test_first_installation_keeps_its_standalone_port_and_reports_missing_requirements(self):
        old_command = self.standalone_port()
        (self.lib / "ingress.py").unlink()
        self.lib.rmdir()
        for path in (*self.ingress_files, self.qrencode, self.public_ip):
            path.unlink()
        with patch.object(provision, "event") as event, self.assertRaises(ValueError) as refused:
            self.apply()
        for reason in ("setup-vps-ingress.service", "ingress.nft", "ingress.active", "qrencode", "public-ip"):
            self.assertIn(reason, str(refused.exception))
        self.assertFalse(any("tools_after" in call.kwargs for call in event.call_args_list))
        self.assertFalse(self.lib.exists())
        self.assertEqual({p.name: p.read_bytes() for p in self.sbin.iterdir()}, {"vps-port": old_command})

    def test_each_missing_requirement_keeps_the_previous_tools_with_managed_ingress(self):
        old_command = self.standalone_port()
        for path in (*self.ingress_files, self.qrencode, self.public_ip):
            with self.subTest(path=path.name):
                saved = path.with_suffix(".saved")
                path.rename(saved)
                try:
                    with patch.object(provision, "event"), self.assertRaisesRegex(ValueError, path.stem):
                        self.apply()
                    self.assertEqual((self.sbin / "vps-port").read_bytes(), old_command)
                    self.assertFalse((self.lib / ".tools-current").exists())
                finally:
                    saved.rename(path)
        self.public_ip.write_bytes(b"invalid\n")
        with patch.object(provision, "event"), self.assertRaisesRegex(ValueError, "public-ip"):
            self.apply()
        self.assertEqual((self.sbin / "vps-port").read_bytes(), old_command)

    def test_migrates_compatible_standalone_port_without_touching_pending_port_transaction(self):
        old_command = self.standalone_port()
        journal = self.public_ip.parent / "vps-port-transaction.json"
        journal.write_bytes(b'{"before":"old","after":"new"}')
        with patch.object(provision, "event") as event, \
                patch.object(provision, "command", side_effect=AssertionError("external command")):
            self.apply()
        before = event.call_args_list[0].kwargs["tools_before"]
        self.assertEqual(before["vps_ports.py"], hashlib.sha256(old_command).hexdigest())
        self.assertIsNone(before["vps_client.py"])
        self.assertTrue((self.sbin / "vps-client").is_file())
        self.assertEqual(self.command_output("vps_ports.py"), "new new")
        self.assertEqual(journal.read_bytes(), b'{"before":"old","after":"new"}')

    def test_reports_an_uninstalled_command_when_its_module_is_already_present(self):
        (self.sbin / "vps-client").unlink()
        with patch.object(provision, "event") as event:
            self.apply()
        self.assertIsNone(event.call_args_list[0].kwargs["tools_before"]["vps_client.py"])
        self.assertTrue((self.sbin / "vps-client").is_file())

    def test_cli_requires_a_verified_local_installation_before_ssh(self):
        private = self.root / ".ssh/vps-setup"
        private.mkdir(parents=True)
        path = private / "demo.state"
        path.touch()
        with patch.object(Path, "home", return_value=self.root), \
                patch.object(profiles, "read_state", return_value={"verified": False}), \
                patch.dict(os.environ), patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru", "--update-tools", "--alias", "Demo"]), \
                patch.object(installer.subprocess, "Popen", side_effect=AssertionError("SSH started")), \
                redirect_stderr(io.StringIO()) as console:
            try:
                status = setup_vps.main()
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, 1)
        self.assertIn("заверш", console.getvalue())

    def test_rejects_wrong_saved_destination_before_opening_ssh(self):
        use_test_keyring(self)
        private = self.root / ".ssh/vps-setup"
        private.mkdir(parents=True)
        state = {"host": "192.0.2.10", "verified": True}
        profiles.save_state(private / "demo.state", state)
        with patch.object(Path, "home", return_value=self.root), \
                patch.object(installer.subprocess, "Popen", side_effect=AssertionError("SSH started")), \
                self.assertRaisesRegex(ValueError, "IP"):
            installer.update_tools("demo", "192.0.2.11", Mock())

    @unittest.skipUnless(shutil.which("ssh"), "Requires the local OpenSSH client")
    def test_effective_ssh_uses_the_pinned_file_and_identity_from_saved_alias(self):
        instance = "0dc77ef0-87ba-45a1-96fe-b7f273f670ac"
        home = self.root / "test user"
        private = home / ".ssh/vps-setup"
        keydir = private / "instances" / instance
        keydir.mkdir(parents=True)
        (private / "demo.state").touch()
        (keydir / "ssh_demo").touch()
        (keydir / "known_hosts").touch()
        state = {"installation": instance, "layout": 4, "key": "test-key", "verified": True,
                 "username": "operator", "host": "192.0.2.10", "ports": {"ssh": 22001}, "root": "secret"}

        def inspect(ssh, sent_state, assets, log, errors):
            effective = subprocess.check_output([ssh[0], "-G", *ssh[1:]], text=True)
            config = dict(line.split(" ", 1) for line in effective.splitlines() if " " in line)
            self.assertIn(config["stricthostkeychecking"], ("true", "yes"))
            self.assertEqual(config["globalknownhostsfile"], "none")
            self.assertEqual(Path(config["userknownhostsfile"]), keydir / "known_hosts")
            self.assertEqual(config["hostkeyalgorithms"], "ssh-ed25519")
            self.assertEqual(config["forwardagent"], "no")
            self.assertEqual(config["port"], "22001")
            self.assertEqual(config["user"], "operator")
            self.assertEqual(config["hostname"], "192.0.2.10")
            self.assertEqual(set(assets), set(NAMES))

        log = Mock()
        log.ssh_stderr.return_value = nullcontext(subprocess.DEVNULL)
        with patch.object(Path, "home", return_value=home), \
                patch.object(profiles, "read_state", return_value=state), \
                patch.object(openssh, "usable_public_key", return_value=b"test-key"), \
                patch.object(installer, "send_tool_update", side_effect=inspect):
            installer.update_tools("DEMO", None, log)

    def test_transport_sends_only_tools_after_authentication_and_checks_final_hashes(self):
        # Use real process pipes in place of a running SSH server and PAM.
        remote = self.root / "remote.py"
        capture = self.root / "request.json"
        remote.write_text("""
import hashlib, json, pathlib, sys
r = sys.stdin.buffer
print('Welcome', flush=True)
print('SETUPVPS-SU 0dc77ef0-87ba-45a1-96fe-b7f273f670ac', flush=True)
assert r.readline() == b'example-root-password\\n'
print('Login banner', flush=True)
print('SETUPVPS-TOOLS-READY', flush=True)
r.read(int(r.readline()))
request = json.loads(r.readline())
pathlib.Path(sys.argv[1]).write_text(json.dumps(request))
versions = {n: hashlib.sha256(s.encode()).hexdigest() for n, s in request['tools'].items()}
if sys.argv[2] != 'no-before':
    print('SETUPVPS ' + json.dumps({'tools_before': {n: None for n in versions}}), flush=True)
if sys.argv[2] == 'mismatch':
    versions['ingress.py'] = '0' * 64
print('SETUPVPS ' + json.dumps({'tools_after': versions}), flush=True)
""", encoding="utf8")
        state = {"installation": "0dc77ef0-87ba-45a1-96fe-b7f273f670ac", "username": "operator",
                 "root": "example-root-password", "db": "example-db", "user_password": "example-panel"}
        for result in ("ok", "mismatch", "no-before"):
            log = Mock()
            remote_ssh = [sys.executable, "-B", str(remote), str(capture), result]
            if result == "ok":
                installer.send_tool_update(remote_ssh, state, self.new, log, subprocess.DEVNULL)
                request = json.loads(capture.read_bytes())
                self.assertEqual(set(request), {"installation", "username", "tools", "desktop_access_key"})
                self.assertEqual(request["tools"], self.new)
                self.assertEqual(request["desktop_access_key"], provision.desktop_access_key(state["root"], state["installation"]))
                shown = "\n".join(str(c.args[0]) for c in log.note.call_args_list)
                self.assertIn("vps-client", shown)
                self.assertIn(hashlib.sha256(self.new["vps_client.py"].encode()).hexdigest()[:12], shown)
                self.assertNotIn(state["root"], shown)
                self.assertNotIn(request["desktop_access_key"], shown)
            else:
                with self.assertRaisesRegex(ValueError, "версии"):
                    installer.send_tool_update(remote_ssh, state, self.new, log, subprocess.DEVNULL)

    def test_rejected_remote_identity_receives_no_root_password(self):
        process = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(b"SETUPVPS-SU\ndenied\n"))
        state = {"installation": "0dc77ef0-87ba-45a1-96fe-b7f273f670ac", "username": "operator",
                 "root": "example-password"}
        with patch.object(installer.subprocess, "Popen") as start, \
                self.assertRaisesRegex(ValueError, "подтвердил"):
            start.return_value.__enter__.return_value = process
            installer.send_tool_update(["ssh"], state, self.new, Mock(), subprocess.DEVNULL)
        self.assertEqual(process.stdin.getvalue(), b"")
        self.assertNotIn(state["root"], " ".join(start.call_args.args[0]))

    def test_stalled_ssh_or_su_handshake_times_out_and_reaps_the_process(self):
        state = {"installation": "0dc77ef0-87ba-45a1-96fe-b7f273f670ac", "username": "operator",
                 "root": "example-password"}
        spawn = subprocess.Popen
        for prompt in ("", "print('SETUPVPS-SU 0dc77ef0-87ba-45a1-96fe-b7f273f670ac', flush=True);"):
            remote = f"import time; {prompt} time.sleep(30)"
            children = []

            def start(*args, **kwargs):
                children.append(spawn(*args, **kwargs))
                return children[-1]

            with self.subTest(prompt=prompt), \
                    patch.object(subprocess, "Popen", start), \
                    self.assertRaises(TimeoutError):
                installer.send_tool_update(
                    [sys.executable, "-Bc", remote], state, self.new, Mock(), subprocess.DEVNULL, timeout=0.3
                )
            self.assertIsNotNone(children[0].returncode)


if __name__ == "__main__":
    unittest.main()
