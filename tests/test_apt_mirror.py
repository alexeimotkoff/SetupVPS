import contextlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from setupvps.server import provision


class AptMirrorTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.main = self.root / "sources.list"
        self.parts = self.root / "sources.list.d"
        self.parts.mkdir()
        if os.name == "nt" and not shutil.which("perl") and shutil.which("git"):
            git_tools = Path(shutil.which("git")).parent.parent / "usr/bin"
            self.stack.enter_context(patch.dict(os.environ, PATH=str(git_tools) + os.pathsep + os.environ["PATH"]))
        if not shutil.which("perl"):
            self.skipTest("Needs perl-base or Git for Windows Perl")
        self.stack.enter_context(patch.dict(os.environ, SETUPVPS_LANGUAGE="en"))
        self.stack.enter_context(patch.object(provision, "event"))
        self.stack.enter_context(patch.object(provision, "command", return_value=(
            f"Main='{self.main}'\nParts='{self.parts}'\n")))

    def staged(self, args):
        options = dict(arg.split("=", 1) for arg in args if "=" in str(arg))
        self.assertEqual(options["APT::Get::List-Cleanup"], "0")
        return Path(options["Dir::Etc::sourcelist"]), Path(options["Dir::Etc::sourceparts"])

    def test_security_list_is_temporary_and_follows_changes_to_other_repositories(self):
        archive = "deb https://ru.archive.ubuntu.com/ubuntu noble main\n"
        security = "deb [arch=amd64 signed-by=/keys/archive.gpg] http://security.ubuntu.com/ubuntu noble-security main # keep\n"
        other = ("# " + security + "deb https://security.ubuntu.com/ubuntu jammy-security main\n"
                 "deb https://security.ubuntu.com.example/ubuntu noble-security main\n")
        self.main.write_bytes((archive + security + other).encode())
        for invocation in (("apt-get", "update"), ("apt-cache", "policy", "ufw"),
                           ("env", "NEEDRESTART_SUSPEND=1", "apt-get", "--no-download", "install", "ufw")):
            with self.subTest(invocation=invocation):
                with provision.apt_mirror_args(invocation, "noble") as args:
                    main, parts = self.staged(args)
                    self.assertEqual(main.read_text(), archive + security.replace(
                        "http://security.ubuntu.com/ubuntu", "https://ru.archive.ubuntu.com/ubuntu") + other)
                    prefix = 3 if invocation[0] == "env" else 1
                    self.assertEqual(tuple(args[:prefix]), invocation[:prefix])
                    if os.name == "posix":
                        self.assertEqual(main.parent.stat().st_mode & 0o077, 0)
                        self.assertEqual(main.stat().st_mode & 0o077, 0)
                    if invocation[0] != "apt-get":
                        self.assertEqual((parts / "docker.list").read_text(), "deb https://docker.example noble stable\n")
                self.assertFalse(main.exists())
                self.assertEqual(self.main.read_bytes(), (archive + security + other).encode())
                (self.parts / "docker.list").write_text("deb https://docker.example noble stable\n")

    def test_deb822_mixed_suites_and_uris_retain_signed_by_options_and_disabled_stanzas(self):
        base = "Types: deb\nURIs: https://de.archive.ubuntu.com/ubuntu/\nSuites: noble noble-updates\nComponents: main"
        stanza = ("Types: deb deb-src\nurIs: http://security.ubuntu.com/ubuntu/\n https://provider.example/repo\n"
                  "Suites: noble-updates\n noble-security\nComponents: main universe\nArchitectures: arm64\n"
                  "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n fixture\n -----END PGP PUBLIC KEY BLOCK-----")
        disabled = "Enabled: no\nTypes: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\nComponents: main"
        path = self.parts / "ubuntu.sources"
        original = (base + "\n\n" + stanza + "\n\n" + disabled + "\n").encode()
        path.write_bytes(original)
        with self.assertRaisesRegex(RuntimeError, "fixture failed"):
            with provision.apt_mirror_args(("apt-get", "update"), "noble") as args:
                main, parts = self.staged(args)
                blocks = (parts / "ubuntu.sources").read_text().strip().split("\n\n")
                self.assertEqual(blocks[0], base)
                self.assertEqual(blocks[-1], disabled)
                self.assertEqual(len(blocks), 4)
                original_suite, fallback = sorted(blocks[1:3], key=lambda block: "https://de.archive" in block)
                self.assertIn("http://security.ubuntu.com/ubuntu/", original_suite)
                self.assertIn("Suites: noble-updates", original_suite)
                self.assertNotIn("noble-security", original_suite)
                self.assertIn("https://de.archive.ubuntu.com/ubuntu", fallback)
                self.assertIn("Suites: noble-security", fallback)
                self.assertNotIn("noble-updates", fallback)
                for block in (original_suite, fallback):
                    self.assertIn("https://provider.example/repo", block)
                    self.assertIn(stanza[stanza.index("Components:"):], block)
                self.assertEqual(path.read_bytes(), original)
                raise RuntimeError("fixture failed")
        self.assertFalse(main.exists())
        self.assertEqual(path.read_bytes(), original)

    def test_only_active_country_archive_for_the_current_release_is_eligible(self):
        self.main.write_text("deb http://security.ubuntu.com/ubuntu noble-security main\n"
                             "# deb http://ru.archive.ubuntu.com/ubuntu noble main\n"
                             "deb-src http://de.archive.ubuntu.com/ubuntu noble main\n"
                             "deb http://fr.archive.ubuntu.com/ubuntu jammy main\n"
                             "deb https://uk.archive.ubuntu.com.example/ubuntu noble main\n"
                             "deb https://user:pw@uk.archive.ubuntu.com/ubuntu noble main\n")
        (self.parts / "disabled.sources").write_text(
            "Enabled: no\nTypes: deb\nURIs: https://uk.archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main\n")
        (self.parts / "ignored.list.save").write_text("deb http://ru.archive.ubuntu.com/ubuntu noble main\n")
        with self.assertRaisesRegex(RuntimeError, "mirror"):
            with provision.apt_mirror_args(("apt-get", "update"), "noble"):
                self.fail("No eligible mirror")

    def test_unrelated_security_sources_cannot_be_replaced(self):
        self.main.write_text("deb https://ru.archive.ubuntu.com/ubuntu noble main\n"
                             "deb https://security.ubuntu.com:444/ubuntu noble-security main\n"
                             "deb https://security.ubuntu.com/custom noble-security main\n"
                             "deb https://security.ubuntu.com/ubuntu jammy-security main\n")
        with self.assertRaisesRegex(RuntimeError, "No active security.ubuntu.com source for noble-security"):
            with provision.apt_mirror_args(("apt-get", "update"), "noble"):
                self.fail("No matching official security repository")

    def test_folded_disabled_field_mixed_archive_uris_and_https_security(self):
        disabled = ("Types: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\n"
                    "Components: universe\nEnabled:\n no")
        combined = ("Types: deb\nURIs: https://ru.archive.ubuntu.com/ubuntu\n"
                    "# alternate source\n https://security.ubuntu.com:443/ubuntu/\nSuites: noble-security\nComponents: main")
        path = self.parts / "ubuntu.sources"
        path.write_text(disabled + "\n\n" + combined)
        self.main.write_text("deb http://ru.archive.ubuntu.com/ubuntu noble main\n")
        with provision.apt_mirror_args(("apt-get", "update"), "noble") as args:
            _, parts = self.staged(args)
            text = (parts / path.name).read_text()
            self.assertIn(disabled, text)
            self.assertIn("# alternate source", text)
            self.assertEqual(text.count("https://ru.archive.ubuntu.com/ubuntu"), 1)
            self.assertNotIn("security.ubuntu.com:443", text)
            self.assertNotIn("http://ru.archive.ubuntu.com", text)

    def test_scoped_repo_probe_and_unrelated_commands_keep_their_original_options(self):
        args = ("apt-get", "-o", "Dir::Etc::sourcelist=/tmp/docker.list", "-oDir::Etc::sourceparts=-", "update")
        for command, suite in ((args, "noble"), (("dpkg", "--configure", "-a"), "noble"), (("apt-get", "update"), None)):
            with self.subTest(command=command), provision.apt_mirror_args(command, suite) as result:
                self.assertEqual(result, command)

    def test_auto_retry_keeps_original_source_if_no_country_mirror_is_configured(self):
        original = b"deb https://security.ubuntu.com/ubuntu noble-security main\n"
        self.main.write_bytes(original)
        attempts = []

        def fetch():
            with provision.apt_mirror_args(("apt-get", "update"), provision.APT_SECURITY_SUITE.get()) as args:
                attempts.append(tuple(args))
                if len(attempts) == 1:
                    raise TimeoutError("security.ubuntu.com")

        with provision.select_apt_mirror(None, ("ubuntu", "24.04", "noble")), \
                patch.object(provision, "wait_download_retry") as wait:
            provision.retry_apt_download("APT", fetch)
            self.assertIsNone(provision.APT_SECURITY_SUITE.get())
        wait.assert_called_once()
        self.assertEqual(attempts, [("apt-get", "update")] * 2)
        self.assertEqual(self.main.read_bytes(), original)

    @unittest.skipUnless(os.name == "posix" and shutil.which("apt-get"), "Needs native APT")
    def test_native_apt_reads_staged_security_and_main_sources(self):
        self.main.write_text("deb [arch=amd64] http://de.archive.ubuntu.com/ubuntu noble main\n"
                             "deb [arch=amd64] http://security.ubuntu.com/ubuntu noble-security main\n")
        lists = self.root / "lists"
        (lists / "partial").mkdir(parents=True)
        cmd = ("apt-get", "--print-uris", "-o", f"Dir::State::lists={lists}", "update")
        with provision.apt_mirror_args(cmd, "noble") as args:
            result = subprocess.run(args, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        scheme = "https" if Path("/etc/ssl/certs/ca-certificates.crt").is_file() else "http"
        self.assertIn(scheme + "://de.archive.ubuntu.com/ubuntu/dists/noble-security/InRelease", result.stdout)
        self.assertIn("http://de.archive.ubuntu.com/ubuntu/dists/noble/InRelease", result.stdout)
        self.assertNotIn("security.ubuntu.com/", result.stdout)

    @unittest.skipUnless(os.name == "posix" and shutil.which("apt-config"), "Needs native APT")
    def test_pre_python_bootstrap_uses_the_configured_main_file_and_cleans_up(self):
        main = self.root / "main.sources"
        main.write_text("Types: deb\nURIs: https://ru.archive.ubuntu.com/ubuntu\nSuites: noble\nComponents: main\n\n"
                        "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\nSuites: noble-security\nComponents: main\n")
        config = self.root / "apt.conf"
        config.write_text(f'Dir::Etc::sourcelist "{main}";\nDir::Etc::sourceparts "{self.parts}";\n')
        env = dict(os.environ, ID="ubuntu", VERSION_CODENAME="derivative", UBUNTU_CODENAME="noble",
                   SETUPVPS_APT_SECURITY_MIRROR="1", APT_CONFIG=str(config))
        result = subprocess.run(("sh", "-ec", provision.APT_FETCH_SH + provision.UBUNTU_APT_MIRROR_SH +
                                 '\nprintf "%s\\n" "$mirror_dir"\nbootstrap_apt_get --print-uris update'),
                                capture_output=True, text=True, timeout=15, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(Path(result.stdout.splitlines()[0]).exists())
        self.assertIn("https://ru.archive.ubuntu.com/ubuntu/dists/noble-security/InRelease", result.stdout)
        self.assertIn("http://security.ubuntu.com/ubuntu", main.read_text())
