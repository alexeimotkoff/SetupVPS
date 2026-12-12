import hashlib
import io
import os
import shlex
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from setupvps import installer
from setupvps.server import provision, provision_3xui


def unix_tool(name):
    git = shutil.which("git") if os.name == "nt" else None
    if git:
        # Use Git's POSIX Perl and shell together so nested commands keep the fixture's PATH.
        path = Path(git).parent.parent / "usr/bin" / (name + ".exe")
        if path.is_file():
            return str(path)
    return shutil.which(name)


class SourcePreflightTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("git"), "Git is required")
    @patch.dict(os.environ, GIT_CONFIG_COUNT="0", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                SETUPVPS_LANGUAGE="en")
    def test_resume_advances_only_a_clean_previous_checkout_to_the_pinned_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, project = root / "origin", root / "project"
            origin.mkdir()
            project.mkdir()
            src = project / "src"

            def git(folder, *args):
                return subprocess.check_output(["git", "-C", str(folder), "-c", "user.name=SetupVPS",
                                                "-c", "user.email=test@example.invalid", *args], text=True).strip()

            git(origin, "init", "-q")
            for tag in ("previous", provision.TAG):
                (origin / "version").write_text(tag)
                git(origin, "add", "version")
                git(origin, "commit", "-qm", tag)
                git(origin, "tag", tag)
            previous, current = (git(origin, "rev-parse", tag) for tag in ("previous", provision.TAG))
            git(project, "-c", "advice.detachedHead=false", "clone", "-q", "--depth=1", "-b", "previous",
                origin.as_uri(), "src")
            with patch.object(provision, "PROJECT", project), patch.object(provision, "DATA", root), \
                    patch.object(provision_3xui, "PREVIOUS_COMMIT", previous), \
                    patch.object(provision_3xui, "SOURCE_URL", origin.as_uri()):
                with patch.object(provision, "COMMIT", "0" * 40), self.assertRaisesRegex(RuntimeError, "differs"):
                    provision.panel_source()
                self.assertEqual(git(src, "rev-parse", "HEAD"), previous)
                with patch.object(provision, "COMMIT", current):
                    (src / "version").write_text("local edit")
                    with self.assertRaisesRegex(RuntimeError, "modified"):
                        provision.panel_source()
                    self.assertEqual((src / "version").read_text(), "local edit")
                    git(src, "restore", "version")
                    extra = src / "local.go"
                    extra.write_text("package main\n")
                    with self.assertRaisesRegex(RuntimeError, "untracked"):
                        provision.panel_source()
                    self.assertEqual(git(src, "rev-parse", "HEAD"), previous)
                    self.assertEqual(extra.read_text(), "package main\n")
                    extra.unlink()
                    marker = root / "panel-configured"
                    marker.touch()
                    with self.assertRaisesRegex(RuntimeError, "differs"):
                        provision.panel_source()
                    marker.unlink()
                    self.assertEqual(provision.panel_source(), src)
                    self.assertEqual(git(src, "rev-parse", "HEAD"), current)
                    self.assertEqual(provision.panel_source(), src)
                    (src / ".git/info/exclude").write_text("local.go\n")
                    extra.touch()
                    with self.assertRaisesRegex(RuntimeError, "untracked"):
                        provision.panel_source()
                    self.assertTrue(extra.exists())

    @unittest.skipUnless(unix_tool("sh"), "A POSIX shell is required")
    def test_bootstrap_receives_mirror_choice_and_preserves_upload_stdin(self):
        shell = unix_tool("sh")
        env = dict(os.environ, PATH=os.pathsep.join([str(Path(shell).parent), os.environ["PATH"]]))
        probe = 'printf "%s %s\\n" "$SETUPVPS_APT_SECURITY_MIRROR" "$1"; cat'
        with patch.object(installer, "BOOTSTRAP_SH", probe):
            for enabled, mode in ((None, "auto"), (False, "0"), (True, "1")):
                command = shlex.split(installer.bootstrap_command("fixture loader", enabled))
                args = command[command.index("sh") + 1:]
                result = subprocess.run([shell, *args], input=b"payload", env=env, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"{mode} fixture loader\npayload".encode())

    def test_npm_returns_its_first_network_error_to_the_build_retry(self):
        shell = unix_tool("sh") if os.name == "nt" else unix_tool("bash")
        if not shell:
            self.skipTest("Requires a shell with pipefail")
        upstream = b"FROM node:26-alpine\nRUN npm ci\nRUN go build -o panel .\n"
        recipe = provision.panel_dockerfile(upstream).decode().replace("\\\n", " ")
        step = next(line for line in recipe.splitlines() if "target=/root/.npm" in line)
        npm = 'npm() { echo "$*" >> attempts; echo "npm error code ECONNRESET" >&2; return 31; }\n'
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run([shell, "-c", npm + step.split(" ", 2)[2]], cwd=folder, capture_output=True)
            self.assertEqual(result.returncode, 31, result.stderr)
            self.assertIn(b"ECONNRESET", result.stderr)
            self.assertEqual((Path(folder) / "attempts").read_text().splitlines(),
                             ["ci --prefer-offline --fetch-retries=0"])

    def setUp(self):
        events = patch.object(provision, "event")
        events.start()
        self.addCleanup(events.stop)

    def test_preflight_downloads_upgrade_and_all_selected_install_archives(self):
        repositories_ready = []
        def select(*args, **kwargs):
            repositories_ready.append(True)
            return ["docker-ce"], "", None
        def fetch(*args, **kwargs):
            if "--download-only" in args:
                self.assertTrue(repositories_ready, "The upgrade must include any newly selected Docker repository")
            return ""
        with patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "select_docker_packages", side_effect=select), \
                patch.object(provision, "command", side_effect=fetch) as run:
            provision.preflight_os_packages("debian", "bullseye", "amd64", "services: {}")
        downloads = [c.args for c in run.call_args_list if "--download-only" in c.args]
        self.assertEqual(len(downloads), 2)
        self.assertTrue(any("upgrade" in a and "--with-new-pkgs" in a and "--no-remove" in a for a in downloads))
        self.assertTrue(any("install" in a and set(provision.HOST_PACKAGES + ("docker-ce",)) <= set(a)
                            for a in downloads))

    def test_fallback_requires_missing_archive_on_official_bullseye_source(self):
        for distro, suite, error, retry in (
            ("debian", "bullseye", "E: Failed to fetch http://deb.debian.org/debian-security/pool/updates/p.deb  404 Not Found", True),
            ("debian", "bullseye", "E: The repository 'https://security.debian.org/debian-security bullseye-security Release' does not have a Release file.", True),
            ("debian", "bullseye", "E: Failed to fetch https://mirror.example/debian-security/pool/p.deb 404", False),
            ("debian", "bullseye", "E: Failed to fetch http://deb.debian.org.example/debian-security/p.deb 404", False),
            ("debian", "bullseye", "E: The repository 'http://deb.debian.org/debian-security bullseye-security' is not signed.", False),
            ("debian", "bookworm", "E: Failed to fetch https://deb.debian.org/debian-security/p.deb 404", False),
        ):
            with self.subTest(error=error, suite=suite), \
                    patch.object(provision, "command", side_effect=[RuntimeError(error), 0]) as run:
                if retry:
                    provision.preflight_apt(distro, suite, "--no-remove", "upgrade")
                    self.assertIn("upgrade", run.call_args.args)
                else:
                    with self.assertRaises(RuntimeError):
                        provision.preflight_apt(distro, suite, "--no-remove", "upgrade")
                self.assertEqual(run.call_count, 2 if retry else 1)

    @unittest.skipUnless(unix_tool("perl"), "A Perl interpreter is required")
    def test_archive_keeps_provider_settings_and_commits_only_after_signed_download(self):
        primary = ("# deb http://deb.debian.org/debian-security bullseye-security main\n"
                   "deb https://mirror.example/debian bullseye main\n"
                   "deb [arch=amd64 signed-by=/key] http://deb.debian.org/debian-security bullseye-security main contrib # keep\n")
        mixed = ("Types: deb deb-src\nURIs: https://security.debian.org/debian-security\n https://mirror.example/sec\n"
                 "Suites: bookworm-security\n bullseye-security\nComponents: main non-free\n"
                 "Signed-By: /key\nArchitectures: arm64\n\n"
                 "Enabled: no\nURIs: https://deb.debian.org/debian-security\nSuites: bullseye-security\nTypes: deb\nComponents: main\n")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = root / "sources.list.d"
            sources.mkdir()
            main = root / "sources.list"
            part = sources / "provider.sources"
            main.write_bytes(primary.encode())
            part.write_bytes(mixed.encode())
            retry = root / "apt-get"
            retry.write_bytes(("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$APT_TRACE\"\n"
                               "case \" $* \" in *' upgrade '*) exit \"$DOWNLOAD_STATUS\";; esac\n").encode())
            retry.chmod(0o755)
            perl = unix_tool("perl")
            script = root / "archive.pl"
            script.write_bytes(provision.BULLSEYE_ARCHIVE.encode())
            trace = root / "trace"
            env = dict(os.environ, PATH=os.pathsep.join([str(root), str(Path(perl).parent), os.environ["PATH"]]),
                       APT_TRACE=trace.as_posix())
            cmd = [perl, str(script), main.as_posix(), sources.as_posix(), "--download-only", "--no-remove", "upgrade"]
            failed = subprocess.run(cmd, env=dict(env, DOWNLOAD_STATUS="1"), capture_output=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(main.read_bytes(), primary.encode())
            self.assertEqual(part.read_bytes(), mixed.encode())
            success = subprocess.run(cmd, env=dict(env, DOWNLOAD_STATUS="0"), capture_output=True)
            self.assertEqual(success.returncode, 0, success.stderr)
            self.assertEqual(main.read_bytes().decode(), primary.replace("http://deb.debian.org/debian-security bullseye-security main contrib",
                                                                         "http://archive.debian.org/debian-security bullseye-security main contrib"))
            result = part.read_bytes().decode().split("\n\n")
            old, archive = sorted(result[:2], key=lambda s: "archive.debian.org" in s)
            self.assertIn("bookworm-security", old)
            self.assertNotIn("bullseye-security", old)
            self.assertIn("https://security.debian.org/debian-security", old)
            self.assertNotIn("bookworm-security", archive)
            self.assertIn("bullseye-security", archive)
            self.assertIn("https://archive.debian.org/debian-security", archive)
            for stanza in (archive, old):
                self.assertIn("https://mirror.example/sec", stanza)
                self.assertIn("Components: main non-free\nSigned-By: /key\nArchitectures: arm64", stanza)
            self.assertEqual(result[2], mixed.split("\n\n")[1])
            calls = trace.read_text().splitlines()
            self.assertTrue(any("APT::Update::Error-Mode=any" in c and "APT::Get::List-Cleanup=0" in c
                                and c.endswith("update") for c in calls))
            self.assertTrue(any("--download-only" in c and c.endswith("upgrade") for c in calls))
            self.assertFalse(any("Unauthenticated" in c or "Valid-Until" in c for c in calls))

    def test_wrong_remote_tag_is_rejected_before_checkout_is_published(self):
        def wrong_tag(*args, **kwargs):
            if "clone" in args:
                Path(args[-1]).mkdir()
                return 0
            if "rev-parse" in args:
                return "b" * 40
            return 0

        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(provision, "PROJECT", Path(temporary)), \
                patch.object(provision, "command", side_effect=wrong_tag):
            with self.assertRaisesRegex(RuntimeError, provision.TAG):
                provision.panel_source()
            self.assertFalse((Path(temporary) / "src").exists())

    def test_verified_ookla_download_is_reused_during_install(self):
        package = b"verified test package"
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(provision, "DATA", Path(tmp)), \
                patch.object(provision, "installed", side_effect=lambda pkg: pkg != "speedtest"), \
                patch.dict(provision.SPEEDTEST_HASH, {"amd64": hashlib.sha256(package).hexdigest()}), \
                patch.object(provision, "panel_source"), \
                patch.object(provision, "urlopen", side_effect=lambda url, **kw: io.BytesIO(
                    package if isinstance(url, str) else b"PK\x03\x04")) as fetch:
            provision.Speedtest("amd64").preflight_sources()
            provision.preflight_external_sources("amd64")
            self.assertEqual(len(list(Path(tmp).glob("*.deb"))), 1)
            self.assertEqual(next(Path(tmp).glob("*.deb")).read_bytes(), package)
            apt_calls = []

            def apt(*args, **kwargs):
                self.assertEqual(Path(args[-1]).read_bytes(), package)
                apt_calls.append(args)

            with patch.object(provision, "command", side_effect=apt):
                provision.install_speedtest("amd64")
            self.assertEqual(len(apt_calls), 2)
            download, install = apt_calls
            self.assertIn("--download-only", download)
            self.assertNotIn("--download-only", install)
            self.assertNotIn("--no-download", install)
            self.assertIn("--no-remove", install)
            self.assertIn("DPkg::Pre-Invoke::=" + provision.DEBCONF_WAIT, install)
            self.assertFalse(list(Path(tmp).glob("*.deb")))
            self.assertEqual(len([c for c in fetch.call_args_list if isinstance(c.args[0], str)]), 1)

    def test_bad_speedtest_download_never_reaches_apt_or_cache(self):
        for response, reason in ((io.BytesIO(b"untrusted"), "SHA-256"), (TimeoutError("read timed out"), "read timed out")):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmp, patch.object(provision, "DATA", Path(tmp)), \
                    patch.object(provision, "installed", side_effect=lambda pkg: pkg != "speedtest"), \
                    patch.object(provision, "panel_source") as panel, \
                    patch.object(provision.time, "sleep") as sleep, \
                    patch.object(provision, "urlopen", side_effect=(
                        [response, response, io.BytesIO(b"PK")] if isinstance(response, TimeoutError)
                        else [response, io.BytesIO(b"PK")])) as fetch, \
                    patch.object(provision, "change_packages") as install:
                provision.event.reset_mock()
                provision.Speedtest("arm64").preflight_sources()
                provision.preflight_external_sources("arm64")
                warnings = [c.kwargs["speedtest"]["error"] for c in provision.event.call_args_list
                            if "speedtest" in c.kwargs]
                self.assertEqual(len(warnings), 1)
                self.assertEqual([c.args for c in sleep.call_args_list], [(60,)] if isinstance(response, TimeoutError) else [])
                self.assertIn(reason, warnings[0])
                self.assertFalse(list(Path(tmp).iterdir()))
                install.assert_not_called()
                panel.assert_called_once()
                self.assertIn("Xray-core", fetch.call_args.args[0].full_url)

    def test_github_failure_identifies_egress_before_source_build(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(provision, "PROJECT", Path(temporary)), \
                patch.object(provision, "installed", return_value=True), \
                patch.object(provision, "command", side_effect=RuntimeError("git clone failed")), \
                self.assertRaisesRegex(RuntimeError, "github.com.*NAT64"):
            provision.preflight_external_sources("arm64")

    def test_release_probe_follows_https_for_selected_xray_architecture(self):
        for arch, filename in (("arm64", "Xray-linux-arm64-v8a.zip"), ("amd64", "Xray-linux-64.zip")):
            with self.subTest(arch=arch), patch.object(provision, "installed", return_value=True), \
                    patch.object(provision, "panel_source") as source, \
                    patch.object(provision, "urlopen", return_value=io.BytesIO(b"PK")) as fetch:
                provision.preflight_external_sources(arch)
                source.assert_called_once_with()
                req = fetch.call_args.args[0]
                self.assertEqual(req.full_url, f"https://github.com/XTLS/Xray-core/releases/download/v{provision.XRAY_VERSION}/{filename}")
                self.assertEqual(req.get_header("Range"), "bytes=0-0")

    @unittest.skipUnless(unix_tool("sh"), "A POSIX shell is required")
    def test_resolved_preflight_only_repairs_the_configured_resolver(self):
        shell = unix_tool("sh")
        stub = "/run/systemd/resolve/stub-resolv.conf"
        uplink = "/run/systemd/resolve/resolv.conf"
        manual = "/etc/resolv.conf"
        provider = "nameserver 192.0.2.53\n"
        local = "nameserver 127.0.0.53\n"
        cases = [
            (stub, "", "disabled", False, "enable --now", True),
            (uplink, "", "enabled", False, "start", True),
            (stub, local, "disabled", True, "enable --now", True),
            (stub, local, "enabled-runtime", True, "enable --now", True),
            (stub, local, "enabled", True, "", True),
            ("/usr/lib/systemd/resolv.conf", local, "static", False, "start", True),
            (manual, local, "disabled", False, "enable --now", True),
            (manual, provider, "disabled", False, "", True),
            (manual, "nameserver 127.0.0.1\n", "disabled", False, "", True),
            ("/run/resolvconf/resolv.conf", provider, "not-found", False, "", True),
            (stub, "", "masked", False, "", False),
            (stub, "", "not-found", False, "", False),
            (stub, "", "enabled", True, "", False),
        ]
        controls = r"""
readlink() { test "$1" = -m && printf '%s\n' "$TARGET"; }
systemctl() {
    case "$*" in
        'is-enabled systemd-resolved.service') cat state; grep -qxE 'enabled(-runtime)?' state;;
        'is-active --quiet systemd-resolved.service') test -f active;;
        'enable --now systemd-resolved.service'|'start systemd-resolved.service')
            case "$(cat state)" in masked|not-found) return 1;; esac
            printf '%s\n' "$*" >> actions
            if [ "$1" = enable ]; then echo enabled > state; fi
            touch active
            test -s resolv.conf || echo 'nameserver 127.0.0.53' > resolv.conf;;
        *) return 2;;
    esac
}
"""
        for target, content, state, active, action, success in cases:
            with self.subTest(target=target, state=state, active=active, content=content), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "state").write_bytes((state + "\n").encode("ascii"))
                if active:
                    (root / "active").touch()
                if content:
                    (root / "resolv.conf").write_bytes(content.encode())
                script = controls + provision.RESOLVED_SH.replace("/etc/resolv.conf", "./resolv.conf")
                env = dict(os.environ, TARGET=target, PATH=os.pathsep.join([str(Path(shell).parent), os.environ["PATH"]]))
                for _ in range(2 if success else 1):
                    result = subprocess.run([shell, "-ec", script], cwd=root, env=env, capture_output=True)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                trace = root / "actions"
                expected = [action + " systemd-resolved.service"] if action else []
                self.assertEqual(trace.read_text().splitlines() if trace.exists() else [], expected)
                if content:
                    self.assertEqual((root / "resolv.conf").read_bytes(), content.encode())

    @unittest.skipUnless(unix_tool("sh") and unix_tool("perl"), "A POSIX shell and Perl are required")
    def test_bootstrap_installs_missing_python_from_archive_and_stops_on_buster(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shell = unix_tool("sh")
            for name, body in {
                "flock": "exit 0",
                "sleep": 'echo "$1" >> "$FIXTURE/waits"',
                "python3": 'test -f "$FIXTURE/installed"',
                "readlink": 'test "$1" = -m && echo /run/systemd/resolve/stub-resolv.conf',
                "systemctl": """case "$*" in
  'list-jobs '*) exit 0;;
  'is-enabled systemd-resolved.service') echo disabled; exit 1;;
  'enable --now systemd-resolved.service') echo 'nameserver 127.0.0.53' > "$FIXTURE/resolv.conf";;
  'is-active --quiet systemd-resolved.service') test -s "$FIXTURE/resolv.conf";;
  *) exit 2;;
esac""",
                "apt-config": """case "$2" in
StateDir) printf "StateDir='%s'\\n" "$FIXTURE";;
Main) printf "Main='%s'\\nParts='%s'\\n" "$FIXTURE/sources.list" "$FIXTURE/parts";;
esac""",
                "apt-get": """test -s "$FIXTURE/resolv.conf" || { echo 'DNS unavailable'; exit 100; }
printf '%s\\n' "$*" >> "$FIXTURE/apt-trace"
case " $* " in
    *' update '*)
        if ! test -e "$FIXTURE/index-attempt"; then touch "$FIXTURE/index-attempt"; echo 'Temporary failure resolving mirror' >&2; exit 100; fi
        exit 0;;
    *' --download-only '*)
        case "$*" in *Dir::Etc::sourcelist=*)
            if ! test -e "$FIXTURE/archive-attempt"; then touch "$FIXTURE/archive-attempt"; echo 'Connection reset by peer' >&2; exit 100; fi
            exit 0;; esac
        echo 'E: Failed to fetch https://deb.debian.org/debian-security/pool/p.deb 404 Not Found' >&2
        exit 100;;
    *' --no-download '*)
        grep -q archive.debian.org "$FIXTURE/sources.list" && touch "$FIXTURE/installed";;
    *) exit 1;;
esac""",
            }.items():
                path = root / name
                path.write_bytes(("#!/bin/sh\n" + body + "\n").encode())
                path.chmod(0o755)
            (root / "parts").mkdir()
            (root / "debconf").mkdir()
            (root / "sources.list").write_bytes(b"deb https://deb.debian.org/debian-security bullseye-security main\n")
            script = root / "bootstrap"
            fixture = {"etc/os-release": "release", "usr/lib/os-release": "other", "usr/bin/python3": "python3",
                       "run/systemd/system": ".", "etc/resolv.conf": "resolv.conf"}
            bootstrap = installer.BOOTSTRAP_SH.replace("/var/cache/debconf/", "$ENV{FIXTURE}/debconf/")
            for system_path, name in fixture.items():
                bootstrap = bootstrap.replace("/" + system_path, '"$FIXTURE/' + name + '"')
            script.write_bytes(bootstrap.encode())
            env = dict(os.environ, FIXTURE=root.as_posix(),
                       PATH=os.pathsep.join([str(root), str(Path(shell).parent), os.environ["PATH"]]))
            command = [shell, script.as_posix(), "loader"]
            release = root / "release"
            release.write_bytes(b"ID=debian\nVERSION_ID=10\nVERSION_CODENAME=buster\n")
            buster = subprocess.run(command, env=env, capture_output=True)
            self.assertNotEqual(buster.returncode, 0)
            self.assertIn(b"Debian 10", buster.stdout)
            self.assertFalse((root / "apt-trace").exists())
            release.write_bytes(b"ID=debian\nVERSION_ID=11\nVERSION_CODENAME=bullseye\n")
            bullseye = subprocess.run(command, env=env, capture_output=True)
            self.assertEqual(bullseye.returncode, 0, (bullseye.stdout, bullseye.stderr))
            self.assertIn(b"SETUPVPS-READY", bullseye.stdout)
            self.assertTrue((root / "installed").is_file())
            self.assertEqual((root / "waits").read_text().splitlines(), ["60", "60"])
            self.assertEqual((root / "apt-trace").read_text().count("--no-download"), 1)


RESET = "E: Failed to fetch http://mirror.example/pigz.deb  Error reading from server - read (104: Connection reset by peer)"


class DownloadRetryTests(unittest.TestCase):
    def setUp(self):
        sleep = patch.object(provision.time, "sleep")
        self.sleep = sleep.start()
        self.addCleanup(sleep.stop)
        events = patch.object(provision, "event")
        self.events = events.start()
        self.addCleanup(events.stop)

    def test_ubuntu_security_download_retries_with_fresh_mirror_indexes_and_applies_once(self):
        calls = []

        def apt(*args, **kwargs):
            op = "update" if "update" in args else "download" if "--download-only" in args else "apply"
            calls.append((op, provision.APT_SECURITY_SUITE.get()))
            if len(calls) == 2:
                raise RuntimeError("E: Failed to fetch https://security.ubuntu.com/ Connection failed")

        with provision.select_apt_mirror(None, ("ubuntu", "24.04", "noble")), patch.object(provision, "command", apt):
            provision.update_apt_indexes()
            provision.change_packages("install", "ufw")
        self.assertEqual(calls, [("update", None), ("download", None), ("update", "noble"),
                                 ("download", "noble"), ("apply", "noble")])
        self.sleep.assert_called_once_with(60)
        self.assertIsNone(provision.APT_SECURITY_SUITE.get())

    def test_invalid_security_signature_does_not_trigger_mirror_recovery(self):
        failure = RuntimeError("https://security.ubuntu.com/ubuntu noble-security: NO_PUBKEY; Connection failed")
        with provision.select_apt_mirror(None, ("ubuntu", "24.04", "noble")), \
                patch.object(provision, "command", side_effect=failure) as apt:
            with self.assertRaises(RuntimeError) as caught:
                provision.preflight_apt("ubuntu", "noble")
        self.assertEqual(apt.call_count, 1)
        self.sleep.assert_not_called()
        self.assertNotIn("--apt-security-mirror", str(caught.exception))

    def test_mirror_retry_uses_the_detected_release_and_respects_cli_overrides(self):
        ubuntu = ("ubuntu", "24.04", "noble")
        debian = ("debian", "12", "bookworm")
        for release, choice, hosts, expected in (
            (ubuntu, None, "security.ubuntu.com, mirror.example", [None, "noble"]),
            (ubuntu, None, "security.ubuntu.com.example", [None, None]),
            (ubuntu, False, "security.ubuntu.com", [None, None]),
            (ubuntu, True, "security.ubuntu.com", ["noble", "noble"]),
            (debian, None, "security.ubuntu.com", [None, None]),
            (debian, True, "security.debian.org", [None, None]),
        ):
            seen = []

            def apt(*args, **kwargs):
                seen.append(provision.APT_SECURITY_SUITE.get())
                if len(seen) == 1:
                    raise TimeoutError("APT · " + hosts + " · 180 s")

            with self.subTest(release=release, hosts=hosts, choice=choice), \
                    provision.select_apt_mirror(choice, release), patch.object(provision, "command", apt):
                provision.update_apt_indexes()
                self.assertEqual(seen, expected)

    def test_preflight_retries_reset_once_then_returns_the_second_error(self):
        for action in ((), ("install", "pigz")):
            with self.subTest(action=action), patch.object(provision, "command", side_effect=[
                    RuntimeError(RESET), RuntimeError("second mirror error")]) as apt:
                self.sleep.reset_mock()
                with self.assertRaisesRegex(RuntimeError, "second mirror error"):
                    provision.preflight_apt("debian", "bullseye", *action)
                self.assertEqual(apt.call_count, 2)
                self.assertEqual(apt.call_args_list[0], apt.call_args_list[1])
                self.assertIn("Acquire::Retries=0", apt.call_args.args)
                self.sleep.assert_called_once_with(60)
                self.assertTrue(any("60" in str(c.kwargs) for c in self.events.call_args_list))

    def test_package_changes_replay_only_the_download_and_apply_once(self):
        operations = []
        def apt(*args, **_):
            operations.append(args)
            if len(operations) == 1:
                raise RuntimeError(RESET)
            if "--no-download" in args:
                raise RuntimeError("dpkg maintainer script failed: connection reset by peer")
        with patch.object(provision, "command", side_effect=apt):
            with self.assertRaisesRegex(RuntimeError, "maintainer script"):
                provision.install_before_ssh("ufw")
        self.assertEqual(len(operations), 3)
        self.assertEqual(operations[0], operations[1])
        self.assertIn("--download-only", operations[0])
        self.assertIn("--no-download", operations[2])
        self.assertIn("NEEDRESTART_SUSPEND=1", operations[2])
        self.sleep.assert_called_once_with(60)

    def test_index_warning_on_old_apt_does_not_silently_use_stale_indexes(self):
        warning = "W: Failed to fetch http://mirror.example/InRelease  503  Service Unavailable"
        with patch.object(provision, "command", side_effect=[warning, warning]) as apt:
            with self.assertRaisesRegex(RuntimeError, "503  Service Unavailable"):
                provision.update_apt_indexes()
        self.assertEqual(apt.call_count, 2)
        self.sleep.assert_called_once_with(60)

    def test_truncated_http_body_is_discarded_before_second_get(self):
        attempts = []
        class Mirror(BaseHTTPRequestHandler):
            def do_GET(self):
                attempts.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "7")
                self.end_headers()
                self.wfile.write(b"pa" if len(attempts) == 1 else b"package")

            def log_message(self, *args):
                pass
        with HTTPServer(("127.0.0.1", 0), Mirror) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}/pigz.deb"
                self.assertEqual(provision.fetch_bytes(url, 100, 3, "mirror"), b"package")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(attempts, ["/pigz.deb", "/pigz.deb"])
        self.sleep.assert_called_once_with(60)

    def test_speedtest_http_status_and_read_failures(self):
        pkg = b"complete deb"
        broken = HTTPError("https://mirror.example", 403, "Forbidden", {}, None)
        busy = HTTPError("https://mirror.example", 503, "Service Unavailable", {}, None)
        class BrokenBody(io.BytesIO):
            def read(self, count):
                raise ConnectionResetError("truncated transfer")
        for first, second, expected in (
                (busy, io.BytesIO(pkg), None), (BrokenBody(), io.BytesIO(pkg), None),
                (URLError(socket.gaierror(socket.EAI_AGAIN, "DNS failed")), io.BytesIO(pkg), None),
                (broken, None, "403"), (URLError(TimeoutError()), busy, "503")):
            with self.subTest(first=first), tempfile.TemporaryDirectory() as tmp, \
                    patch.object(provision, "DATA", Path(tmp)), \
                    patch.dict(provision.SPEEDTEST_HASH, {"amd64": hashlib.sha256(pkg).hexdigest()}), \
                    patch.object(provision, "urlopen", side_effect=[first, second]) as fetch:
                self.sleep.reset_mock()
                if expected:
                    with self.assertRaisesRegex(RuntimeError, expected):
                        provision.speedtest_package("amd64")
                    self.assertEqual(list(Path(tmp).iterdir()), [])
                else:
                    path, _ = provision.speedtest_package("amd64")
                    self.assertEqual(path.read_bytes(), pkg)
                self.assertEqual(fetch.call_count, 2 if second is not None else 1)
                self.assertEqual([c.args for c in self.sleep.call_args_list], [(60,)] if second is not None else [])

    def test_clone_does_not_reuse_a_partial_checkout(self):
        attempts = []
        def git(*args, **_):
            if "clone" in args:
                path = Path(args[-1])
                self.assertFalse(path.exists())
                path.mkdir()
                attempts.append(path)
                if len(attempts) == 1:
                    (path / "partial").touch()
                    raise RuntimeError("fatal: early EOF")
                (path / "Dockerfile").touch()
            return provision.COMMIT if "rev-parse" in args else 0
        with tempfile.TemporaryDirectory() as tmp, patch.object(provision, "PROJECT", Path(tmp)), \
                patch.object(provision, "command", side_effect=git):
            src = provision.panel_source()
            self.assertTrue((src / "Dockerfile").is_file())
            self.assertFalse((src / "partial").exists())
            self.assertEqual(list(Path(tmp).iterdir()), [src])
        self.sleep.assert_called_once_with(60)

    def test_docker_repository_retries_only_the_key_request_and_validates_the_result(self):
        with patch.object(provision, "command", return_value=""), patch.object(provision, "installed", return_value=True), \
                patch.object(provision, "urlopen", side_effect=[
                    io.BytesIO(), TimeoutError("read timed out"), io.BytesIO(b"invalid key")]) as fetch, \
                patch.object(provision, "atomic") as publish:
            with self.assertRaisesRegex(RuntimeError, "Некорректный открытый ключ"):
                provision.add_docker_repository("debian", "bullseye", "amd64")
        head, first, second = fetch.call_args_list
        self.assertEqual(head.args[0].get_method(), "HEAD")
        self.assertTrue(first.args[0].endswith("/gpg"))
        self.assertEqual(first, second)
        self.sleep.assert_called_once_with(60)
        publish.assert_not_called()

    def test_xray_read_retries_without_cloning_panel_again(self):
        with patch.object(provision, "installed", return_value=True), patch.object(provision, "panel_source") as clone, \
                patch.object(provision, "urlopen", side_effect=[TimeoutError(), io.BytesIO(b"P")]) as fetch:
            provision.preflight_external_sources("amd64")
        self.assertEqual(fetch.call_count, 2)
        clone.assert_called_once_with()
        self.sleep.assert_called_once_with(60)


if __name__ == "__main__":
    unittest.main()
