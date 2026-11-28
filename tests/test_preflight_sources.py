import io
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import provision
import setup_vps


def unix_tool(name):
    found = shutil.which(name)
    if found:
        return found
    git = shutil.which("git")
    if git and os.name == "nt":
        path = Path(git).parent.parent / "usr/bin" / (name + ".exe")
        if path.is_file():
            return str(path)
    return None


class SourcePreflightTests(unittest.TestCase):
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
                (root / "state").write_text(state + "\n", encoding="ascii")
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
            bootstrap = setup_vps.BOOTSTRAP_SH.replace("/var/cache/debconf/", "$ENV{FIXTURE}/debconf/")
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


if __name__ == "__main__":
    unittest.main()
