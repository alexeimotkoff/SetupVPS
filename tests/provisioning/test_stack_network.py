import contextlib
import io
import json
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from itertools import count
from pathlib import Path
from unittest.mock import MagicMock, patch

from setupvps.server import provision, provision_3xui


class StackNetworkTests(unittest.TestCase):
    template = (Path(provision.__file__).with_name("compose.yaml")).read_text(encoding="utf8")

    def test_watchdog_expires_even_if_buildkit_stops_writing(self):
        for first in ("", "#8 RUN go build -v ./...\n", "#8 sha256:", "#8 sha256:" + "a" * 64 + " 0B / 71.22MB 0.0s\n",
                      "#8 sha256:" + "a" * 64 + " 1.2MB / 71.22MB 0.1s\n"):
            with self.subTest(first=first), self.add_pipe(first, close=False) as stream, \
                    patch.object(provision, "BUILD_OUTPUT_TIMEOUT", 0.05), \
                    patch.object(provision.sys, "stderr", new_callable=io.StringIO):
                self.assertIsNotNone(provision.stalled_build_layer(stream, 0.05))

    @staticmethod
    @contextlib.contextmanager
    def add_pipe(text, *, close=True):
        reader, writer = socket.socketpair()
        with reader, writer, reader.makefile("r", encoding="utf-8") as stream:
            writer.sendall(text.encode())
            if close:
                writer.shutdown(socket.SHUT_WR)
                yield stream
            else:
                # Bound a broken watchdog test without closing the pipe at the timeout under test.
                timer = threading.Timer(0.5, writer.shutdown, args=(socket.SHUT_WR,))
                timer.start()
                try:
                    yield stream
                finally:
                    timer.cancel()
                    timer.join()

    def test_build_retries_stalled_layers_and_transient_dependency_downloads(self):
        streams = contextlib.ExitStack()
        self.addCleanup(streams.close)

        def transfer(size, seconds):
            return f"#8 sha256:{'a' * 64} {size} / 71.22MB {seconds:.1f}s\n"

        stalled = transfer("6.29MB", 12) + transfer("6.29MB", 193)
        stalled_again = transfer("6.29MB", 3) + transfer("6.29MB", 605)
        # A queued zero-byte layer can wait behind another layer that really is downloading.
        other = transfer("8.10MB", 899).replace("a" * 64, "b" * 64)
        slow = (transfer("0B", 0) + other + transfer("0B", 900) + transfer("6.29MB", 901)
                + transfer("8.10MB", 1050) + transfer("9.13MB", 1200)
                + "#8 DONE 1400.2s\n#22 3500.0 compiling modules\n")
        zero = transfer("0B", 0) + transfer("0B", 181)
        npm = "#6 12.0 npm error code ECONNRESET\nERROR: failed to solve: exit code: 1\n"
        go = "#8 15.6 go: GET https://proxy.example/mod.zip: read: connection reset by peer\n"
        registry = 'ERROR: failed to solve: failed to fetch anonymous token: 503 Service Unavailable'
        # Parallel layer updates can push the npm error out of the last 40 lines.
        late = "#6 npm error code ETIMEDOUT\n" + "#9 extracting\n" * 50 + "ERROR: failed to solve\n"
        unsafe = "#6 npm error code EINTEGRITY\n" + late
        curl = "#8 0.3 curl: (7) Failed to connect to github.com port 443\n"
        http = "#8 0.3 curl: (22) The requested URL returned error: "
        cases = (([(slow, 0)], True, 0), ([(stalled, -15), (slow, 0)], True, 1),
                 ([(zero, -15), (slow, 0)], True, 1),
                 ([(slow, 1)], False, 0), ([(stalled, -15), (stalled_again, -15)], False, 2),
                 ([(late, 1), (slow, 0)], True, 0), ([(unsafe, 1)], False, 0),
                 ([(curl, 1), (slow, 0)], True, 0), ([(curl, 1), (curl, 1)], False, 0),
                 ([(http + "503", 1), (slow, 0)], True, 0), ([(http + "404", 1)], False, 0),
                 ([(curl + "#9 curl: (60) SSL certificate problem: certificate has expired", 1)], False, 0),
                 ([(late + "checksum mismatch", 1)], False, 0),
                 ([(late + "sha256sum: WARNING: 1 computed checksum did NOT match", 1)], False, 0),
                 ([("#6 npm error code EINTEGRITY\n" + stalled, -15)], False, 1),
                 ([(npm, 1), (go, 1)], False, 0), ([(registry, 1), (slow, 0)], True, 0),
                 ([("#6 npm error code EINTEGRITY\n", 1)], False, 0))
        for attempts, success, stopped in cases:
            processes = []
            for output, code in attempts:
                process = MagicMock()
                process.__enter__.return_value = process
                process.stdout = streams.enter_context(self.add_pipe(output))
                process.wait.return_value = code
                processes.append(process)
            # Replayed BuildKit updates arrive in one write but represent distinct points in time.
            with self.subTest(success=success, stopped=stopped), patch.object(provision, "event"), \
                    patch.object(provision.time, "monotonic", side_effect=count()), \
                    patch.object(provision.time, "sleep") as sleep, \
                    patch.object(provision.sys, "stderr", new_callable=io.StringIO), \
                    patch.object(provision, "COMPOSE_CLI", ("docker", "compose")), \
                    patch.object(provision.os, "killpg", create=True) as kill, \
                    patch.object(signal, "SIGKILL", 9, create=True), \
                    patch.object(provision.subprocess, "Popen", side_effect=processes) as start:
                if success:
                    provision.build_panel_image(no_cache=True)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Docker"):
                        provision.build_panel_image(no_cache=True)
                self.assertEqual(sum(call.args[1] == signal.SIGTERM for call in kill.call_args_list), stopped)
                self.assertEqual(start.call_count, len(attempts))
                self.assertEqual([c.args for c in sleep.call_args_list], [(60,)] if len(attempts) == 2 else [])
                self.assertEqual(start.call_args.args[0][-3:], ("build", "--no-cache", "3xui"))

    def test_compose_that_closes_output_without_exiting_gets_only_one_retry(self):
        with self.add_pipe("") as first, self.add_pipe("") as second:
            processes = [MagicMock(stdout=stream) for stream in (first, second)]
            for proc in processes:
                proc.__enter__.return_value = proc
                proc.wait.side_effect = subprocess.TimeoutExpired("compose", 1)
            with patch.object(provision.subprocess, "Popen", side_effect=processes), \
                    patch.object(provision.time, "sleep"), \
                    patch.object(provision, "stop_image_build") as stop, patch.object(provision, "event"), \
                    self.assertRaisesRegex(RuntimeError, "закрыл поток вывода"):
                provision.build_panel_image(no_cache=False)
            self.assertEqual([call.args[0] for call in stop.call_args_list], processes)

    @unittest.skipUnless(os.name == "posix", "Process groups require POSIX")
    def test_stopping_compose_also_terminates_a_plugin_that_ignores_sigterm(self):
        plugin = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); print('ready',flush=True); time.sleep(20)"
        parent = f"import subprocess,sys; subprocess.run([sys.executable, '-c', {plugin!r}])"
        with subprocess.Popen([sys.executable, "-c", parent], stdout=subprocess.PIPE, start_new_session=True) as proc:
            try:
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                self.assertEqual(proc.stdout.readline(), b"ready\n")
                provision.stop_image_build(proc)
                self.assertTrue(select.select([proc.stdout], [], [], 1)[0], "plugin kept the build pipe open")
                self.assertEqual(proc.stdout.read(), b"")
            finally:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)

    def test_database_start_retries_a_timed_out_pull_but_reports_other_errors(self):
        tcp = "failed to copy: read tcp 192.0.2.1:40000->198.51.100.2:443: read: connection timed out"
        image = "postgres:16-alpine"
        digest = "sha256:" + "a" * 64
        mirror = "dockerhub.timeweb.cloud/library/postgres@" + digest
        origin = ("docker", "buildx", "imagetools", "inspect", "registry-1.docker.io/library/" + image)
        mirror_probe = (*origin[:-1], mirror)
        metadata = f"Name: {image}\nMediaType: application/vnd.oci.image.index.v1+json\nDigest:   {digest}\nManifests:"
        registry = 'Error response from daemon: Head "https://registry.example/v2/library/postgres/manifests/16-alpine": '
        pull = "postgres Pulling\n"
        timeout_error = "загрузить образ PostgreSQL"
        compose_error = r"\(код 1\)"
        cases = (
            ([(0, "")], False, None),
            ([(124, ""), (0, "")], True, None),
            ([(137, ""), (124, "")], False, timeout_error),
            ([(1, pull + tcp), (0, "")], True, None),
            ([(1, registry + "net/http: TLS handshake timeout"), (1, tcp)], False, timeout_error),
            ([(1, registry + "context deadline exceeded"), (0, "")], False, None),
            ([(1, registry + "504 Gateway Timeout"), (0, "")], False, None),
            ([(1, registry + "read: connection reset by peer"), (0, "")], True, None),
            ([(1, pull + "dial tcp 198.51.100.2:443: i/o timeout"), (0, "")], False, None),
            ([(1, pull + tcp), (1, "pull access denied for postgres")], False, compose_error),
            ([(1, pull + tcp), (1, "unexpected manifest digest")], False, compose_error),
            ([(1, pull + "pull access denied for postgres")], False, compose_error),
            ([(1, pull + "failed to copy: no space left on device")], False, compose_error),
            ([(1, pull + "failed to pull and unpack image: failed to unpack layer: context deadline exceeded")],
             True, compose_error),
            ([(1, pull + tcp + "\nmanifest unknown")], False, compose_error),
            ([(1, pull + tcp + "\nImage postgres:16-alpine Pulled\nContainer db Starting\n"
                  "Error response from daemon: context deadline exceeded")], True, compose_error),
            ([(2, pull + tcp)], False, r"\(код 2\)"),
        )
        popen = subprocess.Popen
        for attempts, recreate, expected_error in cases:
            calls = []

            def compose_process(argv, **kwargs):
                self.assertLess(len(calls), len(attempts), "Unexpected additional Compose attempt")
                code, message = attempts[len(calls)]
                calls.append(tuple(map(str, argv)))
                child = "import sys; print(sys.argv[1], file=sys.stderr); sys.exit(int(sys.argv[2]))"
                # Exercise GNU timeout on the supported server platforms, replacing only Docker.
                timeout = argv[:3] if sys.platform.startswith("linux") else []
                return popen([*timeout, sys.executable, "-c", child, message, str(code)], **kwargs)

            def command(*args, **_):
                if args == origin:
                    return metadata
                return 0 if args == mirror_probe else ""

            with self.subTest(attempts=attempts), tempfile.TemporaryFile("w+", encoding="utf8") as log, \
                    patch.object(provision.sys, "stderr", log), patch.object(provision, "event"), \
                    patch.object(provision.time, "sleep") as sleep, \
                    patch.object(provision, "command", side_effect=command) as docker, \
                    patch.object(provision, "compose", return_value='{"services":{"postgres":{"image":"postgres:16-alpine"}}}') as compose, \
                    patch.object(provision, "COMPOSE_CLI", ("docker", "compose")), \
                    patch.object(provision.subprocess, "Popen", side_effect=compose_process), \
                    patch.object(provision, "wait_database") as health:
                if expected_error is None:
                    provision.start_database(recreate=recreate)
                    health.assert_called_once_with()
                else:
                    with self.assertRaisesRegex(RuntimeError, expected_error):
                        provision.start_database(recreate=recreate)
                    health.assert_not_called()
                self.assertEqual(len(calls), len(attempts))
                self.assertEqual([c.args for c in sleep.call_args_list], [(60,)] if len(calls) == 2 else [])
                self.assertEqual([c.args for c in docker.call_args_list if c.args[:2] == origin[:2]],
                                 [origin, mirror_probe] if len(calls) == 2 else [])
                tags = [c.args for c in docker.call_args_list if c.args[:3] == ("docker", "image", "tag")]
                self.assertEqual(tags, [("docker", "image", "tag", mirror, image)]
                                 if len(calls) == 2 and expected_error is None else [])
                starts = [c.args for c in compose.call_args_list if c.args[0] == "up"]
                self.assertEqual(len(starts), int(expected_error is None))
                if starts:
                    self.assertEqual("--force-recreate" in starts[0], recreate)
                log.seek(0)
                output = log.read()
                for attempt, argv in enumerate(calls):
                    self.assertEqual(argv[:3], ("/usr/bin/timeout", "--kill-after=15", ("600", "3600")[attempt]))
                    if attempt == 0:
                        self.assertEqual(argv[3:5], ("docker", "compose"))
                        self.assertEqual(argv[-2:], ("pull", "postgres"))
                    else:
                        self.assertEqual(argv[3:], ("docker", "pull", mirror))
                    self.assertIn(attempts[attempt][1], output)

    def test_database_retry_keeps_compose_source_if_mirror_cannot_be_verified(self):
        image = "postgres:16-alpine"
        digest = "sha256:" + "b" * 64
        official = "registry-1.docker.io/library/" + image
        mirror = "dockerhub.timeweb.cloud/library/postgres@" + digest
        for configured, report, mirror_status, lookups in (
            (image, RuntimeError("registry timeout"), 0, [official]),
            (image, "Manifests:\n  Digest: " + digest, 0, [official]),
            (image, "Digest: sha256:invalid", 0, [official]),
            ("docker.io/library/" + image, "Digest: " + digest, 1, [official, mirror]),
            ("registry.example/team/" + image, "", 0, []),
            ("team/" + image, "", 0, []),
            ("postgres@" + digest, "", 0, []),
        ):
            seen = []

            def command(*args, **_):
                seen.append(args[-1])
                if args[-1] == official:
                    if isinstance(report, RuntimeError):
                        raise report
                    return report
                return mirror_status

            with self.subTest(configured=configured, report=report), patch.object(provision, "command", command), \
                    patch.object(provision, "event"):
                self.assertIsNone(provision.postgres_mirror_image(configured))
                self.assertEqual(seen, lookups)

    def test_mirror_respects_the_compose_platform_and_tag_failure_prevents_startup(self):
        image = "docker.io/library/postgres:16-alpine"
        mirror = "dockerhub.timeweb.cloud/library/postgres@sha256:" + "c" * 64
        service = {"image": image, "platform": "linux/arm64"}
        processes = []
        for code in (124, 0):
            process = MagicMock(stdout=io.StringIO(""))
            process.__enter__.return_value = process
            process.wait.return_value = code
            processes.append(process)
        with patch.object(provision, "compose", return_value=json.dumps({"services": {"postgres": service}})) as compose, \
                patch.object(provision, "command", side_effect=["", RuntimeError("tag failed")]) as docker, \
                patch.object(provision, "postgres_mirror_image", return_value=mirror) as lookup, \
                patch.object(provision, "COMPOSE_CLI", ("docker", "compose")), \
                patch.object(provision, "event"), patch.object(provision.time, "sleep"), \
                patch.object(provision.subprocess, "Popen", side_effect=processes) as start:
            with self.assertRaisesRegex(RuntimeError, "tag failed"):
                provision.start_database(recreate=False)
        lookup.assert_called_once_with(image)
        self.assertEqual(tuple(start.call_args.args[0][3:]), ("docker", "pull", "--platform", "linux/arm64", mirror))
        self.assertEqual(docker.call_args.args, ("docker", "image", "tag", mirror, image))
        self.assertEqual([c.args[0] for c in compose.call_args_list], ["config"])

    def test_cached_database_image_starts_once_even_if_container_start_times_out(self):
        def compose(*args, **_):
            if args[0] == "config":
                return '{"services":{"postgres":{"image":"postgres:16-alpine"}}}'
            raise RuntimeError("container start timed out")
        with patch.object(provision, "compose", side_effect=compose) as calls, \
                patch.object(provision, "command", return_value="cached-image"), \
                patch.object(provision, "event"), patch.object(provision.time, "sleep") as sleep, \
                self.assertRaisesRegex(RuntimeError, "container start timed out"):
            provision.start_database(recreate=True)
        self.assertEqual([c.args[0] for c in calls.call_args_list], ["config", "up"])
        sleep.assert_not_called()

    def build(self, original):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / "src").mkdir()
        (root / "src/Dockerfile").write_text("FROM node:26-alpine\nRUN npm ci\nRUN go build ./...\n")
        (root / "built").write_text(provision.COMMIT)
        path = root / "compose.yaml"
        path.write_bytes(original.encode())
        def command(*args, **_):
            if args[:3] == ("docker", "image", "ls"):
                return "fixture-image-id"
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
                                   "services": {"3xui": dict(service, image=provision.IMAGE), "postgres": service}})
            return ""

        with patch.object(provision, "PROJECT", root), \
                patch.object(provision, "DATA", root), \
                patch.object(provision, "command", side_effect=command), \
                patch.object(provision, "compose", side_effect=compose), \
                patch.object(provision, "event"), \
                patch.object(provision, "start_panel"):
            provision.build_stack(self.template, {"db": "fixture"}, {"panel": 21001, "inbound": 21002})
        return path.read_bytes().decode()

    def test_only_a_confirmed_version_mismatch_rebuilds_a_pending_image(self):
        cases = (
            # Old releases could leave both markers for the same image.
            ("matching image", True, [(0, b"ok")], []),
            ("wrong versions", True, [(0, b"mismatch"), (0, b"ok")], [True]),
            ("Docker unavailable", True, [(125, b""), (0, b"ok")], []),
            ("Docker failed after build", False, [(125, b""), (0, b"ok")], [False]),
        )
        for label, have_image, probes, expected_builds in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
                root = Path(tmp)
                built, pending = root / "built", root / "incomplete-image"
                if have_image:
                    built.write_text(provision.COMMIT)
                    pending.write_text(provision.COMMIT)
                (root / "Dockerfile").write_text("FROM node:26-alpine\nRUN npm ci\nRUN go build ./...\n")
                builds = []
                def build(*, no_cache):
                    nonlocal have_image
                    builds.append(no_cache)
                    have_image = True

                def docker(args, **_):
                    if args[:2] == ["docker", "image"]:
                        code, output = 0, b"fixture-image-id" if have_image else b""
                    elif args[:2] == ["docker", "run"]:
                        code, output = probes.pop(0)
                    else:
                        self.fail(f"Unexpected command: {args}")
                    return subprocess.CompletedProcess(args, code, output, b"fixture daemon error" if code else b"")

                for name in ("PROJECT", "DATA"):
                    stack.enter_context(patch.object(provision, name, root))
                stack.enter_context(patch.object(provision, "panel_source", return_value=root))
                stack.enter_context(patch.object(provision, "prepare_stack_bridge", return_value=False))
                stack.enter_context(patch.object(provision, "build_panel_image", side_effect=build))
                stack.enter_context(patch.object(provision.subprocess, "run", side_effect=docker))
                preflight = stack.enter_context(patch.object(provision, "preflight_build_resources"))
                start = stack.enter_context(patch.object(provision, "start_panel"))
                stack.enter_context(patch.object(provision, "event"))
                args = ("services: {}", {"db": "fixture"}, {"panel": 21001, "inbound": 21002})
                if probes[0][0] == 125:
                    with self.assertRaisesRegex(RuntimeError, "125"):
                        provision.build_stack(*args)
                    self.assertEqual(pending.read_text(), provision.COMMIT)
                    start.assert_not_called()
                provision.build_stack(*args)
                provision.build_stack(*args)  # A verified image needs no further probe.
                self.assertEqual(probes, [])
                self.assertEqual(builds, expected_builds)
                self.assertEqual(preflight.call_count, len(expected_builds))
                self.assertEqual(built.read_text(), provision.COMMIT)
                self.assertFalse(pending.exists())
                self.assertEqual(start.call_count, 2)

    def test_resumed_legacy_compose_gets_fixed_bridge_and_keeps_added_ports(self):
        legacy = self.template.partition("\nnetworks:\n")[0]
        legacy = legacy.replace("      # END", '      - "24443:24443/tcp"\n      # END')
        migrated = self.build(legacy)
        self.assertIn("com.docker.network.bridge.name: svps3xui0", migrated)
        self.assertIn('      - "24443:24443/tcp"', migrated)
        self.assertEqual(self.build(migrated), migrated)

    def test_resume_only_updates_the_saved_panel_image(self):
        customized = self.template.replace("      # END", '      - "24443:24443/tcp"\n      # END')
        old_image = provision_3xui.PREVIOUS_IMAGE
        optional = f"  optional:\n    profiles: [manual]\n    image: {old_image}\n    env_file: ./manual.env\n"
        customized = customized.replace("services:\n", "services:\n" + optional)
        for value, newline in ((provision.IMAGE, "\n"), (f'"{provision.IMAGE}"  # panel', "\r\n"),
                               (f"'{provision.IMAGE}'", "\n")):
            with self.subTest(value=value):
                expected = customized.replace(provision.IMAGE, value).replace("\n", newline)
                self.assertEqual(self.build(expected.replace(provision.IMAGE, old_image)), expected)
        named = "name: 3x-ui\n" + self.template.replace(provision.IMAGE, old_image)
        self.assertEqual(self.build(named), self.template)

    def test_unexpected_or_missing_panel_image_stops_before_build(self):
        previous = provision_3xui.PREVIOUS_IMAGE
        service = {"networks": {"default": None}}
        for image in (previous, "docker.io/" + previous, "registry.example/" + provision.IMAGE, None):
            panel = dict(service, image=image) if image else service
            config = {"services": {"3xui": panel, "postgres": service}, "networks": {"default": {}}}
            with self.subTest(image=image), patch.object(provision, "compose", return_value=json.dumps(config)), \
                    self.assertRaisesRegex(RuntimeError, r"services\.3xui\.image"):
                provision.stack_bridge()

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
