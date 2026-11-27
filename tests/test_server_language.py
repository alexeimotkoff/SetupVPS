import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import provision
import vps_client
import vps_desktop
from tests.test_preflight_sources import unix_tool


ROOT = Path(__file__).resolve().parents[1]


class ServerLanguageTests(unittest.TestCase):
    @unittest.skipUnless(unix_tool("sh"), "A POSIX shell is required")
    def test_bootstrap_scripts_localize_first_boot_and_retry_before_python_exists(self):
        script = """set -eu
systemctl() { if [ ! -e ready ]; then : > ready; echo cloud-final.service; fi; }
sleep() { :; }
""" + provision.FIRSTBOOT_WAIT_SH + "\n" + provision.APT_FETCH_SH + "\napt_fetch update"
        for language, waiting, retry in (
            ("en", "Waiting for VPS first-boot setup", "Retrying in 60 s"),
            (None, "Ожидание первичной настройки", "Повтор через 60 с"),
        ):
            with self.subTest(language=language), tempfile.TemporaryDirectory() as temp:
                shell = unix_tool("sh")
                apt = Path(temp) / "apt-get"
                apt.write_bytes(b"#!/bin/sh\nif [ ! -e retry ]; then : > retry; echo 'Connection reset by peer'; exit 100; fi\n")
                apt.chmod(0o755)
                env = dict(os.environ, PATH=os.pathsep.join((temp, str(Path(shell).parent), os.environ["PATH"])))
                if language is None:
                    env.pop("SETUPVPS_LANGUAGE", None)
                else:
                    env["SETUPVPS_LANGUAGE"] = language
                run = subprocess.run([shell, "-s"], cwd=temp, env=env, input=script.encode("utf8"),
                                     capture_output=True)
                output = run.stderr.decode("utf8", errors="replace")
                self.assertEqual(run.returncode, 0, output)
                self.assertIn(waiting, output)
                self.assertIn(retry, output)

    def test_standalone_probe_and_bootstrap_use_language_with_isolated_python(self):
        for filename, call, english in (
            ("panel_probe.py", "check_server_port(0)", "panel port"),
            ("provision.py", "validate_desktop_key('bad')", "management key"),
            ("ingress.py", "main('--snapshot')", "firewall rollback"),
        ):
            with self.subTest(module=filename):
                source = (ROOT / filename).read_text(encoding="utf8")
                run = subprocess.run(
                    [sys.executable, "-X", "utf8", "-IB", "-c",
                     "import sys; g={'__name__':'standalone'}; "
                     "exec(compile(sys.stdin.buffer.read(), 'upload.py', 'exec'), g); exec(sys.argv[1], g)", call],
                    input=source.encode("utf8"), capture_output=True,
                    env=dict(os.environ, SETUPVPS_LANGUAGE="en"),
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(english, run.stderr.decode("utf8", errors="replace").splitlines()[-1])

    def test_server_command_help_and_client_labels_support_both_languages(self):
        for language, expected, port_word in (("en", "clients", "port"), ("ru", "клиент", "порт")):
            with self.subTest(language=language), patch.dict(os.environ, SETUPVPS_LANGUAGE=language):
                run = subprocess.run(
                    [sys.executable, "-X", "utf8", "-EsB", str(ROOT / "vps_client.py"), "--help"],
                    capture_output=True,
                )
                self.assertEqual(run.returncode, 0)
                self.assertIn(expected, run.stdout.decode("utf8").lower())
                label = vps_client.inbound_label(
                    {"remark": "Тест", "enable": True, "protocol": "vless", "port": 24443}
                )
                self.assertIn("Тест", label)
                self.assertIn(port_word + " 24443", label)

    def test_only_authenticated_desktop_requests_choose_the_validation_language(self):
        key = b"k" * 32
        nonce = "12" * 32
        with patch.dict(os.environ, SETUPVPS_LANGUAGE="ru"), patch.object(
            vps_desktop, "read_access_key", return_value=key
        ), patch.object(vps_desktop.secrets, "token_hex", return_value=nonce):
            for language, signed, expected in (
                ("en", False, "подпись"),
                ("en", True, "Unknown SetupVPS command"),
                (None, True, "Неизвестная команда"),
            ):
                with self.subTest(language=language, signed=signed):
                    request = {"action": "missing"}
                    if language is not None:
                        request["language"] = language
                    proof = vps_desktop.desktop_proof(key, nonce, request) if signed else "0" * 64
                    stream = io.BytesIO(json.dumps({"request": request, "proof": proof}).encode())
                    output = io.StringIO()
                    with redirect_stdout(output):
                        status = vps_desktop.main(stream, socket_mode=True)
                    self.assertEqual(status, 1)
                    reply = json.loads(output.getvalue().splitlines()[-1])
                    self.assertIn(expected, reply["error"])
