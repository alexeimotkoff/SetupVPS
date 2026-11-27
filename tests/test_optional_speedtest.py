import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import provision
import setup_vps


class OptionalSpeedtestTests(unittest.TestCase):
    def test_console_wizard_saves_choice_and_can_disable_it_after_interruption(self):
        with patch.dict(os.environ), tempfile.TemporaryDirectory() as tmp, patch.object(Path, "home", return_value=Path(tmp)), \
                patch.object(setup_vps, "ssh_config", return_value={}), \
                patch.object(setup_vps, "public_key", side_effect=ValueError("fixture stop")), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            profile = Path(tmp) / ".ssh/vps-setup/example.state"
            for answers, expected in (([""], False), (["ошибка", "ДА"], True), ([""], True), (["нет"], False)):
                choices = iter(answers)
                prompts = []

                def answer(prompt):
                    if "Speedtest" in prompt:
                        prompts.append(prompt)
                        return next(choices)
                    if prompt.startswith("IP"):
                        return "192.0.2.24"
                    if "алиас" in prompt:
                        return "example"
                    if "пользователя ОС" in prompt:
                        return "operator"
                    return ""

                with self.subTest(answers=answers), patch.object(sys, "argv", ["setup_vps.py", "--lang", "ru"]), \
                        patch("builtins.input", side_effect=answer):
                    self.assertEqual(setup_vps.main(), 1)
                    self.assertEqual(len(prompts), len(answers))
                    self.assertIn("«да», чтобы установить", prompts[-1])
                    self.assertIn("«нет», чтобы пропустить", prompts[-1])
                    self.assertIs(setup_vps.read_state(profile)["speedtest"], expected)

            for flags, expected in ((["--speedtest"], True), ([], True), (["--no-speedtest"], False)):
                args = ["setup_vps.py", "--lang", "ru", "192.0.2.24", "--alias", "example", *flags]
                with self.subTest(flags=flags), patch.object(sys, "argv", args), \
                        patch("builtins.input", side_effect=AssertionError("unexpected console prompt")):
                    self.assertEqual(setup_vps.main(), 1)
                    self.assertIs(setup_vps.read_state(profile)["speedtest"], expected)

    def test_disabled_preflight_still_checks_panel_and_xray(self):
        with patch.object(provision, "installed", side_effect=lambda pkg: pkg != "speedtest"), \
                patch.object(provision, "event"), patch.object(provision, "panel_source") as panel, \
                patch.object(provision, "speedtest_package") as package, \
                patch.object(provision, "urlopen", return_value=io.BytesIO(b"PK")) as fetch:
            provision.preflight_external_sources("amd64", speedtest=False)
            package.assert_not_called()
            panel.assert_called_once()
            self.assertIn("XTLS/Xray-core", fetch.call_args.args[0].full_url)

    def test_disabled_system_update_and_reboot_do_not_use_speedtest(self):
        old = "00000000-0000-4000-8000-000000000001"
        new = "00000000-0000-4000-8000-000000000002"
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(provision, "SYSTEM_UPDATE_RECORD", Path(tmp) / "updated"), \
                patch.object(provision, "boot_id", side_effect=[old, new]), \
                patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                patch.object(provision, "check_boot_space"), patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "change_packages") as upgrade, patch.object(provision, "event") as events, \
                patch.object(provision, "install_speedtest") as install, patch.object(provision, "speedtest_version") as version:
            self.assertEqual(provision.prepare_system("fixture", "amd64", speedtest=False), old)
            self.assertIsNone(provision.prepare_system("fixture", "amd64", speedtest=False))
            upgrade.assert_called_once()
            events.assert_any_call(system_ready=new)
            install.assert_not_called()
            version.assert_not_called()

    def test_optional_deb_failure_after_required_host_packages_keeps_docker_ready(self):
        with patch.object(provision, "COMPOSE_CLI"), patch.object(provision, "update_apt_indexes"), \
                patch.object(provision, "change_packages") as required, patch.object(provision, "command"), \
                patch.object(provision, "select_docker_packages", return_value=(["docker.io"], "28.0", None)), \
                patch.object(provision, "install_docker_packages") as docker, \
                patch.object(provision, "engine_version", return_value="28.0.0"), \
                patch.object(provision, "find_compose", return_value=(["docker", "compose"], "2.0")), \
                patch.object(provision, "event") as events, \
                patch.object(provision, "install_speedtest", side_effect=RuntimeError("apt failed")):
            provision.packages("debian", "trixie", "amd64", "services: {}", speedtest=True)
            required.assert_called_once()
            docker.assert_called_once()
            self.assertIn("Docker Engine 28.0.0", events.call_args_list[0].kwargs["info"])
            events.assert_called_with(speedtest={"error": "apt failed"})

    def test_configured_system_accepts_verified_boot_without_speedtest_when_disabled(self):
        installation = "00000000-0000-4000-8000-000000000001"
        old = "00000000-0000-4000-8000-000000000002"
        new = "00000000-0000-4000-8000-000000000003"
        state = dict(installation=installation, username="operator", ports={"ssh": 22001}, speedtest=False)
        output = f"{installation}\n{new}\n{installation}\n{old}\n".encode()
        with patch.object(setup_vps.subprocess, "run", return_value=MagicMock(returncode=0, stdout=output)) as ssh, \
                patch.object(setup_vps, "save_state"):
            setup_vps.update_configured_system("192.0.2.24", "key", None, state, Path("state"), MagicMock())
        self.assertNotIn("/usr/bin/speedtest", ssh.call_args.args[0][-1])
        self.assertEqual(state["os_update_boot"], new)

    def test_resume_can_enable_speedtest_after_upgrade_before_pending_reboot(self):
        boot = "00000000-0000-4000-8000-000000000001"
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "updated"
            record.write_text(f"fixture\n{boot}\n")
            with patch.object(provision, "SYSTEM_UPDATE_RECORD", record), patch.object(provision, "boot_id", return_value=boot), \
                    patch.object(provision, "installed", return_value=False), patch.object(provision, "event"), \
                    patch.object(provision, "apt_daily_session", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                    patch.object(provision, "order_firewall_boot"), patch.object(provision, "change_packages") as upgrade, \
                    patch.object(provision, "install_speedtest") as install, patch.object(provision, "speedtest_version"):
                self.assertEqual(provision.prepare_system("fixture", "amd64", speedtest=True), boot)
                install.assert_called_once_with("amd64")
                upgrade.assert_not_called()

    def test_failed_optional_lock_or_version_check_preserves_confirmed_reboot(self):
        old = "00000000-0000-4000-8000-000000000001"
        new = "00000000-0000-4000-8000-000000000002"
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "updated"
            record.write_text(f"fixture\n{old}\n")
            for installed, reason in ((False, "package lock unavailable"), (True, "version timed out")):
                with self.subTest(reason=reason), patch.object(provision, "SYSTEM_UPDATE_RECORD", record), \
                        patch.object(provision, "boot_id", return_value=new), patch.object(provision, "event") as events, \
                        patch.object(provision, "installed", return_value=installed), \
                        patch.object(provision, "protect_package_firewall", side_effect=contextlib.nullcontext), \
                        patch.object(provision, "apt_daily_session", side_effect=OSError(reason)), \
                        patch.object(provision, "speedtest_version", side_effect=RuntimeError(reason)), \
                        patch.object(provision, "install_speedtest") as install:
                    self.assertIsNone(provision.prepare_system("fixture", "amd64", speedtest=True))
                    events.assert_any_call(speedtest={"error": reason})
                    events.assert_any_call(system_ready=new)
                    install.assert_not_called()
