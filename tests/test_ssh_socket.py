import unittest
from unittest.mock import call, patch

import provision


class SshSocketTests(unittest.TestCase):
    def test_standalone_service_does_not_require_a_socket_unit(self):
        with patch.object(provision, "command") as command:
            provision.reload_ssh(False)
        self.assertEqual(command.call_args_list, [
            call("systemctl", "daemon-reload"),
            call("systemctl", "restart", "ssh.service"),
        ])

    def test_per_connection_socket_never_starts_conflicting_service(self):
        with patch.object(provision, "command", side_effect=[0, "yes", 0]) as command:
            provision.reload_ssh(True)
        self.assertEqual(command.call_args_list, [
            call("systemctl", "daemon-reload"),
            call("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True),
            call("systemctl", "restart", "ssh.socket"),
        ])

    def test_shared_socket_quiesces_activation_and_preserves_service_state(self):
        for status in (0, 3):
            with self.subTest(status=status):
                with patch.object(provision, "command", side_effect=[0, "no", status, 0, 0, 0]) as command:
                    provision.reload_ssh(True)
                expected = [
                    call("systemctl", "daemon-reload"),
                    call("systemctl", "show", "-p", "Accept", "--value", "ssh.socket", capture=True),
                    call("systemctl", "is-active", "--quiet", "ssh.service", quiet=True, check=False),
                    call("systemctl", "stop", "ssh.socket", "ssh.service"),
                    call("systemctl", "start", "ssh.socket"),
                ]
                if status == 0:
                    expected.append(call("systemctl", "start", "ssh.service"))
                self.assertEqual(command.call_args_list, expected)

    def test_unreadable_socket_mode_stops_before_touching_listeners(self):
        for result in ("", RuntimeError("systemd unavailable")):
            with self.subTest(result=result):
                with patch.object(provision, "command", side_effect=[0, result]) as command:
                    with self.assertRaises(RuntimeError):
                        provision.reload_ssh(True)
                self.assertEqual(command.call_args_list[-1].args,
                                 ("systemctl", "show", "-p", "Accept", "--value", "ssh.socket"))

    def test_managed_socket_addresses_override_generator_and_legacy_dropin(self):
        self.assertTrue(hasattr(provision, "SSH_SOCKET_DROPIN"), "Missing managed socket drop-in path")
        path = provision.SSH_SOCKET_DROPIN
        self.assertEqual(path.parent.as_posix(), "/etc/systemd/system/ssh.socket.d")
        self.assertEqual(path.suffix, ".conf")
        self.assertGreater(path.name, max("addresses.conf", "99-setup-vps.conf"))
