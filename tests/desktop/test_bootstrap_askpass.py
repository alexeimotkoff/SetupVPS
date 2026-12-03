import contextlib
import io
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from setupvps import installer


class BootstrapAskpassTests(unittest.TestCase):
    def test_password_helper_lives_until_login_then_closes_before_upload(self):
        active = False

        @contextlib.contextmanager
        def askpass():
            nonlocal active
            active = True
            try:
                yield {}
            finally:
                active = False

        class Peer(io.BytesIO):
            def __next__(peer):
                line = super().__next__()
                if line == b"SETUPVPS-READY\n":
                    self.assertTrue(active, "OpenSSH must still be able to request the provider password")
                else:
                    self.assertFalse(active, "The provider password is no longer needed after login")
                return line

        desktop = SimpleNamespace(bootstrap_options=lambda: [], bootstrap_environment=askpass)
        args = SimpleNamespace(initial_port=22, bootstrap_user="root", bootstrap_key=None, desktop=desktop)
        state = {"installation": "00000000-0000-4000-8000-000000000001", "username": "operator", "apps": []}
        process = SimpleNamespace(stdin=io.BytesIO(), stdout=Peer(b'SETUPVPS-READY\nSETUPVPS {"handoff": true}\n'),
                                  wait=lambda timeout=None: 0)
        with patch.object(subprocess, "Popen", return_value=process):
            installer.provision(args, "192.0.2.1", Path("key"), "sample-key", state, Path("state"),
                                Path("config"), "key", None, None, None)
