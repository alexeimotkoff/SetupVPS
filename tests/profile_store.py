import sys
from unittest.mock import patch

from setupvps import profiles


def use_test_keyring(testcase):
    """Keep this test's Linux Secret Service keys in memory. Exercise the real profile format."""
    keys = {}
    if sys.platform == "linux":
        def secret_tool(key_id, key=None):
            if key is not None:
                keys[key_id] = key
            if key_id not in keys:
                raise ValueError("Secret Service key is missing")
            return keys[key_id]

        fixture = patch.object(profiles, "_secret_tool", side_effect=secret_tool)
        fixture.start()
        testcase.addCleanup(fixture.stop)
    return keys
