"""Files delivered to the VPS, in their on-wire layout."""

from pathlib import Path

from .provision import SERVER_ASSETS

DIRECTORY = Path(__file__).resolve().parent
FILES = ("provision.py", "standalone/health.py", "standalone/os_password.py", "standalone/records.py",
         "standalone/ssh_rotation.py", "standalone/upgrade.py", "standalone/generation.py", "standalone/server_data.py", "compose.yaml", *SERVER_ASSETS)


def read_assets(names):
    """Read the server files for a fresh installation or an in-place update."""
    return {name: (DIRECTORY / name).read_text(encoding="utf8") for name in names}


def recovery_template(version, template):
    from . import provision as host, provision_3xui
    release = host.ProvisionHost(provision_3xui, version)
    return template.replace(host.IMAGE, release.IMAGE)
