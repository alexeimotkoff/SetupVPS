"""Application choices shared by the console, desktop, and VPS provisioner."""

from typing import NamedTuple

if __package__:
    from setupvps.server.setup_i18n import tr
else:  # The standalone VPS bootstrap has no package imports.
    import os

    def tr(russian, english):
        return english if os.environ.get("SETUPVPS_LANGUAGE") == "en" else russian


class Setting(NamedTuple):
    key: str
    kind: str
    labels: tuple
    hints: tuple = ("", "")

    @property
    def label(self):
        return tr(*self.labels)

    @property
    def hint(self):
        return tr(*self.hints)


class Application(NamedTuple):
    id: str
    names: tuple
    settings: tuple = ()
    dependencies: tuple = ()
    server_module: str = ""
    server_assets: tuple = ()
    ports: tuple = ()
    forwards: tuple = ()
    management_actions: tuple = ()
    phases: tuple = ()

    @property
    def name(self):
        return tr(*self.names)


PANEL_APP = "3x-ui"
SPEEDTEST_APP = "speedtest"
DOCKER_APP = "docker"
DEFAULT_APPS = (PANEL_APP,)
APPLICATIONS = {
    PANEL_APP: Application(
        PANEL_APP,
        ("3x-ui", "3x-ui"),
        settings=(
            Setting("vpn_port", "port", ("TCP-порт VPN", "VPN TCP port"),
                    ("Случайный порт", "Random port")),
            Setting("panel_path", "text", ("Путь панели 3x-ui", "3x-ui panel path"),
                    ("Случайный путь", "Random path")),
        ),
        dependencies=("docker",),
        server_module="provision_3xui",
        server_assets=(
            "compose.yaml", "vps_ports.py", "vps_trojan.py", "vps_client.py", "vps_desktop.py",
            "vps_delete.py", "vps_delete_journal.py", "vps_state.py", "panel_api.py", "setup_i18n.py",
            "vpn_security/filter.conf",
            "vpn_security/fail2ban.local", "vpn_security/action.conf", "vpn_security/jail.local",
            "vpn_security/firewall.py", "vpn_security/logrotate.conf",
            "vpn_security/setup-vps-xray-logrotate.service", "vpn_security/setup-vps-xray-logrotate.timer",
        ),
        ports=("panel", "inbound"),
        forwards=(("local", "panel"),),
        management_actions=("panel", "clients", "inbounds", "ports"),
        phases=("packages", "build", "database", "panel", "network", "tunnel"),
    ),
    SPEEDTEST_APP: Application(
        SPEEDTEST_APP, ("Ookla Speedtest CLI", "Ookla Speedtest CLI"), phases=("speedtest",),
    ),
    DOCKER_APP: Application(
        DOCKER_APP, ("Docker Engine и CLI", "Docker Engine and CLI"),
        dependencies=("docker",), phases=("packages",),
    ),
}


def parse_app_ids(value):
    """Return distinct, known IDs in catalog order."""
    if isinstance(value, str):
        if value.strip() == "none":
            return ()
        value = [part.strip() for part in value.split(",")]
    if not isinstance(value, (tuple, list)):
        raise ValueError(tr("Ожидается список приложений.", "Expected a list of applications."))
    for app_id in value:
        if not isinstance(app_id, str) or app_id not in APPLICATIONS:
            raise ValueError(tr("Неизвестное приложение: {}", "Unknown application: {}").format(app_id))
    return tuple(app_id for app_id in APPLICATIONS if app_id in value)


def planned_apps(state):
    apps = parse_app_ids(state.get("apps", DEFAULT_APPS))
    # Older profiles kept this preference outside the application plan.
    if state.get("speedtest", state.get("speedtest_status") in ("pending", "failed")):
        return parse_app_ids((*apps, SPEEDTEST_APP))
    return apps


def installed_apps(state):
    status = dict(state.get("app_status", {}))
    if "apps" not in state and state.get("verified"):
        status[PANEL_APP] = "verified"
    if state.get("speedtest_status") in ("pending", "failed"):
        status.pop(SPEEDTEST_APP, None)
    return tuple(app_id for app_id in planned_apps(state) if status.get(app_id) == "verified")


def panel_requested(state):
    return PANEL_APP in planned_apps(state)


def app_forwards(ports, app_ids):
    return tuple(
        (ports[local], ports[remote])
        for app_id in app_ids
        for local, remote in APPLICATIONS[app_id].forwards
        if local in ports and remote in ports
    )
