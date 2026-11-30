"""Fail2ban helpers for the stock 3x-ui bridge container."""

import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

PORTS = Path("/etc/fail2ban/setup-vps-ports/published")
CONFIG = Path("/app/bin/config.json")
PORT_CHAIN = "f2b-setup-vps-ports"
XRAY_PROTOCOLS = {
    "trojan": "xray.proxy.trojan.ServerConfig",
    "vless": "xray.proxy.vless.inbound.Config",
    "socks": "xray.proxy.socks.ServerConfig",
}


def tr(russian, english):
    # Fail2ban executes this helper inside the container with no adjacent Python modules.
    return english if os.environ.get("SETUPVPS_LANGUAGE") == "en" else russian


def published_ports(text):
    ports = set()
    for line in text.splitlines():
        match = re.fullmatch(r"([1-9][0-9]{0,4})/(tcp|udp)", line)
        if not match or int(match[1]) > 65535:
            raise ValueError(tr("Некорректный опубликованный VPN-порт", "Invalid published VPN port"))
        ports.add((int(match[1]), match[2]))
    return ports


def preserves_peer(settings, network):
    if isinstance(settings, list):
        return all(preserves_peer(item, network) for item in settings)
    if not isinstance(settings, dict):
        return True
    for name, value in settings.items():
        name = name.lower()
        if (
            name
            in ("acceptproxyprotocol", "trustedxforwardedfor", "tcpmasks", "udpmasks")
            and value
        ):
            return False
        if name == "tproxy" and str(value).lower() not in ("", "off"):
            return False
        if name == "finalmask" and value and (value.get("tcp") or value.get("udp")):
            return False
        if (
            network in ("xhttp", "splithttp")
            and name in ("alpn", "nextprotocol")
            and "h3" in value
        ):
            return False
        if not preserves_peer(value, network):
            return False
    return True


def direct_source(port, listen, network, stream, ports):
    port = str(port)
    if not re.fullmatch(r"[1-9][0-9]{0,4}", port) or (int(port), "tcp") not in ports:
        return False
    if listen and ipaddress.ip_address(listen.strip("[]")).is_loopback:
        return False
    if network not in {
        "tcp",
        "raw",
        "ws",
        "websocket",
        "grpc",
        "httpupgrade",
        "xhttp",
        "splithttp",
    }:
        return False
    return preserves_peer(stream, network)


def live_receivers_safe(state, protocol, ports):
    matching = False
    for inbound in state["inbounds"]:
        proxy = inbound["proxySettings"]
        if proxy["_TypedMessage_"] != XRAY_PROTOCOLS[protocol]:
            continue
        if protocol == "trojan" and proxy.get("fallbacks"):
            return False
        matching = True
        receiver = inbound["receiverSettings"]
        stream = receiver.get("streamSettings") or {}
        if receiver[
            "_TypedMessage_"
        ] != "xray.app.proxyman.ReceiverConfig" or not direct_source(
            receiver["portList"],
            receiver.get("listen"),
            stream.get("protocolName", "tcp"),
            stream,
            ports,
        ):
            return False
    return matching


def running_receivers(config):
    # 3x-ui can hot-apply handlers before it persists config.json. Query the
    # actual core on loopback. Its reply contains credentials: never print it.
    api = next(ib for ib in config["inbounds"] if ib.get("tag") == "api")
    address = ipaddress.ip_address(api["listen"].strip("[]"))
    if (
        not address.is_loopback
        or not isinstance(api["port"], int)
        or not 0 < api["port"] < 65536
    ):
        raise ValueError(tr("Ожидалась локальная служба Xray HandlerService", "Expected the private Xray HandlerService"))
    endpoint = (
        f"[{address}]:{api['port']}"
        if address.version == 6
        else f"{address}:{api['port']}"
    )
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    binary = CONFIG.parent / f"xray-linux-{arch}"
    reply = subprocess.check_output(
        [str(binary), "api", "lsi", "--server=" + endpoint, "--timeout=1"],
        stderr=subprocess.DEVNULL,
        timeout=2,
    )
    return json.loads(reply)


def eligible(
    protocol, event_time, config_path=CONFIG, ports_path=PORTS, live=running_receivers
):
    # Rejections carry no inbound tag or local port. Every possible producer of
    # this error must have a direct TCP peer and be on a managed publication.
    protocols = {"trojan": {"trojan"}, "vless": {"vless"}, "socks": {"socks", "mixed"}}
    try:
        with config_path.open(encoding="utf-8") as config_file:
            if event_time < os.fstat(config_file.fileno()).st_mtime:
                return False
            config = json.load(
                config_file,
                object_hook=lambda obj: {key.lower(): val for key, val in obj.items()},
            )
        ports = published_ports(ports_path.read_text(encoding="ascii"))
        candidates = [
            ib
            for ib in config["inbounds"]
            if ib["protocol"].lower() in protocols[protocol]
        ]
        if not candidates or config.get("transport"):
            return False
        for inbound in candidates:
            # Trojan tests a key before dispatching web traffic to a fallback.
            if protocol == "trojan" and (inbound.get("settings") or {}).get(
                "fallbacks"
            ):
                return False
            stream = inbound.get("streamsettings") or {}
            if not direct_source(
                inbound.get("port"),
                inbound.get("listen"),
                stream.get("network", "tcp").lower(),
                stream,
                ports,
            ):
                return False
        return live_receivers_safe(live(config), protocol, ports)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        StopIteration,
        subprocess.SubprocessError,
    ):
        return False


def is_gateway(address):
    family = "-4" if address.version == 4 else "-6"
    routes = subprocess.check_output(
        ["ip", family, "route", "show", "default"], text=True
    )
    for line in routes.splitlines():
        fields = line.split()
        if (
            "via" in fields
            and ipaddress.ip_address(fields[fields.index("via") + 1]) == address
        ):
            return True
    return False


def install_port_rules(restore):
    ports = published_ports(PORTS.read_text(encoding="ascii"))
    # --noflush preserves all other chains and any existing source bans. COMMIT
    # replaces the rules of this dedicated destination chain in one transaction.
    lines = ["*filter", f":{PORT_CHAIN} - [0:0]", f"-F {PORT_CHAIN}"]
    for port, proto in sorted(ports):
        lines.append(f"-A {PORT_CHAIN} -p {proto} --dport {port} -j DROP")
    lines.extend(["COMMIT", ""])
    subprocess.run(
        [restore, "-w", "10", "--noflush"],
        input="\n".join(lines),
        text=True,
        check=True,
    )


if __name__ == "__main__":
    if (
        len(sys.argv) == 3
        and sys.argv[1] == "ports"
        and sys.argv[2] in ("iptables-restore", "ip6tables-restore")
    ):
        install_port_rules(sys.argv[2])
    elif len(sys.argv) == 5 and sys.argv[1] == "eligible":
        valid = eligible(sys.argv[2], float(sys.argv[3])) and not is_gateway(
            ipaddress.ip_address(sys.argv[4])
        )
        sys.exit(0 if valid else 1)
    else:
        sys.exit(2)
