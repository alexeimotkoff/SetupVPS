"""Manage public ingress on a dedicated SetupVPS host. Run as root."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

CONFIG = Path("/etc/setup-vps/ingress.nft")
SNAPSHOT = CONFIG.with_suffix(".active")
PUBLISHED = Path("/root/3x-ui/security/ports/published")
PORTS = Path("/var/lib/setup-vps/ports.json")
BRIDGE = "svps3xui0"
START = "# BEGIN SetupVPS ingress\n"
END = "# END SetupVPS ingress\n"


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE, check=True).stdout


def replace(path, content, mode=0o600):
    if path.exists() and path.read_text() == content:
        return False
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as temp:
        name = Path(temp.name)
        try:
            os.fchmod(temp.fileno(), mode)
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
        except BaseException:
            name.unlink(missing_ok=True)
            raise
    try:
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        name.unlink(missing_ok=True)
    return True


def vpn_ports(roles, path):
    result = set()
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([1-9][0-9]{0,4})/(tcp|udp)", line)
        if not match:
            raise ValueError("Некорректная запись VPN-порта: " + line)
        port = int(match[1])
        if port > 65535 or port in (roles["ssh"], roles["panel"]):
            raise ValueError("Недопустимый публичный порт: " + line)
        result.add((port, match[2]))
    return result


def nft_rules(ssh, ports):
    # Conntrack runs at -200 and Docker DNAT at -100. A separate FORWARD
    # hook rejects direct routes to containers even on an allowed port.
    inside = f'    iifname {{ "lo", "docker0", "{BRIDGE}" }} accept'
    replies = "    ct direction reply ct state { established, related } accept"
    rules = [
        "add table inet setup_vps",
        "delete table inet setup_vps",
        "table inet setup_vps {",
        "  chain ingress {",
        "    type filter hook prerouting priority -150; policy drop;",
        inside,
        replies,
        "    ip daddr 127.0.0.0/8 drop",
        "    ip6 daddr ::1 drop",
        "    meta l4proto { icmp, ipv6-icmp } accept",
        "    meta nfproto ipv4 udp sport 67 udp dport 68 accept",
        "    meta nfproto ipv6 udp sport 547 udp dport 546 accept",
    ]
    for proto in ("tcp", "udp"):
        values = sorted(port for port, protocol in ports | {(ssh, "tcp")} if protocol == proto)
        if values:
            numbers = ", ".join(map(str, values))
            rules.append(f"    {proto} dport {{ {numbers} }} accept")
    rules.extend(
        [
            "  }",
            "  chain forward {",
            "    type filter hook forward priority -10; policy drop;",
            inside,
            replies,
        ]
    )
    for proto in ("tcp", "udp"):
        numbers = ", ".join(str(port) for port, protocol in sorted(ports) if protocol == proto)
        if numbers:
            rules.append(
                f'    oifname "{BRIDGE}" ct status dnat {proto} dport {{ {numbers} }} ct original proto-dst {{ {numbers} }} accept'
            )
    return "\n".join([*rules, "  }", "}", ""])


def ufw_rules(original, prefix, ssh, ports):
    if START in original or END in original:
        if original.count(START) != 1 or original.count(END) != 1:
            raise ValueError("Повреждён блок SetupVPS в правилах UFW")
        head, _, tail = original.partition(START)
        if END not in tail:
            raise ValueError("Неверный порядок маркеров UFW")
        original = head + tail.partition(END)[2]
    section = re.search(r"^\*filter\s*$.*?^COMMIT\s*$", original, re.MULTILINE | re.DOTALL)
    if not section or f":{prefix}-after-input " not in section[0]:
        raise ValueError("В файле UFW отсутствует ожидаемая таблица filter")
    # Respect user-input (including Fail2ban bans) before our permits, then
    # evaluate them before UFW's built-in after-input service exclusions.
    first_rule = re.search(r"^(?:-[A-Z]+[ \t]|COMMIT\b)", section[0], re.MULTILINE)
    end = section.start() + first_rule.start()
    rules = [
        f"-A {prefix}-after-input -p {proto} --dport {port} -j ACCEPT"
        for port, proto in sorted(ports | {(ssh, "tcp")})
    ]
    for bridge in ("docker0", BRIDGE):
        rules.append(f"-A {prefix}-after-forward -i {bridge} -j ACCEPT")
    rules.append(f"-A {prefix}-after-forward -o {BRIDGE} -j ACCEPT")
    return original[:end] + START + "\n".join(rules) + "\n" + END + original[end:]


def ufw_files():
    for name, prefix in (("after.rules", "ufw"), ("after6.rules", "ufw6")):
        yield Path("/etc/ufw") / name, prefix


def live_rules():
    return run("nft", "-n", "-s", "list", "table", "inet", "setup_vps")


def verify(ssh, ports):
    for service in ("ufw.service", "setup-vps-ingress.service"):
        run("systemctl", "is-enabled", "--quiet", service)
        run("systemctl", "is-active", "--quiet", service)
    if CONFIG.read_text() != nft_rules(ssh, ports) or live_rules() != SNAPSHOT.read_text():
        raise RuntimeError("Активные правила nftables отличаются от сохранённого списка портов")
    status = run("ufw", "status", "verbose")
    if (
        "Status: active" not in status
        or "deny (incoming)" not in status
        or not re.search(r"(deny|disabled) \(routed\)", status)
    ):
        raise RuntimeError("UFW не подтвердил запрет входящих соединений по умолчанию")
    if "IPV6=yes" not in Path("/etc/default/ufw").read_text().splitlines():
        raise RuntimeError("В конфигурации UFW отключена защита IPv6")
    for path, prefix in ufw_files():
        original = path.read_text()
        if original != ufw_rules(original, prefix, ssh, ports):
            raise RuntimeError("Правила UFW отличаются от списка портов: " + str(path))
        tool = "iptables" if prefix == "ufw" else "ip6tables"
        if prefix == "ufw6" and not Path("/proc/net/if_inet6").exists():
            continue
        for port, proto in ports | {(ssh, "tcp")}:
            run(
                tool,
                "-w",
                "-C",
                prefix + "-after-input",
                "-p",
                proto,
                "--dport",
                str(port),
                "-j",
                "ACCEPT",
            )


def apply(ssh, ports, install):
    contents = nft_rules(ssh, ports)
    # The replacement is one kernel transaction. Keep the previous boot policy
    # until the new policy has been accepted by the running kernel.
    run("nft", "-f", "-", data=contents)
    replace(CONFIG, contents)
    replace(SNAPSHOT, live_rules())
    for path, prefix in ufw_files():
        replace(path, ufw_rules(path.read_text(), prefix, ssh, ports), path.stat().st_mode & 0o777)
    if install:
        defaults = Path("/etc/default/ufw")
        original = defaults.read_text()
        content, count = re.subn(r"(?m)^IPV6=.*$", "IPV6=yes", original)
        replace(
            defaults,
            content if count else original + "\nIPV6=yes\n",
            defaults.stat().st_mode & 0o777,
        )
        # Some cloud images mask the packaged unit even when the ufw CLI is installed.
        run("systemctl", "unmask", "ufw.service")
        run("ufw", "default", "deny", "incoming")
        run("ufw", "default", "allow", "outgoing")
        run("ufw", "default", "deny", "routed")
        run("ufw", "--force", "enable")
        run("systemctl", "enable", "--now", "setup-vps-ingress.service", "ufw.service")
    run("ufw", "reload")
    verify(ssh, ports)


def main(action):
    os.environ["LC_ALL"] = "C"
    roles = json.loads(PORTS.read_bytes())
    ssh = roles["ssh"]
    if type(ssh) is not int or not 1 <= ssh <= 65535:
        raise ValueError("Некорректный SSH-порт")
    ports = vpn_ports(roles, PUBLISHED)
    if action == "--verify":
        verify(ssh, ports)
    elif action in ("--install", "--sync"):
        if action == "--install" and CONFIG.is_file() and SNAPSHOT.is_file():
            try:
                verify(ssh, ports)
                return
            except (OSError, RuntimeError, subprocess.CalledProcessError):
                print(
                    "Применяю сохранённый список портов и восстанавливаю firewall.", file=sys.stderr
                )
        apply(ssh, ports, action == "--install")
    else:
        raise ValueError("Ожидается --install, --sync или --verify")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Ошибка настройки firewall: {exc}")
