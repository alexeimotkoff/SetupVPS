"""Manage public ingress on a dedicated SetupVPS host. Run as root."""

import base64
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from contextvars import ContextVar
from pathlib import Path


def tr(russian, english):
    # The SSH rollback journal carries an isolated copy of this script.
    return english if os.environ.get("SETUPVPS_LANGUAGE") == "en" else russian


CONFIG = Path("/etc/setup-vps/ingress.nft")
SNAPSHOT = CONFIG.with_suffix(".active")
PUBLISHED = Path("/root/3x-ui/security/ports/published")
PORTS = Path("/var/lib/setup-vps/ports.json")
BRIDGE = "svps3xui0"
START = "# BEGIN SetupVPS ingress\n"
END = "# END SetupVPS ingress\n"
RECOVERY_ROOT = Path("/")
FIREWALL_UNITS = ("ufw.service", "setup-vps-ingress.service")
BUILTIN_CHAINS = ("INPUT", "FORWARD", "OUTPUT")
UFW_PREFIXES = ("ufw-", "ufw6-")
RECOVERING = ContextVar("recovering", default=False)
NFT_BOOT_ORDER = "etc/systemd/system/nftables.service.d/90-setup-vps-order.conf"
RECOVERY_FILES = (
    "etc/default/ufw", "etc/ufw/ufw.conf", "etc/ufw/user.rules", "etc/ufw/user6.rules",
    "etc/ufw/after.rules", "etc/ufw/after6.rules",
    "etc/setup-vps/ingress.nft", "etc/setup-vps/ingress.active", "etc/setup-vps/ingress.pending",
    "etc/systemd/system/setup-vps-ingress.service",
    "run/systemd/system/setup-vps-ingress.service",
    "etc/systemd/system/ufw.service", "run/systemd/system/ufw.service",
    NFT_BOOT_ORDER,
)


def run(*args, data=None):
    if RECOVERING.get():
        # Kill the entire command group before replaying rules. A hook child can
        # ignore TERM after its parent exits, outliving timeout's kill-after grace.
        args = ("/usr/bin/timeout", "--signal=KILL", "5s", *args)
    return subprocess.run(args, input=data, text=True, stdout=subprocess.PIPE, check=True).stdout


def sync_directory(path):
    if os.name == "posix":
        directory = os.open(path, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def replace(path, content, mode=0o600, owner=None):
    if isinstance(content, str):
        content = content.encode()
    if not path.is_symlink() and path.is_file() and path.read_bytes() == content:
        info = path.stat()
        if os.name != "posix" or (
            stat.S_IMODE(info.st_mode) == mode
            and (owner is None or (info.st_uid, info.st_gid) == owner)
        ):
            return False
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="wb", delete=False) as temp:
        name = Path(temp.name)
        try:
            if os.name == "posix":
                if owner is not None:
                    os.fchown(temp.fileno(), *owner)
                os.fchmod(temp.fileno(), mode)
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
        except BaseException:
            name.unlink(missing_ok=True)
            raise
    try:
        os.replace(name, path)
        sync_directory(path.parent)
    finally:
        name.unlink(missing_ok=True)
    return True


def file_record(path):
    if path.is_symlink():
        return {"link": os.readlink(path)}
    if not path.exists():
        return None
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(tr(
            "Ожидается обычный файл: {path}",
            "Expected a regular file at {path}",
        ).format(path=path))
    return {
        "data": base64.b64encode(path.read_bytes()).decode("ascii"),
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def put_record(path, record):
    if record is None:
        if path.exists() or path.is_symlink():
            path.unlink()
            sync_directory(path.parent)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if "link" in record:
        if path.is_symlink() and os.readlink(path) == record["link"]:
            return
        path.unlink(missing_ok=True)
        path.symlink_to(record["link"])
        sync_directory(path.parent)
    else:
        replace(path, base64.b64decode(record["data"]), record["mode"], (record["uid"], record["gid"]))


def unit_links():
    # enable/unmask operate on links here. Preserve runtime masks and custom
    # enablement links, including aliases, rather than guessing the vendor preset.
    links = set()
    for base in ("etc/systemd/system", "run/systemd/system"):
        for path in (RECOVERY_ROOT / base).rglob("*.service"):
            if path.is_symlink() and (
                path.name in FIREWALL_UNITS or Path(os.readlink(path)).name in FIREWALL_UNITS
            ):
                links.add(path)
    return links


def unit_state(unit):
    try:
        output = run("systemctl", "show", "-p", "LoadState", "-p", "ActiveState", unit)
    except subprocess.CalledProcessError as exc:
        if exc.returncode != 4 or "LoadState=not-found" not in (exc.stdout or ""):
            raise
        output = exc.stdout
    values = dict(line.split("=", 1) for line in output.splitlines())
    return values["LoadState"], values["ActiveState"]


def ufw_active():
    status = run("ufw", "status").splitlines()
    if "Status: active" in status:
        return True
    if "Status: inactive" in status:
        return False
    raise RuntimeError(tr("UFW не сообщил состояние сетевого экрана", "UFW did not report the firewall status"))


def ufw_settings():
    defaults = RECOVERY_ROOT / "etc/default/ufw"
    conf = RECOVERY_ROOT / "etc/ufw/ufw.conf"
    # Match ufw-init's shell expansion, assignment order and exact "yes" comparison.
    values = run(
        "/bin/sh", "-ec", 'PATH=/sbin:/bin:/usr/sbin:/usr/bin; '
        'for file in "$1" "$2"; do test -s "$file"; . "$file" >/dev/null; done; '
        'printf "%s\\0%s" "${MANAGE_BUILTINS:-}" "${IPT_SYSCTL:-}"',
        "ufw", str(defaults), str(conf),
    )
    builtins, separator, filename = values.partition("\0")
    if not separator:
        raise ValueError(tr("Не удалось прочитать настройки UFW", "Could not read the UFW settings"))
    if builtins == "yes":
        raise ValueError(tr(
            "MANAGE_BUILTINS=yes может удалить сторонние правила при включении UFW",
            "MANAGE_BUILTINS=yes can remove third-party rules when UFW is enabled",
        ))
    return filename


def ufw_sysctls(filename):
    if not filename:
        return {}
    config = RECOVERY_ROOT / filename.lstrip("/") if filename.startswith("/") else Path(filename)
    if not config.is_file():
        return {}

    proc = RECOVERY_ROOT / "proc/sys"
    direct, wildcard, excluded = set(), set(), set()
    for line in config.read_text(errors="surrogateescape").splitlines():
        key, assign, _ = line.strip().partition("=")
        if not key or key.startswith(("#", ";")) or (not assign and not key.startswith("-")):
            continue
        key = key.strip().lstrip("-")
        # procps uses the first separator to distinguish dotted names from
        # paths that can contain a literal dot, e.g. a VLAN interface.
        if re.match(r"^[^/.]*\.", key):
            key = key.translate(str.maketrans("./", "/."))
        key = key.lstrip("/")
        if not key or ".." in key.split("/"):
            raise ValueError(tr(
                "Некорректное имя sysctl в {config}: {key}",
                "Invalid sysctl name in {config}: {key}",
            ).format(config=config, key=key))
        if not assign:
            excluded.update(proc.glob(key))
        elif any(char in key for char in "*?["):
            wildcard.update(proc.glob(key))
        else:
            direct.add(proc / key)

    paths = direct | (wildcard - excluded)
    forwarding = {"net/ipv4/ip_forward", "net/ipv4/conf/all/forwarding", "net/ipv6/conf/all/forwarding"}
    for path in tuple(paths):
        name = path.relative_to(proc).as_posix()
        # Kernel writes to all/default can propagate to existing interfaces.
        if re.fullmatch(r"net/ipv[46]/conf/(all|default)/[^/]+", name):
            paths.update(path.parent.parent.glob("*/" + path.name))
        if name in forwarding:
            family = proc / "/".join(name.split("/")[:2]) / "conf"
            paths.update(family.glob("*/forwarding"))
            if "ipv4" in name:
                paths.update(family.glob("*/accept_redirects"))

    def restore_order(path):
        name = path.relative_to(proc).as_posix()
        return (name not in forwarding, path.parent.name not in ("all", "default"), name)

    return {
        path.relative_to(proc).as_posix(): base64.b64encode(path.read_bytes()).decode("ascii")
        for path in sorted(paths, key=restore_order) if path.is_file()
    }


def restore_sysctl(name, encoded):
    path = RECOVERY_ROOT / "proc/sys" / name
    value = base64.b64decode(encoded)
    # A transient interface may no longer exist after reboot. Avoid writing
    # unchanged values: some sysctl handlers reset other settings on a write.
    if path.is_file() and path.read_bytes() != value:
        path.write_bytes(value)


def ufw_filter(rules):
    # Built-in rules provide ordering anchors. Foreign chains belong to their
    # own managers (for example Docker or Fail2ban) and are never replayed.
    chains = {name: [] for name in BUILTIN_CHAINS}
    for line in rules.splitlines():
        op, _, rest = line.partition(" ")
        name = rest.partition(" ")[0]
        if op == "-N" and name.startswith(UFW_PREFIXES):
            chains[name] = []
        elif op == "-A" and name in chains:
            chains[name].append(line)
    return chains


def jumps_to_ufw(rule):
    fields = shlex.split(rule)
    return any(op in ("-j", "-g") and target.startswith(UFW_PREFIXES)
               for op, target in zip(fields, fields[1:]))


def restore_ufw_filter(tool, saved):
    live = ufw_filter(run(tool, "-w", "-S"))
    commands, rules = [], []
    for name, original in saved.items():
        if name in BUILTIN_CHAINS or live.get(name) == original:
            continue
        commands.append(("-F " if name in live else "-N ") + name)
        rules.extend(original)
    commands.extend(rules)  # Referenced chains must all exist first.
    for name in BUILTIN_CHAINS:
        common = set(live[name]).intersection(saved[name])
        original_order = [rule for rule in saved[name] if rule in common or jumps_to_ufw(rule)]
        current_order = [rule for rule in live[name] if rule in common or jumps_to_ufw(rule)]
        if current_order == original_order:
            continue
        commands.extend(rule.replace("-A ", "-D ", 1) for rule in live[name] if jumps_to_ufw(rule))
        others = [rule for rule in live[name] if not jumps_to_ufw(rule)]
        position = len(others)
        # Insert each hook before its next surviving original rule. Newly
        # added foreign rules keep their order, including bans at the head.
        for rule in reversed(saved[name]):
            if jumps_to_ufw(rule):
                commands.append(f"-I {name} {position + 1} " + rule.split(" ", 2)[2])
            elif rule in others[:position]:
                position = max(i for i in range(position) if others[i] == rule)
    if commands:
        run(tool + "-restore", "-w", "--noflush", data="\n".join(["*filter", *commands, "COMMIT", ""]))
    # A concurrent foreign reference can prevent deletion. Keep cleanup in
    # a separate transaction so it cannot undo the repaired SSH path.
    extra = sorted(live.keys() - saved.keys())
    if extra:
        remove = [op + name for op in ("-F ", "-X ") for name in extra]
        run(tool + "-restore", "-w", "--noflush", data="\n".join(["*filter", *remove, "COMMIT", ""]))


def policy_mode():
    path = PORTS.with_name("ingress-mode")
    if not path.exists():
        return "legacy"
    mode = path.read_text().strip()
    if mode not in ("managed", "shared"):
        raise ValueError(tr("Неизвестный режим firewall.", "Unknown firewall mode."))
    return mode


def save_firewall(folder):
    manifest = folder / "firewall.json"
    if manifest.exists():
        saved = json.loads(manifest.read_bytes())
        order = RECOVERY_ROOT / NFT_BOOT_ORDER
        if not saved.get("shared") and str(order) not in saved["files"]:
            # An older installer never changed this drop-in. Capture it before resuming.
            saved["files"][str(order)] = file_record(order)
            replace(manifest, json.dumps(saved))
        return
    mode = policy_mode()
    if mode == "shared" or (mode == "managed" and SNAPSHOT.exists()):
        # No UFW hooks, provider chains or sysctls will be changed on this host.
        paths = {RECOVERY_ROOT / name for name in RECOVERY_FILES if "setup-vps" in name}
        paths.update(path for path in unit_links() if path.name == "setup-vps-ingress.service")
        table = live_rules() if "table inet setup_vps" in run("nft", "list", "tables").splitlines() else ""
        replace(manifest, json.dumps({"shared": True, "table": table,
                                      "files": {str(path): file_record(path) for path in paths}}))
        return
    sysctl_file = ufw_settings()
    paths = {RECOVERY_ROOT / name for name in RECOVERY_FILES}
    # Some images link their UFW rules into another configuration directory.
    # UFW may write through such a link whereas our atomic writer replaces it.
    for path in tuple(paths):
        if path.is_symlink() and path.resolve().is_file():
            paths.add(path.resolve())
    files = {str(p): file_record(p) for p in paths | unit_links()}
    services = {}
    for unit in FIREWALL_UNITS:
        _, state = unit_state(unit)
        if state not in ("active", "inactive"):
            raise RuntimeError(tr(
                "Нестабильное состояние {unit}: {state}",
                "Unstable state for {unit}: {state}",
            ).format(unit=unit, state=state))
        services[unit] = state == "active"
    table = ""
    if "table inet setup_vps" in run("nft", "list", "tables").splitlines():
        table = run("nft", "-n", "list", "table", "inet", "setup_vps")
    policies, filters = {}, {}
    tools = ["iptables"]
    if (RECOVERY_ROOT / "proc/net/if_inet6").exists():
        tools.append("ip6tables")
    for tool in tools:
        rules = run(tool, "-w", "-S")
        chains = dict(re.findall(r"(?m)^-P (INPUT|OUTPUT|FORWARD) (ACCEPT|DROP)$", rules))
        if len(chains) != 3:
            raise RuntimeError(tr(
                "Не удалось сохранить политики фильтра {tool}",
                "Could not save filter policies for {tool}",
            ).format(tool=tool))
        policies[tool] = chains
        filters[tool] = ufw_filter(rules)
    record = {
        "files": files, "units": services, "ufw": ufw_active(),
        "table": table, "policies": policies, "ufw_filter": filters, "sysctls": ufw_sysctls(sysctl_file),
    }
    replace(manifest, json.dumps(record))


def restore_firewall_unit(action, unit):
    # Ignore dependencies for these rescue jobs during early boot. Waiting
    # for network-pre.target (ordered after the recovery unit) would deadlock.
    try:
        run("systemctl", "--job-mode=ignore-dependencies", action, unit)
    except subprocess.CalledProcessError as exc:
        if exc.returncode in (124, 137, -9):
            # Timing out the D-Bus client leaves its job and UFW hooks in PID 1.
            try:
                jobs = run("systemctl", "list-jobs", "--no-legend", "--full", "--plain")
                ids = [f[0] for f in map(str.split, jobs.splitlines()) if len(f) >= 2 and f[1] == unit]
                if ids:
                    run("systemctl", "cancel", *ids)
            finally:
                run("systemctl", "kill", "--signal=SIGKILL", unit)
        raise


def restore_ufw(saved, files, boot):
    with ExitStack() as disk:
        # Restore persistent settings even when PID 1 or a service stop job times out.
        for path, record in files.items():
            disk.callback(put_record, path, record)
        for path in unit_links() - files.keys():
            disk.callback(put_record, path, None)
        for unit in reversed(FIREWALL_UNITS):
            if not saved["units"][unit]:
                load, state = unit_state(unit)
                if state != "inactive" or (boot and load == "loaded"):
                    if unit == "ufw.service":
                        ufw_settings()
                    restore_firewall_unit("stop", unit)
    # An older journal may contain a destructive ufw.conf override. Leave its
    # chains to the saved kernel rules instead of executing a flush-all hook.
    ufw_settings()
    run("systemctl", "daemon-reload")
    for unit in FIREWALL_UNITS:
        if not saved["units"][unit]:
            continue
        load, state = unit_state(unit)
        if state == "active":
            continue
        # A service may have been masked while still running. Start the
        # underlying unit before restoring its persistent and runtime masks.
        masks = []
        if load == "masked":
            for base in ("etc/systemd/system", "run/systemd/system"):
                path = RECOVERY_ROOT / base / unit
                if path.resolve() == Path("/dev/null") or (path.is_file() and not path.stat().st_size):
                    masks.append(path)
        try:
            for path in masks:
                put_record(path, None)
            if masks:
                run("systemctl", "daemon-reload")
            restore_firewall_unit("start", unit)
        finally:
            for path in masks:
                put_record(path, files[path])
            if masks:
                run("systemctl", "daemon-reload")
    try:
        if saved["ufw"]:
            run("ufw", "--force", "enable")
            # ufw enable leaves already-running rules in place.
            run("ufw", "reload")
        else:
            run("/lib/ufw/ufw-init", "force-stop")
    finally:
        # Even a failed enable can rewrite the boot preference in ufw.conf.
        conf = RECOVERY_ROOT / "etc/ufw/ufw.conf"
        if conf.is_symlink() and conf.resolve() in files:
            put_record(conf.resolve(), files[conf.resolve()])
        put_record(conf, files[conf])


def restore_firewall(folder, boot):
    saved = json.loads((folder / "firewall.json").read_bytes())
    files = {Path(name): record for name, record in saved["files"].items()}
    if saved.get("shared"):
        run("nft", "-f", "-", data="add table inet setup_vps\ndelete table inet setup_vps\n" + saved["table"])
        for path in unit_links() - files.keys():
            if path.name == "setup-vps-ingress.service":
                put_record(path, None)
        for path, record in files.items():
            put_record(path, record)
        run("systemctl", "daemon-reload")
        return
    # UFW can change kernel settings even on failure. Attempt every independent
    # restore, including our SSH filter, and propagate errors so systemd retries.
    with ExitStack() as cleanup:
        cleanup.callback(RECOVERING.reset, RECOVERING.set(True))
        cleanup.callback(verify_ufw_state, saved["ufw"])
        nft = "add table inet setup_vps\ndelete table inet setup_vps\n" + saved["table"]
        for tool, chains in saved["policies"].items():
            for chain, policy in chains.items():
                cleanup.callback(run, tool, "-w", "-P", chain, policy)
        for tool, chains in saved.get("ufw_filter", {}).items():
            cleanup.callback(restore_ufw_filter, tool, chains)
        for name, value in reversed(list(saved.get("sysctls", {}).items())):
            cleanup.callback(restore_sysctl, name, value)
        cleanup.callback(run, "nft", "-f", "-", data=nft)
        restore_ufw(saved, files, boot)


def verify_ufw_state(expected):
    if ufw_active() != expected:
        raise RuntimeError(tr(
            "Не восстановлено исходное состояние UFW",
            "Could not restore the original UFW state",
        ))


def vpn_ports(roles, path):
    result = set()
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([1-9][0-9]{0,4})/(tcp|udp)", line)
        if not match:
            raise ValueError(tr("Некорректная запись VPN-порта: ", "Invalid VPN port entry: ") + line)
        port = int(match[1])
        if port > 65535 or port in (roles["ssh"], roles["panel"]):
            raise ValueError(tr("Недопустимый публичный порт: ", "Invalid public port: ") + line)
        result.add((port, match[2]))
    return result


def nft_rules(ssh, ports, *, containers=True):
    # Conntrack runs at -200 and Docker DNAT at -100. A separate FORWARD
    # hook rejects direct routes to containers even on an allowed port.
    inside = f'    iifname {{ "lo", "docker0", "{BRIDGE}" }} accept'
    if not containers:
        inside = '    iifname "lo" accept'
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


def scoped_rules(ssh, ports, *, panel=None):
    """Leave host policy and other bridges to their owners. Filter after DNAT."""
    rules = [
        "add table inet setup_vps", "delete table inet setup_vps", "table inet setup_vps {",
        f"  # SSH {ssh}/tcp",
        "  chain ingress {",
        "    type filter hook prerouting priority -150; policy accept;",
    ]
    if panel is not None:
        # Even with an older daemon, a same-L2 peer must not reach a localhost publication.
        rules.append(f'    iifname != "lo" ip daddr 127.0.0.1 tcp dport {panel} drop')
    rules.append("  }")
    if panel is not None:
        rules.extend([
            "  chain forward {",
            "    type filter hook forward priority -10; policy accept;",
            f'    iifname "{BRIDGE}" return',
            f'    oifname "{BRIDGE}" ct direction reply ct state {{ established, related }} return',
        ])
        for number, proto in sorted(ports):
            rules.append(f'    oifname "{BRIDGE}" ct status dnat {proto} dport {number} '
                         f'ct original proto-dst {number} return')
        rules.extend([f'    oifname "{BRIDGE}" drop', "  }"])
    return "\n".join([*rules, "}", ""])


def ufw_rules(original, prefix, ssh, ports, *, containers=True):
    if START in original or END in original:
        if original.count(START) != 1 or original.count(END) != 1:
            raise ValueError(tr(
                "Повреждён блок SetupVPS в правилах UFW",
                "The SetupVPS block in the UFW rules is damaged",
            ))
        head, _, tail = original.partition(START)
        if END not in tail:
            raise ValueError(tr("Неверный порядок маркеров UFW", "The UFW markers are out of order"))
        original = head + tail.partition(END)[2]
    section = re.search(r"^\*filter\s*$.*?^COMMIT\s*$", original, re.MULTILINE | re.DOTALL)
    if not section or f":{prefix}-after-input " not in section[0]:
        raise ValueError(tr(
            "В файле UFW отсутствует ожидаемая таблица filter",
            "The expected filter table is missing from the UFW file",
        ))
    # Respect user-input (including Fail2ban bans) before our permits, then
    # evaluate them before UFW's built-in after-input service exclusions.
    first_rule = re.search(r"^(?:-[A-Z]+[ \t]|COMMIT\b)", section[0], re.MULTILINE)
    end = section.start() + first_rule.start()
    rules = [
        f"-A {prefix}-after-input -p {proto} --dport {port} -j ACCEPT"
        for port, proto in sorted(ports | {(ssh, "tcp")})
    ]
    if containers:
        for bridge in ("docker0", BRIDGE):
            rules.append(f"-A {prefix}-after-forward -i {bridge} -j ACCEPT")
        rules.append(f"-A {prefix}-after-forward -o {BRIDGE} -j ACCEPT")
    return original[:end] + START + "\n".join(rules) + "\n" + END + original[end:]


def ufw_files():
    for name, prefix in (("after.rules", "ufw"), ("after6.rules", "ufw6")):
        yield Path("/etc/ufw") / name, prefix


def live_rules():
    return run("nft", "-n", "-s", "list", "table", "inet", "setup_vps")


def verify(ssh, ports, *, containers=True):
    mode = policy_mode()
    services = FIREWALL_UNITS if mode != "shared" else ("setup-vps-ingress.service",)
    for service in services:
        run("systemctl", "is-enabled", "--quiet", service)
        run("systemctl", "is-active", "--quiet", service)
    expected = (nft_rules(ssh, ports, containers=containers) if mode == "legacy" else
                scoped_rules(ssh, ports, panel=json.loads(PORTS.read_bytes()).get("panel")))
    if CONFIG.read_text() != expected or live_rules() != SNAPSHOT.read_text():
        raise RuntimeError(tr(
            "Активные правила nftables отличаются от сохранённого списка портов",
            "The active nftables rules differ from the saved port list",
        ))
    if mode == "shared":
        return
    if mode == "managed":
        ports, containers = set(), False
    verify_ufw_policy(ssh, ports, containers=containers)


def verify_ufw_policy(ssh, ports, *, containers):
    status = run("ufw", "status", "verbose")
    if (
        "Status: active" not in status
        or "deny (incoming)" not in status
        or not re.search(r"(deny|disabled) \(routed\)", status)
    ):
        raise RuntimeError(tr(
            "UFW не подтвердил запрет входящих соединений по умолчанию",
            "UFW did not confirm the default deny policy for incoming connections",
        ))
    if "IPV6=yes" not in Path("/etc/default/ufw").read_text().splitlines():
        raise RuntimeError(tr(
            "В конфигурации UFW отключена защита IPv6",
            "IPv6 protection is disabled in the UFW configuration",
        ))
    for path, prefix in ufw_files():
        original = path.read_text()
        if original != ufw_rules(original, prefix, ssh, ports, containers=containers):
            raise RuntimeError(tr(
                "Правила UFW отличаются от списка портов: ",
                "The UFW rules differ from the port list: ",
            ) + str(path))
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


def pending_matches(path, previous, active, ssh, panel):
    if path.is_symlink() or not path.is_file():
        return False
    saved = json.loads(path.read_bytes())
    if isinstance(saved, list):
        return saved == [previous, active]
    if not isinstance(saved, dict) or saved.get("snapshot") != previous:
        return False
    if saved.get("before") == active:
        return True
    # Only needed if the process died between the kernel commit and readback.
    # Render our own rules in a private network namespace. Never replay a file
    # as commands or touch the host table to decide whether it belongs to us.
    target = saved.get("ports")
    if saved.get("panel") != panel or not isinstance(target, list) or not all(
        isinstance(item, list) and len(item) == 2 and type(item[0]) is int
        and 1 <= item[0] <= 65535 and item[1] in ("tcp", "udp") for item in target
    ):
        return False
    try:
        expected = run("unshare", "--net", "--", "sh", "-ec",
                       "nft -f - && nft -n -s list table inet setup_vps",
                       data=scoped_rules(ssh, target, panel=panel))
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(tr("Не удалось проверить прерванное изменение правил в отдельном сетевом пространстве.",
                              "Could not verify the interrupted firewall update in a private network namespace.")) from error
    return active == expected


def apply(ssh, ports, install, *, containers=True):
    mode = policy_mode()
    if mode != "shared":
        ufw_settings()
    if mode == "legacy":
        contents = nft_rules(ssh, ports, containers=containers)
    else:
        panel = json.loads(PORTS.read_bytes()).get("panel")
        contents = scoped_rules(ssh, ports, panel=panel)
    installed = SNAPSHOT.exists()
    tracked = mode != "legacy" and installed
    pending = SNAPSHOT.with_suffix(".pending")
    if tracked:
        previous = SNAPSHOT.read_text()
        active = live_rules()
        if active != previous and not pending_matches(pending, previous, active, ssh, panel):
            raise RuntimeError(tr("Правила SetupVPS изменены. Проверьте таблицу inet setup_vps.",
                                  "SetupVPS rules changed. Check the inet setup_vps table."))
    if mode == "managed" and installed and not containers:
        # Check host protection before replacing the old SSH-only default-drop rules.
        verify_ufw_policy(ssh, set(), containers=False)
    CONFIG.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    # The replacement is one kernel transaction. Keep the previous boot policy
    # until the new policy has been accepted by the running kernel.
    if tracked:
        # A retry can itself be interrupted before its kernel transaction.
        replace(pending, json.dumps(dict(snapshot=previous, before=active, panel=panel, ports=sorted(ports))))
    run("nft", "-f", "-", data=contents)
    try:
        current = live_rules()
        if tracked:
            # A retry (including rollback) may see these rules with the old snapshot.
            replace(pending, json.dumps([previous, current]))
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        if tracked:
            # The new table was accepted but no recovery record could be saved.
            run("nft", "-f", "-", data="add table inet setup_vps\ndelete table inet setup_vps\n" + active)
        raise
    replace(CONFIG, contents)
    replace(SNAPSHOT, current)
    if tracked:
        put_record(pending, None)
    if mode == "shared" or (mode == "managed" and (installed or not install)):
        if install:
            run("systemctl", "enable", "--now", "setup-vps-ingress.service")
        return verify(ssh, ports, containers=containers)
    managed = ports, containers
    if mode == "managed":
        ports, containers = set(), False
    for path, prefix in ufw_files():
        replace(path, ufw_rules(path.read_text(), prefix, ssh, ports, containers=containers), path.stat().st_mode & 0o777)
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
        run("systemctl", "--runtime", "unmask", "ufw.service")
        if "IPV6=yes" not in original.splitlines():
            run("ufw", "prepend", "allow", f"{ssh}/tcp")
        run("ufw", "default", "deny", "incoming")
        run("ufw", "default", "allow", "outgoing")
        run("ufw", "default", "deny", "routed")
        run("ufw", "--force", "enable")
        run("systemctl", "enable", "--now", "setup-vps-ingress.service", "ufw.service")
    run("ufw", "reload")
    verify(ssh, managed[0], containers=managed[1])


def main(action, folder=None):
    os.environ["LC_ALL"] = "C"
    if action == "--check-ufw" and folder is None:
        ufw_settings()
        return
    if action in ("--snapshot", "--restore", "--restore-boot"):
        if folder is None:
            raise ValueError(tr(
                "Не указан каталог отката firewall",
                "The firewall rollback directory is missing",
            ))
        folder = Path(folder)
        if action == "--snapshot":
            return save_firewall(folder)
        return restore_firewall(folder, action == "--restore-boot")
    if folder is not None:
        raise ValueError(tr("Неожиданный аргумент firewall", "Unexpected firewall argument"))
    roles = json.loads(PORTS.read_bytes())
    ssh = roles["ssh"]
    if type(ssh) is not int or not 1 <= ssh <= 65535:
        raise ValueError(tr("Некорректный SSH-порт", "Invalid SSH port"))
    containers = "panel" in roles
    ports = vpn_ports(roles, PUBLISHED) if containers else set()
    if action == "--verify":
        verify(ssh, ports, containers=containers)
    elif action in ("--install", "--sync"):
        if action == "--install" and CONFIG.is_file() and SNAPSHOT.is_file():
            try:
                verify(ssh, ports, containers=containers)
                return
            except (OSError, RuntimeError, subprocess.CalledProcessError):
                print(
                    tr(
                        "Применяю сохранённый список портов и восстанавливаю firewall.",
                        "Applying the saved port list and restoring the firewall.",
                    ), file=sys.stderr
                )
        apply(ssh, ports, action == "--install", containers=containers)
    else:
        raise ValueError(tr(
            "Ожидается --install, --sync или --verify",
            "Expected --install, --sync or --verify",
        ))


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(tr("Ошибка настройки firewall: {exc}", "Firewall configuration failed: {exc}").format(exc=exc))
