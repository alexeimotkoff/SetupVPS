"""Manage local OpenSSH keys, trust files and connections for SetupVPS."""

import base64
import contextlib
import contextvars
import hashlib
import io
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from pathlib import Path

from . import profiles
from .server.setup_i18n import tr

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_INSTALL_KEY_ENV = contextvars.ContextVar("install_key_env", default=None)


@contextlib.contextmanager
def use_install_key(env):
    """Limit askpass to managed SSH commands in this installation worker."""
    token = _INSTALL_KEY_ENV.set(env)
    try:
        yield
    finally:
        _INSTALL_KEY_ENV.reset(token)


def install_key_env(command):
    env = _INSTALL_KEY_ENV.get()
    if env is not None:
        command[command.index("BatchMode=yes")] = "BatchMode=no"
        command[1:1] = profiles.ssh_options((
            "IdentityAgent=none", "AddKeysToAgent=no", "PreferredAuthentications=publickey",
            "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "NumberOfPasswordPrompts=1",
        ))
    return env


def key_tool(*args):
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=12, check=False, creationflags=NO_WINDOW
    )


def forget_agent_key(public, log):
    entry = public.encode("ascii")
    try:
        loaded = key_tool("ssh-add", "-L")
        if loaded.returncode or not any(
            b" ".join(line.split()[:2]) == entry for line in loaded.stdout.splitlines()
        ):
            return
        removed = subprocess.run(
            ["ssh-add", "-d", "-"],
            input=entry + b"\n",
            capture_output=True,
            timeout=12,
            check=False,
        )
        if removed.returncode not in (0, 2):
            log.note(tr(
                "ssh-agent отклонил выгрузку ключа этой установки.",
                "ssh-agent declined to unload this installation’s key.",
            ))
    except FileNotFoundError:
        pass  # OpenSSH may be installed without ssh-add.
    except (OSError, subprocess.TimeoutExpired):
        log.note(tr(
            "Не удалось проверить выгрузку ключа из ssh-agent.",
            "Could not verify that ssh-agent unloaded the key.",
        ))


def agent_available():
    # ssh-add returns 1 for an available, empty agent and 2 when it cannot connect.
    try:
        status = key_tool("ssh-add", "-l").returncode
    except (OSError, subprocess.TimeoutExpired):
        return False
    return status in (0, 1)


def ensure_agent(notify=None):
    if agent_available():
        return True
    if os.name != "nt":
        return False
    message = tr(
        "Для хранения разблокированного ключа Windows может запросить разрешение включить службу ssh-agent.",
        "Windows may ask for permission to enable the ssh-agent service to store your unlocked key.",
    )
    if notify is None:
        print(message, file=sys.stderr, flush=True)
    else:
        notify(message)
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = """
$ErrorActionPreference = 'Stop'
$null = Get-Service -Name ssh-agent
$action = { $ErrorActionPreference = 'Stop'; Set-Service -Name ssh-agent -StartupType Automatic; Start-Service -Name ssh-agent }
$user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { & $action; exit 0 }
$arguments = '-NoProfile -NonInteractive -Command "' + $action.ToString() + '"'
$child = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList $arguments
exit $child.ExitCode
"""
    try:
        started = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
            creationflags=NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return started.returncode == 0 and key_tool("ssh-add", "-l").returncode in (0, 1)


def key_fingerprint(blob):
    return b"SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).rstrip(b"=")


def private_fingerprint(path):
    # ssh-keygen -lf prefers a sibling .pub, even if it belongs to a different key.
    # The openssh-key-v1 header contains the public blob ahead of the encrypted data.
    with path.open("rb") as keyfile:
        if keyfile.readline().strip() == b"-----BEGIN OPENSSH PRIVATE KEY-----":
            lines = keyfile.read().splitlines()
            header = io.BytesIO(base64.b64decode(b"".join(lines[:-1]), validate=True))

            def field():
                size = int.from_bytes(header.read(4), "big")
                value = header.read(size)
                if len(value) != size:
                    raise ValueError(tr(
                        "Повреждён заголовок SSH-ключа {}",
                        "Damaged SSH key header in {}",
                    ).format(path))
                return value

            if header.read(15) != b"openssh-key-v1\0":
                raise ValueError(tr(
                    "Некорректный формат SSH-ключа {}",
                    "Invalid SSH key format in {}",
                ).format(path))
            for _ in range(3):
                field()  # cipher name, KDF name and KDF options
            if int.from_bytes(header.read(4), "big") != 1:
                raise ValueError(tr(
                    "Ожидается один закрытый SSH-ключ в {}",
                    "Expected one private SSH key in {}",
                ).format(path))
            return key_fingerprint(field())
    # Legacy PEM keys can provide their public identity through OpenSSH.
    info = key_tool("ssh-keygen", "-l", "-E", "sha256", "-f", str(path))
    if info.returncode or len(info.stdout.split()) < 2:
        raise ValueError(tr(
            "OpenSSH не может прочитать ключ {}. Проверьте файл и права доступа.",
            "OpenSSH could not read the key {}. Check the file and its permissions.",
        ).format(path))
    return info.stdout.split()[1]


def agent_identity(fingerprint):
    result = key_tool("ssh-add", "-L")
    if result.returncode == 0:
        for line in result.stdout.splitlines():
            kind, encoded, *_ = line.split()
            if fingerprint == key_fingerprint(base64.b64decode(encoded, validate=True)):
                return b" ".join((kind, encoded))
    return None


def usable_public_key(path, stderr=None, *, desktop=None):
    result = key_tool("ssh-keygen", "-y", "-P", "", "-f", str(path))
    if result.returncode == 0:
        return b" ".join(result.stdout.split()[:2])
    fingerprint = private_fingerprint(path)
    if desktop is not None:
        return desktop.unlock(path, fingerprint)
    if not ensure_agent():
        raise ValueError(tr(
            "Для защищённого ключа {} нужен доступный ssh-agent. Ключ сохранён.",
            "The protected key {} requires a running ssh-agent. The key is still on disk.",
        ).format(path))
    identity = agent_identity(fingerprint)
    if identity is None:
        print(tr(
            "Однократно разблокируйте {} для ssh-agent.",
            "Unlock {} once for ssh-agent.",
        ).format(path.name), file=sys.stderr, flush=True)
        subprocess.run(["ssh-add", str(path)], stderr=stderr, check=True)
        identity = agent_identity(fingerprint)
        if identity is None:
            raise ValueError(tr(
                "ssh-agent не подтвердил загрузку {}",
                "ssh-agent did not confirm that it loaded {}",
            ).format(path))
    return identity


def restrict_windows_access(path, *, directory=False):
    """Keep new private keys readable by Windows OpenSSH under inherited directory grants."""
    if os.name != "nt":
        return
    system = Path(os.environ["SystemRoot"]) / "System32"

    def run(exe, *args):
        return subprocess.run([str(system / exe), *args], capture_output=True, check=True, timeout=15,
                              creationflags=NO_WINDOW).stdout

    match = re.search(rb"S-1-[0-9-]+", run("whoami.exe", "/user", "/fo", "csv", "/nh"))
    if not match:
        raise ValueError(tr("Не удалось определить владельца SSH-ключа.", "Cannot identify the SSH key owner."))
    grant = "*" + match[0].decode() + (":(OI)(CI)F" if directory else ":F")
    run("icacls.exe", str(path), "/inheritance:r", "/grant:r", grant)


def publish_new_key_file(source, target):
    # Windows rename and POSIX link both fail if another process already owns target.
    if os.name == "nt":
        source.rename(target)
    else:
        os.link(source, target)


def public_key(path, stderr=None, *, desktop=None):
    pub = Path(str(path) + ".pub")
    if not path.is_file():
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / path.name
            if desktop is None:
                print(
                    tr(
                        "Создание SSH-ключа {}. Для ключа без кодовой фразы дважды нажмите Enter. Для защищённого ключа введите и подтвердите фразу.",
                        "Creating SSH key {}. To leave it without a passphrase, press Enter twice. To protect it, enter and confirm a passphrase.",
                    ).format(path),
                    file=sys.stderr,
                    flush=True,
                )
                subprocess.run(
                    ["ssh-keygen", "-q", "-t", "ed25519", "-f", str(staged), "-C", path.name],
                    check=True, stderr=stderr,
                )
            else:
                desktop.generate(staged)
            # Publish only a complete key. Never replace a private key created by another program.
            if pub.exists():
                saved = pub.with_name(pub.name + ".previous-" + uuid.uuid4().hex)
                pub.rename(saved)
                message = tr(
                    "Прежняя публичная часть без закрытого ключа сохранена в {}",
                    "Saved the previous public key with no matching private key in {}",
                ).format(saved)
                if desktop is None:
                    print(message, file=sys.stderr, flush=True)
                else:
                    desktop.note(message)
            publish_new_key_file(staged, path)
            publish_new_key_file(Path(str(staged) + ".pub"), pub)
    derived = usable_public_key(path, stderr, desktop=desktop)
    if not pub.exists():
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            staged = Path(folder) / "public"
            staged.write_bytes(derived + b"\n")
            try:
                publish_new_key_file(staged, pub)
            except FileExistsError:
                pass
    if pub.read_bytes().split()[:2] != derived.split():
        raise ValueError(tr(
            "Публичный ключ {} не совпадает с {}",
            "The public key {} does not match {}",
        ).format(pub, path))
    return derived.decode("ascii")


def remember_host(ssh_dir, host, port, public):
    fields = public.split()
    if (
        len(fields) < 2
        or fields[0] != "ssh-ed25519"
        or not re.fullmatch(r"[A-Za-z0-9+/=]+", fields[1])
    ):
        raise ValueError(tr(
            "Сервер вернул недопустимый открытый ключ узла SSH",
            "Server returned an invalid SSH host public key",
        ))
    label = f"[{host}]:{port}" if port != 22 else host
    file = ssh_dir / "known_hosts"
    old = file.read_bytes() if file.exists() else b""
    found = (
        subprocess.run(
            ["ssh-keygen", "-F", label, "-f", str(file)],
            capture_output=True,
            text=True,
            check=False,
            creationflags=NO_WINDOW,
        )
        if old
        else None
    )
    if found and found.returncode not in (0, 1):
        raise ValueError(tr("Не удалось прочитать known_hosts", "Cannot read known_hosts"))
    matches = [
        l.split()
        for l in (found.stdout if found else "").splitlines()
        if l and not l.startswith("#")
    ]
    ed = [m for m in matches if len(m) >= 3 and m[1] == "ssh-ed25519"]
    if ed:
        if any(m[2] != fields[1] for m in ed):
            raise ValueError(tr(
                "Сохранённый ключ SSH-сервера отличается для ",
                "Stored SSH host key differs for ",
            ) + label)
        return
    line = f"{label} {fields[0]} {fields[1]}\n".encode()
    profiles.atomic(file, old + (b"\n" if old and not old.endswith(b"\n") else b"") + line)


def check_key(host, port, identity, installation=None, trust=None, stderr=None, log=None, *,
              state, secured=False, strict=False):
    username = state["username"]
    options = (
        profiles.alias_ssh_options(state)
        if profiles.uses_reference_options(state) and not secured and not strict
        else ("StrictHostKeyChecking=yes", "ForwardAgent=no", "IdentitiesOnly=yes")
    )
    args = [
        "ssh",
        "-T",
        *profiles.ssh_options(options),
        "-o",
        "ControlPath=none",
        "-o",
        "BatchMode=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PreferredAuthentications=publickey",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=10",
        "-i",
        str(identity),
        "-p",
        str(port),
        f"{username}@{host}",
    ]
    if strict:
        trust = profiles.ssh_file_value(profiles.installed_known_hosts(trust))
        args[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    if trust:
        args[1:1] = ["-o", "UserKnownHostsFile=" + trust, "-o", "UpdateHostKeys=no"]
    marker = "/etc/setup-vps-ssh-id" if secured else "/etc/setup-vps-install-id"
    args.append("id -un && cat " + marker if installation else "id -un")
    p = subprocess.run(
        args,
        env=install_key_env(args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=stderr,
        encoding="utf8",
        errors="replace",
        timeout=90,
        check=False,
        creationflags=NO_WINDOW,
    )
    expected = [username, installation] if installation else [username]
    ok = p.returncode == 0 and p.stdout.strip().splitlines() == expected
    if not ok and log is not None:
        log.note(
            tr(
                "Проверочная команда SSH для {} на порту {} вернула код {}.",
                "The SSH check for {} on port {} returned exit code {}.",
            ).format(username, port, p.returncode)
        )
        if p.stdout.strip():
            log.write("SSH", tr("Ответ проверочной команды: ", "SSH check output: ") + p.stdout.strip()[:600])
    return ok


def resume_connection(host, identity, trust, state, *, forwarding=False, terminal=False):
    options = [
        "StrictHostKeyChecking=yes",
        "ControlPath=none",
        "ForwardAgent=no",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "ClearAllForwardings=no" if forwarding else "ClearAllForwardings=yes",
        "PreferredAuthentications=publickey",
        "ServerAliveInterval=20",
        "ServerAliveCountMax=6",
        "ConnectTimeout=15",
    ]
    if trust:
        options.extend(["UserKnownHostsFile=" + trust, "UpdateHostKeys=no"])
    return [
        "ssh",
        "-t" if terminal else "-T",
        *profiles.ssh_options(options),
        "-i",
        str(identity),
        "-p",
        str(state["ports"]["ssh"]),
        state["username"] + "@" + host,
    ]


def pinned_connection(host, identity, pinfile, state, *, forwarding=False, terminal=False):
    ssh = resume_connection(host, identity, profiles.ssh_file_value(pinfile), state, forwarding=forwarding, terminal=terminal)
    ssh[1:1] = ["-F", "none", "-o", "GlobalKnownHostsFile=none", "-o", "HostKeyAlgorithms=ssh-ed25519"]
    return ssh


@contextlib.contextmanager
def ssh_deadline(proc, timeout, *, keep_alive=False, cancel_event=None):
    expired = threading.Event()
    done = threading.Event()

    def expire():
        if proc.poll() is None:
            expired.set()
            with contextlib.suppress(OSError):
                proc.kill()

    def watch():
        end = time.monotonic() + timeout
        while not cancel_event.is_set() and time.monotonic() < end:
            if done.wait(0.1):
                return
        expire()

    deadline = threading.Timer(timeout, expire) if cancel_event is None else threading.Thread(target=watch)
    deadline.start()
    try:
        yield
    finally:
        done.set()
        if cancel_event is None:
            deadline.cancel()
        deadline.join()
        if not keep_alive or expired.is_set():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        if expired.is_set():
            raise TimeoutError(tr("Истекло время ожидания ответа SSH", "Timed out waiting for an SSH response"))


def ssh_config(alias, path=None):
    options = ["-F", str(path)] if path is not None else []
    p = subprocess.run(["ssh", *options, "-G", "--", alias], capture_output=True, text=True, check=True,
                       creationflags=NO_WINDOW)
    values = {}
    for line in p.stdout.splitlines():
        k, _, v = line.partition(" ")
        values.setdefault(k, []).append(v)
    return values


def wait_ssh_banner(host, port, just_rebooted=False):
    start = time.monotonic()
    unavailable = False
    while time.monotonic() - start < 480:
        try:
            with socket.create_connection((host, port), timeout=4) as sock:
                banner = sock.recv(255)
            # A quick reboot may finish between probes. The authenticated session checks boot_id.
            if b"SSH-" in banner and (
                not just_rebooted or unavailable or time.monotonic() - start >= 25
            ):
                return
        except OSError:
            unavailable = True
        time.sleep(3)
    raise TimeoutError(
        tr(
            "VPS не вернулся по SSH на {}:{} за 8 минут. Повторите запуск с тем же алиасом.",
            "SSH on {}:{} did not become available within 8 minutes. Run the wizard again with the same alias.",
        ).format(host, port)
    )
