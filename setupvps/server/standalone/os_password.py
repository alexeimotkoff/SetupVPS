"""One-shot password change for the verified SetupVPS login or root."""

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path


def valid_password(value):
    # chpasswd takes one login:password record on stdin. su uses the ASCII wire format.
    return (isinstance(value, str) and 12 <= len(value) <= 64 and value.isascii()
            and value.isprintable() and " " not in value and ":" not in value)


def accepts_password(account, password):
    # A privileged caller would bypass PAM authentication. Use an unprivileged
    # caller and a fixed command, without a terminal, shell history or a login shell.
    result = subprocess.run(
        ["/usr/sbin/runuser", "-u", "nobody", "--", "/bin/su", "-s", "/bin/sh", "-c", "/bin/true", account],
        input=(password + "\n").encode("ascii"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
    )
    return result.returncode == 0


def management_key(path, keys):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None  # Base and older installations can lack the management service.
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError
    if len(keys) != 2 or not all(re.fullmatch("[0-9a-f]{64}", key) for key in keys):
        raise ValueError
    current = path.read_text("ascii").rstrip("\n")
    if current not in keys:
        raise ValueError
    return keys[1] if current != keys[1] else None


def rotate(data, login, stream, reply):
    import fcntl
    import pwd

    with (data / "install.lock").open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        target, resume, keys, *previous = json.loads(stream.readline())
        if (target not in ("root", "user_password") or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", login)
                or pwd.getpwnam(login).pw_uid == 0 or (data / "username").read_text().strip() != login):
            return "conflict"
        account = "root" if target == "root" else login
        path = data / "desktop-access.key"
        key = management_key(path, keys) if target == "root" else None
        reply("ready")
        password = json.loads(stream.readline())

        def declined():
            if resume and (len(previous) != 1 or not accepts_password(account, previous[0])):
                return "unconfirmed"
            return "declined"

        if not valid_password(password):
            return declined()
        if not (resume and accepts_password(account, password)):
            result = subprocess.run(
                ["/usr/sbin/chpasswd"], input=(account + ":" + password + "\n").encode("ascii"),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
            )
            if result.returncode:
                return declined()
            if not accepts_password(account, password):
                return "unconfirmed"
        if key:
            with tempfile.NamedTemporaryFile(dir=data, delete=False) as staged:
                try:
                    staged.write((key + "\n").encode("ascii"))
                    staged.flush()
                    os.fsync(staged.fileno())
                    os.replace(staged.name, path)
                finally:
                    Path(staged.name).unlink(missing_ok=True)
        return "saved"


if __name__ == "__main__":
    def respond(code):
        print(code, flush=True)

    try:
        if sys.argv[1] == "--change-password":
            respond(rotate(Path("/var/lib/setup-vps"), sys.argv[2], sys.stdin.buffer, respond))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        respond("unconfirmed")
