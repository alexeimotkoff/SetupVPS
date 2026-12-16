"""One-shot update of the verified account's authorized_keys under install.lock."""

import base64
import json
import os
import stat
import sys
import tempfile
from pathlib import Path


def public(value):
    kind, blob = value.encode("ascii").split()
    raw = base64.b64decode(blob, validate=True)
    if kind != b"ssh-ed25519" or len(raw) != 51 or not raw.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0 "):
        raise ValueError
    return kind + b" " + blob


def change(raw, old, new, action):
    old, new = public(old), public(new)
    if new == old or action not in ("inspect", "add", "finish", "keep"):
        raise ValueError
    lines = raw.splitlines(keepends=True)
    # SetupVPS installs exactly two fields. Never strip options or comments to
    # turn somebody else's entry into a revocation candidate.
    prior = [line for line in lines if old.split()[1] in line.split()]
    staged = [line for line in lines if new.split()[1] in line.split()]
    dedicated = len(prior) == 1 and prior[0].rstrip(b"\r\n") == old
    if staged and (len(staged) != 1 or staged[0].rstrip(b"\r\n") != new):
        raise ValueError
    if action in ("inspect", "add"):
        if not any(line.split()[:2] == old.split() for line in prior):
            raise ValueError
        if not staged and action == "add":
            raw += (b"" if raw.endswith(b"\n") else b"\n") + new + b"\n"
        return raw, "dedicated" if dedicated else "shared"
    if not staged:
        raise ValueError
    if action == "finish" and dedicated:
        lines.remove(prior[0])
        return b"".join(lines), "retired"
    return raw, "kept" if prior else "retired"


def update(folder, request):
    path = folder / "authorized_keys"
    for item, expected in ((folder, stat.S_ISDIR), (path, stat.S_ISREG)):
        info = item.lstat()
        if not expected(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError
    if info.st_nlink != 1 or info.st_size > 4 * 1024 * 1024:
        raise ValueError
    before = path.read_bytes()
    after, result = change(before, *request)
    if before != after:
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as staged:
            try:
                staged.write(after)
                staged.flush()
                os.fsync(staged.fileno())
                if path.lstat().st_ino != info.st_ino or path.read_bytes() != before:
                    raise ValueError
                os.replace(staged.name, path)
                directory = os.open(folder, os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                Path(staged.name).unlink(missing_ok=True)
    return result


def main(login):
    import fcntl
    import pwd

    user = pwd.getpwnam(login)
    if not user.pw_uid:
        raise ValueError
    with open("/var/lib/setup-vps/install.lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Never manipulate files controlled by the account as root.
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
        request = json.loads(sys.stdin.buffer.readline(2048))
        print(update(Path(user.pw_dir) / ".ssh", request), flush=True)


if __name__ == "__main__":
    main(sys.argv[2])
