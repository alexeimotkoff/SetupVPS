#!/usr/bin/python3
"""OpenSSH askpass helper and its short-lived Linux desktop socket."""

import contextlib
import os
import socket
import sys
import tempfile
import threading
from pathlib import Path


def _prompts(kind, target):
    name = os.fsencode(target)
    if kind == "password":
        return {name + b"'s password:"}
    if kind == "read":
        return {b"Enter passphrase:", b'Enter passphrase for "' + name + b'":'}
    if kind == "key":
        # ssh uses %.100s for the key path. ssh-add uses the complete path.
        return {b"Enter passphrase for " + name + b":",
                b"Enter passphrase for key '" + name + b"':",
                b"Enter passphrase for key '" + name[:100] + b"':"}
    if kind == "create":
        return {b"Enter passphrase (empty for no passphrase):",
                b'Enter passphrase for "' + name + b'" (empty for no passphrase):',
                b"Enter same passphrase again:"}
    return set()


@contextlib.contextmanager
def answer_prompts(kind, target, secret):
    allowed = _prompts(kind, target)
    answer = secret.encode("utf-8") + b"\n"
    # /tmp supplies a short socket pathname even when the user's TMPDIR is long.
    with tempfile.TemporaryDirectory(prefix="setupvps-", dir="/tmp") as directory, \
            socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as listener:
        endpoint = Path(directory) / "askpass"
        listener.bind(str(endpoint))
        endpoint.chmod(0o600)
        listener.listen()

        def serve():
            while True:
                try:
                    client, _ = listener.accept()
                except OSError:
                    return  # The context owner shut down the listener.
                with client:
                    try:
                        client.settimeout(2)
                        if client.recv(8192).strip() in allowed:
                            client.sendall(answer)
                    except OSError:
                        pass  # The OpenSSH operation may have been cancelled.

        worker = threading.Thread(target=serve, name="SetupVPS askpass", daemon=True)
        worker.start()
        try:
            yield str(endpoint)
        finally:
            listener.shutdown(socket.SHUT_RDWR)
            worker.join()


def main():
    if len(sys.argv) != 2 or sys.stdout.isatty() or os.environ.get("SSH_ASKPASS_PROMPT"):
        return 1
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(3)
            client.connect(os.environ["SETUPVPS_ASKPASS_SOCKET"])
            client.sendall(os.fsencode(sys.argv[1]))
            answer = client.recv(1024)
        if not answer.endswith(b"\n"):
            return 1
        sys.stdout.buffer.write(answer)
        return 0
    except (KeyError, OSError):
        return 1


if __name__ == "__main__":
    sys.exit(main())
