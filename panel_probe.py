"""Read-only panel port check using the configured user's authenticated SSH session."""

import ipaddress
import json
import socket
import subprocess
import sys


def check_server_port(port):
    if not 1 <= port <= 65535:
        raise ValueError("Недопустимый порт панели")
    listeners = subprocess.check_output(["ss", "-Hlnt", f"sport = :{port}"], text=True)
    for line in listeners.splitlines():
        endpoint = line.split()[3]
        host = endpoint.rsplit(":", 1)[0].strip("[]").split("%", 1)[0]
        if host == "*" or not ipaddress.ip_address(host).is_loopback:
            raise ValueError(f"Порт панели слушает за пределами loopback: {endpoint}")

    # With Docker's userland proxy disabled, DNAT can publish a port without an ss listener.
    interfaces = json.loads(
        subprocess.check_output(["ip", "-j", "address", "show", "up"], text=True)
    )
    addresses = {
        info["local"]
        for interface in interfaces
        for info in interface.get("addr_info", [])
        if info.get("scope") == "global" and not ipaddress.ip_address(info["local"]).is_loopback
    }
    if not addresses:
        raise ValueError("На VPS не удалось определить сетевые адреса для проверки панели")
    for host in sorted(addresses):
        try:
            connection = socket.create_connection((host, port), timeout=3)
        except ConnectionRefusedError:
            continue
        except OSError as exc:
            raise ValueError(
                f"Проверка порта {port} на адресе VPS {host} не дала однозначного результата: {exc}"
            ) from exc
        with connection:
            raise ValueError(f"VPS принимает соединение с панельным портом {port} на адресе {host}")


if __name__ == "__main__":
    try:
        check_server_port(int(sys.argv[1]))
    except (ValueError, OSError, subprocess.SubprocessError, IndexError, KeyError) as error:
        print("SETUPVPS_BIND_ERROR", error, flush=True)
        sys.exit(1)
    print("SETUPVPS_BIND_OK", flush=True)
