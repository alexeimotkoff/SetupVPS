"""Read-only panel port check using the configured user's authenticated SSH session."""

import http.client
import ipaddress
import json
import signal
import socket
import subprocess
import sys
from urllib.parse import unquote


def check_panel_token(port, base_path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", base_path + "csrf-token")
        with conn.getresponse() as response:
            if response.status == 200:
                body = response.read(8193)
                if len(body) <= 8192:
                    token = json.loads(body)
                    if (isinstance(token, dict) and token.get("success") is True
                            and isinstance(token.get("obj"), str) and token["obj"]):
                        return
    except (ValueError, RecursionError, http.client.HTTPException) as exc:
        raise ValueError("Некорректный ответ 3x-ui при проверке CSRF-токена.") from exc
    finally:
        conn.close()
    raise ValueError("Панель не подтвердила CSRF-токен по сохранённому адресу.")


def check_legacy_path(port):
    print("\nSETUPVPS-PANEL-READY", flush=True)
    expected = sys.stdin.buffer.readline().decode("ascii").rstrip("\n")
    query = "SELECT COALESCE(NULLIF((SELECT value FROM settings WHERE key = 'webBasePath'), ''), '/')"
    lookup = ["docker", "exec", "3xui_postgres", "psql", "-XAtq", "-v", "ON_ERROR_STOP=1",
              "-U", "xui", "-d", "xui", "-c", query]
    row = subprocess.check_output(lookup, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    path, tail = row.decode("utf8").split("\n")
    segments = [unquote(part) for part in path.strip("/").split("/")]
    if tail or not path or "//" in path or segments != expected.strip("/").split("/"):
        raise ValueError("Сохранённый путь панели отличается.")
    signal.alarm(10)
    check_panel_token(port, expected)
    print("SETUPVPS-PANEL-OK", flush=True)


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
    if sys.argv[1] == "--legacy-path":
        try:
            check_legacy_path(int(sys.argv[2]))
        except (OSError, ValueError, subprocess.SubprocessError):
            sys.exit(1)
        sys.exit(0)
    try:
        check_server_port(int(sys.argv[1]))
    except (ValueError, OSError, subprocess.SubprocessError, IndexError, KeyError) as error:
        print("SETUPVPS_BIND_ERROR", error, flush=True)
        sys.exit(1)
    print("SETUPVPS_BIND_OK", flush=True)
