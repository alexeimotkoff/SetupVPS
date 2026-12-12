"""3x-ui sessions and read-only checks sent over SSH during setup and recovery."""

import http.client
import http.cookiejar
import ipaddress
import json
import os
import signal
import socket
import subprocess
import sys
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from urllib.parse import unquote, urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


def tr(russian, english):
    # The workstation sends this source alone over SSH.
    return english if os.environ.get("SETUPVPS_LANGUAGE") == "en" else russian


def check_xray_config(compose, config, **options):
    compose(
        "exec",
        "-T",
        "-e",
        "XRAY_LOCATION_ASSET=/app/bin",
        "3xui",
        "sh",
        "-ec",
        "exec /app/bin/xray-linux-* run -test -format json -c stdin:",
        data=json.dumps(config).encode(),
        **options,
    )


class PanelRejected(RuntimeError):
    """3x-ui returned a completed application-level rejection."""


class DuplicateClientEmail(PanelRejected):
    """The panel rejected the name before creating the client or inbound."""


class Panel:
    def __init__(self, endpoint, username, passwd, *, version=None):
        self.version = version
        self.url = endpoint.rstrip("/") + "/"
        self.cookies = http.cookiejar.CookieJar()
        self.http = build_opener(ProxyHandler({}), HTTPCookieProcessor(self.cookies))
        self.csrf = ""
        self.csrf = self.request("csrf-token")
        self.request("login", {"username": username, "password": passwd})
        self.csrf = self.request("csrf-token")

    def _request(self, path, body, form=False):
        headers = {"X-Requested-With": "XMLHttpRequest", "X-CSRF-Token": self.csrf}
        data = None
        if body is not None:
            headers["Content-Type"] = (
                "application/x-www-form-urlencoded" if form else "application/json"
            )
            data = urlencode(body).encode() if form else json.dumps(body).encode()
        return Request(self.url + path, data=data, headers=headers)

    @staticmethod
    def _result(path, result):
        if not isinstance(result, dict) or not isinstance(result.get("success"), bool):
            raise ValueError(tr("Некорректный ответ 3x-ui.", "Invalid response from 3x-ui."))
        if not result["success"]:
            message = (result.get("msg") or "").lower()
            if (path == "panel/api/inbounds/add" and "duplicate email:" in message) or (
                path == "panel/api/clients/add" and "email already in use:" in message
            ):
                raise DuplicateClientEmail(tr(
                    "3x-ui: имя клиента уже занято.",
                    "3x-ui: the client name is already in use.",
                ))
            raise PanelRejected(tr("3x-ui отклонила запрос к ", "3x-ui rejected ") + path)
        return result.get("obj")

    def request(self, path, body=None, *, form=False):
        with self.http.open(self._request(path, body, form), timeout=15) as resp:
            return self._result(path, json.load(resp))

    @contextmanager
    def connection(self):
        """Keep the identity check and the subsequent write on the same panel process."""
        url = urlsplit(self.url)
        if url.scheme != "http" or url.hostname != "127.0.0.1":
            raise ValueError(tr(
                "Для этой операции требуется локальная панель 3x-ui.",
                "This operation requires a local 3x-ui panel.",
            ))
        with closing(HTTPConnection(url.hostname, url.port, timeout=15)) as conn:
            conn.connect()
            conn.auto_open = False  # A restarted container must never receive a pending POST.

            def send(path, body=None):
                req = self._request(path, body)
                self.cookies.add_cookie_header(req)
                conn.request(req.get_method(), req.selector, req.data, dict(req.header_items()))
                with conn.getresponse() as resp:
                    if resp.status != 200:
                        raise OSError(tr(
                            "Локальная панель вернула HTTP {status}.",
                            "The local panel returned HTTP {status}.",
                        ).format(status=resp.status))
                    return self._result(path, json.load(resp))

            yield send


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
        raise ValueError(tr(
            "Некорректный ответ 3x-ui при проверке CSRF-токена.",
            "Invalid 3x-ui response while checking the CSRF token.",
        )) from exc
    finally:
        conn.close()
    raise ValueError(tr(
        "Панель не подтвердила CSRF-токен по сохранённому адресу.",
        "The panel did not confirm the CSRF token at the saved address.",
    ))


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
        raise ValueError(tr(
            "Сохранённый путь панели отличается.",
            "The saved panel path differs from the current path.",
        ))
    signal.alarm(10)
    check_panel_token(port, expected)
    print("SETUPVPS-PANEL-OK", flush=True)


def check_server_port(port):
    if not 1 <= port <= 65535:
        raise ValueError(tr("Недопустимый порт панели", "Invalid panel port"))
    listeners = subprocess.check_output(["ss", "-Hlnt", f"sport = :{port}"], text=True)
    for line in listeners.splitlines():
        endpoint = line.split()[3]
        host = endpoint.rsplit(":", 1)[0].strip("[]").split("%", 1)[0]
        if host == "*" or not ipaddress.ip_address(host).is_loopback:
            raise ValueError(tr(
                "Порт панели слушает за пределами loopback: {endpoint}",
                "The panel port is listening outside loopback: {endpoint}",
            ).format(endpoint=endpoint))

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
        raise ValueError(tr(
            "На VPS не удалось определить сетевые адреса для проверки панели",
            "Could not determine the VPS network addresses for the panel check",
        ))
    for host in sorted(addresses):
        try:
            connection = socket.create_connection((host, port), timeout=3)
        except ConnectionRefusedError:
            continue
        except OSError as exc:
            raise ValueError(
                tr(
                    "Проверка порта {port} на адресе VPS {host} не дала однозначного результата: {exc}",
                    "The check of port {port} on VPS address {host} was inconclusive: {exc}",
                ).format(port=port, host=host, exc=exc)
            ) from exc
        with connection:
            raise ValueError(tr(
                "VPS принимает соединение с панельным портом {port} на адресе {host}",
                "The VPS accepts connections to panel port {port} on {host}",
            ).format(port=port, host=host))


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
