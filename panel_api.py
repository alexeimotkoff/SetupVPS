"""Authenticated access to the local 3x-ui panel."""

import http.cookiejar
import json
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

from setup_i18n import tr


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
    def __init__(self, endpoint, username, passwd):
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
