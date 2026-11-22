"""Authenticated access to the local 3x-ui panel."""

import http.cookiejar
import json
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener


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


class DuplicateClientEmail(RuntimeError):
    """The panel rejected the name before creating the client or inbound."""


class Panel:
    def __init__(self, endpoint, username, passwd):
        self.url = endpoint.rstrip("/") + "/"
        self.http = build_opener(ProxyHandler({}), HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""
        self.csrf = self.request("csrf-token")
        self.request("login", {"username": username, "password": passwd})
        self.csrf = self.request("csrf-token")

    def request(self, path, body=None, *, form=False):
        headers = {"X-Requested-With": "XMLHttpRequest", "X-CSRF-Token": self.csrf}
        data = None
        if body is not None:
            headers["Content-Type"] = (
                "application/x-www-form-urlencoded" if form else "application/json"
            )
            data = urlencode(body).encode() if form else json.dumps(body).encode()
        req = Request(self.url + path, data=data, headers=headers)
        with self.http.open(req, timeout=15) as resp:
            result = json.load(resp)
        if not result.get("success"):
            message = (result.get("msg") or "").lower()
            if (path == "panel/api/inbounds/add" and "duplicate email:" in message) or (
                path == "panel/api/clients/add" and "email already in use:" in message
            ):
                raise DuplicateClientEmail("3x-ui: имя клиента уже занято.")
            raise RuntimeError("3x-ui rejected " + path)
        return result.get("obj")
