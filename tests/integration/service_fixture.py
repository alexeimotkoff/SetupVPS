"""Synthetic services and a denied network client. Only run inside a disposable test container."""

import http.client
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class HTTP(BaseHTTPRequestHandler):
    def do_GET(self):
        status, body = 200, sentinel.read_bytes()
        if self.server.server_port == 41005 and self.client_address[0] in ("172.29.52.3", "198.18.52.3"):
            status, body = 403, b"denied"
        if self.server.server_port == 41006:
            # A second network namespace makes a fresh, intentionally denied request.
            conn = http.client.HTTPConnection("172.29.52.2", 41005, timeout=0.4)
            conn.request("GET", "/")
            result = conn.getresponse()
            if result.status != 403 or result.read() != b"denied":
                status = 500
            conn.close()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(1024):
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data, self.client_address)


sentinel = Path("/data/sentinel")
if os.environ.get("DENIED"):
    servers = [ThreadingHTTPServer(("", 41006), HTTP)]
else:
    if not sentinel.exists():
        sentinel.write_text(os.environ["TOKEN"])
    servers = [ThreadingHTTPServer(("", port), HTTP) for port in (41001, 41004, 41005)]
    servers += [socketserver.ThreadingTCPServer(("", 41002), TCP), socketserver.UDPServer(("", 41003), UDP)]
for instance in servers[1:]:
    threading.Thread(target=instance.serve_forever, daemon=True).start()
servers[0].serve_forever()
