"""Exercise the same management tools against current and earlier 3x-ui APIs."""

import json
import os
import secrets
import signal
import subprocess
import sys
import time
from pathlib import Path

from setupvps.server import provision, provision_3xui, vps_client, vps_desktop, vps_ports, vps_trojan
from setupvps.server.panel_api import Panel, PanelRejected, change_admin_password, check_panel_token, verify_login


def check(condition, message):
    if not condition:
        raise AssertionError(message)


class TestStack(vps_ports.Stack):
    """Keep the live SQL and container identity checks, isolate the Compose project."""

    def __init__(self, version, revision):
        self.name = "setupvps-test-" + secrets.token_hex(8)
        self.version = version
        self.revision = revision
        self.env = dict(os.environ, DB_SECRET=secrets.token_hex(24), PANEL_VERSION=version)
        for key in ("DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            self.env.pop(key, None)
        self.env["DOCKER_HOST"] = "unix:///var/run/docker.sock"
        super().__init__(Path(__file__).parent, self.run)

    def run(self, args, timeout=30, data=None):
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout, env=self.env, check=True)
        return result.stdout.decode().strip()

    def compose(self, *args, **kwargs):
        return self.run([*self.cli, "--env-file", "/dev/null", "-p", self.name,
                         "-f", str(Path(__file__).with_suffix(".yaml")), *args], **kwargs)

    def start(self):
        self.compose("pull", timeout=180)
        revision = self.run(["docker", "image", "inspect", "--format",
                             '{{index .Config.Labels "org.opencontainers.image.revision"}}',
                             "ghcr.io/mhsanaei/3x-ui:" + self.version])
        check(revision == self.revision, "Unexpected upstream image revision")
        self.compose("up", "--wait", "--wait-timeout", "65", "postgres", timeout=80)
        password = self.password = secrets.token_hex(24)

        def initialize(*args, quiet, data=None):
            # Only the disposable 3.1.0 image seeds a default admin during schema creation.
            if data and self.version == "3.1.0":
                data = b"DELETE FROM users WHERE username = 'admin';\n" + data
            self.compose(*args, data=data)

        provision_3xui.initialize_admin(initialize, "operator", password, 2053, "/test/")
        # Simulate a lost acknowledgement with an administrator already in the DB.
        other = secrets.token_hex(24)
        provision_3xui.initialize_admin(initialize, "operator", other, 2053, "/test/")
        self.compose("up", "-d", "3xui")
        detected = self.panel_version()
        check(detected == self.version, "Wrong 3x-ui version")
        endpoint = self.compose("port", "3xui", "2053")
        check(endpoint.startswith("127.0.0.1:"), "Unexpected panel binding")
        port = int(endpoint.split(":")[1])
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                check_panel_token(port, "/test/")
                break
            except (OSError, ValueError):
                time.sleep(1)
        else:
            raise TimeoutError("Panel startup")
        url = "http://" + endpoint + "/test/"
        verify_login(port, "/test/", "operator", password)
        panel = Panel(url, "operator", password, version=detected)
        try:
            verify_login(port, "/test/", "operator", other)
        except PanelRejected:
            return panel
        raise AssertionError("Unexpected second administrator password")


def verify_assignments(ids, expected):
    check(isinstance(ids, list) and all(type(value) is int for value in ids)
          and sorted(ids) == sorted(expected), "Incorrect inbound assignments")


def contract(stack, panel):
    pins = vps_client.ClientAttachPins(stack)
    version = pins.sql("SHOW server_version_num;")
    check(int(version) // 10000 == 16, "Wrong PostgreSQL version")
    print(f"Authenticated to 3x-ui {stack.version}, PostgreSQL 16.{int(version) % 10000}", flush=True)
    postgres = stack.database()
    if stack.version in ("3.11.0", "3.12.0"):
        from setupvps.server.standalone import records
        from setupvps.server.standalone.generation import SCHEMAS, digest, fresh_settings

        provision.ProvisionHost(provision_3xui, stack.version).configure_panel(panel, 2053, "/test/")
        data = records.snapshot(postgres["container"])
        check(digest(records.encode(data["schema"])) == SCHEMAS[stack.version], "Unexpected recovery schema")
        check(fresh_settings(data["rows"]), "Unexpected fresh panel settings")
    generation = pins.generation()
    check(stack.settings({"panel": 2053}).strip("/") == "test", "Unexpected panel settings")
    check(vps_client.inventory(panel) == ([], []), "Unexpected initial inventory")
    check(isinstance(vps_trojan.panel_template(panel), dict), "Invalid Xray template")
    for port in (29101, 29102):
        panel.request("panel/api/inbounds/add", {
            "protocol": "trojan", "tag": f"test-{port}", "enable": True, "port": port,
            "listen": "127.0.0.1", "remark": f"fixture-{port}", "settings": {"clients": [], "fallbacks": []},
            "streamSettings": {"network": "tcp", "security": "none"}, "sniffing": {"enabled": False},
        })
    rows, clients = vps_client.inventory(panel)
    check(not clients and len(rows) == 2 and all(map(vps_client.compatible, rows)), "Invalid initial inventory")
    ids = [row["id"] for row in rows]
    check(len(set(ids)) == 2, "Duplicate inbound IDs")
    name = "fixture"
    record = vps_client.add_client(panel, rows[:1], name, set(), notify=lambda _: None)
    verify_assignments(record["inboundIds"], ids[:1])
    original = vps_client.saved_credentials(record["client"])
    check(type(original["id"]) is int and original["id"] > 0 and
          {"uuid", "password", "auth", "subId"} <= original.keys(), "Missing credentials")
    # Acquiring the real pin creates independent PostgreSQL foreign keys to clients.id and clients.email.
    vps_client.attach_client(panel, record, rows[1:], pins, notify=lambda _: None)
    _, clients = vps_client.inventory(panel)
    check(len(clients) == 1, "Unexpected client count")
    result = panel.request(vps_client.CLIENTS + "get/" + name)
    for client, assigned in ((clients[0], clients[0]["inboundIds"]), (result["client"], result["inboundIds"])):
        check(client["email"] == name and client["id"] == original["id"], "Client identity changed")
        verify_assignments(assigned, ids)
    check(vps_client.saved_credentials(result["client"]) == original, "Credentials changed")
    saved = pins.sql("""
        SELECT json_build_object('id',id,'uuid',uuid,'password',password,'auth',auth,'subId',sub_id)
        FROM public.clients WHERE email = 'fixture';
    """)
    check(json.loads(saved) == original, "SQL credentials differ")
    keys = pins.sql("""
        SELECT i.indrelid::regclass || ':' || string_agg(a.attname, ',' ORDER BY a.attname)
        FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=ANY(i.indkey)
        WHERE i.indisunique AND i.indisvalid AND i.indpred IS NULL
          AND i.indrelid IN ('public.clients'::regclass, 'public.client_inbounds'::regclass)
        GROUP BY i.indrelid, i.indexrelid;
    """)
    check({"clients:id", "clients:email", "client_inbounds:client_id,inbound_id"} <= set(keys.splitlines()),
          "Missing unique keys")

    def assignments():
        return json.loads(pins.sql("""
            SELECT json_agg(inbound_id) FROM public.client_inbounds WHERE client_id = :'id'::bigint;
        """, id=original["id"]))

    verify_assignments(assignments(), ids)
    snapshot = vps_desktop.inventory(panel, [])
    check(len(snapshot["clients"]) == 1, "Unexpected desktop client count")
    verify_assignments(snapshot["clients"][0]["inbound_ids"], ids)
    # The same panel must remain usable when the optional version command fails.
    panel.version = None
    check(vps_desktop.inventory(panel, []) == snapshot, "Versionless inventory changed")
    check(isinstance(vps_trojan.panel_template(panel), dict), "Versionless template read failed")
    stack.database(postgres)
    check(pins.generation() == generation, "3x-ui container changed during management")
    check(pins.sql("SELECT count(*) FROM setup_vps.client_attach_pins;") == "0", "Unreleased pin")
    pins.sql("""
        DELETE FROM public.client_inbounds WHERE client_id = :'id'::bigint AND inbound_id = :'second'::bigint;
    """, id=original["id"], second=ids[1])
    remaining = assignments()
    check(remaining == ids[:1], "Negative fixture did not remove exactly one assignment")
    try:
        verify_assignments(remaining, result["inboundIds"])
    except AssertionError:
        print("Client identity, credentials and both assignments verified. Missing assignment rejected.")
    else:
        raise AssertionError("Missing assignment went undetected")


def rotate_access(stack):
    port = int(stack.compose("port", "3xui", "2053").split(":")[1])
    session = verify_login(port, "/test/", "operator", stack.password)
    password = secrets.token_hex(18)
    change_admin_password(session, "operator", stack.password, password)
    panel, _ = verify_login(port, "/test/", "operator", password)
    try:
        verify_login(port, "/test/", "operator", stack.password)
    except PanelRejected:
        stack.password = password
        print("Administrator password rotated, fresh login verified, old password rejected.")
        return panel
    raise AssertionError("Previous administrator password still accepted")


def changed_access(stack, panel):
    # Simulate the operator changing both settings on the disposable panel.
    password = secrets.token_hex(24)
    panel.request("panel/api/setting/updateUser", {
        "oldUsername": "operator", "newUsername": "operator", "oldPassword": stack.password,
        "newPassword": password,
    })
    panel = Panel(panel.url, "operator", password)
    settings = panel.request("panel/api/setting/all", {})
    settings["webBasePath"] = "/changed/"
    panel.request("panel/api/setting/update", settings)
    stack.compose("restart", "3xui")
    port = int(stack.compose("port", "3xui", "2053").split(":")[1])
    for _ in range(40):
        try:
            check_panel_token(port, "/changed/")
            break
        except (OSError, ValueError):
            time.sleep(1)
    verify_login(port, "/changed/", "operator", password)
    try:
        verify_login(port, "/changed/", "operator", stack.password)
    except PanelRejected:
        print("Changed administrator password and path verified, old password rejected.")
    else:
        raise AssertionError("Previous password still accepted")


def run_contract(version, revision):
    print(f"Checking 3x-ui {version}", flush=True)
    try:
        stack = TestStack(version, revision)
        stack.run(["docker", "info", "--format", "{{.ServerVersion}}"])
    except (OSError, RuntimeError, subprocess.SubprocessError):
        sys.exit("Integration unavailable. Local Docker and Compose v2 are required.")
    try:
        panel = stack.start()
        contract(stack, panel)
        panel = rotate_access(stack)
        if version == provision.VERSION:
            changed_access(stack, panel)
        elif version == provision_3xui.PREVIOUS_IMAGE.split(":")[1]:
            from .upgrade import exercise
            exercise(stack)
    finally:
        stack.compose("down", "--volumes", "--remove-orphans", "--timeout", "3", timeout=45)


def main():
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    run_contract(provision.VERSION, provision.COMMIT)
    run_contract(provision_3xui.PREVIOUS_IMAGE.rsplit(":", 1)[1], provision_3xui.PREVIOUS_COMMIT)
    # Older template route and inbound options without the enable flag.
    run_contract("3.1.0", "867a145979be5724becaedfea39543c30cf67d27")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as error:
        sys.exit(f"Panel contract failed. {error}")
    except Exception as error:
        # Never log HTTP bodies, Compose output or SQL values.
        frame = error.__traceback__
        while frame.tb_next and frame.tb_next.tb_frame.f_code.co_filename == __file__:
            frame = frame.tb_next
        sys.exit(f"Panel contract failed at line {frame.tb_lineno} ({type(error).__name__})")
