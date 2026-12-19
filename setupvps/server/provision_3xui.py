"""3x-ui installation and recovery hooks for the SetupVPS server provisioner."""

import contextlib
import hashlib
import json
import os
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


SOURCE_URL = "https://github.com/MHSanaei/3x-ui.git"
PREVIOUS_COMMIT = "c621ba9014a6aa21fd7c9ecf45655e44e24ebf13"
PREVIOUS_IMAGE = "setup-vps/3x-ui:3.11.0"
PREVIOUS_XRAY = "26.10.21"

# mtg-multi shipped in each upstream 3x-ui release image. The digests cover
# the official linux-amd64 and linux-arm64 archives, before extraction.
MTG = {
    "3.11.0": ("1.16.1", "c4a0ee4b6652530d93d9cfdb171492678dff1dbbed9d5702f6d72de8b132d167",
               "9a296cb8785f7a36d18b2537e7133757f09422dc033a5c42ea35d1b6b37e05af"),
    "3.12.0": ("1.17.0", "583eeb93790e60c6b8472aabce7256a2f24d944e7a774bb023eab123bb4b8c1d",
               "1f5d62e78a421dd38339e985667500144b056dd938c3101409d05db5ab4f42e3"),
}

# The latest tag can be published before either routing file is available.
# Pin both files to the same complete release for new builds and recovery.
RULES_PROJECT = "runetfreedom/russia-v2ray-rules-dat/releases"
RULES_RELEASE = RULES_PROJECT + "/download/202612180054"
RULES_SHA256 = {
    "geoip": "3684766ecd83b36feec0ec31726c96fa9187ed7170e94c5859d561b35b485487",
    "geosite": "70d6f8a30b8f73307b799c0380c46c6faa077bd9d7260d3986239b352f845b5b",
}


def panel_password(state):
    """Profiles created before separate credentials keep their original password."""
    return state.get("panel_password", state.get("user_password"))


def panel_digest(state, path):
    return hashlib.sha256(json.dumps([state["db"], path, panel_password(state)]).encode()).hexdigest()


def initialize_admin(compose, username, password, port, path):
    # The pinned panel's setting command initializes the schema, but takes
    # passwords only via argv. Hash locally with Debian/Ubuntu's libxcrypt.
    import ctypes

    lib = ctypes.CDLL("libcrypt.so.1")
    lib.crypt_gensalt.restype = lib.crypt.restype = ctypes.c_char_p
    salt = lib.crypt_gensalt(b"$2b$", 10, None, 0)
    hashed = salt and lib.crypt(password.encode(), salt)
    if not hashed or not re.fullmatch(rb"\$2b\$10\$[./A-Za-z0-9]{53}", hashed):
        raise RuntimeError("3x-ui bcrypt")
    compose("run", "--rm", "--no-deps", "-T", "--entrypoint", "/app/x-ui", "3xui",
            "setting", "-port", str(port), "-webBasePath", path, "-listenIP", "0.0.0.0", quiet=True)
    # A lost reply can precede the panel-configured marker. Never replace
    # an existing administrator, even when resuming before the first login.
    sql = (b"BEGIN; LOCK TABLE users IN EXCLUSIVE MODE;\n"
           b"INSERT INTO users (username, password) SELECT :'login', '" + hashed +
           b"' WHERE NOT EXISTS (SELECT FROM users);\nCOMMIT;\n")
    compose("exec", "-T", "postgres", "psql", "-Xq", "-v", "ON_ERROR_STOP=1",
            "-U", "xui", "-d", "xui", "-v", "login=" + username, data=sql, quiet=True)


class Application:
    def __init__(self, host, request, distro, suite, arch):
        self.host = host
        self.request = request
        self.state = request["state"]
        self.platform = (distro, suite, arch)
        self.arch = arch
        self.template = request.get("compose_yaml")
        self.snapshotter = None

    def settings_digest(self):
        host = self.host
        password = self.state.get("db")
        if not isinstance(password, str) or not re.fullmatch(r"[a-zA-Z0-9]{16,128}", password):
            raise ValueError(host.tr("Некорректный пароль базы данных 3x-ui.",
                                     "Invalid 3x-ui database password."))
        return panel_digest(self.state, host.saved_panel_path(self.state))

    def preflight_dependency(self, dependency, *, adding):
        options = {"app_only": True} if adding else {}
        self.snapshotter = self.host.preflight_os_packages(*self.platform, self.template, **options)
        return not adding  # This combined APT plan includes the base upgrade for initial setup.

    def dependency_ready(self, dependency):
        host = self.host
        if not host.shutil.which("docker") or not all(host.installed(p) for p in host.APP_PACKAGES):
            return False
        host.local_docker()
        if host.command("systemctl", "is-active", "--quiet", "docker.service", check=False, quiet=True):
            return False
        try:
            detected = host.find_compose(self.template)
            host.engine_version()
            if not detected:
                return False
            host.command("docker", "buildx", "version", quiet=True)
        except RuntimeError:
            return False
        enabled = ("systemctl", "is-enabled", "docker.service")
        if host.command(*enabled, capture=True, check=False, quiet=True) != "enabled":
            host.command("systemctl", "enable", "docker.service", quiet=True)
            if host.command(*enabled, capture=True) != "enabled":
                raise RuntimeError(host.tr("Не удалось включить автозапуск Docker.", "Could not enable Docker at boot."))
        host.use_installed_compose(detected)
        return True

    def install_dependency(self, dependency):
        host = self.host
        host.event(phase="packages", progress=host.tr("Установка Docker и Docker Compose",
                                                     "Installing Docker and Docker Compose"))
        host.packages(*self.platform, self.template, app_only=True)

    def preflight_sources(self):
        self.host.preflight_build_resources(self.snapshotter)
        self.host.preflight_external_sources(self.arch)
        for name in RULES_SHA256:
            url = f"https://github.com/{RULES_RELEASE}/{name}.dat"
            self.host.fetch_bytes(Request(url, headers={"Range": "bytes=0-0"}), 1, 30,
                                  self.host.tr(f"Проверка загрузки {name}_RU.dat", f"Checking {name}_RU.dat availability"))
        if self.request.get("recovery"):
            release = MTG[self.host.VERSION][0]
            url = (f"https://github.com/mhsanaei/mtg-multi/releases/download/v{release}/"
                   f"mtg-multi-{release}-linux-{self.arch}.tar.gz")
            self.host.fetch_bytes(Request(url, headers={"Range": "bytes=0-0"}), 1, 30,
                                  self.host.tr("Проверка загрузки mtg-multi", "Checking mtg-multi availability"))

    def check_destination(self):
        if self.host.PROJECT.exists():
            raise ValueError(self.host.tr("Каталог 3x-ui уже занят на VPS.",
                                         "The 3x-ui project directory already exists on the VPS."))

    def configured(self):
        return (self.host.DATA / "panel-configured").is_file()

    def prepare_firewall(self, ports):
        host = self.host
        host.install_server_assets(self.request["server_assets"], ports, defer_publication=True)
        host.command("systemctl", "daemon-reload")
        host.command("systemctl", "enable", "setup-vps-ingress.service")
        # Switch the bridge policy on before Docker starts. New VPN ports are still denied.
        host.command("/usr/bin/python3", "-IB", host.INGRESS, "--sync")

    def install(self, ports, *, adding):
        host = self.host
        host.check_workloads()
        host.check_stack_ports(ports)
        host.command("systemctl", "start", "setup-vps-xray-logrotate.service")
        host.command("systemctl", "enable", "--now", "setup-vps-xray-logrotate.timer")
        host.command("systemctl", "is-active", "--quiet", "setup-vps-xray-logrotate.timer")
        host.build_stack(self.template, self.state, ports)

    def verify(self, ports):
        host = self.host
        host.event(phase="network", progress=host.tr("Проверка панели, PostgreSQL и публикаций Docker",
                                                     "Checking the panel, PostgreSQL and Docker port mappings"))
        host.use_installed_compose()
        host.check_stack_credentials(self.state, ports)
        stopped = host.compose("ps", "--all", "--status", "exited", "--services", "postgres", "3xui",
                               capture=True).splitlines()
        if "postgres" in stopped:
            host.compose("start", "postgres")
        host.wait_database()
        if "3xui" in stopped:
            host.compose("start", "3xui")
        host.wait_panel(self.state["username"], panel_password(self.state), ports["panel"],
                        host.saved_panel_path(self.state))
        host.check_database(self.state["username"])
        host.verify_security()
        pending = host.DATA / "initial-publication"
        if pending.is_file():
            entry = f"{ports['inbound']}/tcp"
            if pending.read_text().splitlines() != [entry]:
                raise ValueError(host.tr("Порт VPN отличается от ожидаемого.", "The pending VPN port differs."))
            manifest = host.PROJECT / "security/ports/published"
            if manifest.read_text().splitlines() not in ([], [entry]):
                raise ValueError(host.tr("Список VPN-портов изменён.", "The VPN port list was changed."))
            host.check_publications(ports, expected_ports=[entry])
            host.atomic(manifest, entry + "\n")
            host.command("/usr/bin/python3", "-IB", host.INGRESS, "--sync")
            pending.unlink()
            host.sync_directory(pending.parent)
        host.check_publications(ports)
        host.command("/usr/bin/python3", "-IB", host.INGRESS, "--verify")
        host.report_ingress(ports)

    def enable_management(self):
        host = self.host
        host.install_desktop_access(self.state["username"], host.desktop_access_key(
            self.state["root"], self.state["installation"]))


class Stack:
    """Panel operations use the provisioning host for commands, configuration and files."""

    def panel_settings(self, port, base_path):
        return {
            "webListen": "0.0.0.0",
            "webDomain": "127.0.0.1",
            "webPort": port,
            "webBasePath": base_path,
            "sessionMaxAge": 360,
            "trustedProxyCIDRs": "127.0.0.1/32,::1/128",
            "panelOutbound": "",
            "pageSize": 25,
            "restartXrayOnClientDisable": True,
            "subEnable": True,
            "subPort": self.SUBSCRIPTION_PORT,
        }

    def configure_panel(self, panel, port, base_path):
        desired = self.panel_settings(port, base_path)
        settings = panel.request("panel/api/setting/all", {})
        if any(settings.get(k) != v for k, v in desired.items()):
            settings.update(desired)
            panel.request("panel/api/setting/update", settings)
            return True
        return False

    def configure_access_log(self, panel):
        response = panel.request("panel/api/xray/", {})
        settings = json.loads(response) if isinstance(response, str) else response
        template = settings["xraySetting"]
        log = template.setdefault("log", {})
        if all(log.get(key, "") == value for key, value in self.XRAY_LOG.items()):
            return
        log.update(self.XRAY_LOG)
        panel.request(
            "panel/api/xray/update",
            {"xraySetting": json.dumps(template), "outboundTestUrl": settings["outboundTestUrl"]},
            form=True,
        )

    def stack_bridge(self):
        model = json.loads(self.compose("config", "--format", "json", capture=True))
        services = model["services"]
        if services["3xui"].get("image") != self.IMAGE:
            raise RuntimeError(self.tr(
                "В сохранённом compose.yaml укажите {image} в services.3xui.image.",
                "Set services.3xui.image to {image} in the saved compose.yaml.",
            ).format(image=self.IMAGE))
        networks = set(services["3xui"].get("networks") or ())
        if len(networks) != 1 or set(services["postgres"].get("networks") or ()) != networks:
            raise RuntimeError(self.tr(
                "Для панели и PostgreSQL требуется общая сеть моста {bridge}.",
                "The panel and PostgreSQL require the shared bridge network {bridge}.",
            ).format(bridge=self.INGRESS_BRIDGE))
        key = networks.pop()
        return key, model["networks"][key]

    def prepare_stack_bridge(self, path):
        key, network = self.stack_bridge()
        interface = (network.get("driver_opts") or {}).get(self.BRIDGE_OPTION)
        if network.get("driver", "bridge") == "bridge" and interface == self.INGRESS_BRIDGE:
            return network.get("name") == self.MIGRATED_NETWORK
        original = path.read_text()
        if (key != "default" or network.get("name") != "3x-ui_default" or network.get("ipam")
                or set(network) - {"name", "driver", "ipam"}
                or network.get("driver", "bridge") != "bridge" or "# END SetupVPS VPN ports" not in original
                or re.search(r"(?m)^(?:['\"]?networks['\"]?\s*:|\.\.\.)", original)):
            raise RuntimeError(self.tr(
                "Для VPN нужен Docker bridge {bridge}. Проверьте networks в {path}.",
                "The VPN requires Docker bridge {bridge}. Check the networks section in {path}.",
            ).format(bridge=self.INGRESS_BRIDGE, path=path))
        # The first installer used Docker's implicit default network. Network driver options
        # are immutable. Migrate services to a separate network without deleting the old one.
        updated = (original.rstrip("\n") + "\n\nnetworks:\n  default:\n"
                   f"    name: {self.MIGRATED_NETWORK}\n    driver: bridge\n    driver_opts:\n"
                   f"      {self.BRIDGE_OPTION}: {self.INGRESS_BRIDGE}\n")
        self.atomic(path, updated, path.stat().st_mode & 0o777)
        try:
            _, network = self.stack_bridge()
            if (network.get("name") != self.MIGRATED_NETWORK
                    or network.get("driver_opts", {}).get(self.BRIDGE_OPTION) != self.INGRESS_BRIDGE):
                raise RuntimeError(self.tr(
                    "Docker Compose не подтвердил мост {bridge}.",
                    "Docker Compose did not confirm bridge {bridge}.",
                ).format(bridge=self.INGRESS_BRIDGE))
        except BaseException:
            if path.read_text() == updated:
                self.atomic(path, original, path.stat().st_mode & 0o777)
            raise
        return True

    def uses_ingress_bridge(self, container):
        networks = json.loads(self.command("docker", "inspect", "--format",
                                      "{{json .NetworkSettings.Networks}}", container, capture=True)) or {}
        if len(networks) != 1:
            return False
        name, details = next(iter(networks.items()))
        network = json.loads(self.command("docker", "network", "inspect", "--format",
                                     '{"Driver":{{json .Driver}},"Options":{{json .Options}}}',
                                     details.get("NetworkID") or name, capture=True))
        return network.get("Driver") == "bridge" and (network.get("Options") or {}).get(self.BRIDGE_OPTION) == self.INGRESS_BRIDGE

    def github_egress(self):
        return self.tr(
            "Для VPS только с IPv6 проверьте исходящий IPv4, DNS64/NAT64 или HTTPS-прокси. "
            "Для сборки доступ к GitHub потребуется также из Docker.",
            "On an IPv6-only VPS, check outbound IPv4, DNS64/NAT64 or an HTTPS proxy. "
            "The build also needs access to GitHub from Docker.",
        )

    def panel_source(self):
        self.PROJECT.mkdir(mode=0o700, parents=True, exist_ok=True)
        src = self.PROJECT / "src"

        def require_clean(git):
            if self.command(*git, "diff", "--quiet", "HEAD", check=False):
                raise RuntimeError(self.tr("Отслеживаемые исходные файлы 3x-ui изменены",
                                           "Tracked 3x-ui source files were modified"))
            # Docker's COPY can include files ignored by Git, so do not apply Git's exclusions.
            if self.command(*git, "ls-files", "--others", "-z", capture=True):
                raise RuntimeError(self.tr(
                    "В исходниках 3x-ui есть неотслеживаемые файлы. Проверьте и файлы, игнорируемые Git.",
                    "The 3x-ui source contains untracked files. Check files ignored by Git too.",
                ))

        def verify(path, *, resume=False):
            git = ("git", "-C", path)
            revision = self.command(*git, "rev-parse", "HEAD", capture=True)
            if resume and revision == PREVIOUS_COMMIT != self.COMMIT and not (self.DATA / "panel-configured").exists():
                # Preflight cloned the previous release before the interrupted install.
                require_clean(git)
                self.retry_download(self.tr("Загрузка исходников 3x-ui", "Downloading the 3x-ui source"),
                                    lambda: self.command(*git, "fetch", "--quiet", "--depth", "1", "--no-tags",
                                                         SOURCE_URL, "refs/tags/" + self.TAG, quiet=True))
                if self.command(*git, "rev-parse", "FETCH_HEAD^{commit}", capture=True) == self.COMMIT:
                    self.command(*git, "checkout", "--quiet", "--no-overwrite-ignore", "--detach", self.COMMIT)
                    revision = self.command(*git, "rev-parse", "HEAD", capture=True)
            if revision != self.COMMIT:
                raise RuntimeError(self.tr(
                    "Исходники в {path} отличаются от релиза {tag}. Проверьте версию установки",
                    "The source in {path} differs from release {tag}. Check the installation version",
                ).format(path=path, tag=self.TAG))
            require_clean(git)

        if not src.exists():
            with tempfile.TemporaryDirectory(dir=self.PROJECT) as tmp:
                def clone():
                    # A failed Git process may leave a partially populated directory.
                    checkout = self.Path(tempfile.mkdtemp(dir=tmp)) / "source"
                    self.command("git", "clone", "--quiet", "--branch", self.TAG, "--depth", "1",
                            SOURCE_URL, checkout, quiet=True)
                    return checkout

                try:
                    checkout = self.retry_download(self.tr(
                        "Загрузка исходников 3x-ui",
                        "Downloading the 3x-ui source",
                    ), clone)
                except RuntimeError as exc:
                    raise RuntimeError(self.tr(
                        "Не удалось клонировать 3x-ui с github.com: {exc}. {advice}",
                        "Could not clone 3x-ui from github.com: {exc}. {advice}",
                    ).format(exc=exc, advice=self.github_egress())) from exc
                verify(checkout)
                checkout.rename(src)
        else:
            verify(src, resume=True)
        return src

    def preflight_external_sources(self, arch):
        missing = [name for name in ("ca-certificates", "git") if not self.installed(name)]
        if missing:
            with self.apt_daily_session():
                self.install_before_ssh(*missing)
        self.event(progress=self.tr(
            "Загрузка и проверка исходников 3x-ui {tag} до изменения SSH",
            "Downloading and verifying the 3x-ui {tag} source before changing SSH",
        ).format(tag=self.TAG))
        self.panel_source()
        platform = {"amd64": "64", "arm64": "arm64-v8a"}[arch]
        url = f"https://github.com/XTLS/Xray-core/releases/download/v{self.XRAY_VERSION}/Xray-linux-{platform}.zip"
        try:
            self.fetch_bytes(Request(url, headers={"Range": "bytes=0-0"}), 1, 30, self.tr(
                "Загрузка Xray с github.com для {arch}",
                "Downloading Xray from github.com for {arch}",
            ).format(arch=arch))
        except RuntimeError as exc:
            raise RuntimeError(f"{exc}. {self.github_egress()}") from exc

    def panel_dockerfile(self, upstream):
        upstream = upstream.replace(b"\r\n", b"\n")
        npm = b"\nRUN npm ci\n"
        go = b"RUN go build "
        if upstream.count(npm) != 1 or upstream.count(go) != 1:
            raise RuntimeError(self.tr("В закреплённом теге изменился сценарий сборки", "Unexpected build recipe in the pinned tag"))
        # DockerInit normally queries the latest tag during the build. Use the
        # trusted release pair even on shared runners with a throttled GitHub API.
        # Only the temporary builder layer is edited. DockerInit runs with set -e.
        release, amd, arm = MTG[self.VERSION]
        init = b'RUN ./DockerInit.sh "$TARGETARCH" "$TARGETVARIANT"'
        pinned = (
            f'RUN case "$TARGETARCH" in amd64) MTG_SHA={amd} ;; arm64) MTG_SHA={arm} ;; *) exit 1 ;; esac && '
            f"export MTG_SHA && sed -i -e 's/^MTG_MULTI_VER=.*/MTG_MULTI_VER=v{release}/' "
            # Silent curl hides transient errors from the single BuildKit retry.
            "-e 's/^curl -s/curl -sS/' "
            f"-e 's|{RULES_PROJECT}/latest/download/|{RULES_RELEASE}/|g' "
            """-e 's/^tar -xzf /echo "$MTG_SHA  $MTG_PKG.tar.gz" | sha256sum -c -; tar -xzf /' DockerInit.sh && """
        ).encode()
        checks = "".join(f" && echo '{digest}  build/bin/{name}_RU.dat' | sha256sum -c -"
                         for name, digest in RULES_SHA256.items())
        upstream = upstream.replace(init, pinned + init[4:] + checks.encode())
        # BuildKit owns the retry budget for all stages; reuse npm's verified cache on its second build.
        install = b"\nRUN --mount=type=cache,target=/root/.npm npm ci --prefer-offline --fetch-retries=0\n"
        return upstream.replace(npm, install).replace(go, b"RUN GODEBUG=http2client=0 go build -v ")

    def stalled_build_layer(self, output, idle_seconds, failures=None):
        def report(raw):
            line = raw.decode("utf8", errors="replace").rstrip("\r")
            print(line, file=sys.stderr, flush=True)
            # BuildKit interleaves unrelated layers. Remember only the error
            # categories for this attempt, even when the final summary is long.
            if failures is not None:
                if (re.search(self.INVALID_TRANSFER, line, re.I) or "sha256sum: WARNING:" in line
                        or "curl: (60)" in line):
                    failures.add("invalid")
                elif re.search(self.TRANSIENT_TRANSFER, line, re.I):
                    failures.add("transient")
            return line

        # Only complete lines update a transfer. Reading chunks keeps a partial line from blocking the timer.
        progress = re.compile(r"^(#\d+ sha256:[0-9a-f]{64})\s+([\d.]+[a-zA-Z]+) / ([\d.]+[a-zA-Z]+) (\d+(?:\.\d+)?)s\b")
        layers = {}
        last_download = time.monotonic()
        output_deadline = last_download + idle_seconds
        partial_line = b""
        with selectors.DefaultSelector() as selector:
            selector.register(output, selectors.EVENT_READ)
            while True:
                deadline, reason = output_deadline, self.tr(
                    "BuildKit перестал выводить сообщения",
                    "BuildKit stopped producing output",
                )
                for layer, (size, _, changed) in layers.items():
                    # BuildKit queues some layers at zero while another transfer makes progress.
                    since = max(changed, last_download) if size == "0B" else changed
                    if since + idle_seconds <= deadline:
                        deadline, reason = since + idle_seconds, self.tr(
                            "Остановилась загрузка слоя {layer}",
                            "Download stalled for layer {layer}",
                        ).format(layer=layer)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return reason
                if not selector.select(remaining):
                    continue
                chunk = output.buffer.read1(65536)
                if not chunk:
                    if partial_line:
                        report(partial_line)
                    return None
                lines = (partial_line + chunk).split(b"\n")
                partial_line = lines.pop()
                for raw in lines:
                    line = report(raw)
                    now = time.monotonic()
                    # Give quiet compilation and layer exports more time than registry transfers.
                    output_deadline = now + self.BUILD_OUTPUT_TIMEOUT
                    match = progress.match(line)
                    if not match:
                        finished = re.match(r"^(#\d+) (?:DONE|CACHED|CANCELED)\b", line)
                        if finished:
                            layers = {k: v for k, v in layers.items() if not k.startswith(finished[1] + " ")}
                        continue
                    layer, received, total, elapsed = match.groups()
                    if line.endswith(" done") or (received != "0B" and received == total):
                        layers.pop(layer, None)
                        last_download = now
                        continue
                    seconds = float(elapsed)
                    previous, first_elapsed, changed = layers.get(layer, (None, seconds, now))
                    if received != previous or seconds < first_elapsed or (received == "0B" and last_download > changed):
                        layers[layer] = received, seconds, now
                        if received != "0B":
                            last_download = now
                    elif seconds - first_elapsed >= idle_seconds:
                        return self.tr(
                            "Остановилась загрузка слоя {layer}",
                            "Download stalled for layer {layer}",
                        ).format(layer=layer)

    def stop_image_build(self, process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=15)
            # Compose can exit on TERM while a plugin in the same group is still downloading.
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()

    def build_panel_image(self, *, no_cache):
        args = (*self.compose_project(self.COMPOSE_CLI, self.PROJECT, "3x-ui"), "build", *(["--no-cache"] if no_cache else []), "3xui")
        for idle_seconds in (180, 600):
            failures = set()
            with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding="utf-8", errors="replace", start_new_session=True,
                                  env=dict(os.environ, BUILDKIT_PROGRESS="plain")) as process:
                try:
                    reason = self.stalled_build_layer(process.stdout, idle_seconds, failures)
                    if reason is None:
                        try:
                            code = process.wait(timeout=idle_seconds)
                        except subprocess.TimeoutExpired:
                            reason = self.tr(
                                "Docker Compose закрыл поток вывода и не завершил сборку",
                                "Docker Compose closed its output stream without finishing the build",
                            )
                except BaseException:
                    self.stop_image_build(process)
                    raise
                if reason is None:
                    if not code:
                        return
                    if failures != {"transient"}:
                        raise RuntimeError(self.tr(
                            "Docker Compose не собрал 3x-ui (код {code})",
                            "Docker Compose could not build 3x-ui (exit code {code})",
                        ).format(code=code))
                    reason = self.tr(
                        "Сетевая ошибка сборки Docker (код {code})",
                        "Network error during the Docker build (exit code {code})",
                    ).format(code=code)
                else:
                    self.stop_image_build(process)
                    if "invalid" in failures:
                        raise RuntimeError(self.tr(
                            "Сборка Docker остановлена без повтора. Проверьте журнал. {reason}.",
                            "Docker build stopped after a non-retryable error. {reason}.",
                        ).format(reason=reason))
            if idle_seconds == 180:
                self.wait_download_retry(reason)
        raise RuntimeError(self.tr(
            "Повторная сборка Docker остановлена. {reason}.",
            "The Docker build retry stopped. {reason}.",
        ).format(reason=reason))

    def panel_image_versions_match(self):
        pattern = self.XRAY_VERSION.replace(".", "[.]")
        probe = (f'if test "$(/app/x-ui -v)" = "{self.VERSION}" && '
                 f'/app/bin/xray-linux-* version | grep -q "^Xray {pattern} "; '
                 'then echo ok; else echo mismatch; fi')
        result = self.command("docker", "run", "--rm", "--pull=never", "--network", "none",
                         "--entrypoint", "/bin/sh", self.IMAGE, "-ec", probe, capture=True, quiet=True)
        if result not in ("ok", "mismatch"):
            raise RuntimeError(self.tr(
                "Docker не вернул результат проверки версий 3x-ui и Xray",
                "Docker did not return the 3x-ui and Xray version check results",
            ))
        return result == "ok"

    def check_stack_credentials(self, state, ports, *, create=False):
        credentials = self.PROJECT / ".env"
        env = f"POSTGRES_PASSWORD={state['db']}\nPANEL_PORT={ports['panel']}\nXRAY_PORT={ports['inbound']}\n"
        if create and not credentials.exists():
            self.atomic(credentials, env)
        if credentials.read_text() != env:
            raise RuntimeError(self.tr(
                "Параметры развёртывания отличаются от сохранённых параметров установки",
                "Deployment environment differs from the saved installation",
            ))

    def check_stack_ports(self, ports, attempts=3):
        # Docker may publish through DNAT without a listening host socket. Only our own
        # container may occupy a saved port during recovery.
        if __package__:
            from .vps_ports import check_free
        else:
            from vps_ports import check_free

        occupied, conflicts = set(), set()
        running = self.command("docker", "ps", "--no-trunc", "-q", capture=True).splitlines()
        own = ""
        if (self.PROJECT / ".env").is_file() and (self.PROJECT / "compose.yaml").is_file():
            own = self.compose("ps", "-q", "3xui", capture=True)
        wanted = {ports["panel"], ports["inbound"]}
        for begin in range(0, len(running), 100):
            chunk = running[begin:begin + 100]
            rows = self.command("docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", *chunk,
                           capture=True).splitlines()
            if len(rows) != len(chunk):
                raise RuntimeError(self.tr("Не подтверждены порты Docker.", "Could not verify Docker ports."))
            for container, row in zip(chunk, rows):
                for key, listeners in (json.loads(row) or {}).items():
                    if not key.endswith("/tcp"):
                        continue
                    for listener in listeners or ():
                        number = int(listener["HostPort"])
                        if number in wanted:
                            if container != own:
                                conflicts.add(number)
                            occupied.add(number)
        if conflicts:
            if attempts and hasattr(self, "reassign"):
                self.reassign(conflicts)
                return self.check_stack_ports(ports, attempts - 1)
            raise ValueError(self.tr("Порт {}/tcp уже опубликован Docker.",
                                     "Docker already publishes port {}/tcp.").format(min(conflicts)))
        forwarded = self.forwarded_ports("tcp")
        for number in sorted(wanted - occupied):
            if number in forwarded:
                raise ValueError(self.tr("Порт {}/tcp занят правилом перенаправления.",
                                         "A forwarding rule occupies port {}/tcp.").format(number))
            check_free(number, "tcp")

    def build_stack(self, compose_yaml, state, ports):
        built = self.DATA / "built"
        incomplete = self.DATA / "incomplete-image"
        verified = built.exists() and built.read_text() == self.COMMIT
        pending = incomplete.exists() and incomplete.read_text() == self.COMMIT
        local_image = (verified or pending) and bool(
            self.command("docker", "image", "ls", "-q", self.IMAGE, capture=True, quiet=True)
        )
        no_cache = local_image and pending and not self.panel_image_versions_match()
        needs_build = not local_image or no_cache
        if needs_build:
            self.preflight_build_resources()
        self.event(phase="build", progress=self.tr(
            "Проверка исходников 3x-ui {tag}", "Verifying the 3x-ui {tag} source",
        ).format(tag=self.TAG))
        src = self.panel_source()
        self.atomic(self.PROJECT / "Dockerfile.setup", self.panel_dockerfile((src / "Dockerfile").read_bytes()))
        compose_file = self.PROJECT / "compose.yaml"
        existing = compose_file.read_bytes().decode() if compose_file.exists() else None
        updated = compose_yaml if existing is None else existing
        if existing is not None and not (self.DATA / "panel-configured").exists():
            # Only change the literal image in the service layout written by SetupVPS.
            image = re.search(
                r"^services:\r?\n(?:[ #].*\n|\r?\n)*?"
                r"^  3xui:\r?\n(?:    .*\n| {0,3}#.*\n|\r?\n)*?"
                rf"""^    image:[ \t]+(["']?)({re.escape(PREVIOUS_IMAGE)})\1(?:[ \t]+#.*)?[ \t\r]*$""",
                existing, re.MULTILINE,
            )
            if image:
                updated = existing[:image.start(2)] + self.IMAGE + existing[image.end(2):]
        if updated.replace("\r\n", "\n") == "name: 3x-ui\n" + compose_yaml:
            updated = updated.split("\n", 1)[1]
        if updated != existing:
            mode = (compose_file.stat().st_mode & 0o777) if existing is not None else 0o600
            self.atomic(compose_file, updated, mode)
        self.check_stack_credentials(state, ports, create=True)
        self.event(progress=self.tr("Проверка конфигурации Docker Compose", "Validating the Docker Compose configuration"))
        migrating = self.prepare_stack_bridge(compose_file)
        if needs_build:
            self.event(progress=self.tr(
                "Сборка Docker-образа 3x-ui {tag}",
                "Building the 3x-ui {tag} Docker image",
            ).format(tag=self.TAG))
            built.unlink(missing_ok=True)
            self.build_panel_image(no_cache=no_cache)
            # A completed build can be checked again if Docker or the installer stops here.
            self.atomic(incomplete, self.COMMIT)
            self.event(progress=self.tr("Проверка версий в собранном образе", "Checking versions in the built image"))
            if not self.panel_image_versions_match():
                raise RuntimeError(self.tr(
                    "Образ собран не полностью. Повторите установку, чтобы пересобрать его без кэша слоёв",
                    "The built image is incomplete. Run setup again to rebuild without cached layers",
                ))
        if needs_build or pending:
            self.atomic(built, self.COMMIT)
            incomplete.unlink(missing_ok=True)
        self.event(progress=self.tr("Удаление временного swap после сборки", "Removing temporary swap after the build"))
        self.remove_swap()
        self.start_panel(state, ports, migrating=migrating)

    def wait_database(self):
        container = self.compose("ps", "-q", "postgres", capture=True)
        if not container:
            raise RuntimeError(self.tr(
                "После запуска Compose контейнер PostgreSQL не работает",
                "The PostgreSQL container is not running after Compose startup",
            ))
        deadline = time.monotonic() + 180
        while True:
            status = self.command(
                "docker",
                "inspect",
                "--format",
                "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                container,
                capture=True,
            )
            if status == "running healthy":
                return
            if status not in ("created starting", "running starting") or time.monotonic() >= deadline:
                raise RuntimeError(self.tr(
                    "Проверка PostgreSQL: {status} (предел ожидания 180 с)",
                    "Checking PostgreSQL: {status} (180 s timeout)",
                ).format(status=status))
            time.sleep(2)

    def log_image_pull(self, output):
        """Forward progress; only the final diagnostic decides whether this pull can be retried."""
        last = ""
        for line in output:
            print(line, end="", file=sys.stderr, flush=True)
            if line.strip():
                last = line.strip()[-1600:]
        return last

    def postgres_mirror_image(self, image):
        tagged = re.fullmatch(r"(?:docker\.io/)?(?:library/)?postgres:(\w[\w.-]{0,127})", image, re.ASCII)
        if not tagged:
            return None
        # The unindented Digest identifies the original manifest or multi-platform index.
        origin = "registry-1.docker.io/library/postgres:" + tagged[1]
        inspect = ("docker", "buildx", "imagetools", "inspect")
        try:
            manifest = self.command(*inspect, origin, capture=True, quiet=True, timeout=30, kill_after=5)
        except RuntimeError:
            manifest = ""
        digest = re.search(r"^Digest:[ \t]+(sha256:[0-9a-f]{64})[ \t\r]*$", manifest, re.MULTILINE)
        if digest:
            mirror = "dockerhub.timeweb.cloud/library/postgres@" + digest[1]
            if self.command(*inspect, mirror, quiet=True, check=False, timeout=30, kill_after=5) == 0:
                return mirror
        self.event(info=self.tr(
            "Не удалось подтвердить доступность манифеста Docker Hub на зеркале PostgreSQL. Повтор через исходный реестр.",
            "Could not confirm the Docker Hub manifest is available on the PostgreSQL mirror. Retrying the configured registry.",
        ))
        return None

    def pull_database_image(self, image=None, platform=None):
        args = self.compose_args("pull", "postgres")
        mirror = None
        for attempt, minutes in enumerate((10, 60), 1):
            self.event(phase="database", progress=self.tr(
                "Загрузка образа PostgreSQL, попытка {attempt}/2 (до {minutes} мин)",
                "Pulling the PostgreSQL image, attempt {attempt}/2 (up to {minutes} min)",
            ).format(attempt=attempt, minutes=minutes))
            if attempt == 2 and image:
                mirror = self.postgres_mirror_image(image)
                if mirror:
                    self.event(info=self.tr("Загрузка с зеркала по SHA-256 из Docker Hub: {}",
                                            "Pulling from the mirror by the Docker Hub digest: {}").format(mirror))
                    platform_args = ("--platform", platform) if platform else ()
                    args = ("docker", "pull", *platform_args, mirror)
            with subprocess.Popen(self.timeout_command(args, minutes * 60, kill_after=15), stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, encoding="utf-8", errors="replace") as process:
                try:
                    detail = self.log_image_pull(process.stdout)
                    code = process.wait()
                except BaseException:
                    process.terminate()
                    raise
            if code == 0:
                if mirror:
                    self.command("docker", "image", "tag", mirror, image)
                return
            timed_out = code in (124, 137, -9)
            if attempt == 2 or not (timed_out or (code == 1 and self.transient_transfer(detail))):
                raise RuntimeError(self.tr(
                    "Не удалось загрузить образ PostgreSQL (код {code}). {detail}",
                    "Could not pull the PostgreSQL image (exit code {code}). {detail}",
                ).format(code=code, detail=detail))
            self.wait_download_retry(self.tr("Загрузка образа PostgreSQL", "Pulling the PostgreSQL image"))

    def start_database(self, *, recreate):
        model = json.loads(self.compose("config", "--format", "json", capture=True))
        service = model["services"]["postgres"]
        image = service["image"]
        if not self.command("docker", "image", "ls", "-q", image, capture=True):
            self.pull_database_image(image, service.get("platform"))
        self.event(phase="database", progress=self.tr("Запуск PostgreSQL", "Starting PostgreSQL"))
        self.compose("up", "-d", *(["--force-recreate"] if recreate else []), "postgres", timeout=600, kill_after=15)
        self.wait_database()

    def start_panel(self, state, ports, *, migrating=False):
        username = state["username"]
        base_path = self.saved_panel_path(state)
        recreate = set()
        if migrating:
            for service in ("postgres", "3xui"):
                container = self.compose("ps", "-a", "-q", service, capture=True)
                if container and not self.uses_ingress_bridge(container):
                    recreate.add(service)
        self.check_workloads()
        self.start_database(recreate="postgres" in recreate)
        first = not (self.DATA / "panel-configured").exists()
        if hasattr(self, "reassign"):
            self.check_stack_ports(ports)
        if first:
            self.event(phase="panel", progress=self.tr(
                "Создание администратора 3x-ui в PostgreSQL",
                "Creating the 3x-ui administrator in PostgreSQL",
            ))
            initialize_admin(self.compose, username, panel_password(state), ports["panel"], base_path)
        self.event(phase="panel", progress=self.tr(
            "Запуск контейнера 3x-ui и проверка версий",
            "Starting the 3x-ui container and checking versions",
        ))
        self.check_workloads()
        if "3xui" in recreate:
            self.compose("up", "-d", "--no-deps", "--force-recreate", "3xui")
        if first and hasattr(self, "reassign") and not migrating:
            # Close the window between the administrator setup and publication.
            # Retry a failed up only when Docker now proves a foreign binding.
            configured_port = ports["panel"]
            for attempt in range(3):
                self.check_stack_ports(ports)
                if configured_port != ports["panel"]:
                    configured_port = ports["panel"]
                    initialize_admin(self.compose, username, panel_password(state), configured_port, base_path)
                    self.check_stack_ports(ports, attempts=0)
                previous = ports.copy()
                try:
                    self.compose("up", "-d")
                    break
                except RuntimeError:
                    if attempt == 2:
                        raise
                    self.check_workloads()
                    self.check_stack_ports(ports)
                    if previous == ports:
                        raise
        else:
            self.compose("up", "-d")
        if first:
            self.compose("restart", "3xui", quiet=True)
        if self.compose("exec", "-T", "3xui", "/app/x-ui", "-v", capture=True) != self.VERSION:
            raise RuntimeError(self.tr("Версия запущенной 3x-ui отличается от ожидаемой", "Unexpected running 3x-ui version"))
        core = self.compose(
            "exec", "-T", "3xui", "/bin/sh", "-ec", "/app/bin/xray-linux-* version", capture=True
        )
        if not core.startswith(f"Xray {self.XRAY_VERSION} "):
            raise RuntimeError(self.tr(
                "Проверка версии Xray {version} не прошла",
                "Xray {version} version check failed",
            ).format(version=self.XRAY_VERSION))
        self.event(progress=self.tr(
            "Вход в веб-панель и проверка настроек",
            "Signing in to the web panel and checking its settings",
        ))
        panel = self.wait_panel(username, panel_password(state), ports["panel"], base_path)
        if first and self.configure_panel(panel, ports["panel"], base_path):
            self.compose("restart", "3xui", quiet=True)
            panel = self.wait_panel(username, panel_password(state), ports["panel"], base_path)
        if first:
            self.event(progress=self.tr(
                "Настройка журналов Xray для защиты VPN-подключений",
                "Configuring Xray logs for VPN connection protection",
            ))
            self.configure_access_log(panel)
        settings = panel.request("panel/api/setting/all", {})
        if any(
            settings.get(key) != value
            for key, value in self.panel_settings(ports["panel"], base_path).items()
        ):
            raise RuntimeError(self.tr("Настройки панели не применены", "Panel configuration was not applied"))
        self.event(progress=self.tr(
            "Проверка администратора панели в PostgreSQL",
            "Checking the panel administrator in PostgreSQL",
        ))
        self.check_database(username)
        self.event(progress=self.tr(
            "Проверка журнала работающего Xray и правила Fail2ban",
            "Checking the running Xray log and the Fail2ban rule",
        ))
        self.verify_security()
        if first:
            self.atomic(self.DATA / "panel-configured", self.COMMIT)

    def verify_security(self):
        # Print only logging settings. The rest of config.json may contain client secrets.
        check = (
            "import json; from pathlib import Path; "
            "log=json.loads(Path('/app/bin/config.json').read_text())['log']; "
            "print(json.dumps({k: log.get(k, '') for k in ('access', 'error', 'maskAddress')}))"
        )
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            try:
                raw = self.compose("exec", "-T", "3xui", "python3", "-c", check, capture=True, quiet=True)
                if json.loads(raw) == self.XRAY_LOG:
                    break
            except (RuntimeError, ValueError):
                pass
            time.sleep(1)
        else:
            raise RuntimeError(self.tr(
                "Работающая конфигурация Xray не подтвердила пути журналов и полный IP",
                "The running Xray configuration did not confirm the log paths and unmasked IP addresses",
            ))
        self.compose("exec", "-T", "3xui", "fail2ban-client", "status", "setup-vps-auth", quiet=True)

    def wait_panel(self, username, password, port, base_path):
        if __package__:
            from .panel_api import Panel
        else:
            from panel_api import Panel

        url = f"http://127.0.0.1:{port}{base_path}"
        for attempt in range(60):
            try:
                with build_opener(ProxyHandler({})).open(url + "csrf-token", timeout=2) as resp:
                    if resp.status == 200:
                        break
            except (OSError, URLError):
                pass
            time.sleep(1)
        return Panel(url, username, password)

    def check_database(self, username):
        query = "SELECT current_database() || ':' || username FROM users ORDER BY id"
        result = self.compose(
            "exec",
            "-T",
            "postgres",
            "psql",
            "-XAtq",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "xui",
            "-d",
            "xui",
            "-c",
            query,
            capture=True,
        )
        if result != f"xui:{username}":
            raise RuntimeError(self.tr(
                "В базе PostgreSQL отсутствует ожидаемый администратор 3x-ui",
                "The PostgreSQL database does not contain the expected 3x-ui administrator",
            ))

    def check_publications(self, ports, *, expected_ports=None):
        bindings = {}
        containers = {name: self.compose("ps", "-q", name, capture=True) for name in ("3xui", "postgres")}
        for service, container in containers.items():
            raw = self.command(
                "docker",
                "inspect",
                "--format",
                "{{json .NetworkSettings.Ports}}",
                container,
                capture=True,
            )
            bindings[service] = json.loads(raw) or {}
        panel = str(ports["panel"])
        expected = [{"HostIp": "127.0.0.1", "HostPort": panel}]
        if bindings["3xui"].get(panel + "/tcp") != expected or any(bindings["postgres"].values()):
            raise RuntimeError(self.tr(
                "Docker опубликовал посторонний порт панели или PostgreSQL",
                "Unexpected Docker publication of the panel or PostgreSQL",
            ))
        manifest = self.PROJECT / "security/ports/published"
        published = (
            manifest.read_text().splitlines() if manifest.is_file() else [f"{ports['inbound']}/tcp"]
        )
        if expected_ports is not None:
            published = expected_ports
        actual = {key for key, rows in bindings["3xui"].items() if rows}
        if actual != set(published) | {panel + "/tcp"}:
            raise RuntimeError(self.tr(
                "В 3x-ui обнаружены лишние или отсутствующие публикации Docker",
                "Docker port mappings for 3x-ui are missing or unexpected",
            ))
        for key in published:
            port = key.partition("/")[0]
            listeners = bindings["3xui"].get(key) or []
            if not listeners or not all(
                row["HostIp"] in ("0.0.0.0", "::") and row["HostPort"] == port for row in listeners
            ):
                raise RuntimeError(self.tr(
                    "Docker не подтвердил публикацию VPN-порта {key}",
                    "Docker did not confirm the VPN port mapping for {key}",
                ).format(key=key))
        if not all(self.uses_ingress_bridge(container) for container in containers.values()):
            raise RuntimeError(self.tr(
                "Панель и PostgreSQL должны работать в сети моста {bridge}.",
                "The running panel and PostgreSQL must use bridge {bridge}.",
            ).format(bridge=self.INGRESS_BRIDGE))
