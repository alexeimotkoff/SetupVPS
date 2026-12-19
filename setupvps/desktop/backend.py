"""Desktop operations using the installer's profiles and pinned OpenSSH connections."""

import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import shlex
import socket
import subprocess
import sys
import threading
import uuid
import webbrowser
from pathlib import Path

from .. import applications, installer, openssh, profiles, server
from . import passwords
from .install import KeyUnlockRequired, run_install, unlock_profile
from ..rollback import rollback_local
from ..server.standalone import health
from ..server.panel_api import check_panel_token
from ..server.provision_3xui import panel_digest
from ..server.provision import (
    DESKTOP_SOCKET, TOOL_COMMANDS, TOOL_FILES, TOOL_LOADER, desktop_access_key, tool_hashes, tool_wrapper,
)
from ..log import RunLog, latest_install_log
from ..server.setup_i18n import get_language, tr
from ..server.vps_desktop import desktop_proof


SNAPSHOT_RETRY_DELAY = 0.7

# Runs unprivileged on both pre-desktop and current installations. Only digests cross SSH.
# A read/identity error must never be interpreted as permission to start a root update.
TOOL_PROBE = """import hashlib, json, os, re, stat, sys
from pathlib import Path
root, installation, manifest = sys.argv[1:]
root = Path(root)
modules, commands, loader, sockname = json.loads(manifest)
lib = root / 'usr/local/libexec/setup-vps'

def digest(path):
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode):
        raise ValueError('Unexpected tool file')
    return hashlib.sha256(path.read_bytes()).hexdigest()

current = {path.name for path in lib.glob('*.py')} == set(modules)
observed = {}
release = None
for name, expected in modules.items():
    value = digest(lib / name)
    if value == loader:
        if release is None:
            pointer = (lib / '.tools-current').read_text(encoding='ascii').strip()
            if not re.fullmatch(r'\\.tools-[a-f0-9]{64}', pointer):
                raise ValueError('Invalid tool release')
            release = lib / pointer
            if release.is_symlink():
                raise ValueError('Unexpected tool directory')
            if {p.name for p in release.glob('*.py')} != set(modules):
                current = False
        value = digest(release / name)
    observed[name] = value
    if value != expected:
        current = False
for name, expected in commands.items():
    path = root / 'usr/local/sbin' / name
    observed[name] = digest(path)
    if observed[name] != expected or not os.access(path, os.X_OK):
        current = False
try:
    mode = (root / sockname.lstrip('/')).lstat().st_mode
except FileNotFoundError:
    socket_status = 'missing'
else:
    if not stat.S_ISSOCK(mode):
        raise ValueError('Unexpected management socket')
    socket_status = 'socket'
fingerprint = hashlib.sha256(json.dumps(observed, sort_keys=True).encode('ascii')).hexdigest()
print('SETUPVPS-DESKTOP', installation, 'current' if current else 'stale', socket_status, fingerprint, flush=True)
"""


def tool_probe_args(installation, assets, *, system_root="/"):
    modules = tool_hashes({name: assets[name].encode("utf8") for name in TOOL_FILES})
    commands = tool_hashes({name: tool_wrapper(module) for name, module in TOOL_COMMANDS.items()})
    manifest = [modules, commands, hashlib.sha256(TOOL_LOADER).hexdigest(), DESKTOP_SOCKET]
    return ["/usr/bin/python3", "-IB", "-c", TOOL_PROBE, system_root, installation, json.dumps(manifest)]


def _identity_check(state):
    login = profiles.validate_username(state["username"])
    installation = str(uuid.UUID(state["installation"]))
    return f'test "$(/usr/bin/id -un)" = {shlex.quote(login)} && test "$(/bin/cat /etc/setup-vps-install-id)" = {installation}'


def _connection_check(state):
    # Report a fixed marker over the existing SSH session, without invoking su or changing the profile.
    return (_identity_check(state) + " && { if ( " + installer.SPEEDTEST_PROBE + " ) | /usr/bin/grep -Eq "
            + shlex.quote(installer.SPEEDTEST_VERSION)
            + "; then echo SETUPVPS-SPEEDTEST verified; else echo SETUPVPS-SPEEDTEST missing; fi; }")


# Runs unprivileged, after checking the pinned login and installation. Only
# credentials on the SSH pipe can reach the login endpoint, never a local listener.
_LOGIN_READ = b"""
try:
    verify_login(*json.loads(sys.stdin.buffer.readline()))
except PanelRejected:
    print("rejected")
except (ValueError, OSError, http.client.HTTPException):
    print("unavailable")
else:
    print("panel")
"""


def _probe_access(ssh, env, state, cancel, *, alias=False, temporary_port=False):
    from .archive import BackupError, check_cancel

    panel = applications.PANEL_APP in applications.installed_apps(state)
    path = state.get("panel_path")
    command = "/usr/bin/id -un && /bin/cat /etc/setup-vps-install-id"
    if panel and path:
        path = installer.normalize_panel_path(path)
        ports = state["ports"]
        local = _available_port(0) if temporary_port else ports["local"]
        target = f"127.0.0.1:{local}:127.0.0.1:{ports['panel']}"
        if not alias:
            ssh[-1:-1] = ["-o", "ExitOnForwardFailure=yes", "-L", target]
        loader = ("import sys; r=sys.stdin.buffer; "
                  "exec(compile(r.read(int(r.readline())), 'login', 'exec'), {'__name__':'diagnostic'})")
        command += " && exec " + shlex.join(["/usr/bin/python3", "-IuB", "-c", loader])
    check_cancel(cancel)
    with subprocess.Popen([*ssh, command], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, creationflags=openssh.NO_WINDOW) as proc, \
            openssh.ssh_deadline(proc, 40, cancel_event=cancel):
        username = proc.stdout.readline(128).strip()
        if not username:
            errors = proc.stderr.read(8192).lower()
            if b"host key" in errors or b"identification has changed" in errors:
                raise BackupError(tr("Ключ SSH-сервера не подтверждён. Сверьте его у провайдера.",
                                     "SSH host key not verified. Check it with your provider."))
            if b"permission denied" in errors:
                raise BackupError(tr("Сервер отклонил SSH-ключ. После замены ключа нужна новая копия профиля.",
                                     "The server rejected the SSH key. After rotation use a newer profile backup."))
            if b"forward" in errors or b"address already in use" in errors:
                raise BackupError(tr("Освободите локальный порт туннеля.", "Free the local tunnel port."))
            raise ConnectionError
        if (username != state["username"].encode() or
                proc.stdout.readline(128).strip() != state["installation"].encode()):
            raise BackupError(tr("Вход по SSH выполнен, но пользователь или UUID установки не совпадает.",
                                 "SSH login succeeded but the user or installation UUID does not match."))
        if not panel or not path:
            if proc.wait() != 0:
                raise ConnectionError
            return "path" if panel else "ssh"
        check_cancel(cancel)
        problem = None
        try:
            check_panel_token(local, path)
        except ValueError as error:
            problem = "unavailable" if isinstance(error.__cause__, http.client.HTTPException) else "path"
        except OSError:
            problem = "unavailable"
        check_cancel(cancel)
        if problem:
            # A broken tunnel can mean the entire SSH connection was lost.
            # Require a fresh reply from the same session without sending credentials.
            proc.stdin.write(installer.wire_script(b"print('alive')"))
            proc.stdin.flush()
            if proc.stdout.readline(64).strip() != b"alive" or proc.wait():
                raise ConnectionError
            return problem
        source = (server.DIRECTORY / "panel_api.py").read_bytes()
        proc.stdin.write(installer.wire_script(source + _LOGIN_READ))
        passwords.send(proc, [ports["panel"], path, state["username"], installer.panel_password(state)])
        result = proc.stdout.readline(64).strip()
        if proc.wait() or result not in (b"panel", b"rejected", b"unavailable"):
            raise ConnectionError
        return result.decode()


class _RootAccessFailed(ValueError):
    """The pinned SSH user was verified but su did not reach the installation."""


def server_script(entry, extra=()):
    """Load local, bundled modules in dependency order, entirely in the remote interpreter."""
    names = ("setup_i18n", "vps_state", "vps_delete_journal", "ingress", "vps_ports", *extra)
    sources = server.read_assets(name + ".py" for name in names)
    loader = """import types, os, sys, json
os.umask(0o077)
os.environ.update(LC_ALL='C', PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
for filename, source in SOURCES.items():
    name = filename.rsplit('/', 1)[-1][:-3]
    mod = sys.modules[name] = types.ModuleType(name)
    mod.__file__ = '/usr/local/libexec/setup-vps/' + filename
    exec(compile(source, filename, 'exec'), mod.__dict__)
"""
    return ("SOURCES = " + ascii(sources) + "\n" + loader + entry).encode()


@contextlib.contextmanager
def _verified_channel(ssh, state, script, mode, timeout, cancel_event=None, *, env=None):
    """Stream a one-shot helper through the pinned SSH process. No local TCP listener."""
    login, installation = state["username"], str(uuid.UUID(state["installation"]))
    loader = "import sys; r=sys.stdin.buffer; exec(compile(r.read(int(r.readline())), 'probe', 'exec'))"
    root = (
        f'test "$(/bin/cat /var/lib/setup-vps/installation)" = {installation} && '
        f'test "$(/bin/cat /var/lib/setup-vps/username)" = {shlex.quote(login)} && '
        f"echo SETUPVPS-READY {installation} && exec " + shlex.join(["/usr/bin/python3", "-IuB", "-c", loader, mode, login])
    )
    command = (_identity_check(state) + f" && echo SETUPVPS-SU {installation} && exec /bin/su --login -c "
               + shlex.quote(root))
    try:
        with subprocess.Popen([*ssh, command], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, creationflags=openssh.NO_WINDOW) as proc, \
                openssh.ssh_deadline(proc, timeout, cancel_event=cancel_event):
            source = script if isinstance(script, bytes) else (server.DIRECTORY / script).read_bytes()
            for marker, payload in ((b"SETUPVPS-SU", state["root"].encode("ascii") + b"\n"),
                                    (b"SETUPVPS-READY", installer.wire_script(source))):
                expected = marker + b" " + installation.encode("ascii")
                if not any(line.strip() == expected for line in proc.stdout):
                    status = proc.wait()
                    if status == 255:
                        raise ConnectionError
                    error = _RootAccessFailed if marker == b"SETUPVPS-READY" and status == 1 else ValueError
                    raise error(tr("Не удалось подтвердить пользователя и установку VPS.",
                                   "Could not verify the VPS user and installation."))
                proc.stdin.write(payload)
                proc.stdin.flush()
            yield proc
    except (OSError, subprocess.SubprocessError):
        raise ValueError(tr("SSH-соединение недоступно или прервано.",
                            "The SSH connection is unavailable or was interrupted.")) from None


def _panel_reply(proc, expected):
    status = proc.stdout.readline(128).strip()
    if not status:
        raise ConnectionError
    if status != expected:
        messages = {
            b"path": ("Путь не совпадает с текущим путём 3x-ui.", "The path does not match the current 3x-ui path."),
            b"rejected": ("Вход отклонён. Проверьте пароль 3x-ui и настройки входа.",
                          "Sign-in rejected. Check your 3x-ui password and sign-in settings."),
            b"unavailable": ("Панель 3x-ui недоступна.", "The 3x-ui panel is unavailable."),
            b"pending": ("Сначала завершите восстановление или обновление 3x-ui.",
                         "Complete the 3x-ui restore or upgrade first."),
            b"identity": ("Не удалось подтвердить установку 3x-ui.", "Could not verify the 3x-ui installation."),
            b"unconfirmed": ("Не удалось подтвердить доступ в ОС или ключ управления.",
                             "Could not confirm OS access or the management key."),
            b"conflict": ("Параметры установки изменились. Проверьте профиль.",
                          "The installation settings have changed. Check the profile."),
        }
        raise ValueError(tr(*messages.get(status, ("Не удалось проверить данные 3x-ui.",
                                                    "Could not verify the 3x-ui details."))))


class _ConnectionLost(ValueError):
    pass


class UnconfirmedResult(ValueError):
    """The write may have reached the service but its result cannot be established."""


class _LostReply(_ConnectionLost, UnconfirmedResult):
    """The authenticated channel failed during or after sending a request."""


class _ServiceReplyError(ValueError):
    """The authenticated service answered, but could not complete the request."""


def validate_snapshot(data):
    """Check all values used by tables, selection and write dialogs, including legacy rows."""
    def number(value, minimum=1, maximum=2**63 - 1):
        return type(value) is int and minimum <= value <= maximum

    def port(value):
        return number(value, maximum=65535)

    def text(value):
        return isinstance(value, str) and bool(value.strip())

    def items(values, valid):
        return isinstance(values, list) and all(valid(value) for value in values)

    def inbound(row):
        return (isinstance(row, dict) and port(row.get("port")) and text(row.get("protocol"))
                and ("id" not in row or number(row["id"]))
                and ("node_id" not in row or number(row["node_id"], minimum=0))
                and all(isinstance(row.get(key, ""), str) for key in ("node", "remark", "tag"))
                and isinstance(row.get("enabled"), bool) and isinstance(row.get("compatible", False), bool)
                and items(row.get("clients"), text))

    def client(row):
        return (isinstance(row, dict) and text(row.get("name")) and items(row.get("ports"), port)
                and ("id" not in row or number(row["id"])) and items(row.get("inbound_ids", []), number))

    def mapping(row):
        return isinstance(row, dict) and port(row.get("port")) and row.get("protocol") in ("tcp", "udp")

    if not (isinstance(data, dict) and items(data.get("clients"), client)
            and items(data.get("inbounds"), inbound) and items(data.get("ports"), mapping)):
        raise _ServiceReplyError(tr(
            "VPS вернул неполный или некорректный список подключений. Обновите данные или подключитесь снова.",
            "The VPS returned an incomplete or invalid inventory. Refresh the lists or reconnect."
        ))


def _socket_request(connection, key, request):
    with connection.makefile("rb") as response:
        try:
            hello = json.loads(response.readline(1025))
            nonce, proof = hello["nonce"], hello["proof"]
            if not all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) for value in (nonce, proof)):
                raise ValueError
            if not hmac.compare_digest(proof, desktop_proof(key, nonce)):
                raise ValueError
        except (KeyError, TypeError, ValueError, RecursionError):
            raise _ConnectionLost(tr(
                "Служба управления не подтвердила профиль VPS.",
                "The management service could not verify this VPS profile."
            )) from None
        if request is None:
            return  # Verify the existing socket without sending a management request.
        envelope = {"request": request, "proof": desktop_proof(key, nonce, request)}
        encoded = json.dumps(envelope, ensure_ascii=True).encode("ascii") + b"\n"
        try:
            connection.sendall(encoded)
            reply = json.loads(response.readline())
        except (OSError, ValueError, RecursionError):
            raise _LostReply(tr(
                "VPS не подтвердил результат операции. Проверьте состояние перед повтором.",
                "The VPS did not confirm the result. Check its state before retrying."
            )) from None
    if isinstance(reply, dict) and reply.get("ok") is False:
        if request["action"] == "snapshot":
            raise _ServiceReplyError(tr(
                "Служба управления отклонила запрос списков. Обновите данные или подключитесь снова.",
                "The management service rejected the inventory request. Refresh the lists or reconnect."
            ))
        message = reply.get("error")
        reason = message if isinstance(message, str) and message else tr(
            "Серверная операция завершилась ошибкой.",
            "The server operation failed."
        )
        # The existing protocol sends localized text for both rejection and failed read-back.
        # Random-port recovery can append the selected port and routing choice.
        if reason.startswith(("Не удалось подтвердить результат.", "Could not confirm the result.",
                              "Не удалось подтвердить создание Trojan.", "Could not confirm that the Trojan inbound was created.")):
            raise UnconfirmedResult(reason)
        raise _ServiceReplyError(reason)
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise _LostReply(tr(
            "Некорректный ответ службы управления VPS.",
            "Invalid response from the VPS management service."
        ))
    if request["action"] == "snapshot":
        validate_snapshot(reply.get("result"))
    elif not isinstance(reply.get("result"), dict):
        raise UnconfirmedResult(tr(
            "VPS вернул неполный результат операции.",
            "The VPS returned an incomplete operation result."
        ))
    return reply["result"]


def _available_port(preferred):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        try:
            listener.bind(("127.0.0.1", preferred))
        except OSError:
            listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _close_tunnel(proc, *, close_pipes=True):
    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    finally:
        if close_pipes:
            proc.stdin.close()
            proc.stdout.close()


class _Session:
    """Own the subprocesses and forwarded sockets of one explicit connection."""

    def __init__(self, state, cancel_event=None):
        self.state = state
        self.speedtest = None
        self.cancel_event = cancel_event
        self.lock = threading.RLock()
        self.request_lock = threading.Lock()
        self.panel_lock = threading.Lock()
        self.close_lock = threading.Lock()
        self.closed = False
        self._ready = False
        self.processes = {}
        self.channel = None
        self.port = None
        self.panel_port = None

    def handshake(self, stream, marker):
        for line in stream:
            if line.startswith(marker):
                return line.strip()
            if line.strip() in (b"SETUPVPS-SPEEDTEST verified", b"SETUPVPS-SPEEDTEST missing"):
                self.speedtest = line.strip().endswith(b"verified")
        return b""

    def check(self):
        if self.closed or (self.cancel_event is not None and self.cancel_event.is_set()):
            raise _ConnectionLost(tr("Подключение к VPS отменено.", "Connection to the VPS was cancelled."))

    def connected(self):
        with self.lock:
            proc = self.processes.get("management")
            return self._ready and not self.closed and proc is not None and proc.poll() is None

    def mark_ready(self, installation, watch_ssh):
        with self.lock:
            self.check()
            proc = self.processes.get("management")
            if installation != self.state["installation"] or proc is None or proc.poll() is not None:
                raise _ConnectionLost(tr(
                    "Профиль или SSH-соединение изменились. Подключитесь к VPS.",
                    "The profile or SSH connection changed. Reconnect to the VPS."
                ))
            self._ready = True
            threading.Thread(target=watch_ssh, args=(self, proc), daemon=True).start()

    def check_transport(self):
        self.check()
        proc = self.processes.get("management")
        if proc is None or proc.poll() is not None:
            raise _ConnectionLost(tr(
                "Соединение SSH закрыто. Подключитесь к VPS.",
                "The SSH connection was closed. Reconnect to the VPS."
            ))

    def spawn(self, role, command, **kwargs):
        with self.lock:
            if role == "management":
                self.check()
            else:
                self.check_transport()
            proc = subprocess.Popen(command, **kwargs)
            self.processes[role] = proc
            return proc

    def forward(self, role, ssh, port, destination, command):
        options = ["-o", "ExitOnForwardFailure=yes", "-L", f"127.0.0.1:{port}:{destination}"]
        return self.spawn(role, [*ssh[:-1], *options, ssh[-1], command], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=openssh.NO_WINDOW)

    def forward_management(self, ssh, command):
        self.port = _available_port(0)
        return self.forward("management", ssh, self.port, DESKTOP_SOCKET, command)

    def request(self, action=None, params=None):
        state = self.state
        key = bytes.fromhex(desktop_access_key(state["root"], state["installation"]))
        request = None
        if action is not None:
            params = params or {}
            if params.keys() & {"installation", "action", "panel_password", "language"}:
                raise ValueError(tr(
                    "Параметры операции конфликтуют с данными профиля.",
                    "The operation parameters conflict with the profile data."
                ))
            request = {"installation": state["installation"], "action": action,
                       "panel_password": installer.panel_password(state), **params}
            # A missing language denotes Russian in earlier versions of the service.
            if get_language() == "en":
                request["language"] = "en"
        with self.request_lock, socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            with self.lock:
                self.check_transport()
                self.channel = connection
            try:
                connection.settimeout(300 if action is not None else 30)
                connection.connect(("127.0.0.1", self.port))
                return _socket_request(connection, key, request)
            except OSError:
                raise _ConnectionLost(tr(
                    "Связь с VPS прервана. Проверьте состояние операции перед повтором.",
                    "The connection to the VPS was lost. Check the operation's status before retrying."
                )) from None
            finally:
                with self.lock:
                    self.channel = None

    def close(self):
        with self.close_lock:
            with self.lock:
                self.closed = True
                self._ready = False
                processes, self.processes = self.processes, {}
                channel, self.channel = self.channel, None
                if channel is not None:
                    with contextlib.suppress(OSError):
                        channel.shutdown(socket.SHUT_RDWR)
                    # socket.makefile() retains the handle. On Windows shutdown alone can leave
                    # its reader in select() until the remote side finally sends another byte.
                    with contextlib.suppress(OSError):
                        socket.close(channel.detach())
            with contextlib.ExitStack() as cleanup:
                for role, proc in processes.items():
                    # The update worker owns its Popen context and closes its pipes on exit.
                    cleanup.callback(_close_tunnel, proc, close_pipes=role != "update")


def _check_profile_fields(state):
    """Validate the nested values used by the card, its menu and resume dialogs."""
    desktop = state.get("desktop", {})
    ports = state.get("ports", {})
    settings = state.get("app_settings", {})
    if not all(isinstance(item, dict) for item in (desktop, ports, settings, state.get("app_status", {}))):
        raise ValueError
    if not all(isinstance(options, dict) for options in settings.values()):
        raise ValueError
    applications.planned_apps(state)
    if state.get("verified") and not ports.get("ssh"):
        raise ValueError
    for port in (*ports.values(), desktop.get("initial_port", 22), desktop.get("vpn_port"),
                 state.get("vpn_port"), settings.get(applications.PANEL_APP, {}).get("vpn_port")):
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError
    if "server_recovery" in state:
        recovery = state["server_recovery"]
        if not isinstance(recovery, dict) or not all(isinstance(recovery.get(k), str) for k in ("digest", "archive")):
            raise ValueError


class DesktopBackend:
    def __init__(self, sshdir=None):
        self.sshdir = Path(sshdir) if sshdir is not None else Path.home() / ".ssh"
        self.store = self.sshdir / "vps-setup"
        self._lock = threading.RLock()
        self._sessions = {}
        self._retiring = set()
        self._closed = False

    def profile(self, alias, *, protect_legacy=False, expected_installation=None):
        if not profiles.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        guard = profiles.alias_lock(self.store, alias) if protect_legacy else contextlib.nullcontext()
        with guard:
            path = profiles.active_statepath(self.store, alias)
            if not path.is_file():
                raise ValueError(tr(
                    "Для {alias} нет сохранённых данных установки.",
                    "No saved installation data for {alias}."
                ).format(alias=alias))
            profiles.plain_path(path)
            state = profiles.read_state(path, protect_legacy=protect_legacy,
                                        expected_installation=expected_installation, allow_pending=True)
        if not isinstance(state, dict) or not state.get("username"):
            raise ValueError(tr(
                "Не удалось прочитать сохранённый профиль VPS.",
                "Could not read the saved VPS profile."
            ))
        return dict(state, alias=path.stem)

    def profile_snapshot(self):
        rows, states = [], {}
        for path in sorted(self.store.glob("*.state"), key=lambda p: p.stem.casefold()):
            try:
                state = self.profile(path.stem)
                if not isinstance(state.get("host"), str):
                    raise ValueError
                _check_profile_fields(state)
                host = profiles.normalize_ip(state["host"])
                description = profiles.normalize_description(state.get("description", ""))
                rows.append({"alias": path.stem, "host": host, "verified": state.get("verified") is True,
                             "description": description, **({"recovering": True} if state.get("server_recovery") else {})})
                states[path.stem] = state
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                rows.append({"alias": path.stem, "host": "", "verified": False, "error": tr(
                    "Проверьте файл профиля и доступ к сохранённым данным.",
                    "Check the profile file and access to saved credentials."
                )})
        return rows, states

    def profiles(self):
        rows, _ = self.profile_snapshot()
        return rows

    def credentials(self, state):
        alias = state["alias"]
        has_panel = applications.PANEL_APP in profiles.connection_apps(state)
        rows = [
            (tr("IP сервера", "Server IP"), state["host"], False),
            (tr("Логин ОС", "OS username"), state["username"], False),
            (tr("Пароль ОС", "OS password"), state.get("user_password"), True),
            (tr("Пароль root для su -", "Root password for su -"), state.get("root"), True),
        ]
        if "password_change" in state:
            rows.append((tr("Новый пароль (не подтверждён)", "New password (unconfirmed)"),
                         state["password_change"]["password"], True))
        if has_panel:
            rows.extend([
                (tr("Логин 3x-ui", "3x-ui username"), state["username"], False),
                (tr("Пароль 3x-ui", "3x-ui password"), installer.panel_password(state), True),
                (tr("Пользователь и база PostgreSQL", "PostgreSQL user and database"), "xui", False),
                (tr("Пароль PostgreSQL", "PostgreSQL password"), state.get("db"), True),
            ])
        ports = state.get("ports") or {}
        for key, label in (
            ("ssh", tr("Порт SSH", "SSH port")),
            ("inbound", tr("Первый VPN-порт", "First VPN port")),
            ("panel", tr("Порт панели на VPS", "Panel port on the VPS")),
            ("local", tr("Порт туннеля на ПК", "Tunnel port on this PC")),
        ):
            if key in ports and (has_panel or key == "ssh"):
                rows.append((label, str(ports[key]), False))
        if has_panel and ports.get("local") and state.get("panel_path"):
            url = f"http://127.0.0.1:{ports['local']}{installer.saved_panel_path(state)}"
            rows.append((tr("Адрес панели через SSH", "Panel URL over SSH"), url, True))
        if state.get("verified"):
            command = f"ssh -o StrictHostKeyChecking=yes -o ForwardAgent=no {alias}"
            rows.append((tr("Команда SSH", "SSH command"), command, False))
        try:
            key = profiles.identity_relative(alias, state, sshdir=self.sshdir)
        except (OSError, ValueError):
            key = None  # A missing legacy key must not prevent offline recovery of the passwords.
        if key:
            rows.append((tr("Файл SSH-ключа", "SSH key file"), str(self.sshdir / key), False))
        desktop = state.get("desktop") or {}
        for field, label, secret in (
            ("bootstrap_key", tr("Файл ключа провайдера", "Provider key file"), False),
            ("bootstrap_password", tr("Исходный пароль провайдера", "Original provider password"), True),
            ("bootstrap_key_passphrase", tr("Фраза ключа провайдера", "Provider key passphrase"), True),
            ("key_passphrase", tr("Фраза SSH-ключа VPS", "VPS SSH key passphrase"), True),
        ):
            rows.append((label, desktop.get(field), secret))
        return [(label, str(value), secret) for label, value, secret in rows if value not in (None, "")]

    def credential_text(self, state):
        return installer.saved_receipt(state["alias"], state, sshdir=self.sshdir)

    def delete_profile(self, state, progress):
        alias = state["alias"]
        if not profiles.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        installation = state["installation"]
        with RunLog(self.store, alias, progress=progress) as log:
            try:
                self.disconnect(alias, installation)
                return rollback_local(alias, state["host"], log, sshdir=self.sshdir,
                                      expected_installation=installation)
            except Exception as exc:
                log.failed(exc)
                raise

    def install(self, settings, progress, *, on_phase=None, guard=None):
        return run_install(settings, progress, on_phase=on_phase, guard=guard)

    def add_applications(self, state, selected, settings, progress, *, on_phase, guard=None):
        alias = state["alias"]

        with RunLog(self.store, alias, progress, installation=True, on_phase=on_phase) as log:
            try:
                result = installer.add_applications(
                    alias, selected, log, app_settings=settings, expected_installation=state["installation"],
                    unlock=lambda current, identity: unlock_profile(current, identity, progress),
                    guard=guard, expected_host=state["host"], check_tcp=state.get("check_tcp"),
                )
                self.disconnect(alias, state["installation"])
                return result
            except Exception as error:
                log.failed(error)
                if isinstance(error, KeyUnlockRequired):
                    raise
                raise ValueError(log.clean(str(error))) from None

    def _configured(self, alias, *, protect_legacy=False, expected_installation=None, allow_pending=False):
        state = self.profile(alias, protect_legacy=protect_legacy, expected_installation=expected_installation)
        if "password_change" in state and not allow_pending:
            raise profiles.pending_password_error()
        if state.get("verified") is not True:
            raise ValueError(tr("Сначала завершите установку VPS.", "Complete the VPS installation first."))
        if profiles.backup_directory(self.store, state["alias"], state).exists():
            raise ValueError(tr(
                "Для этого алиаса прерван локальный откат.",
                "A local rollback was interrupted for this alias."
            ))
        return state

    def _identity(self, state):
        key = profiles.identity_relative(state["alias"], state, sshdir=self.sshdir)
        return self.sshdir / key, profiles.local_known_hosts(
            self.sshdir, profiles.trust_option(key, state) or "~/.ssh/known_hosts"
        )

    def unlock(self, alias, passphrase, *, expected_installation=None):
        state = self._configured(alias, expected_installation=expected_installation, allow_pending=True)
        identity, _ = self._identity(state)
        unlock_profile(state, identity, passphrase=passphrase)

    def _connection(self, state, **mode):
        host = str(ipaddress.ip_address(state["host"]))
        identity, pinfile = self._identity(state)
        if not identity.is_file() or not pinfile.is_file():
            raise ValueError(tr(
                "Восстановите исходный SSH-ключ и known_hosts этой установки.",
                "Restore the original SSH key and known_hosts file for this installation."
            ))
        unlock_profile(state, identity)
        return openssh.pinned_connection(host, identity, pinfile, state, **mode)

    def is_connected(self, alias, installation=None, *, app_ids=None):
        with self._lock:
            session = self._sessions.get(alias.casefold())
        if session is None or not session.connected():
            return False
        if installation is None:
            try:
                state = self._configured(alias)
                installation = state["installation"]
                app_ids = applications.installed_apps(state)
            except (OSError, ValueError, TypeError, KeyError):
                return False
        with self._lock:
            return (self._sessions.get(alias.casefold()) is session and session.connected()
                    and session.state["installation"] == installation
                    and (app_ids is None or applications.installed_apps(session.state) == app_ids))

    def connected_apps(self, state):
        installed = applications.installed_apps(state)
        with self._lock:
            session = self._sessions.get(state["alias"].casefold())
            if (session is None or session.state["installation"] != state["installation"]
                    or not session.connected() or session.speedtest is None):
                return installed
            return tuple(app for app in applications.APPLICATIONS
                         if (session.speedtest if app == applications.SPEEDTEST_APP else app in installed))

    def _active_session(self, alias):
        with self._lock:
            session = self._sessions.get(alias.casefold())
        if session is None or not session.connected():
            raise ValueError(tr("Сначала подключитесь к VPS.", "Connect to the VPS first."))
        if self.is_connected(alias):
            with self._lock:
                if self._sessions.get(alias.casefold()) is session:
                    return session
        self._release(alias, session)
        raise _ConnectionLost(tr(
            "Сохранённый профиль VPS изменился. Подключитесь к VPS заново.",
            "The saved VPS profile has changed. Reconnect to the VPS."
        ))

    def _release(self, alias, session):
        session.close()
        with self._lock:
            if self._sessions.get(alias.casefold()) is session:
                del self._sessions[alias.casefold()]
            self._retiring.discard(session)

    def _watch_ssh(self, session, proc):
        proc.wait()
        self._release(session.state["alias"], session)

    def connect(self, alias, progress, *, cancel_event=None, expected_installation=None):
        if cancel_event is None:
            cancel_event = threading.Event()
        state = self._configured(alias, protect_legacy=True, expected_installation=expected_installation)
        with self._lock:
            if self._closed:
                raise ValueError(tr("Приложение закрывается.", "The application is closing."))
            installation = str(uuid.UUID(state["installation"]))
            previous = self._sessions.get(alias.casefold())
            session = _Session(state, cancel_event)
            session.check()
            if previous and self.is_connected(alias, state["installation"], app_ids=applications.installed_apps(state)):
                session = previous
            else:
                if previous:
                    self._retiring.add(previous)
                self._sessions[alias.casefold()] = session
        has_panel = applications.PANEL_APP in applications.installed_apps(state)
        if session is previous:
            return self._request(session, "snapshot", {}) if has_panel else None
        if previous:
            self._release(alias, previous)
        try:
            ssh = self._connection(state, forwarding=has_panel)
            if has_panel:
                snapshot = self._connect_panel(session, ssh, installation, progress)
            else:
                progress(tr("Проверка SSH-доступа к VPS…", "Checking SSH access to the VPS…"))
                marker = "SETUPVPS-SSH " + installation
                command = _connection_check(state) + " && echo " + shlex.quote(marker) + " && exec /bin/cat >/dev/null"
                proc = session.spawn("management", [*ssh, command], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=openssh.NO_WINDOW)
                with openssh.ssh_deadline(proc, 35, keep_alive=True):
                    if session.handshake(proc.stdout, b"SETUPVPS-SSH ") != marker.encode("ascii"):
                        raise ValueError(tr("VPS не подтвердил пользователя и установку.",
                                            "The VPS could not verify the user and installation."))
                snapshot = None
            current = self._configured(alias)
            with self._lock:
                session.mark_ready(current["installation"], self._watch_ssh)
            return snapshot
        except BaseException:
            self._release(alias, session)
            raise

    def _connect_panel(self, session, ssh, installation, progress):
        state = session.state
        progress(tr(
            "Подключение по SSH и проверка серверных утилит…",
            "Connecting over SSH and checking server tools…"
        ))
        assets = server.read_assets(TOOL_FILES)
        command = (_connection_check(state) + " && " + shlex.join(tool_probe_args(installation, assets))
                   + " && exec /bin/cat >/dev/null")
        proc = session.forward_management(ssh, command)
        with openssh.ssh_deadline(proc, 35, keep_alive=True):
            status = session.handshake(proc.stdout, b"SETUPVPS-DESKTOP").split()
        if (len(status) != 5 or status[:2] != [b"SETUPVPS-DESKTOP", installation.encode("ascii")]
                or status[2] not in (b"current", b"stale") or status[3] not in (b"socket", b"missing")
                or not re.fullmatch(rb"[0-9a-f]{64}", status[4])):
            raise ValueError(tr(
                "VPS не подтвердил пользователя, установку и состояние серверных утилит.",
                "The VPS could not verify the user, installation and server tool status."
            ))
        missing_socket = status[3] == b"missing"
        if status[2] == b"stale" or missing_socket:
            if not missing_socket:
                session.request()  # Require proof without sending any management request.
            self._update_tools(session, ssh, assets, progress, status[4].decode("ascii"), missing_socket)
        progress(tr("Получение подключений, клиентов и портов…", "Retrieving inbounds, clients and ports…"))
        try:
            snapshot = session.request("snapshot")
        except _ServiceReplyError:
            progress(tr(
                "Повторное чтение входов, клиентов и портов…",
                "Reading inbounds, clients and ports again…"
            ))
            session.cancel_event.wait(SNAPSHOT_RETRY_DELAY)
            snapshot = session.request("snapshot")
        return snapshot

    def _update_tools(self, session, ssh, assets, progress, observed, missing_socket):
        state = session.state
        alias = state["alias"]
        with profiles.alias_lock(self.store, alias), RunLog(self.store, alias, progress=progress) as log:
            try:
                session.check()
                if self._configured(alias)["installation"] != state["installation"]:
                    raise ValueError(tr(
                        "Для этого алиаса уже сохранена другая установка.",
                        "Another installation is already saved under this alias."
                    ))
                panel_path = state.get("panel_path")
                log.hide(state["root"], state.get("user_password"), state.get("db"), state.get("panel_password"),
                         panel_path if panel_path != "/" else None)
                log.step(tr(
                    "VPS · Обновление серверных утилит для {alias}",
                    "VPS · Updating server tools for {alias}"
                ).format(alias=alias))
                with log.ssh_stderr() as errors:
                    installer.send_tool_update(ssh, state, assets, log, errors,
                                               observed=observed, install_socket=missing_socket,
                                               spawn=lambda *args, **kw: session.spawn("update", *args, **kw))
            except Exception as exc:
                log.failed(exc)
                raise
            finally:
                with session.lock:
                    session.processes.pop("update", None)

    def manage(self, alias, action, **params):
        session = self._active_session(alias)
        if applications.PANEL_APP not in applications.installed_apps(session.state):
            raise ValueError(tr("3x-ui не установлена.", "3x-ui is not installed."))
        return self._request(session, action, params)

    def _request(self, session, action, params):
        try:
            return session.request(action, params)
        except _ConnectionLost:
            self._release(session.state["alias"], session)
            raise

    def disconnect(self, alias, installation=None):
        with self._lock:
            session = self._sessions.get(alias.casefold())
            if session is None or (installation is not None and session.state["installation"] != installation):
                return
        self._release(alias, session)

    def open_log(self, alias):
        if not profiles.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        opener = "xdg-open" if sys.platform.startswith("linux") else "notepad.exe"
        subprocess.Popen([opener, str(latest_install_log(self.store, alias))])

    def open_console(self, alias, *, expected_installation=None):
        state = self._configured(alias, protect_legacy=True, expected_installation=expected_installation)
        ssh = self._connection(state, terminal=True)
        if sys.platform.startswith("linux"):
            subprocess.Popen(["x-terminal-emulator", "-e", *ssh], start_new_session=True)
        else:
            subprocess.Popen(ssh, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))

    @contextlib.contextmanager
    def fresh_login(self, state, phrase=""):
        """Authenticate from the pinned file even if an agent or master is running."""
        from . import archive
        from .install import _askpass

        key, pin = self._identity(state)
        archive._pins(pin, state)
        phrase = phrase or state.get("desktop", {}).get("key_passphrase", "")
        _, protected = archive.key_files(self.sshdir, key.relative_to(self.sshdir), state, phrase)
        ssh = openssh.pinned_connection(profiles.normalize_ip(state["host"]), key, pin, state, forwarding=True)
        ssh[1:1] = profiles.ssh_options(("IdentityAgent=none", "AddKeysToAgent=no", "ControlMaster=no",
                                         "CertificateFile=none", "PasswordAuthentication=no",
                                         "KbdInteractiveAuthentication=no", "NumberOfPasswordPrompts=1"))
        auth = contextlib.nullcontext(None)
        if protected:
            ssh[ssh.index("BatchMode=yes")] = "BatchMode=no"
            auth = _askpass("key", key, phrase)
        with auth as env:
            yield ssh, env

    def verify_connection(self, selected, cancel, phrase="", *, temporary_port=False):
        """Always use the saved key file, never an agent, control socket or management session."""
        from . import archive

        try:
            archive.check_cancel(cancel)
            alias = selected["alias"]
            archive.require(profiles.SAFE_ALIAS.fullmatch(alias))
            for path in (self.sshdir, self.store, profiles.alias_lock_path(self.store, alias)):
                profiles.plain_path(path)
            with profiles.alias_lock(self.store, alias, rotating=True):
                state = self._configured(alias, expected_installation=selected["installation"])
                archive.require(state == selected)
                profiles.validate_username(state["username"])
                archive.require(str(uuid.UUID(state["installation"])) == state["installation"])
                for port in state["ports"].values():
                    archive.require(type(port) is int and 1 <= port <= 65535)
                with self.fresh_login(state, phrase) as (ssh, env):
                    result = _probe_access(ssh, env, state, cancel, temporary_port=temporary_port)
                archive.check_cancel(cancel)
                archive.require(self.profile(alias) == selected)
                return result
        except archive.BackupError:
            raise
        except TimeoutError:
            archive.check_cancel(cancel)
            raise archive.BackupError(tr("Время проверки истекло.", "Verification timed out.")) from None
        except (OSError, subprocess.SubprocessError):
            raise archive.BackupError(tr(
                "SSH недоступен или соединение прервано. Проверьте сеть и повторите позже.",
                "SSH is unavailable or the connection was interrupted. Check the network and retry later.",
            )) from None
        except (ValueError, KeyError, TypeError, AttributeError):
            raise archive.BackupError(tr(
                "Проверьте локальный профиль, исходный SSH-ключ и сохранённую идентичность сервера.",
                "Check the local profile, original SSH key and saved host identity.",
            )) from None

    @contextlib.contextmanager
    def server_task(self, selected, script, mode, timeout, cancel, phrase):
        from .archive import BackupError, PassphraseRequired

        alias, installation = selected["alias"], selected["installation"]
        with profiles.alias_lock(self.store, alias):
            state = self._configured(alias, expected_installation=installation)
            if selected != state:
                raise BackupError(tr("Профиль изменился. Обновите список VPS.", "Profile changed. Reload the VPS list."))
            try:
                if phrase:
                    self.unlock(alias, phrase, expected_installation=installation)
                ssh = self._connection(state)
            except KeyUnlockRequired:
                raise PassphraseRequired(tr("Введите фразу SSH-ключа.", "Enter the SSH key passphrase.")) from None
            with _verified_channel(ssh, state, script, mode, timeout, cancel) as proc:
                yield proc
            if self._configured(alias, expected_installation=installation) != state:
                raise BackupError(tr("Профиль изменился. Проверьте VPS.", "Profile changed. Check the VPS."))

    def recovery(self, selected, recover=False, cancel=None, phrase=""):
        from .archive import BackupError
        from ..server.vps_ports import describe

        script = server_script("print(json.dumps(sys.modules['vps_ports'].diagnose(sys.argv[1] == '--recover')))")
        try:
            with self.server_task(selected, script, "--recover" if recover else "--inspect",
                                  600 if recover else 90, cancel, phrase) as proc:
                reply = json.loads(proc.stdout.readline(2**20))
                if proc.wait():
                    raise ConnectionError
                describe(reply)
                return reply
        except BackupError:
            raise
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            raise BackupError(tr("Нет подтверждения от VPS. Проверьте SSH и повторите диагностику.",
                                 "No confirmation from VPS. Check SSH and inspect again.")) from None

    def server_health(self, selected, cancel):
        alias, installation = selected["alias"], selected["installation"]
        changed = tr("Профиль изменился. Обновите список VPS.", "The profile changed. Refresh the VPS list.")
        state = self._configured(alias, expected_installation=installation)
        if state != selected:
            raise ValueError(changed)
        installed = applications.installed_apps(state)
        plan = {name: "verified" if name in installed else "pending" for name in applications.planned_apps(state)}
        if cancel.is_set():
            raise ValueError(tr("Проверка отменена.", "Check cancelled."))
        if state.get("speedtest_status") == "failed":
            plan["speedtest"] = "failed"
        ssh = self._connection(state)
        values = {}
        complete = True
        try:
            with _verified_channel(ssh, state, "standalone/health.py", "--health", 40, cancel) as proc:
                proc.stdin.write(json.dumps(plan).encode() + b"\n")
                proc.stdin.flush()
                for line in iter(lambda: proc.stdout.readline(1024), b""):
                    try:
                        pair = json.loads(line)
                        if not isinstance(pair, list):
                            raise ValueError
                        key, value = pair
                        values[key] = health.checked(key, value)
                    except (ValueError, TypeError, RecursionError):
                        complete = False
                complete = proc.wait() == 0 and complete
        except ValueError:
            if not values:
                raise
            complete = False
        if cancel.is_set():
            raise ValueError(tr("Проверка отменена.", "Check cancelled."))
        if not values:
            raise ValueError(tr("Не удалось получить данные VPS.", "Could not read server health."))
        if self._configured(alias, expected_installation=installation) != state:
            raise ValueError(changed)
        if applications.PANEL_APP in installed:
            values["tunnel"] = "open" if self.panel_tunnel_port(alias, installation) else "closed"
        return values, complete

    def change_password(self, selected, target, password):
        alias = selected["alias"]
        changed = tr("Профиль изменился. Обновите список VPS.", "The profile changed. Refresh the VPS list.")
        if not profiles.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(changed)
        with profiles.alias_lock(self.store, alias):
            file = profiles.active_statepath(self.store, alias)
            profiles.plain_path(file)
            before = file.read_bytes()
            state = self._configured(alias, expected_installation=selected["installation"], allow_pending=True)
            if state != selected:
                raise ValueError(changed)
            updated, script, request = passwords.prepare(state, target, password)
            ssh = self._connection(state)
            resuming = "password_change" in state
            with contextlib.ExitStack() as stack:
                def start(profile):
                    return stack.enter_context(_verified_channel(ssh, profile, script, "--change-password", 90))

                if resuming and target == "root":
                    # Only an explicit resume can reconcile the two saved root credentials.
                    try:
                        proc = start(updated)
                    except _RootAccessFailed:
                        proc = start(state)
                else:
                    proc = start(state)
                passwords.send(proc, request)
                if target == "panel_password":
                    _panel_reply(proc, b"password")
                    passwords.send(proc, [installer.panel_password(state), password if resuming else None])
                _panel_reply(proc, b"ready")
                self.disconnect(alias, state["installation"])
                passwords.commit(proc, file, before, state, updated, target, password)

    def update_panel_access(self, selected, password, path):
        alias = selected["alias"]
        changed = tr("Профиль изменился. Обновите список VPS.", "The profile changed. Refresh the VPS list.")
        if not profiles.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(changed)
        with profiles.alias_lock(self.store, alias, rotating=True):
            file = profiles.active_statepath(self.store, alias)
            profiles.plain_path(file)
            before = file.read_bytes()
            state = self._configured(alias, expected_installation=selected["installation"])
            if state != selected or applications.PANEL_APP not in applications.installed_apps(state):
                raise ValueError(changed)
            path = installer.normalize_panel_path(path or state.get("panel_path"))
            candidate = dict(state, panel_path=path)
            candidate.pop("alias")
            if password:
                candidate["panel_password"] = password
            options = dict(state.get("app_settings", {}))
            options[applications.PANEL_APP] = dict(options.get(applications.PANEL_APP, {}), panel_path=path)
            candidate["app_settings"] = options
            old = panel_digest(state, installer.saved_panel_path(state)) if state.get("panel_path") else None
            request = [state["ports"]["panel"], path, old, panel_digest(candidate, path)]
            save_error = tr("Не удалось сохранить профиль. Повторите с теми же данными.",
                            "Could not save the profile. Retry with the same details.")
            ssh = self._connection(state)
            with _verified_channel(ssh, state, "panel_api.py", "--recover", 55) as proc:
                proc.stdin.write(json.dumps(request).encode() + b"\n")
                proc.stdin.flush()
                _panel_reply(proc, b"password")
                proc.stdin.write(json.dumps(installer.panel_password(candidate)).encode() + b"\n")
                proc.stdin.flush()
                _panel_reply(proc, b"verified")
                if file.read_bytes() != before:
                    raise ValueError(changed)
                try:
                    encrypted = profiles.protected_state(file, candidate)
                except (OSError, ValueError):
                    raise ValueError(save_error) from None
                proc.stdin.write(b"save\n")
                proc.stdin.flush()
                _panel_reply(proc, b"saved")
                if proc.wait() != 0:
                    raise ConnectionError
            if file.read_bytes() != before:
                raise ValueError(changed)
            try:
                profiles.atomic(file, encrypted)
            except OSError:
                raise ValueError(save_error) from None
            self.disconnect(alias, state["installation"])

    def panel_tunnel_port(self, alias, installation):
        with self._lock:
            session = self._sessions.get(alias.casefold())
        if session is not None and session.state["installation"] == installation:
            with session.lock:
                tunnel = session.processes.get("panel")
                if not session.closed and tunnel and tunnel.poll() is None:
                    return session.panel_port
        return None

    def open_panel(self, alias, *, restore_port=None):
        """Restore an existing browser tab's tunnel silently, or open the panel on request."""
        session = self._active_session(alias)
        state = session.state
        if applications.PANEL_APP not in applications.installed_apps(state):
            raise ValueError(tr("3x-ui не установлена.", "3x-ui is not installed."))
        path = installer.saved_panel_path(state)
        with session.panel_lock:
            with session.lock:
                session.check()
                current = session.processes.get("panel")
            if current is not None:
                if current.poll() is None:
                    try:
                        check_panel_token(session.panel_port, path)
                    except (OSError, ValueError):
                        pass
                    else:
                        with session.lock:
                            session.check()
                            if restore_port is None:
                                self._browse(session.panel_port, path)
                        return
                self._close_panel(session, current)
            ports = state["ports"]
            port = restore_port or _available_port(ports["local"])
            ssh = self._connection(state, forwarding=True)
            command = _identity_check(state) + " && printf 'SETUPVPS-TUNNEL\\n' && exec /bin/cat >/dev/null"
            proc = session.forward("panel", ssh, port, f"127.0.0.1:{ports['panel']}", command)
            try:
                with openssh.ssh_deadline(proc, 35, keep_alive=True):
                    if not any(line.strip() == b"SETUPVPS-TUNNEL" for line in proc.stdout):
                        raise ValueError(tr(
                            "Не удалось открыть SSH-туннель. Проверьте доступ к VPS и локальный порт.",
                            "Could not open the SSH tunnel. Check access to the VPS and the local port."
                        ))
                    check_panel_token(port, path)
                    if proc.poll() is not None:
                        raise ValueError(tr(
                            "SSH-туннель закрылся во время проверки панели.",
                            "The SSH tunnel closed while checking the panel."
                        ))
            except BaseException:
                self._close_panel(session, proc)
                raise
            with session.lock:
                session.check()
                session.panel_port = port
                if restore_port is None:
                    self._browse(port, path)

    @staticmethod
    def _close_panel(session, proc):
        with session.close_lock:
            with session.lock:
                if session.processes.get("panel") is not proc:
                    return
                del session.processes["panel"]
            _close_tunnel(proc)

    @staticmethod
    def _browse(port, path):
        url = f"http://127.0.0.1:{port}{path}"
        if not webbrowser.open(url):
            raise ValueError(tr(
                "Туннель открыт на 127.0.0.1:{port}. Откройте браузер и добавьте путь панели из данных для "
                "входа.",
                "The tunnel is open at 127.0.0.1:{port}. Open this address in a browser and append the "
                "panel path from your login details."
            ).format(port=port))

    def close(self):
        with self._lock:
            self._closed = True
            sessions = set(self._sessions.values()) | self._retiring
            for session in sessions:
                with session.lock:
                    session.closed = True
        for session in sessions:
            self._release(session.state["alias"], session)
