"""Windows desktop operations using the installer's profiles and pinned OpenSSH connections."""

import contextlib
import hashlib
import hmac
import ipaddress
import json
import re
import shlex
import socket
import subprocess
import threading
import uuid
import webbrowser
from pathlib import Path

import setup_vps
from desktop_install import KeyUnlockRequired, run_install, unlock_profile
from panel_probe import check_panel_token
from provision import (
    DESKTOP_SOCKET, TOOL_COMMANDS, TOOL_FILES, TOOL_LOADER, desktop_access_key, tool_hashes, tool_wrapper,
)
from setup_log import RunLog, latest_install_log
from setup_i18n import get_language, tr
from vps_desktop import desktop_proof


HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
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

current = True
release = None
for name, expected in modules.items():
    value = digest(lib / name)
    if value == loader:
        if release is None:
            pointer = (lib / '.tools-current').read_text(encoding='ascii').strip()
            if not re.fullmatch(r'\\.tools-[a-f0-9]{64}', pointer):
                raise ValueError('Invalid tool release')
            release = lib / pointer
        value = digest(release / name)
    if value != expected:
        current = False
for name, expected in commands.items():
    path = root / 'usr/local/sbin' / name
    if digest(path) != expected or not os.access(path, os.X_OK):
        current = False
try:
    mode = (root / sockname.lstrip('/')).lstat().st_mode
except FileNotFoundError:
    socket_status = 'missing'
else:
    if not stat.S_ISSOCK(mode):
        raise ValueError('Unexpected management socket')
    socket_status = 'socket'
print('SETUPVPS-DESKTOP', installation, 'current' if current else 'stale', socket_status, flush=True)
"""


def tool_probe_args(installation, assets, *, system_root="/"):
    modules = tool_hashes({name: assets[name].encode("utf8") for name in TOOL_FILES})
    commands = tool_hashes({name: tool_wrapper(module) for name, module in TOOL_COMMANDS.items()})
    manifest = [modules, commands, hashlib.sha256(TOOL_LOADER).hexdigest(), DESKTOP_SOCKET]
    return ["/usr/bin/python3", "-IB", "-c", TOOL_PROBE, system_root, installation, json.dumps(manifest)]


def _identity_check(state):
    login = setup_vps.validate_username(state["username"])
    installation = str(uuid.UUID(state["installation"]))
    return f'test "$(/usr/bin/id -un)" = {shlex.quote(login)} && test "$(/bin/cat /etc/setup-vps-install-id)" = {installation}'


class _ConnectionLost(ValueError):
    pass


class _ServiceReplyError(ValueError):
    """The authenticated service answered, but could not complete the request."""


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
            return  # Verify the existing socket before updating an outdated installation.
        envelope = {"request": request, "proof": desktop_proof(key, nonce, request)}
        connection.sendall(json.dumps(envelope, ensure_ascii=True).encode("ascii") + b"\n")
        try:
            reply = json.loads(response.readline())
        except (ValueError, RecursionError):
            raise _ConnectionLost(tr(
                "VPS не подтвердил результат операции. Проверьте состояние перед повтором.",
                "The VPS did not confirm the result. Check its state before retrying."
            )) from None
    if isinstance(reply, dict) and reply.get("ok") is False:
        message = reply.get("error")
        reason = message if isinstance(message, str) and message else tr(
            "Серверная операция завершилась ошибкой.",
            "The server operation failed."
        )
        raise _ServiceReplyError(reason)
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise _ConnectionLost(tr(
            "Некорректный ответ службы управления VPS.",
            "Invalid response from the VPS management service."
        ))
    if not isinstance(reply.get("result"), dict):
        raise _ServiceReplyError(tr(
            "VPS вернул неполный результат операции.",
            "The VPS returned an incomplete operation result."
        ))
    if request["action"] == "snapshot" and not all(
        isinstance(reply["result"].get(field), list) for field in ("inbounds", "clients", "ports")
    ):
        raise _ServiceReplyError(tr(
            "VPS вернул неполный список подключений.",
            "The VPS returned an incomplete list of connections."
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
        self.cancel_event = cancel_event
        self.lock = threading.RLock()
        self.request_lock = threading.Lock()
        self.panel_lock = threading.Lock()
        self.close_lock = threading.Lock()
        self.closed = False
        self.ready = False
        self.processes = {}
        self.channel = None
        self.port = None
        self.panel_port = None

    def check(self):
        if self.closed or (self.cancel_event is not None and self.cancel_event.is_set()):
            raise _ConnectionLost(tr("Подключение к VPS отменено.", "Connection to the VPS was cancelled."))

    def connected(self):
        with self.lock:
            proc = self.processes.get("management")
            return self.ready and not self.closed and proc is not None and proc.poll() is None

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
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=HIDDEN)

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
                       "panel_password": state["user_password"], **params}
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
                self.ready = False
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


class DesktopBackend:
    def __init__(self, sshdir=None):
        self.sshdir = Path(sshdir) if sshdir is not None else Path.home() / ".ssh"
        self.store = self.sshdir / "vps-setup"
        self._lock = threading.RLock()
        self._sessions = {}
        self._retiring = set()
        self._closed = False

    def profile(self, alias):
        if not setup_vps.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        path = setup_vps.active_statepath(self.store, alias)
        if not path.is_file():
            raise ValueError(tr(
                "Для {alias} нет сохранённых данных установки.",
                "No saved installation data for {alias}."
            ).format(alias=alias))
        setup_vps.plain_path(path)
        state = setup_vps.read_state(path)
        if not isinstance(state, dict) or not state.get("username"):
            raise ValueError(tr(
                "Не удалось прочитать сохранённый профиль VPS.",
                "Could not read the saved VPS profile."
            ))
        return dict(state, alias=path.stem)

    def profiles(self):
        rows = []
        for path in sorted(self.store.glob("*.state"), key=lambda p: p.stem.casefold()):
            try:
                state = self.profile(path.stem)
                rows.append({"alias": path.stem, "host": state["host"], "verified": state.get("verified") is True,
                             "description": state.get("description", "")})
            except (OSError, ValueError, TypeError, KeyError) as exc:
                rows.append({"alias": path.stem, "host": "", "verified": False, "error": str(exc)})
        return rows

    def credentials(self, state):
        alias = state["alias"]
        rows = [
            (tr("IP сервера", "Server IP"), state["host"], False),
            (tr("Логин ОС и 3x-ui", "OS and 3x-ui username"), state["username"], False),
            (tr("Пароль ОС и 3x-ui", "OS and 3x-ui password"), state.get("user_password"), True),
            (tr("Пароль root для su -", "Root password for su -"), state.get("root"), True),
            (tr("Пользователь и база PostgreSQL", "PostgreSQL user and database"), "xui", False),
            (tr("Пароль PostgreSQL", "PostgreSQL password"), state.get("db"), True),
        ]
        ports = state.get("ports") or {}
        for key, label in (
            ("ssh", tr("Порт SSH", "SSH port")),
            ("inbound", tr("Первый VPN-порт", "First VPN port")),
            ("panel", tr("Порт панели на VPS", "Panel port on the VPS")),
            ("local", tr("Порт туннеля на ПК", "Tunnel port on this PC")),
        ):
            if key in ports:
                rows.append((label, str(ports[key]), False))
        if ports.get("local") and state.get("panel_path"):
            url = f"http://127.0.0.1:{ports['local']}{setup_vps.saved_panel_path(state)}"
            rows.append((tr("Адрес панели через SSH", "Panel URL over SSH"), url, True))
        if state.get("verified"):
            command = f"ssh -o StrictHostKeyChecking=yes -o ForwardAgent=no {alias}"
            rows.append((tr("Команда SSH", "SSH command"), command, False))
        try:
            key = setup_vps.identity_relative(alias, state, sshdir=self.sshdir)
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
        return setup_vps.saved_receipt(state["alias"], state, sshdir=self.sshdir)

    def delete_profile(self, state, progress):
        alias = state["alias"]
        if not setup_vps.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        installation = state["installation"]
        with RunLog(self.store, alias, progress=progress) as log:
            try:
                self.disconnect(alias, installation)
                return setup_vps.rollback_local(alias, state["host"], log, sshdir=self.sshdir,
                                                expected_installation=installation)
            except Exception as exc:
                log.failed(exc)
                raise

    def install(self, settings, progress, *, on_phase=None):
        run_install(settings, progress, on_phase=on_phase)

    def _configured(self, alias):
        state = self.profile(alias)
        if state.get("verified") is not True:
            raise ValueError(tr("Сначала завершите установку VPS.", "Complete the VPS installation first."))
        if setup_vps.backup_directory(self.store, state["alias"], state).exists():
            raise ValueError(tr(
                "Для этого алиаса прерван локальный откат.",
                "A local rollback was interrupted for this alias."
            ))
        return state

    def _identity(self, state):
        key = setup_vps.identity_relative(state["alias"], state, sshdir=self.sshdir)
        return self.sshdir / key, setup_vps.local_known_hosts(
            self.sshdir, setup_vps.trust_option(key, state) or "~/.ssh/known_hosts"
        )

    def unlock(self, alias, passphrase):
        state = self._configured(alias)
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
        return setup_vps.pinned_connection(host, identity, pinfile, state, **mode)

    def is_connected(self, alias, installation=None):
        with self._lock:
            session = self._sessions.get(alias.casefold())
            if session is None or not session.connected():
                return False
            if installation is None:
                try:
                    installation = self._configured(alias)["installation"]
                except (OSError, ValueError, TypeError, KeyError):
                    return False
            return session.state["installation"] == installation

    def _active_session(self, alias):
        with self._lock:
            session = self._sessions.get(alias.casefold())
            if session is None or not session.connected():
                raise ValueError(tr("Сначала подключитесь к VPS.", "Connect to the VPS first."))
            if self.is_connected(alias):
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
        with self._lock:
            if self._closed:
                raise ValueError(tr("Приложение закрывается.", "The application is closing."))
            state = self._configured(alias)
            if expected_installation is not None and state["installation"] != expected_installation:
                raise ValueError(tr(
                    "Для этого алиаса уже сохранена другая установка.",
                    "Another installation is already saved under this alias."
                ))
            installation = str(uuid.UUID(state["installation"]))
            previous = self._sessions.get(alias.casefold())
            session = _Session(state, cancel_event)
            session.check()
            if previous and previous.state["installation"] == state["installation"] and previous.connected():
                session = previous
            else:
                if previous:
                    self._retiring.add(previous)
                self._sessions[alias.casefold()] = session
        if session is previous:
            return self._request(session, "snapshot", {})
        if previous:
            self._release(alias, previous)
        try:
            progress(tr(
                "Подключение по SSH и проверка серверных утилит…",
                "Connecting over SSH and checking server tools…"
            ))
            ssh = self._connection(state, forwarding=True)
            assets = {name: (setup_vps.HERE / name).read_text(encoding="utf8") for name in TOOL_FILES}
            command = (_identity_check(state) + " && " + shlex.join(tool_probe_args(installation, assets))
                       + " && exec /bin/cat >/dev/null")
            session.port = _available_port(0)
            proc = session.forward("management", ssh, session.port, DESKTOP_SOCKET, command)
            with setup_vps.ssh_deadline(proc, 35, keep_alive=True):
                status = next((line.split() for line in proc.stdout if line.startswith(b"SETUPVPS-DESKTOP")), [])
            if (len(status) != 4 or status[:2] != [b"SETUPVPS-DESKTOP", installation.encode("ascii")]
                    or status[2] not in (b"current", b"stale") or status[3] not in (b"socket", b"missing")):
                raise ValueError(tr(
                    "VPS не подтвердил пользователя, установку и состояние серверных утилит.",
                    "The VPS could not verify the user, installation and server tool status."
                ))
            if status[2:] != [b"current", b"socket"]:
                if status[3] == b"socket":
                    session.request()  # An existing service must prove its identity before any update.
                self._update_tools(session, ssh, assets, progress)
            progress(tr("Получение подключений, клиентов и портов…", "Retrieving inbounds, clients and ports…"))
            try:
                snapshot = session.request("snapshot")
            except _ServiceReplyError:
                progress(tr(
                    "Повторное чтение входов, клиентов и портов…",
                    "Reading inbounds, clients and ports again…"
                ))
                cancel_event.wait(SNAPSHOT_RETRY_DELAY)
                snapshot = session.request("snapshot")
            with self._lock, session.lock:
                session.check()
                if self._configured(alias)["installation"] != state["installation"] or proc.poll() is not None:
                    raise _ConnectionLost(tr(
                        "Профиль или SSH-соединение изменились. Подключитесь к VPS.",
                        "The profile or SSH connection changed. Reconnect to the VPS."
                    ))
                session.ready = True
                threading.Thread(target=self._watch_ssh, args=(session, proc), daemon=True).start()
            return snapshot
        except BaseException:
            self._release(alias, session)
            raise

    def _update_tools(self, session, ssh, assets, progress):
        state = session.state
        alias = state["alias"]
        with setup_vps.alias_lock(self.store, alias), RunLog(self.store, alias, progress=progress) as log:
            try:
                session.check()
                if self._configured(alias)["installation"] != state["installation"]:
                    raise ValueError(tr(
                        "Для этого алиаса уже сохранена другая установка.",
                        "Another installation is already saved under this alias."
                    ))
                panel_path = state.get("panel_path")
                log.hide(state["root"], state.get("user_password"), state.get("db"), panel_path if panel_path != "/" else None)
                log.step(tr(
                    "VPS · Обновление серверных утилит для {alias}",
                    "VPS · Updating server tools for {alias}"
                ).format(alias=alias))
                with log.ssh_stderr() as errors:
                    setup_vps.send_tool_update(ssh, state, assets, log, errors,
                                               spawn=lambda *args, **kw: session.spawn("update", *args, **kw))
            except Exception as exc:
                log.failed(exc)
                raise
            finally:
                with session.lock:
                    session.processes.pop("update", None)

    def manage(self, alias, action, **params):
        return self._request(self._active_session(alias), action, params)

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
        if not setup_vps.SAFE_ALIAS.fullmatch(alias):
            raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
        subprocess.Popen(["notepad.exe", str(latest_install_log(self.store, alias))])

    def open_console(self, alias):
        state = self._configured(alias)
        ssh = self._connection(state, terminal=True)
        # Launch ssh.exe itself in its own console so it survives closure of the desktop app.
        subprocess.Popen(ssh, creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))

    def open_panel(self, alias):
        session = self._active_session(alias)
        state = session.state
        path = setup_vps.saved_panel_path(state)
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
                            self._browse(session.panel_port, path)
                        return
                self._close_panel(session, current)
            ports = state["ports"]
            port = _available_port(ports["local"])
            ssh = self._connection(state, forwarding=True)
            command = _identity_check(state) + " && printf 'SETUPVPS-TUNNEL\\n' && exec /bin/cat >/dev/null"
            proc = session.forward("panel", ssh, port, f"127.0.0.1:{ports['panel']}", command)
            try:
                with setup_vps.ssh_deadline(proc, 35, keep_alive=True):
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
