"""Desktop adapter for the shared SetupVPS installer."""

import atexit
import base64
import contextlib
import functools
import getpass
import hashlib
import ipaddress
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from . import DIRECTORY
from .. import applications, installer, openssh, profiles
from ..server.setup_i18n import tr
from ..log import RunLog


# Weights are shares of the installation, in execution order. Only a successful
# return from the installer completes the final tunnel check.
INSTALL_PHASES = {
    "profile": (4, "Подготовка профиля и SSH-ключа", "Preparing the profile and SSH key"),
    "preflight": (8, "Подключение и проверка VPS", "Connecting to and checking the VPS"),
    "ssh": (8, "Настройка и проверка SSH-доступа", "Setting up and checking SSH access"),
    "firewall": (5, "Настройка и проверка сетевого экрана", "Configuring and checking the firewall"),
    "update": (18, "Обновление пакетов ОС", "Updating OS packages"),
    "reboot": (5, "Перезагрузка VPS и проверка SSH", "Rebooting the VPS and checking SSH"),
    "packages": (14, "Установка системных пакетов и Docker", "Installing system packages and Docker"),
    "build": (20, "Подготовка образа 3x-ui и Xray", "Preparing the 3x-ui and Xray image"),
    "database": (6, "Запуск PostgreSQL", "Starting PostgreSQL"),
    "panel": (5, "Запуск и проверка панели 3x-ui", "Starting and checking the 3x-ui panel"),
    "network": (3, "Проверка сетевых правил и портов VPS", "Checking VPS firewall rules and ports"),
    "alias": (2, "Проверка SSH-алиаса и изоляции панели", "Checking the SSH alias and panel isolation"),
    "tunnel": (2, "Проверка панели через SSH-туннель", "Checking the panel through the SSH tunnel"),
}


def install_phases(app_ids, *, adding=False):
    base = ("profile",) if adding else ("profile", "preflight", "ssh", "firewall", "update", "reboot")
    phases = {key: INSTALL_PHASES[key] for key in base}
    if adding:
        phases["profile"] = (4, "Проверка сохранённого SSH-профиля", "Checking the saved SSH profile")
    if applications.PANEL_APP not in app_ids and not adding:
        phases["packages"] = (14, "Установка базовых служб VPS", "Installing base VPS services")
    for app_id in app_ids:
        module = applications.APPLICATIONS[app_id]
        for phase in module.phases:
            phases.setdefault(phase, INSTALL_PHASES.get(phase, (5, *module.names)))
    tunnel = phases.pop("tunnel", None)
    phases["alias"] = (INSTALL_PHASES["alias"] if applications.PANEL_APP in app_ids
                       else (2, "Проверка SSH-алиаса", "Checking the SSH alias"))
    if tunnel:
        phases["tunnel"] = tunnel
    return phases


def install_progress(checkpoint, phases):
    if checkpoint in ("configured_update", "configured_reboot"):
        remaining = [key for key in ("update", "reboot", "alias", "tunnel") if key in phases]
        if checkpoint == "configured_reboot" and "update" in remaining:
            remaining.remove("update")
    else:
        remaining = tuple(phases)
        if checkpoint in phases:
            remaining = remaining[remaining.index(checkpoint):]
    total = sum(value[0] for value in phases.values())
    left = sum(phases[key][0] for key in remaining)
    return 100 * (total - left) // total, len(remaining)


class KeyUnlockRequired(ValueError):
    """The desktop needs to ask for this profile's private key passphrase."""


class _KeyPassphraseRejected(ValueError):
    """ssh-add could not decrypt the private key with the supplied passphrase."""


def _digest(path):
    if not path.is_file():
        return None
    try:
        with path.open("rb") as source:
            digest = hashlib.sha256()
            for block in iter(lambda: source.read(65536), b""):
                digest.update(block)
            return digest.digest()
    except FileNotFoundError:
        return None


class InstallRequest:
    """One progress screen. Only the installer owns durable checkpoints."""

    def __init__(self, profile, added_apps=None, options=None):
        self.profile = (dict(profile) if added_apps is None else
                        {k: profile[k] for k in ("alias", "host", "installation", "description", "check_tcp") if k in profile})
        self.recovery = self.profile.pop("recovery", None)
        self.added_apps = added_apps
        self.options = options
        self.files = {}

    def run(self, backend, progress, on_phase):
        if self.added_apps is not None:
            return backend.add_applications(self.profile, self.added_apps, self.options, progress,
                                            on_phase=on_phase, guard=self.guard)
        if self.profile.get("bootstrap_key") and not self.files:
            provider = Path(self.profile["bootstrap_key"]).expanduser().absolute()
            self.files[provider] = _digest(provider)
        if self.recovery:
            return self.recovery.run(self, backend, progress, on_phase)
        return backend.install(self.profile, progress, on_phase=on_phase, guard=self.guard)

    @contextlib.contextmanager
    def guard(self, path, state):
        # The installer holds the alias lock from this check through its last save.
        # Never adopt a profile that first appeared in a later sidebar refresh.
        profile = self.profile
        adding = self.added_apps is not None
        expected = profile.get("installation" if adding else "expected_installation")
        resume = adding or profile["resume"]
        profiles.plain_path(path)
        if (path.stem != profile["alias"] or resume != path.is_file() or (resume and not expected)
                or any(_digest(file) != saved for file, saved in self.files.items())):
            raise ValueError(tr(
                "Профиль или SSH-ключ изменился. Проверьте исходные файлы и вернитесь к параметрам.",
                "The profile or SSH key changed. Check the original files and go back to settings.",
            ))
        try:
            yield
        except Exception:
            if state and (path.is_file() or state.get("key")):
                if not adding:
                    profile.update(resume=True, expected_installation=state["installation"])
                    if state.get("ssh_secured"):
                        profile.pop("bootstrap_password", None)
                        profile.pop("bootstrap_key_passphrase", None)
                        self.files.clear()
                key = profiles.identity_relative(path.stem, state)
                pin = profiles.installed_known_hosts(profiles.trust_option(key, state))
                for file in (path, path.parent.parent / key, pin):
                    self.files[file] = _digest(file)
            raise


def compile_askpass(executable, *, show_output=False):
    """Compile the OpenSSH password helper for the portable executable or a source run."""
    framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET"
    compiler = next((p for folder in ("Framework64", "Framework")
                     if (p := framework / folder / "v4.0.30319/csc.exe").is_file()), None)
    if compiler is None:
        raise ValueError(tr(
            "Для сборки помощника OpenSSH требуется компилятор .NET Framework 4.x (csc.exe).",
            "Building the OpenSSH helper requires the .NET Framework 4.x compiler (csc.exe)."
        ))
    result = subprocess.run(
        [str(compiler), "/nologo", "/target:exe", "/optimize+", "/reference:System.Security.dll",
         "/out:" + str(executable), str(DIRECTORY / "desktop_askpass.cs")],
        stdin=subprocess.DEVNULL, capture_output=not show_output, timeout=45,
        creationflags=openssh.NO_WINDOW,
    )
    if result.returncode:
        raise ValueError(tr(
            "Не удалось собрать помощник OpenSSH для ввода пароля.",
            "Could not build the OpenSSH password helper."
        ))


@functools.lru_cache(maxsize=1)
def _askpass_helper():
    if sys.platform == "linux":
        helper = DIRECTORY / "linux_askpass.py"
        if not helper.is_file() or not os.access(helper, os.X_OK):
            raise ValueError(tr(
                "Восстановите исполняемый помощник OpenSSH linux_askpass.py.",
                "Restore the executable OpenSSH helper linux_askpass.py.",
            ))
        return helper
    bundled = DIRECTORY / "desktop_askpass.exe"
    if bundled.is_file():
        return bundled
    folder = tempfile.TemporaryDirectory(prefix="setupvps-askpass-")
    executable = Path(folder.name) / bundled.name
    try:
        compile_askpass(executable)
    except BaseException:
        folder.cleanup()
        raise
    atexit.register(folder.cleanup)
    return executable


def _secret(value):
    if not isinstance(value, str) or any(c in value for c in "\x00\r\n") or len(value.encode()) > 1022:
        raise ValueError(tr(
            "Пароль и кодовая фраза должны помещаться в одну строку до 1022 байт UTF-8.",
            "Passwords and passphrases must fit on one line of up to 1022 UTF-8 bytes."
        ))
    return value


@contextlib.contextmanager
def _askpass(kind, target, secret):
    env = os.environ.copy()
    env.pop("SSH_ASKPASS_PROMPT", None)
    env.update(SSH_ASKPASS=str(_askpass_helper()), SSH_ASKPASS_REQUIRE="force", DISPLAY="setupvps")
    secret = _secret(secret)
    try:
        if sys.platform == "linux":
            from .linux_askpass import answer_prompts

            env.pop("SETUPVPS_ASKPASS_DATA", None)
            with answer_prompts(kind, target, secret) as endpoint:
                env["SETUPVPS_ASKPASS_SOCKET"] = endpoint
                yield env
        else:
            env.update(SETUPVPS_ASKPASS_KIND=kind, SETUPVPS_ASKPASS_TARGET=str(target),
                       SETUPVPS_ASKPASS_DATA=base64.b64encode(profiles.dpapi(secret.encode(), True)).decode("ascii"))
            yield env
    finally:
        env.clear()


def generate_key(path, passphrase):
    if path.exists():
        raise FileExistsError(path)
    args = ["ssh-keygen", "-q", "-t", "ed25519", "-f", str(path), "-C", path.name]
    if passphrase:
        auth = _askpass("create", path, passphrase)
    else:
        args.extend(["-N", ""])
        auth = contextlib.nullcontext(None)
    with auth as env:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                                creationflags=openssh.NO_WINDOW, timeout=45)
    if result.returncode:
        raise ValueError(tr("OpenSSH не смог создать ключ Ed25519.", "OpenSSH could not create an Ed25519 key."))
    if passphrase and openssh.key_tool("ssh-keygen", "-y", "-P", "", "-f", str(path)).returncode == 0:
        # Some older clients silently generate an unencrypted key if their askpass helper fails.
        raise ValueError(tr(
            "OpenSSH не применил кодовую фразу. Установите актуальный клиент OpenSSH.",
            "OpenSSH did not protect the key with the passphrase. Install an up-to-date OpenSSH client."
        ))


class InstallKey:
    """Use the supplied passphrase for initial setup without starting a system service."""

    def __init__(self, stack, notify, phrase):
        self.stack = stack
        self.note = notify
        self.phrase = phrase

    def generate(self, staged):
        if self.phrase is None:
            self.phrase = getpass.getpass(tr(
                "Кодовая фраза нового SSH-ключа (Enter — без фразы): ",
                "New SSH key passphrase (Enter for none): ",
            ))
        generate_key(staged, self.phrase)

    def unlock(self, path, fingerprint):
        return _unlock_key(path, fingerprint, self.phrase, self.note, installation=self.stack)


def _unlock_key(path, fingerprint, passphrase, notify, *, installation=None):
    identity = openssh.agent_identity(fingerprint)
    if identity:
        return identity
    if sys.platform == "linux":
        info = path.stat()
        if info.st_uid == os.getuid() and info.st_mode & 0o077:
            raise ValueError(tr(
                "OpenSSH отклонил права доступа к ключу {path}. Оставьте доступ только владельцу (chmod 600).",
                "OpenSSH rejected the permissions on {path}. Restrict the key to its owner (chmod 600).",
            ).format(path=path))
    if installation is not None and passphrase is None:
        passphrase = getpass.getpass(tr("Кодовая фраза SSH-ключа: ", "SSH key passphrase: "))
    if not passphrase:
        raise KeyUnlockRequired(tr(
            "Введите кодовую фразу SSH-ключа {filename}.",
            "Enter the passphrase for SSH key {filename}."
        ).format(filename=path.name))
    if installation is not None:
        if not openssh.agent_available():
            # Validate the phrase locally before changing SSH, then use it only for this key.
            with _askpass("read", path, passphrase) as env:
                result = subprocess.run(["ssh-keygen", "-y", "-f", str(path)], env=env, stdin=subprocess.DEVNULL,
                                        capture_output=True, creationflags=openssh.NO_WINDOW, timeout=30)
            if result.returncode:
                raise ValueError(tr("Не удалось открыть SSH-ключ. Проверьте кодовую фразу и права доступа.",
                                    "Cannot unlock the SSH key. Check its passphrase and permissions."))
            env = installation.enter_context(_askpass("key", path, passphrase))
            installation.enter_context(openssh.use_install_key(env))
            return b" ".join(result.stdout.split()[:2])
    elif not openssh.ensure_agent(notify):
        if sys.platform == "linux":
            raise ValueError(tr(
                "Запустите ssh-agent в своём сеансе и откройте SetupVPS с доступным SSH_AUTH_SOCK.",
                "Start ssh-agent in your login session and open SetupVPS with a working SSH_AUTH_SOCK.",
            ))
        raise ValueError(tr(
            "Не удалось запустить службу ssh-agent Windows для защищённого ключа.",
            "Could not start the Windows ssh-agent service for the protected key."
        ))
    with _askpass("key", path, passphrase) as env:
        result = subprocess.run(["ssh-add", str(path)], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, creationflags=openssh.NO_WINDOW, timeout=30)
    if result.returncode:
        message = tr(
            "Не удалось открыть SSH-ключ {filename}. Проверьте его кодовую фразу.",
            "Could not unlock SSH key {filename}. Check its passphrase."
        ).format(filename=path.name)
        # ssh-add exits silently with 1 when askpass declines its second passphrase prompt.
        if result.returncode == 1 and not result.stderr.strip():
            raise _KeyPassphraseRejected(message)
        raise ValueError(message)
    identity = openssh.agent_identity(fingerprint)
    if identity is None:
        raise ValueError(tr(
            "ssh-agent не подтвердил загрузку ключа {filename}.",
            "ssh-agent did not confirm that key {filename} was loaded."
        ).format(filename=path.name))
    return identity


def unlock_profile(state, identity, progress=None, *, passphrase=None):
    """Validate the saved key and make it usable by subsequent batch-mode SSH connections."""
    identity = Path(identity)
    if not identity.is_file():
        raise ValueError(tr(
            "Восстановите исходный SSH-ключ {identity}",
            "Restore the original SSH key {identity}"
        ).format(identity=identity))
    saved = state.get("key", "").split()
    if len(saved) < 2 or openssh.private_fingerprint(identity) != openssh.key_fingerprint(
        base64.b64decode(saved[1], validate=True)
    ):
        raise ValueError(tr(
            "SSH-ключ отличается от сохранённого ключа этой установки.",
            "The SSH key differs from the key saved for this installation."
        ))
    use_saved_phrase = passphrase is None
    if use_saved_phrase:
        passphrase = state.get("desktop", {}).get("key_passphrase", "")
    desktop = DesktopAuth({}, progress or (lambda _: None), passphrase)
    try:
        public = openssh.usable_public_key(identity, desktop=desktop)
    except _KeyPassphraseRejected:
        if use_saved_phrase:
            raise KeyUnlockRequired(tr(
                "Сохранённая фраза не подошла. Введите кодовую фразу SSH-ключа {filename}.",
                "The saved passphrase was rejected. Enter the passphrase for SSH key {filename}."
            ).format(filename=identity.name)) from None
        raise
    pub = Path(str(identity) + ".pub")
    if public.split() != [part.encode("ascii") for part in saved[:2]] or (
        pub.exists() and pub.read_bytes().split()[:2] != public.split()
    ):
        raise ValueError(tr(
            "Публичный SSH-ключ отличается от ключа этой установки.",
            "The public SSH key differs from the key saved for this installation."
        ))


class DesktopAuth:
    def __init__(self, settings, notify, key_passphrase):
        self.settings = settings
        self.note = notify
        self.key_passphrase = key_passphrase

    def generate(self, staged):
        generate_key(staged, self.key_passphrase)

    def unlock(self, path, fingerprint):
        return _unlock_key(path, fingerprint, self.key_passphrase, self.note)

    def profile(self, state):
        names = ["host", "alias", "username", "initial_port", "bootstrap_user", "auth",
                 "bootstrap_key", "vpn_port", "panel_path", "remember"]
        if self.settings["remember"]:
            names.extend(["key_passphrase", self.provider_secret_name()])
        profile = {key: self.settings[key] for key in names if self.settings.get(key) is not None}
        if state.get("port_changes") and "inbound" in state.get("ports", {}):
            profile["vpn_port"] = state["ports"]["inbound"]
        if state.get("ssh_secured"):
            # The desktop hides the provider form once provisioning can only resume via the managed key.
            previous = state.get("desktop", {})
            for key in ("bootstrap_user", "initial_port", "auth", "bootstrap_key",
                        "bootstrap_password", "bootstrap_key_passphrase"):
                if key in previous and (key in names or self.settings["remember"]):
                    profile[key] = previous[key]
        return profile

    def provider_secret_name(self):
        return "bootstrap_password" if self.settings["auth"] == "password" else "bootstrap_key_passphrase"

    def bootstrap_options(self):
        common = ["NumberOfPasswordPrompts=1", "KbdInteractiveAuthentication=no", "IdentitiesOnly=yes",
                  "IdentityAgent=none", "GlobalKnownHostsFile=none"]
        if self.settings["auth"] == "password":
            if not self.settings["bootstrap_password"]:
                raise ValueError(tr(
                    "Введите пароль SSH, выданный провайдером.",
                    "Enter the SSH password supplied by your provider."
                ))
            return common + ["PreferredAuthentications=password", "PasswordAuthentication=yes", "PubkeyAuthentication=no"]
        if not Path(self.settings["bootstrap_key"]).is_file():
            raise ValueError(tr(
                "Выберите файл закрытого SSH-ключа провайдера.",
                "Select the provider's private SSH key file."
            ))
        return common + ["PreferredAuthentications=publickey", "PasswordAuthentication=no", "PubkeyAuthentication=yes"]

    def bootstrap_environment(self):
        mode = self.settings["auth"]
        secret = self.settings[self.provider_secret_name()]
        target = (self.settings["bootstrap_user"] + "@" + self.settings["host"]
                  if mode == "password" else self.settings["bootstrap_key"])
        return _askpass(mode, target, secret) if secret else contextlib.nullcontext(None)


def _settings(values):
    host = str(ipaddress.ip_address(values["host"]))
    alias = values["alias"]
    if not profiles.SAFE_ALIAS.fullmatch(alias):
        raise ValueError(tr("Недопустимый SSH-алиас.", "Invalid SSH alias."))
    username = profiles.validate_username(values["username"])
    bootstrap_user = values.get("bootstrap_user", "root")
    if not profiles.LOGIN.fullmatch(bootstrap_user):
        raise ValueError(tr("Недопустимый логин провайдера.", "Invalid provider username."))
    initial_port = values.get("initial_port", 22)
    app_ids = applications.planned_apps(values)
    options = {app: dict(opts) for app, opts in values.get("app_settings", {}).items()}
    for key in ("vpn_port", "panel_path"):
        if values.get(key) not in (None, ""):
            options.setdefault("3x-ui", {})[key] = values[key]
    options = installer.application_settings(app_ids, options, initial_port=initial_port)
    panel_options = options.get("3x-ui", {})
    if type(initial_port) is not int or not 1 <= initial_port <= 65535:
        raise ValueError(tr(
            "Начальный SSH-порт должен быть от 1 до 65535.",
            "The initial SSH port must be between 1 and 65535."
        ))
    mode = values.get("auth", "password")
    if mode not in ("key", "password"):
        raise ValueError(tr("Выберите способ входа провайдера.", "Choose a provider sign-in method."))
    key = values.get("bootstrap_key") if mode == "key" else None
    return dict(host=host, alias=alias, description=values.get("description"),
                username=username, initial_port=initial_port,
                bootstrap_user=bootstrap_user, auth=mode, bootstrap_key=str(Path(key).expanduser().absolute()) if key else "",
                bootstrap_password=_secret(values.get("bootstrap_password", "")) if mode == "password" else "",
                bootstrap_key_passphrase=_secret(values.get("bootstrap_key_passphrase", "")) if mode == "key" else "",
                key_passphrase=_secret(values.get("key_passphrase", "")), apps=list(app_ids), app_settings=options,
                vpn_port=panel_options.get("vpn_port"),
                speedtest=values.get("speedtest", applications.SPEEDTEST_APP in app_ids if "apps" in values else None),
                panel_path=panel_options.get("panel_path"),
                remember=values.get("remember") is True, resume=values.get("resume") is True)


def run_install(settings, progress, *, on_phase=None, guard=None):
    if os.name != "nt" and sys.platform != "linux":
        raise ValueError(tr(
            "Для установки из приложения требуется Windows или Linux с OpenSSH.",
            "Installation from the desktop app requires Windows or Linux with OpenSSH."
        ))
    values = _settings(settings)
    sshdir = Path.home() / ".ssh"
    sshdir.mkdir(mode=0o700, parents=True, exist_ok=True)
    private = sshdir / "vps-setup"
    private.mkdir(mode=0o700, exist_ok=True)
    with RunLog(private, values["alias"], progress, installation=True, on_phase=on_phase) as log:
        log.hide(values["bootstrap_password"], values["bootstrap_key_passphrase"], values["key_passphrase"])
        desktop = DesktopAuth(values, log.note, values["key_passphrase"])
        args = SimpleNamespace(**{k: values[k] for k in ("host", "alias", "description", "username", "initial_port",
                                                          "bootstrap_user", "bootstrap_key", "vpn_port", "panel_path",
                                                          "speedtest", "resume", "apps",
                                                          "app_settings")},
                               expected_installation=settings.get("expected_installation"), desktop=desktop,
                               server_recovery=settings.get("server_recovery"), recovery_plan=settings.get("recovery_plan"),
                               check_tcp=settings.get("check_tcp"),
                               configured_reboot=lambda notice: on_phase and on_phase("ask_reboot", notice),
                               confirm_recovery=lambda: on_phase("confirm", "preflight"))
        try:
            return installer.install(args, log, guard=guard)
        except Exception as exc:
            log.failed(exc)
            if log.ssh_denied and log.active_phase and log.active_phase[0] == "preflight":
                raise ValueError(tr(
                    "SSH отклонил вход. Проверьте логин провайдера, пароль или SSH-ключ и его кодовую фразу.",
                    "SSH sign-in was rejected. Check the provider username, password or SSH key and passphrase.",
                )) from None
            if isinstance(exc, KeyUnlockRequired):
                raise
            raise ValueError(log.clean(str(exc))) from None
