"""Qt forms for workstation setup and VPS management."""

import base64
import binascii
import ipaddress
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from PySide6.QtCore import QRegularExpression, Qt, QTimer, Signal
from PySide6.QtGui import QPixmap, QRegularExpressionValidator
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QFrame,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QPushButton,
    QScrollArea, QSizePolicy, QSpinBox, QStackedWidget, QVBoxLayout, QWidget,
)

from .. import applications, installer, profiles
from . import passwords
from ..server import vps_trojan
from ..server.setup_i18n import tr
from ..profiles import LOGIN, MAX_DESCRIPTION_LENGTH, SAFE_ALIAS, normalize_description, validate_username


def label(text="", role=None):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    if role:
        widget.setProperty("role", role)
    return widget


def wrap_name(text):
    # Plain Qt labels wrap at spaces only. Keep the actual alias untouched.
    return re.sub(r"[\w.-]{11,}", lambda token: "\u200b".join(token[0]), text)


def button(text, name, action=None, primary=False):
    widget = QPushButton(text)
    widget.setObjectName(name)
    if primary:
        widget.setProperty("primary", True)
    if action is not None:
        widget.clicked.connect(action)
    return widget


def line(value="", hint="", secret=False):
    widget = QLineEdit(str(value or ""))
    widget.setPlaceholderText(hint)
    if secret:
        widget.setEchoMode(QLineEdit.EchoMode.Password)
    return widget


def port_entry(value=0, empty=None):
    if empty is None:
        empty = tr("Автоматически", "Automatic")
    widget = QSpinBox()
    widget.setRange(0 if empty else 1, 65535)
    widget.setSpecialValueText(empty)
    widget.setValue(value or 0)
    return widget


def fields():
    form = QFormLayout()
    form.setHorizontalSpacing(18)
    form.setVerticalSpacing(10)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    form.setFormAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
    return form


class ApplicationChoices(QFrame):
    changed = Signal()

    def __init__(self, *, selected=(), installed=(), locked=(), values=None):
        super().__init__()
        self.setProperty("card", True)
        self.installed = set(installed)
        self.checks = {}
        self._editors = {}
        layout = QVBoxLayout(self)
        values = values or {}
        for app_id, module in applications.APPLICATIONS.items():
            name = module.name
            if app_id in self.installed:
                name = tr("{} · установлено", "{} · installed").format(name)
            check = QCheckBox(name)
            check.setObjectName("choose-" + app_id)
            if app_id == applications.DOCKER_APP:
                check.setText(name + tr(" (уже входит в 3x-ui)", " (included with 3x-ui)"))
            if app_id == applications.SPEEDTEST_APP:
                check.setToolTip(tr(
                    "Команда speedtest на VPS. Мастер проверит версию без измерения скорости. "
                    "При ошибке можно повторить установку позже.",
                    "Adds the speedtest command on the VPS. Setup checks the version without running a speed test. "
                    "You can retry a failed installation later.",
                ))
            recheck = app_id == applications.DOCKER_APP and app_id in self.installed
            if recheck:
                check.setText(tr("Проверить установленный Docker Engine и CLI", "Verify installed Docker Engine and CLI"))
            check.setChecked(app_id in selected or (app_id in self.installed and not recheck))
            check.setEnabled((app_id not in self.installed or recheck) and app_id not in locked)
            layout.addWidget(check)
            self.checks[app_id] = check
            self._editors[app_id] = {}
            if module.settings:
                group = QWidget()
                rows = fields()
                group.setLayout(rows)
                for option in module.settings:
                    value = values.get(app_id, {}).get(option.key)
                    editor = port_entry(value) if option.kind == "port" else line(value, option.hint)
                    editor.setObjectName(f"setting-{app_id}-{option.key}")
                    self._editors[app_id][option.key] = editor
                    rows.addRow(option.label, editor)
                layout.addWidget(group)
                group.setVisible(check.isChecked() and app_id not in self.installed)
                if app_id not in self.installed:
                    check.toggled.connect(group.setVisible)
            check.toggled.connect(self.changed)
        layout.addWidget(label(tr(
            "Разрешить проверки TCP с этого ПК (порты через запятую, необязательно)",
            "Allow TCP checks from this PC (optional comma-separated ports)")))
        self._endpoints = line("", "443, 8443")
        self._endpoints.setObjectName("approvedTcpPorts")
        layout.addWidget(self._endpoints)
        layout.addStretch()

    def copy_checks(self, source):
        self._endpoints.setText(source._endpoints.text())

    def approved_ports(self):
        try:
            return installer.availability.endpoints(self._endpoints.text())
        except ValueError:
            self._endpoints.setFocus()
            raise

    def selected(self):
        return [key for key, check in self.checks.items() if check.isChecked() and
                (key not in self.installed or key == applications.DOCKER_APP)]

    def values(self, ids):
        result = {}
        for app_id in ids:
            options = {}
            for key, editor in self._editors[app_id].items():
                value = editor.value() if isinstance(editor, QSpinBox) else editor.text().strip()
                if value:
                    options[key] = value
            result[app_id] = options
        return result

    def configure_panel_resume(self, *, port_allocated, path_saved, legacy_path_hint):
        panel = self._editors[applications.PANEL_APP]
        panel["vpn_port"].setEnabled(not port_allocated)
        path = panel["panel_path"]
        path.setReadOnly(path_saved)
        if legacy_path_hint:
            path.setPlaceholderText(tr("Путь из прежнего адреса панели", "Path from the previous panel URL"))

    def lock_saved_settings(self, app_ids, settings):
        for app_id in app_ids:
            saved = settings.get(app_id, {})
            for key, editor in self._editors[app_id].items():
                if key in saved:
                    editor.setEnabled(False)

    def focus_setting(self, app_id, key):
        self._editors[app_id][key].setFocus()


def saved_app_settings(state):
    values = {key: dict(options) for key, options in (state.get("app_settings") or {}).items()}
    panel = values.setdefault("3x-ui", {})
    for key, value in (("vpn_port", (state.get("ports") or {}).get("inbound") or state.get("vpn_port")),
                       ("panel_path", state.get("panel_path"))):
        if value:
            panel[key] = value
    return values


def endpoint_hint():
    return tr("Если IP изменился, получите новые ссылки и QR в разделе «Клиенты». "
              "Для домена обновите DNS вручную.",
              "If the IP changed, get updated links and QR codes under Clients. Update domain DNS manually.")


def summary(info):
    versions = ", ".join(f"{key} {value}" for key, value in info["versions"].items())
    text = tr("Источник · {}", "Source · {}").format(wrap_name(info["source"]))
    stamp = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=info["created"])
    created = stamp.strftime("%Y-%m-%d %H:%M UTC")
    text += f"\n{created} · {info['username']} · SSH {info['roles']['ssh']}"
    text += "\n" + (versions or tr("Только SSH", "SSH only"))
    if info["apps"].get("speedtest") == "failed":
        text += tr("\nSpeedtest не установлен.", "\nSpeedtest was not installed.")
    if "3x-ui" in info["apps"]:
        text += "\n" + tr("Входов {} · клиентов {}", "{} inbounds · {} clients").format(info["inbounds"], info["clients"])
        text += "\n" + (", ".join(f"{p}/{proto}" for p, proto in info["ports"]) or tr("Нет портов VPN", "No VPN ports"))
    else:
        text += "\n" + tr("Только сведения об установке. Данных панели нет.",
                          "Installation metadata only. No panel data.")
    if "docker" in info["apps"]:
        text += "\n" + tr("Контейнеры и тома пользователя не копируются.",
                          "User containers and volumes are excluded.")
    return text


class InstallForm(QWidget):
    submitted = Signal(dict)

    def __init__(self, profile=None, draft=None, recovery=None):
        super().__init__()
        self.recovery = recovery
        self.profile = profile or {}
        self.resume = bool(profile)
        self.secured = bool(self.profile.get("ssh_secured"))
        self.cutover = bool(self.profile.get("cutover") or self.profile.get("verified"))
        options = dict(draft or {})
        options.update(self.profile.get("desktop") or {})
        for key in ("host", "alias", "description", "username", "panel_path", "vpn_port"):
            if self.profile.get(key) is not None:
                options[key] = self.profile[key]
        ports = self.profile.get("ports") or {}
        if ports.get("inbound"):
            options["vpn_port"] = ports["inbound"]

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        resume_text = tr("Продолжить установку", "Resume installation")
        title = resume_text if self.resume else tr("Настроить новый VPS", "Set up a new VPS")
        if recovery:
            title = tr("Восстановление на новом VPS", "Restore to a new VPS")
        layout.addWidget(label(title, "title"))
        self.caption = label("", "muted")
        layout.addWidget(self.caption)
        self.steps = QStackedWidget()
        layout.addWidget(self.steps)
        self.message = label("", "error")
        self.message.hide()
        layout.addWidget(self.message)
        actions = QHBoxLayout()
        layout.addLayout(actions)
        self.back = button(tr("Назад", "Back"), "previousStep", lambda: self.set_step(self.steps.currentIndex() - 1))
        actions.addWidget(self.back)
        actions.addStretch()
        self.next = button(tr("Далее", "Next"), "nextStep", self.advance, True)
        start_text = resume_text if self.resume else tr("Начать установку", "Start installation")
        self.start = button(start_text, "startInstall", self.submit, True)
        actions.addWidget(self.next)
        actions.addWidget(self.start)
        layout.addStretch()

        connection = QFrame()
        connection.setProperty("card", True)
        first = QVBoxLayout(connection)
        first.setSpacing(14)
        self.provider = fields()
        first.addLayout(self.provider)
        self.host = line(options.get("host"), "192.0.2.24")
        self.alias = line(options.get("alias"), "my-vps")
        self.description = line(options.get("description"), tr(
            "Необязательно, до {limit} символов",
            "Optional, up to {limit} characters"
        ).format(limit=MAX_DESCRIPTION_LENGTH))
        self.description.setValidator(QRegularExpressionValidator(
            QRegularExpression(f".{{0,{MAX_DESCRIPTION_LENGTH}}}"), self.description
        ))
        self.host.setReadOnly(self.resume)
        self.alias.setReadOnly(self.resume)
        self.provider.addRow(tr("IP-адрес VPS *", "VPS IP address *"), self.host)
        self.provider.addRow(tr("Алиас на этом ПК *", "Alias on this PC *"), self.alias)
        self.provider.addRow(tr("Описание", "Description"), self.description)

        self.bootstrap_user = line(options.get("bootstrap_user") or "root")
        self.initial_port = port_entry(options.get("initial_port") or 22, empty="")
        self.auth = QComboBox()
        self.auth.addItem(tr("Пароль провайдера", "Provider password"), "password")
        self.auth.addItem(tr("Файл SSH-ключа", "SSH key file"), "key")
        self.auth.setCurrentIndex(1 if options.get("auth") == "key" else 0)
        self.password = line(options.get("bootstrap_password"), secret=True)
        key_field = QWidget()
        key_layout = QHBoxLayout(key_field)
        key_layout.setContentsMargins(0, 0, 0, 0)
        self.key_path = line(options.get("bootstrap_key"), tr("Путь к закрытому ключу", "Path to private key"))
        key_layout.addWidget(self.key_path, 1)
        key_layout.addWidget(button(tr("Обзор…", "Browse…"), "browseKey", self.browse_key))
        protected_hint = tr("Если ключ защищён", "If the key is protected")
        self.provider_phrase = line(options.get("bootstrap_key_passphrase"), protected_hint, True)
        self.provider.addRow(tr("Логин провайдера *", "Provider username *"), self.bootstrap_user)
        self.provider.addRow(tr("Текущий SSH-порт *", "Current SSH port *"), self.initial_port)
        self.provider.addRow(tr("Способ входа *", "Sign-in method *"), self.auth)
        required = "" if self.cutover or self.secured else " *"
        self.provider.addRow(tr("Пароль провайдера", "Provider password") + required, self.password)
        self.provider.addRow(tr("Файл ключа", "Key file") + required, key_field)
        self.provider.addRow(tr("Фраза ключа провайдера", "Provider key passphrase"), self.provider_phrase)
        self.key_field = key_field
        if self.secured:
            for field in (self.bootstrap_user, self.initial_port, self.auth):
                self.provider.setRowVisible(field, False)
            first.addWidget(label(tr(
                "Вход по новому SSH-ключу подтверждён. Мастер продолжит через сохранённый доступ.",
                "The new SSH key has been verified. Setup will continue using the saved connection."
            ), "hint"))
        elif self.cutover:
            first.addWidget(label(tr(
                "Мастер сначала проверит новый ключ. Для запасного входа можно указать доступ провайдера.",
                "Setup will check the new key first. You can enter the provider credentials as a fallback."
            ), "hint"))
        first.addWidget(label(tr("* Обязательное поле", "* Required field"), "muted"))
        first.addStretch()
        self.auth.currentIndexChanged.connect(self.show_auth)
        self.show_auth()
        self.steps.addWidget(connection)
        if recovery:
            self.provider.setRowVisible(self.alias, False)
            self.provider.setRowVisible(self.description, False)
            first.insertWidget(0, label(summary(recovery.info), "hint"))
            if self.cutover:
                self.next.setText(tr("Продолжить восстановление", "Resume restore"))
            else:
                self.next.setText(tr("Проверить VPS", "Check VPS"))
                first.insertWidget(1, label(tr(
                    "Только для чистого VPS. Сверьте адрес у провайдера. Проверка закрепит ключ сервера, "
                    "сохранит профиль и подготовит пакеты. Перед сменой доступа потребуется подтверждение.",
                    "Clean VPS only. Verify the provider address. Setup pins the host key, saves a profile and "
                    "prepares packages. Confirm the plan before access changes."), "muted"))
            self.set_step(0)
            return

        settings = QFrame()
        settings.setProperty("card", True)
        second = QVBoxLayout(settings)
        second.setSpacing(14)
        account = fields()
        second.addLayout(account)
        self.username = line(options.get("username"), tr("Например, vpsuser", "For example, vpsuser"))
        self.username.setReadOnly(self.resume)
        phrase_hint = protected_hint if self.resume else tr("Необязательно", "Optional")
        self.key_phrase = line(options.get("key_passphrase"), phrase_hint, True)
        account.addRow(tr("Логин ОС *", "OS username *"), self.username)
        phrase_title = (tr("Фраза SSH-ключа VPS", "VPS SSH key passphrase") if self.resume
                        else tr("Фраза нового SSH-ключа", "New SSH key passphrase"))
        account.addRow(phrase_title, self.key_phrase)
        self.remember = QCheckBox(tr(
            "Запомнить пароли и кодовые фразы на этом ПК",
            "Remember passwords and passphrases on this PC"
        ))
        storage = (tr("Ключ шифрования хранится в вашей системной связке ключей Linux.",
                      "The encryption key is stored in your Linux desktop keyring.")
                   if sys.platform.startswith("linux") else
                   tr("Windows шифрует профиль для вашей учётной записи.",
                      "Windows encrypts the profile for your user account."))
        self.remember.setToolTip(
            tr(
                "<p>Мастер сохранит в профиле этого VPS пароль провайдера или кодовую фразу его SSH-ключа, "
                "а также фразу нового SSH-ключа. {storage}</p><p>Если "
                "установка прервётся, откройте тот же профиль и нажмите «Продолжить установку». Мастер "
                "подставит сохранённые данные для входа. При следующих подключениях приложение также сможет "
                "разблокировать новый ключ. В новом профиле с тем же IP поля заполняются заново.</p><p>При "
                "снятой галочке введённые пароли и фразы остаются только в памяти для кнопки "
                "«Повторить установку» до завершения установки или выхода с этого экрана. Созданные мастером "
                "пароли root, пользователя ОС и выбранных приложений сохраняются в профиле при любом "
                "выборе.</p>",
                "<p>Setup saves the provider password or SSH key passphrase and the new SSH key "
                "passphrase in this VPS profile. {storage}</p><p>If setup is "
                "interrupted, open the same profile and select “Resume installation”. Setup will fill in "
                "the saved credentials and can unlock the new key for future connections. A new profile "
                "with the same IP address needs its own credentials.</p><p>If you leave this box unchecked, "
                "entered passwords and passphrases stay in memory only for “Retry installation” until setup "
                "finishes or you leave the progress screen. The profile always stores the passwords "
                "generated for root, the OS user and selected applications.</p>"
            ).format(storage=storage)
        )
        self.remember.setChecked(bool(options.get("remember")))
        second.addWidget(self.remember)
        second.addWidget(label(tr(
            "При первом подключении мастер сохранит ключ сервера. Если сохранённый ключ изменится, "
            "соединение остановится. После обновления ОС мастер автоматически перезагрузит новый VPS.",
            "Setup saves the server's host key on the first connection. If the saved key changes, the "
            "connection will stop. Setup automatically reboots the new VPS after the OS update."
        ), "hint"))
        second.addWidget(label(tr("* Обязательное поле", "* Required field"), "muted"))
        second.addStretch()
        self.steps.addWidget(settings)
        selected = options.get("apps", applications.planned_apps(self.profile) if self.resume else ())
        locked = set(applications.APPLICATIONS) - {applications.SPEEDTEST_APP} if self.resume else ()
        self.applications = ApplicationChoices(selected=selected, locked=locked,
                                               values=saved_app_settings({**options, **self.profile}))
        self.applications.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        # The other steps size the navigation area. Long application lists scroll within it.
        scroll.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Ignored)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(self.applications)
        self.steps.addWidget(scroll)
        if self.resume and applications.PANEL_APP in selected:
            path_saved = bool(self.profile.get("panel_path"))
            self.applications.configure_panel_resume(port_allocated=bool(ports.get("inbound")), path_saved=path_saved,
                                                     legacy_path_hint="apps" not in self.profile and not path_saved)
        self.set_step(0)

    def retranslated(self):
        draft = None if self.recovery else {"apps": self.applications.selected(),
                                            "app_settings": self.applications.values(self.applications.checks)}
        form = InstallForm(self.profile, draft, self.recovery)
        # A draft can contain blank or partially typed values, including both provider sign-in methods.
        for name in ("host", "alias", "description", "bootstrap_user", "password", "key_path", "provider_phrase",
                     "username", "key_phrase"):
            if self.recovery and name in ("username", "key_phrase"):
                continue
            source, target = getattr(self, name), getattr(form, name)
            target.setText(source.text())
            target.setCursorPosition(source.cursorPosition())
        form.auth.setCurrentIndex(self.auth.currentIndex())
        form.initial_port.setValue(self.initial_port.value())
        if not self.recovery:
            form.applications.copy_checks(self.applications)
            form.remember.setChecked(self.remember.isChecked())
        step = self.steps.currentIndex()
        form.set_step(step)
        if not self.message.isHidden():
            # Regenerate a visible validation message in the chosen language before connecting submitted.
            if step < 2:
                form.advance()
                if form.steps.currentIndex() != step:
                    form.set_step(step)
            else:
                form.submit()
        return form

    def set_step(self, index):
        self.message.hide()
        self.steps.setCurrentIndex(index)
        if self.recovery:
            self.back.hide()
            self.start.hide()
            self.caption.setText(tr("Доступ к целевому VPS", "Target VPS access"))
            return
        self.caption.setText((tr("Шаг 1 из 3 · Подключение к VPS", "Step 1 of 3 · Connect to the VPS"),
                              tr("Шаг 2 из 3 · Учётная запись", "Step 2 of 3 · Account"),
                              tr("Шаг 3 из 3 · Приложения", "Step 3 of 3 · Applications"))[index])
        self.back.setVisible(index > 0)
        self.next.setVisible(index < 2)
        self.start.setVisible(index == 2)

    def show_auth(self):
        key = self.auth.currentData() == "key"
        self.provider.setRowVisible(self.password, not self.secured and not key)
        self.provider.setRowVisible(self.key_field, not self.secured and key)
        self.provider.setRowVisible(self.provider_phrase, not self.secured and key)

    def browse_key(self):
        path, _ = QFileDialog.getOpenFileName(self, tr("Закрытый ключ провайдера", "Provider private key"),
                                              self.key_path.text() or str(Path.home() / ".ssh"),
                                              options=QFileDialog.Option.DontUseNativeDialog)
        if path:
            self.key_path.setText(path)

    def show_error(self, message):
        self.message.setText(message)
        self.message.show()

    def invalid(self, field, message):
        self.show_error(message)
        field.setFocus()

    def advance(self):
        if not self.recovery and self.steps.currentIndex() == 1:
            name = self.username.text().strip()
            try:
                validate_username(name)
            except ValueError as error:
                return self.invalid(self.username, str(error))
            if not self.resume and name == self.bootstrap_user.text().strip():
                return self.invalid(self.username, tr(
                    "Выберите логин, отличный от логина провайдера.",
                    "Choose a username different from the provider username."
                ))
            self.set_step(2)
            return
        try:
            ipaddress.ip_address(self.host.text().strip())
        except ValueError:
            return self.invalid(self.host, tr(
                "Введите IPv4- или IPv6-адрес сервера.",
                "Enter the server's IPv4 or IPv6 address."
            ))
        if self.recovery and not self.resume:
            address = str(ipaddress.ip_address(self.host.text().strip()))
            self.alias.setText("vps-" + address.replace(":", "-").replace(".", "-"))
        if not SAFE_ALIAS.fullmatch(self.alias.text().strip()):
            return self.invalid(self.alias, tr(
                "Укажите SSH-алиас, например my-vps.",
                "Enter an SSH alias, for example my-vps."
            ))
        try:
            self.description.setText(normalize_description(self.description.text()))
        except ValueError as error:
            return self.invalid(self.description, str(error))
        if not self.secured:
            if not LOGIN.fullmatch(self.bootstrap_user.text().strip()):
                return self.invalid(self.bootstrap_user, tr(
                    "Укажите логин провайдера, например root.",
                    "Enter the provider username, for example root."
                ))
            if self.auth.currentData() == "password":
                if not self.cutover and not self.password.text():
                    return self.invalid(self.password, tr("Введите пароль провайдера.", "Enter the provider password."))
            else:
                path = self.key_path.text().strip()
                if (path or not self.cutover) and not Path(path).is_file():
                    return self.invalid(self.key_path, tr(
                        "Выберите существующий файл закрытого ключа.",
                        "Select an existing private key file."
                    ))
        if self.recovery:
            if not self.resume and self.bootstrap_user.text().strip() == self.recovery.info["username"]:
                return self.invalid(self.bootstrap_user, tr(
                    "Логин провайдера совпадает с логином из копии. Используйте root или другой вход с sudo.",
                    "Provider and archived usernames match. Use root or another account with passwordless sudo."))
            if any(port == self.initial_port.value() for port, _ in self.recovery.info["ports"]):
                return self.invalid(self.initial_port, tr("Этот SSH-порт нужен для VPN. Проверьте настройки провайдера.",
                                                          "VPN uses this SSH port. Check the provider settings."))
            self.submit()
            return
        self.set_step(1)
        self.username.setFocus()

    def submit(self):
        if self.recovery:
            info = self.recovery.info
            selected = list(applications.parse_app_ids(list(info["apps"])))
            port = info["roles"]["inbound"]
            options = {"3x-ui": {"vpn_port": port}} if (port, "tcp") in info["ports"] else {}
            return self.send(info["username"], selected, options)
        selected = self.applications.selected()
        options = self.applications.values(selected)
        if self.resume and "apps" not in self.profile and "3x-ui" in selected:
            if not options["3x-ui"].get("panel_path") and "panel_path" not in self.profile:
                self.show_error(tr(
                    "Введите путь из прежнего адреса панели после номера порта.",
                    "Enter the path after the port number in the previous panel URL."
                ))
                self.applications.focus_setting(applications.PANEL_APP, "panel_path")
                return
        try:
            options = installer.application_settings(selected, options, initial_port=self.initial_port.value())
        except ValueError as error:
            return self.invalid(self.applications, str(error))
        self.send(self.username.text().strip(), selected, options)

    def send(self, username, selected, options):
        auth = self.auth.currentData()
        provider_key = auth == "key"
        remember = not self.recovery and self.remember.isChecked()
        include_secret = not self.secured or remember
        try:
            checks = () if self.recovery else self.applications.approved_ports()
        except ValueError as error:
            return self.invalid(self.applications, str(error))
        self.submitted.emit({
            **({"check_tcp": checks} if checks else {}),
            "host": self.host.text().strip(), "alias": self.alias.text().strip(),
            "description": self.description.text(), "username": username,
            "initial_port": self.initial_port.value(), "bootstrap_user": self.bootstrap_user.text().strip(), "auth": auth,
            "bootstrap_key": self.key_path.text().strip() if provider_key else "",
            "bootstrap_password": self.password.text() if auth == "password" and include_secret else "",
            "bootstrap_key_passphrase": self.provider_phrase.text() if provider_key and include_secret else "",
            "key_passphrase": "" if self.recovery else self.key_phrase.text(), "apps": selected, "app_settings": options,
            **({"recovery": self.recovery} if self.recovery else {}),
            **options.get("3x-ui", {}),
            "remember": remember, "resume": self.resume,
            "expected_installation": self.profile.get("installation"),
        })


def fit_window(window):
    """Keep the entire frame on the current monitor, including its decorations."""
    area = window.screen().availableGeometry().adjusted(8, 8, -8, -8)
    border = window.frameGeometry().size() - window.size()
    available = area.size() - border
    window.setMinimumSize(window.minimumSize().boundedTo(available))
    window.resize(window.size().boundedTo(available))
    frame = window.frameGeometry()
    if not area.contains(frame):
        window.move(max(area.left(), min(frame.left(), area.right() - frame.width() + 1)),
                    max(area.top(), min(frame.top(), area.bottom() - frame.height() + 1)))


class FormDialog(QDialog):
    def __init__(self, parent, title, *, scrollable=True):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(420)
        self.outer = QVBoxLayout(self)
        self.outer.setContentsMargins(22, 18, 22, 18)
        self.outer.setSpacing(12)
        self.outer.addWidget(label(title, "section"))
        self.body = self.outer
        if scrollable:
            self.form_scroll = QScrollArea()
            self.form_scroll.setWidgetResizable(True)
            inner = QWidget()
            inner.setObjectName("scrollBody")
            self.body = QVBoxLayout(inner)
            self.body.setContentsMargins(0, 0, 0, 0)
            self.body.setSpacing(self.outer.spacing())
            self.form_scroll.setWidget(inner)
            self.outer.addWidget(self.form_scroll, 1)

    def showEvent(self, event):
        super().showEvent(event)
        self.fit_form()

    def fit_form(self):
        if self.body is not self.outer:
            margins = self.outer.contentsMargins()
            width = self.width() - margins.left() - margins.right()
            self.body.activate()
            fixed = self.outer.minimumSize().height() - self.form_scroll.minimumSizeHint().height()
            # A QR code without wrapping notes has no height-for-width calculation.
            height = self.body.totalHeightForWidth(width)
            if height < 0:
                height = self.body.sizeHint().height()
            self.resize(self.width(), fixed + height)
        fit_window(self)

    def validation_error(self, message):
        self.error.setText(message)
        self.error.show()
        self.fit_form()
        QTimer.singleShot(0, self, lambda: self.form_scroll.ensureWidgetVisible(self.error))

    def add_buttons(self, submit, validate=None):
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(button(tr("Отмена", "Cancel"), "cancel", self.reject))
        self.submit = button(submit, "submit", validate or self.accept, True)
        self.submit.setDefault(True)
        row.addWidget(self.submit)
        self.outer.addLayout(row)
        return row

    @classmethod
    def unlock(cls, parent, alias):
        form = cls(parent, tr("Разблокировать SSH-ключ", "Unlock SSH key"))
        form.body.addWidget(label(tr(
            "Введите кодовую фразу ключа профиля {alias}.",
            "Enter the SSH key passphrase for profile {alias}."
        ).format(alias=wrap_name(alias))))
        phrase = line(secret=True)
        phrase.setAccessibleName(tr("Кодовая фраза SSH-ключа", "SSH key passphrase"))
        form.body.addWidget(phrase)
        form.add_buttons(tr("Разблокировать", "Unlock"))
        form.submit.setEnabled(False)
        phrase.textChanged.connect(lambda value: form.submit.setEnabled(bool(value)))
        return form, phrase


def password_title(state):
    if "password_change" in state:
        return tr("Завершить смену пароля", "Finish password change")
    return tr("Сменить пароль на VPS", "Change password on VPS")


class PasswordDialog(FormDialog):
    def __init__(self, parent, state):
        super().__init__(parent, password_title(state))
        self.state = state
        pending = state.get("password_change")
        self.body.addWidget(label(tr(
            "Пароль выбранной учётной записи изменится на сервере {}. После проверки входа приложение "
            "сохранит его на этом ПК. Остальные пароли и SSH-ключ останутся прежними.",
            "This changes the selected account password on {}. After verifying sign-in, the app saves "
            "the password on this PC. Other passwords and the SSH key stay the same."
        ).format(wrap_name(state["alias"]))))
        rows = fields()
        self.account = QComboBox()
        self.account.setObjectName("passwordAccount")
        self.account.addItem(tr("Пользователь ОС", "OS user") + " · " + state["username"], "user_password")
        self.account.addItem(tr("Администратор ОС · root", "OS administrator · root"), "root")
        if applications.PANEL_APP in applications.installed_apps(state):
            self.account.addItem("3x-ui · " + state["username"], "panel_password")
        rows.addRow(tr("Учётная запись", "Account"), self.account)
        self.body.addLayout(rows)
        if pending:
            self.account.setCurrentIndex(self.account.findData(pending["target"]))
            self.account.setEnabled(False)
            self.body.addWidget(label(tr(
                "Смена пароля прервалась. Приложение проверит сохранённый новый пароль и при необходимости "
                "завершит смену на сервере.",
                "The change was interrupted. The app will check the saved new password and complete the "
                "change on the server if needed."
            ), "hint"))
            self.add_buttons(tr("Проверить и завершить", "Verify and finish"))
        else:
            self.password = line(secret=True)
            self.repeat = line(secret=True)
            for title, field in ((tr("Новый пароль", "New password"), self.password),
                                 (tr("Повторите пароль", "Repeat password"), self.repeat)):
                field.setAccessibleName(title)
                rows.addRow(title, field)
                field.textChanged.connect(self.update_submit)
            self.body.addWidget(label(tr(
                "От 12 до 64 печатных символов ASCII без пробелов и двоеточия.",
                "Use 12 to 64 printable ASCII characters without spaces or colons."
            ), "muted"))
            self.body.addWidget(button(tr("Сгенерировать пароль", "Generate password"), "generatePassword",
                                       self.generate))
            self.error = label("", "error")
            self.error.hide()
            self.body.addWidget(self.error)
            self.add_buttons(tr("Сменить на VPS", "Change on VPS"), self.validate)
            self.account.currentIndexChanged.connect(self.reset_password)
            self.update_submit()
        self.resize(510, self.height())

    def values(self):
        if "password_change" in self.state:
            change = self.state["password_change"]
            return change["target"], change["password"]
        return self.account.currentData(), self.password.text()

    def reset_password(self):
        self.password.clear()
        self.repeat.clear()

    def generate(self):
        value = profiles.password()
        self.password.setText(value)
        self.repeat.setText(value)

    def update_submit(self):
        self.error.hide()
        self.submit.setEnabled(bool(self.password.text() and self.repeat.text()))

    def validate(self):
        try:
            if self.password.text() != self.repeat.text():
                raise ValueError(tr("Пароли не совпадают.", "Passwords do not match."))
            passwords.validate(self.state, self.account.currentData(), self.password.text())
        except ValueError as error:
            self.validation_error(str(error))
            return
        self.accept()


def panel_access_title():
    return tr("Изменить данные подключения к 3x-ui", "Update 3x-ui connection details")


class PanelAccessDialog(FormDialog):
    def __init__(self, parent, alias):
        super().__init__(parent, panel_access_title())
        self.body.addWidget(label(tr(
            "Укажите данные, которые уже изменили в 3x-ui на {}. Пустое поле сохранит прежнее значение. "
            "Настройки панели не изменятся.",
            "Enter the details you already changed in 3x-ui on {}. Leave either field blank to keep its saved "
            "value. Panel settings will stay unchanged."
        ).format(alias)))
        rows = fields()
        self.password = line(secret=True)
        self.path = line(hint="/example/", secret=True)
        for title, field in ((tr("Пароль 3x-ui", "3x-ui password"), self.password),
                             (tr("Путь панели", "Panel path"), self.path)):
            field.setAccessibleName(title)
            rows.addRow(title, field)
            field.textChanged.connect(self.update_submit)
        self.body.addLayout(rows)
        self.add_buttons(tr("Проверить и сохранить", "Verify and save"))
        self.resize(490, self.height())
        self.update_submit()

    def update_submit(self):
        self.submit.setEnabled(bool(self.password.text() or self.path.text()))


class AddApplicationsDialog(FormDialog):
    def __init__(self, parent, state, *, installed=None):
        super().__init__(parent, tr("Добавить приложения", "Add applications"))
        if installed is None:
            installed = applications.installed_apps(state)
        pending = [app for app in applications.planned_apps(state)
                   if app not in installed and app != applications.SPEEDTEST_APP]
        settings = saved_app_settings(state)
        self.applications = ApplicationChoices(selected=pending, installed=installed, locked=pending, values=settings)
        self.body.addWidget(self.applications)
        self.error = label("", "error")
        self.error.hide()
        self.body.addWidget(self.error)
        self.ssh_port = state["ports"]["ssh"]
        self.add_buttons(tr("Установить", "Install"), self.validate)
        self.applications.changed.connect(self.update_submit)
        self.update_submit()
        self.applications.lock_saved_settings(pending, settings)

    def update_submit(self):
        self.submit.setEnabled(bool(self.applications.selected()))
        if self.isVisible():
            self.fit_form()

    def validate(self):
        self.requested = self.applications.selected()
        try:
            self.check_tcp = self.applications.approved_ports()
            self.options = installer.application_settings(self.requested, self.applications.values(self.requested),
                                                          initial_port=self.ssh_port)
        except ValueError as error:
            self.validation_error(str(error))
            return
        self.accept()


def inbound_title(inbound):
    parts = [inbound["protocol"], str(inbound["port"])]
    if inbound.get("remark"):
        parts.append(inbound["remark"])
    if inbound.get("node"):
        parts.append(tr("узел {node}", "node {node}").format(node=inbound["node"]))
    return " · ".join(parts)


class ClientDialog(FormDialog):
    def __init__(self, parent, available, existing=None):
        title = (tr("Привязать клиента к входам", "Attach client to inbounds") if existing
                 else tr("Добавить клиента", "Add client"))
        super().__init__(parent, title)
        form = fields()
        self.name = line(existing, tr("Автоматически · client, client2…", "Automatic · client, client2…"))
        self.name.setReadOnly(existing is not None)
        form.addRow(tr("Имя клиента", "Client name"), self.name)
        self.body.addLayout(form)
        self.body.addWidget(label(tr("Выберите один или несколько входов", "Select one or more inbounds")))
        self.inbounds = QListWidget()
        self.inbounds.setAlternatingRowColors(True)
        for inbound in available:
            title = inbound_title(inbound)
            if "id" in inbound:
                title += f"  (ID {inbound['id']})"
            item = QListWidgetItem(title)
            item.setData(Qt.ItemDataRole.UserRole, inbound)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Unchecked)
            self.inbounds.addItem(item)
        self.body.addWidget(self.inbounds)
        self.add_buttons(tr("Привязать", "Attach") if existing else tr("Добавить", "Add"))
        self.inbounds.itemChanged.connect(self.update_submit)
        self.update_submit()

    def targets(self):
        items = (self.inbounds.item(i) for i in range(self.inbounds.count()))
        selected = [item.data(Qt.ItemDataRole.UserRole) for item in items
                    if item.checkState() == Qt.CheckState.Checked]
        if not selected:
            return {}
        if all(type(entry.get("id")) is int for entry in selected):
            return {"inbound_ids": [entry["id"] for entry in selected]}
        return {"ports": [entry["port"] for entry in selected]}

    def update_submit(self):
        self.submit.setEnabled(bool(self.targets()))


class PortDialog(FormDialog):
    def __init__(self, parent, closing=None):
        title = tr("Закрыть порт", "Close port") if closing else tr("Открыть порт", "Open port")
        super().__init__(parent, title)
        self.closing = closing
        if closing:
            self.body.addWidget(label(tr(
                "Закрыть {port}/{protocol}? Внешние подключения через этот порт перестанут работать. "
                "Перезапуск контейнера может кратко прервать и другие VPN-соединения.",
                "Close {port}/{protocol}? External connections through this port will stop working. "
                "Restarting the container may briefly interrupt other VPN connections."
            ).format(port=closing["port"], protocol=closing["protocol"])))
        else:
            form = fields()
            self.port = port_entry(empty=tr("Укажите порт", "Enter a port"))
            self.protocol = QComboBox()
            self.protocol.addItems(["TCP", "UDP"])
            form.addRow(tr("Порт", "Port"), self.port)
            form.addRow(tr("Протокол", "Protocol"), self.protocol)
            self.body.addLayout(form)
            self.body.addWidget(label(tr(
                "Порт станет доступен извне. При изменении публикаций возможно краткое прерывание "
                "VPN-соединений.",
                "The port will be accessible from outside the VPS. Changing published ports may briefly "
                "interrupt VPN connections."
            ), "hint"))
        self.add_buttons(title)
        if not closing:
            self.submit.setEnabled(False)
            self.port.valueChanged.connect(lambda value: self.submit.setEnabled(value > 0))

    def parameters(self):
        return self.closing or {"port": self.port.value(), "protocol": self.protocol.currentText().lower()}


class TrojanDialog(FormDialog):
    def __init__(self, parent):
        super().__init__(parent, tr("Создать вход Trojan", "Create Trojan inbound"))
        form = fields()
        self.port = port_entry()
        self.public_ip = line(hint=tr("Использовать адрес VPS", "Use the VPS address"))
        self.routes = QComboBox()
        self.routes.setObjectName("routePreset")
        for name, preset in vps_trojan.ROUTE_CHOICES.items():
            self.routes.addItem(preset.name if preset else tr("Не добавлять", "None"), name)
        self.routes.setCurrentIndex(self.routes.findData(vps_trojan.default_routes()))
        form.addRow(tr("Порт, TCP", "Port, TCP"), self.port)
        form.addRow(tr("Публичный IP", "Public IP"), self.public_ip)
        form.addRow(tr("Маршруты панели", "Panel routing"), self.routes)
        self.body.addLayout(form)
        self.route_hint = label(role="hint")
        self.body.addWidget(self.route_hint)
        self.body.addWidget(label(tr(
            "В режиме «Автоматически» мастер использует первый VPN-порт. Если на нём уже есть вход, мастер "
            "выберет случайный свободный TCP-порт. Публикация нового порта может кратковременно прервать "
            "действующие VPN-соединения.",
            "Automatic mode uses the first VPN port. If it already has an inbound, setup chooses a random "
            "free TCP port. Publishing a new port may briefly interrupt existing VPN connections."
        ), "hint"))
        self.error = label("", "error")
        self.error.hide()
        self.body.addWidget(self.error)
        self.add_buttons(tr("Создать", "Create"), self.validate)
        self.routes.currentIndexChanged.connect(self.update_route_hint)
        self.update_route_hint()

    def update_route_hint(self):
        preset = vps_trojan.ROUTE_CHOICES.get(self.routes.currentData())
        description = tr(*preset.description) if preset else ""
        self.route_hint.setText(description)
        self.route_hint.setVisible(bool(description))
        if self.isVisible():
            self.fit_form()

    def validate(self):
        address = self.public_ip.text().strip()
        if address:
            try:
                ipaddress.ip_address(address)
            except ValueError:
                self.validation_error(tr("Введите IPv4- или IPv6-адрес.", "Enter an IPv4 or IPv6 address."))
                return
        self.accept()

    def parameters(self):
        return {"port": self.port.value() or None, "public_ip": self.public_ip.text().strip() or None,
                "routes": self.routes.currentData()}


class LinksDialog(FormDialog):
    def __init__(self, parent, links, notes, *, title=None):
        super().__init__(parent, title or tr("Ссылки и QR-коды", "Links and QR codes"))
        self.links = links
        self.setMinimumWidth(450)
        if links:
            self.choices = QComboBox()
            for entry in links:
                self.choices.addItem(entry["label"])
            self.body.addWidget(self.choices)
            self.qr = label()
            self.qr.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.body.addWidget(self.qr)
            self.url = line()
            self.url.setReadOnly(True)
            self.body.addWidget(self.url)
            self.copy = button(tr("Скопировать ссылку", "Copy link"), "copyLink", self.copy_link)
            self.body.addWidget(self.copy)
            self.choices.currentIndexChanged.connect(self.show_link)
            self.show_link(0)
        if notes:
            self.body.addWidget(label("\n".join(notes), "hint"))
        close = button(tr("Закрыть", "Close"), "closeLinks", self.accept)
        self.outer.addWidget(close, 0, Qt.AlignmentFlag.AlignRight)

    def show_link(self, index):
        entry = self.links[index]
        self.url.setText(entry["url"])
        self.url.setCursorPosition(0)
        self.copy.setText(tr("Скопировать ссылку", "Copy link"))
        try:
            data = base64.b64decode(entry.get("qr") or "", validate=True)
        except (ValueError, binascii.Error):
            data = b""
        picture = QPixmap()
        if data and picture.loadFromData(data, "PNG"):
            span = max(picture.width(), picture.height())
            limit = min(336, max(112, self.screen().availableGeometry().height() - 280))
            side = min(limit, span * max(1, limit // span))
            self.qr.setPixmap(picture.scaled(side, side, Qt.AspectRatioMode.KeepAspectRatio,
                                             Qt.TransformationMode.FastTransformation))
        else:
            self.qr.setText(tr("QR-код недоступен", "QR code unavailable"))

    def copy_link(self):
        QApplication.clipboard().setText(self.url.text())
        self.copy.setText(tr("Скопировано", "Copied"))
