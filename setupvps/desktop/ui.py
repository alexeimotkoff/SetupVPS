"""Native SetupVPS window. Remote work runs outside the GUI thread."""

import sys
import threading

from PySide6.QtCore import (
    QLibraryInfo, QLocale, QPersistentModelIndex, QSettings, QSignalBlocker, QSize,
    Qt, QThread, QTime, QTimer, QTranslator, Signal, Slot,
)
from PySide6.QtGui import QActionGroup
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox, QProgressBar,
    QScrollArea, QSizePolicy, QStyledItemDelegate, QTableWidget, QTableWidgetItem, QTabWidget,
    QVBoxLayout, QWidget,
)

from .. import applications
from .backup import ServerActions, ServerDialog, SetupChoice, create_title, profile_caption
from .backend import DesktopBackend, SNAPSHOT_RETRY_DELAY, UnconfirmedResult, validate_snapshot
from .install import InstallRequest, KeyUnlockRequired, install_phases, install_progress
from . import send_windows_notification
from .forms import (
    AddApplicationsDialog, ClientDialog, FormDialog, InstallForm, LinksDialog, PortDialog, TrojanDialog, button,
    PanelAccessDialog, PasswordDialog, endpoint_hint, fields, inbound_title, label, line, panel_access_title, password_title, wrap_name,
)
from . import health
from .widgets import IconButton, InstallLog, ProfileBusyOverlay
from ..server.setup_i18n import get_language, set_language, system_language, tr
from ..installer import speedtest_warning
from ..server.vps_delete import inbound_deletion_impact


def themes():
    return {"system": (tr("Системная", "System"), "system"),
            "light": (tr("Светлая", "Light"), "sun"),
            "dark": (tr("Тёмная", "Dark"), "moon")}


def apply_language(preference):
    code = preference if preference in ("ru", "en") else system_language()
    set_language(code)
    app = QApplication.instance()
    if getattr(app, "_setupvps_qt_language", None) == code:
        return
    QLocale.setDefault(QLocale(code))
    translator = getattr(app, "_setupvps_qt_translator", None)
    if translator is not None:
        app.removeTranslator(translator)
        app._setupvps_qt_translator = None
    if code == "ru":
        translator = QTranslator()
        if translator.load("qtbase_ru", QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)):
            app.installTranslator(translator)
            app._setupvps_qt_translator = translator
    app._setupvps_qt_language = code


def stylesheet(dark):
    if dark:
        surface, rail, ink, muted, border = "#202626", "#18201e", "#edf4f1", "#afbfba", "#46544f"
        accent, on_accent, tint, error = "#9cddc3", "#11362c", "#30463f", "#ffb5a7"
        veil = "rgba(32, 38, 38, 222)"
    else:
        surface, rail, ink, muted, border = "#ffffff", "#f1f5f3", "#192e28", "#53665e", "#d2dcd6"
        accent, on_accent, tint, error = "#12634e", "#ffffff", "#dfefe7", "#942c23"
        veil = "rgba(255, 255, 255, 222)"
    return f"""
        QMainWindow, QDialog, QWidget#body, QWidget#scrollBody {{ background: {surface}; color: {ink}; }}
        QLabel, QCheckBox, QGroupBox {{ color: {ink}; }}
        QWidget#sidebar {{ background: {rail}; border-right: 1px solid {border}; }}
        QLabel[role=brand] {{ font-size: 21px; font-weight: 700; }}
        QLabel[role=title] {{ font-size: 26px; font-weight: 650; }}
        QLabel[role=section] {{ font-size: 17px; font-weight: 650; }}
        QLabel[role=profileName] {{ font-size: 14px; font-weight: 600; }}
        QLabel[role=alias] {{ color: {muted}; font-size: 12px; }}
        QLabel[role=muted] {{ color: {muted}; }}
        QLabel[role=hint], QLabel[role=notice] {{ background: {tint}; color: {ink}; border-radius: 5px; padding: 9px; }}
        QLabel[role=error] {{ color: {error}; padding: 4px 0; }}
        QFrame[card=true] {{ background: {rail}; border-radius: 8px; }}
        QFrame#connectionGate {{ background: {veil}; border-radius: 6px; }}
        QFrame#profileBusy {{ background: {veil}; color: {accent}; border-radius: 6px; }}
        QPushButton {{ color: {ink}; background: {surface}; border: 1px solid {border};
            padding: 6px 12px; border-radius: 5px; min-height: 17px; }}
        QPushButton:hover, QPushButton:checked {{ background: {tint}; }}
        QPushButton[iconAction=true] {{ padding: 5px; }}
        QPushButton[iconAction=true]::menu-indicator {{ width: 0px; height: 0px; }}
        QPushButton#refreshSnapshot[refreshRequired=true]:enabled {{ color: {error}; border-color: {error}; }}
        QPushButton[primary=true] {{ background: {accent}; color: {on_accent}; border-color: {accent}; font-weight: 600; }}
        QPushButton[destructive=true]:enabled {{ color: {error}; }}
        QPushButton:disabled {{ color: {muted}; background: {rail}; border-color: {border}; }}
        QPushButton:focus, QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border: 1px solid {accent}; }}
        QLineEdit, QSpinBox, QComboBox, QPlainTextEdit {{ color: {ink}; background: {surface};
            border: 1px solid {border}; border-radius: 4px; padding: 5px; }}
        QLineEdit:read-only, QSpinBox:disabled {{ color: {ink}; background: {rail}; }}
        QComboBox QAbstractItemView {{ color: {ink}; background: {surface}; selection-background-color: {tint};
            selection-color: {ink}; }}
        QMenu {{ background: {surface}; color: {ink}; border: 1px solid {border}; padding: 3px; }}
        QMenu::item {{ padding: 5px 14px 5px 24px; border-radius: 3px; }}
        QMenu::item:selected {{ background: {tint}; color: {ink}; }}
        QMenu::item:disabled {{ color: {muted}; }}
        QListWidget, QTableWidget {{ color: {ink}; background: {surface}; alternate-background-color: {rail};
            border: 1px solid {border}; selection-background-color: {tint}; selection-color: {ink}; }}
        QListWidget#profiles {{ background: {rail}; border: 0; outline: 0; }}
        QListWidget#profiles::item {{ padding: 4px 9px; border-radius: 4px; }}
        QListWidget#profiles::item:selected {{ background: {tint}; color: {ink}; border-left: 3px solid {accent}; }}
        QHeaderView::section {{ color: {muted}; background: {rail}; padding: 6px; border: none; }}
        QTabWidget::pane {{ border: 0; border-top: 1px solid {border}; background: {surface}; }}
        QTabBar::tab {{ color: {muted}; background: {surface}; padding: 8px 10px; }}
        QTabBar::tab:selected {{ color: {accent}; border-bottom: 2px solid {accent}; font-weight: 600; }}
        QProgressBar {{ background: {rail}; border: 0; border-radius: 3px; min-height: 5px; max-height: 6px; }}
        QProgressBar::chunk {{ background: {accent}; }}
        QScrollArea {{ border: none; background: {surface}; }}
    """


class Operation(QThread):
    progress = Signal(str)

    def __init__(self, owner, title, work, success, failure, unlock_state, report_result=None):
        super().__init__(owner)
        self.title = title
        self.work = work
        self.success = success
        self.failure = failure
        self.report_result = report_result
        self.unlock_state = unlock_state
        self.cancelled = False
        self.value = None
        self.error = None

    def run(self):
        try:
            self.value = self.work(self.progress.emit)
        except Exception as error:
            # Retain the error type and message without carrying worker frames into a GUI callback.
            self.error = error.with_traceback(None)

    def dispose(self):
        # finished can be delivered before the native thread has torn down its thread-local data.
        self.wait()
        self.work = self.success = self.failure = self.report_result = None
        self.value = self.error = self.unlock_state = None
        self.deleteLater()


def table(headers):
    widget = QTableWidget(0, len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    widget.setAlternatingRowColors(True)
    widget.setShowGrid(False)
    widget.verticalHeader().hide()
    widget.verticalHeader().setDefaultSectionSize(32)
    header = widget.horizontalHeader()
    header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    widget.setMinimumHeight(110)
    return widget


def selected_record(widget):
    row = widget.currentRow()
    if row >= 0 and widget.item(row, 0) is not None:
        return widget.item(row, 0).data(Qt.ItemDataRole.UserRole)
    return None


def client_identity(client):
    identity = {"name": client["name"]}
    if type(client.get("id")) is int:
        identity["client_id"] = client["id"]
    return identity


def inbound_identity(inbound):
    if not inbound or type(inbound.get("id")) is not int or "tag" not in inbound or "node_id" not in inbound:
        return None
    return {"inbound_id": inbound["id"], "node_id": inbound["node_id"], "tag": inbound["tag"],
            "port": inbound["port"], "protocol": inbound["protocol"], "remark": inbound.get("remark") or ""}


def snapshot_rows(data):
    """Prepare all three tables before replacing any rows in the displayed snapshot."""
    validate_snapshot(data)
    inbounds = data["inbounds"]
    by_id = {r["id"]: r for r in inbounds if "id" in r}
    local_by_port = {}
    unknown_nodes = set()
    inbound_rows = []
    for r in inbounds:
        if "node" not in r:
            unknown_nodes.add(r["port"])
        elif not r["node"]:
            name = r["protocol"] + (" · " + r["remark"] if r.get("remark") else "")
            local_by_port.setdefault(r["port"], []).append(name)
        node = (r["node"] or tr("Локальный", "Local")) if "node" in r else "—"
        inbound_rows.append((r, (r["protocol"], r["port"], r.get("remark") or "—", node,
                                 tr("Включён", "Enabled") if r.get("enabled") else tr("Отключён", "Disabled"),
                                 ", ".join(r.get("clients", [])) or "—")))

    def client_inbounds(client):
        if "inbound_ids" in client:
            return ", ".join(inbound_title(by_id[i]) if i in by_id else f"ID {i}"
                             for i in client["inbound_ids"]) or "—"
        return ", ".join(map(str, client["ports"])) or "—"

    def local_inbounds(port):
        names = local_by_port.get(port, [])
        if port in unknown_nodes:
            return ", ".join([*names, tr("Узел не указан", "Node unspecified")])
        return ", ".join(names) or "—"

    client_rows = [(r, (r["name"], client_inbounds(r))) for r in data["clients"]]
    port_rows = [(r, (r["port"], r["protocol"].upper(), local_inbounds(r["port"]))) for r in data["ports"]]
    return inbound_rows, client_rows, port_rows


def fill_table(widget, rows, identity):
    previous = selected_record(widget)
    selected = -1
    widget.setRowCount(0)
    widget.setRowCount(len(rows))
    for index, (record, columns) in enumerate(rows):
        for col, value in enumerate(columns):
            item = QTableWidgetItem(str(value))
            item.setToolTip(str(value))
            if col == 0:
                item.setData(Qt.ItemDataRole.UserRole, record)
            widget.setItem(index, col, item)
        if previous and identity(previous) == identity(record):
            selected = index
    if rows:
        widget.setCurrentCell(max(0, selected), 0)


def profile_heading(alias, description, *, compact=False, prefix=""):
    block = QVBoxLayout()
    block.setContentsMargins(0, 0, 0, 0)
    block.setSpacing(1)
    name = description or alias
    role = "profileName" if compact else "section" if len(name) > 24 else "title"
    title = label(prefix + wrap_name(name), role)
    title.setAccessibleName(prefix + name)
    title.setObjectName("profileTitle")
    block.addWidget(title)
    if description:
        subtitle = label(wrap_name(alias), "alias")
        subtitle.setAccessibleName(alias)
        subtitle.setObjectName("profileAlias")
        block.addWidget(subtitle)
    return block


class ProfileList(QListWidget):
    def mousePressEvent(self, event):
        # Selecting a connected row would start a refresh before its context menu opens.
        if event.button() == Qt.MouseButton.RightButton:
            event.accept()
            return
        super().mousePressEvent(event)


class ProfileListDelegate(QStyledItemDelegate):
    def displayText(self, value, locale):
        # The row widget draws the labels. The model keeps the title for keyboard search.
        return ""


class ProfilePage(QWidget):
    def __init__(self, owner, state):
        super().__init__()
        self.owner = owner
        self.state = state
        self.ready = state.get("verified") is True
        self.management_actions = {action for app in applications.installed_apps(state)
                                   for action in applications.APPLICATIONS[app].management_actions}
        self.has_panel = "panel" in self.management_actions
        self.remote_panels = []
        self.connected = False
        self.connecting = False
        self.snapshot = None
        self.displayed_snapshot = None
        self.secrets = []
        self.header_buttons = []
        self.online_buttons = []
        alias = state["alias"]
        layers = QGridLayout(self)
        layers.setContentsMargins(0, 0, 0, 0)
        layers.setSpacing(6)
        heading = QHBoxLayout()
        heading.addLayout(profile_heading(alias, state.get("description")))
        if self.ready:
            self.refresh = IconButton("refreshSnapshot", "refresh", tr(
                "Обновить данные с VPS",
                "Refresh data from the VPS"
            ), owner.refresh)
            self.online_buttons.append(self.refresh)
            heading.addWidget(self.refresh)
            self.disconnect = IconButton("disconnectVps", "disconnect", tr(
                "Отключиться от VPS",
                "Disconnect from the VPS"
            ), owner.disconnect_profile)
            heading.addWidget(self.disconnect)
        remove = IconButton("deleteProfile", "trash", tr(
            "Удалить VPS…",
            "Remove VPS…"
        ), lambda: owner.delete_profile(state))
        remove.setProperty("destructive", True)
        self.header_buttons.append(remove)
        heading.addWidget(remove)
        heading.addStretch(1)
        export = button(create_title(), "createBackup", lambda: owner.create_backup(state))
        export.setToolTip(profile_caption())
        self.header_buttons.append(export)
        if self.ready:
            check = button(health.title(), "serverHealth", owner.show_health)
            self.header_buttons.append(check)
            actions = fields()
            actions.setHorizontalSpacing(6)
            actions.setFormAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
            check.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
            actions.addRow(export, check)
            inspect = None
            if self.has_panel:
                from .recovery import RecoveryDialog, title
                inspect = button(title(), "inspectRecovery", lambda: owner.file_dialog(RecoveryDialog(owner, state)))
                self.header_buttons.append(inspect)
            actions.addRow(label(profile_caption(), "alias"), inspect)
            heading.addLayout(actions)
        else:
            profile = QVBoxLayout()
            profile.addWidget(export)
            profile.addWidget(label(profile_caption(), "alias"))
            heading.addLayout(profile)
        layers.addLayout(heading, 0, 0)
        self.content = QWidget()
        self.profile_busy = ProfileBusyOverlay()
        # Keep the SSH cancel/disconnect button above the blocked part of the card.
        layers.addWidget(self.content, 1, 0)
        layers.addWidget(self.profile_busy, 1, 0)
        layers.setRowStretch(1, 1)
        layout = QVBoxLayout(self.content)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        address = state.get("host", "")
        ssh = (state.get("ports") or {}).get("ssh")
        if ssh:
            address += f"  ·  SSH {ssh}"
        address_row = QHBoxLayout()
        address_row.addWidget(label(address, "muted"), 1)
        if self.ready:
            console = button(tr("SSH-консоль", "SSH console"), "openConsole", owner.open_console)
            self.online_buttons.append(console)
            address_row.addWidget(console)
            if not self.has_panel:
                self.connect_button = button(tr("Подключиться", "Connect"), "connectVps", owner.connect_profile, True)
                address_row.addWidget(self.connect_button)
            if self.has_panel and state.get("panel_path"):
                panel = button(tr("Открыть 3x-ui", "Open 3x-ui"), "openPanel", owner.open_panel, True)
                self.online_buttons.append(panel)
                address_row.addWidget(panel)
        layout.addLayout(address_row)
        if state.get("speedtest_status") == "failed":
            self.speedtest_hint = label(speedtest_warning(), "hint")
            layout.addWidget(self.speedtest_hint)
        if self.ready:
            self.loaded = label("", "muted")
            layout.addWidget(self.loaded)
            layout.addWidget(ServerActions(owner, state, self.has_panel))
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        layout.addWidget(self.tabs, 1)
        if self.ready and self.has_panel:
            self.create_management_tabs()
        elif not self.ready:
            recovery = QWidget()
            block = QVBoxLayout(recovery)
            block.setSpacing(14)
            block.addWidget(label(tr("Установка прервана", "Installation interrupted"), "section"))
            if state.get("ssh_secured"):
                text = tr(
                    "Вход по новому SSH-ключу подтверждён. Установку можно продолжить с этого ПК.",
                    "The new SSH key has been verified. You can resume installation from this PC."
                )
            elif state.get("cutover"):
                text = tr(
                    "Параметры нового SSH сохранены. При продолжении мастер проверит доступ.",
                    "The new SSH settings have been saved. Setup will verify access when you resume."
                )
            else:
                text = tr("Параметры установки сохранены на этом ПК.", "Installation settings are saved on this PC.")
            block.addWidget(label(text))
            resume = button(tr(
                "Продолжить установку",
                "Resume installation"
            ), "resumeInstall", lambda: owner.wizard(state), True)
            self.header_buttons.append(resume)
            block.addWidget(resume, 0, Qt.AlignmentFlag.AlignLeft)
            block.addStretch()
            self.tabs.addTab(recovery, tr("Восстановление", "Recovery"))

        self.credentials_page = QWidget()
        self.tabs.addTab(self.credentials_page, tr("Данные для входа", "Login details"))
        self.create_credentials()
        if "password_change" in self.state:
            self.tabs.setCurrentWidget(self.credentials_page)
        self.tabs.currentChanged.connect(self.tab_changed)
        actions = QHBoxLayout()
        log = button(tr("Журнал установки", "Installation log"), "openLog", lambda: owner.open_log(alias))
        actions.addWidget(log)
        if self.ready:
            add = button(tr("Добавить приложения", "Add applications"), "addApplications",
                         lambda: owner.choose_applications(state))
            self.header_buttons.append(add)
            actions.addWidget(add)
            if self.has_panel and not state.get("panel_path"):
                restore = button(tr(
                    "Восстановить путь панели",
                    "Recover panel path"
                ), "resumeInstall", lambda: owner.wizard(state))
                self.header_buttons.append(restore)
                layout.addWidget(restore, 0, Qt.AlignmentFlag.AlignLeft)
        actions.addStretch()
        layout.addLayout(actions)
        self.set_busy(False)
        self.tab_changed()

    def create_management_tabs(self):
        self.inbound_page = QWidget()
        self.clients_page = QWidget()
        self.ports_page = QWidget()
        for page, title in ((self.inbound_page, tr("Входы", "Inbounds")),
                            (self.clients_page, tr("Клиенты", "Clients")),
                            (self.ports_page, tr("Порты", "Ports"))):
            self.tabs.addTab(page, title)
        self.gate = QFrame()
        self.gate.setObjectName("connectionGate")
        gate_layout = QVBoxLayout(self.gate)
        self.connect_button = button(tr("Подключиться", "Connect"), "connectVps", self.owner.connect_profile, True)
        self.connect_button.setToolTip(tr("Подключение и обновление списков могут запустить восстановление.",
                                          "Connecting and refreshing lists can trigger recovery."))
        gate_layout.addWidget(self.connect_button, 0, Qt.AlignmentFlag.AlignCenter)

        self.trojan = button(tr("Создать Trojan", "Create Trojan"), "createTrojan", self.owner.create_trojan, True)
        self.remove_inbound = IconButton("deleteInbound", "trash", tr("Удалить вход…", "Delete inbound…"),
                                        self.owner.delete_inbound)
        self.remove_inbound.setProperty("destructive", True)
        self.inbounds = table([tr("Протокол", "Protocol"), tr("Порт", "Port"), tr("Название", "Name"),
                               tr("Узел", "Node"), tr("Состояние", "Status"), tr("Клиенты", "Clients")])
        self.add = button(tr("Добавить клиента", "Add client"), "addClient", self.owner.add_client, True)
        self.attach = button(tr("Привязать к входам", "Attach to inbounds"), "attachClient", self.owner.attach_client)
        self.links = button(tr("Ссылки и QR", "Links and QR codes"), "showClient", self.owner.show_client)
        self.remove_client = IconButton("deleteClient", "trash", tr("Удалить клиента…", "Delete client…"),
                                       self.owner.delete_client)
        self.remove_client.setProperty("destructive", True)
        self.clients = table([tr("Имя", "Name"), tr("Привязанные входы", "Assigned inbounds")])
        self.open_port = button(tr("Открыть порт", "Open port"), "addPort", self.owner.add_port, True)
        self.close_port = button(tr("Закрыть порт", "Close port"), "removePort", self.owner.remove_port)
        self.ports = table([tr("Порт", "Port"), tr("Протокол", "Protocol"),
                            tr("Локальные входы на этом номере", "Local inbounds on this port")])
        for page, heading, buttons, grid in (
            (self.inbound_page, tr("Входящие подключения", "Inbound connections"),
             [self.trojan, self.remove_inbound], self.inbounds),
            (self.clients_page, tr("Клиенты", "Clients"),
             [self.add, self.attach, self.links, self.remove_client], self.clients),
            (self.ports_page, tr("Опубликованные порты", "Published ports"), [self.open_port, self.close_port], self.ports),
        ):
            layers = QGridLayout(page)
            layers.setContentsMargins(0, 0, 0, 0)
            panel = QWidget()
            self.remote_panels.append(panel)
            layers.addWidget(panel, 0, 0)
            body = QVBoxLayout(panel)
            body.setContentsMargins(2, 14, 2, 4)
            body.setSpacing(10)
            body.addWidget(label(heading, "section"))
            actions = QHBoxLayout()
            for action in buttons:
                actions.addWidget(action)
            actions.addStretch()
            body.addLayout(actions)
            body.addWidget(grid, 1)
        self.inbounds.itemSelectionChanged.connect(self.update_actions)
        self.clients.itemSelectionChanged.connect(self.update_actions)
        self.ports.itemSelectionChanged.connect(self.update_actions)
        self.clients.cellDoubleClicked.connect(self.owner.show_client)

    def create_credentials(self):
        body = QVBoxLayout(self.credentials_page)
        body.setContentsMargins(2, 14, 2, 4)
        heading = QHBoxLayout()
        heading.addWidget(label(tr("ДАННЫЕ ДЛЯ ВХОДА", "LOGIN DETAILS"), "section"), 1)
        copy = IconButton("copyReceipt", "copy", tr("Скопировать вывод мастера", "Copy setup output"),
                          self.copy_receipt)
        copy.setToolTip(tr(
            "Скопировать вывод мастера с паролями и командами подключения.",
            "Copy the setup output, including passwords and connection commands."
        ))
        if self.ready:
            heading.addWidget(button(password_title(self.state), "changePassword", self.owner.change_password))
        if "password_change" not in self.state:
            heading.addWidget(copy)
        body.addLayout(heading)
        saved = QHBoxLayout()
        saved.addWidget(label(tr("Сохранены на этом ПК", "Saved on this PC"), "muted"), 1)
        if "password_change" in self.state:
            saved.addWidget(label(tr("Смена пароля не подтверждена.", "Password change unconfirmed."), "error"))
        elif self.ready and self.has_panel:
            saved.addWidget(button(panel_access_title(), "updatePanelAccess", self.owner.update_panel_access))
        body.addLayout(saved)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        body.addWidget(scroll, 1)
        if self.ready and "password_change" not in self.state:
            verify = button(tr("Проверить подключение", "Verify connection"), "verifyConnection",
                            lambda: self.owner.verify_connection(self.state))
            body.addWidget(verify, 0, Qt.AlignmentFlag.AlignLeft)
        inner = QWidget()
        inner.setObjectName("scrollBody")
        scroll.setWidget(inner)
        grid = QGridLayout(inner)
        grid.setContentsMargins(0, 8, 2, 4)
        grid.setColumnStretch(1, 1)
        try:
            records = self.owner.backend.credentials(self.state)
        except Exception as error:
            grid.addWidget(label(str(error), "error"), 0, 0, 1, 4)
            return
        for i, (title, value, secret) in enumerate(records):
            field = line(value, secret=secret)
            field.setReadOnly(True)
            field.setObjectName(f"credentialValue{i}")
            field.setAccessibleName(title)
            field.setCursorPosition(0)
            grid.addWidget(label(title), i, 0)
            grid.addWidget(field, i, 1)
            if secret:
                reveal = IconButton(f"revealCredential{i}", "show", tr(
                    "Показать · {title}",
                    "Show · {title}"
                ).format(title=title))
                reveal.setCheckable(True)
                reveal.toggled.connect(lambda on, f=field, b=reveal: self.toggle_secret(f, b, on))
                self.secrets.append(reveal)
                grid.addWidget(reveal, i, 2)
            copy = IconButton(f"copyCredential{i}", "copy", tr(
                "Копировать · {title}",
                "Copy · {title}"
            ).format(title=title),
                              lambda checked=False, f=field: self.copy_value(f))
            grid.addWidget(copy, i, 3)
        grid.setRowStretch(len(records), 1)

    def copy_value(self, widget):
        QApplication.clipboard().setText(widget.text())
        self.owner.notice(tr("Скопировано в буфер обмена.", "Copied to the clipboard."))

    def copy_receipt(self):
        try:
            text = self.owner.backend.credential_text(self.state)
        except Exception as error:
            self.owner.notice(str(error), True)
            return
        QApplication.clipboard().setText(text)
        self.owner.notice(tr(
            "Вывод мастера с данными для входа скопирован в буфер обмена.",
            "Setup output with login details copied to the clipboard."
        ))

    @staticmethod
    def toggle_secret(field, control, visible):
        field.setEchoMode(QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password)
        action = tr("Скрыть", "Hide") if visible else tr("Показать", "Show")
        control.set_action("hide" if visible else "show", f"{action} · {field.accessibleName()}")
        field.setCursorPosition(0)

    def tab_changed(self):
        current = self.tabs.currentWidget()
        for index in range(self.tabs.count()):
            page = self.tabs.widget(index)
            policy = QSizePolicy.Policy.Preferred if page == current else QSizePolicy.Policy.Ignored
            page.setSizePolicy(policy, policy)
        online = current != self.credentials_page
        if self.ready:
            self.loaded.setVisible(self.has_panel and self.connected)
            self.refresh.setVisible(self.has_panel and self.connected)
            self.disconnect.setVisible(self.connected or self.connecting)
            if not self.has_panel:
                self.connect_button.setVisible(not self.connected)
            elif online and not self.connected:
                if self.gate.parentWidget() != current:
                    current.layout().addWidget(self.gate, 0, 0)
                self.gate.show()
                self.gate.raise_()
            else:
                self.gate.hide()
        if online:
            for control in self.secrets:
                control.setChecked(False)

    def heightForWidth(self, width):
        # Tables and the receipt have their own scrollbars. Let them shrink to fit the window.
        return self.minimumSizeHint().height()

    def retranslated(self):
        page = ProfilePage(self.owner, self.state)
        page.tabs.setCurrentIndex(self.tabs.currentIndex())
        for original, updated in zip(self.secrets, page.secrets):
            updated.setChecked(original.isChecked())
        if self.ready:
            page.set_connection(self.connected)
            if self.displayed_snapshot is not None:
                data = self.displayed_snapshot
                page.show_snapshot(data, snapshot_rows(data), updated_at=self.updated_at)
                for before, after in ((self.inbounds, page.inbounds), (self.clients, page.clients),
                                      (self.ports, page.ports)):
                    after.setCurrentCell(before.currentRow(), before.currentColumn())
            if self.refresh.property("refreshRequired"):
                page.require_refresh()
        return page

    def refresh_status(self, text, *, required=False):
        self.loaded.setText(text)
        if self.refresh.property("refreshRequired") != required:
            self.refresh.setProperty("refreshRequired", required)
            self.refresh.style().unpolish(self.refresh)
            self.refresh.style().polish(self.refresh)
            text = (tr("Повторить обновление данных с VPS", "Retry refreshing data from the VPS")
                    if required else tr("Обновить данные с VPS", "Refresh data from the VPS"))
            self.refresh.set_action("refresh", text)

    def show_snapshot(self, data, rows, *, updated_at=None):
        self.snapshot = self.displayed_snapshot = data
        self.updated_at = updated_at or QTime.currentTime().toString("HH:mm:ss")
        fill_table(self.inbounds, rows[0], lambda r: r.get("id", r["port"]))
        fill_table(self.clients, rows[1], client_identity)
        fill_table(self.ports, rows[2], lambda r: (r["port"], r["protocol"]))
        self.refresh_status(tr("Обновлено в {time}", "Updated at {time}").format(time=self.updated_at))
        self.update_actions()

    def require_refresh(self):
        self.snapshot = None
        self.refresh_status(tr(
            "Данные не обновлены. Нажмите ↻ рядом с названием VPS.",
            "Data could not be refreshed. Select ↻ next to the VPS name."
        ), required=True)
        self.update_actions()

    def available_inbounds(self, client=None):
        client = client or {}
        assigned_ids = set(client.get("inbound_ids", ()))
        assigned_ports = set(client.get("ports", ()))
        return [r for r in (self.snapshot or {}).get("inbounds", [])
                if r.get("compatible") and
                (r["id"] not in assigned_ids if "id" in r and "inbound_ids" in client
                 else r["port"] not in assigned_ports)]

    def update_actions(self):
        loaded = self.connected and self.snapshot is not None and not self.owner.busy
        self.trojan.setEnabled(loaded)
        self.remove_inbound.setEnabled(loaded and self.inbounds.selectionModel().hasSelection()
                                       and inbound_identity(selected_record(self.inbounds)) is not None)
        self.open_port.setEnabled(loaded)
        self.close_port.setEnabled(loaded and selected_record(self.ports) is not None)
        self.add.setEnabled(loaded and bool(self.available_inbounds()))
        client = selected_record(self.clients)
        self.remove_client.setEnabled(loaded and self.clients.selectionModel().hasSelection()
                                      and type((client or {}).get("id")) is int)
        self.links.setEnabled(loaded and bool(client))
        self.attach.setEnabled(loaded and bool(client) and bool(self.available_inbounds(client)))

    def set_connection(self, connected, *, connecting=False):
        self.connected = connected
        self.connecting = connecting
        if self.state.get("speedtest_status") == "failed":
            self.speedtest_hint.setVisible(
                not connected or applications.SPEEDTEST_APP not in self.owner.backend.connected_apps(self.state)
            )
        if not connected and self.has_panel:
            self.snapshot = self.displayed_snapshot = None
            for table in (self.inbounds, self.clients, self.ports):
                table.setRowCount(0)
            self.refresh_status("")
        self.connect_button.setText(tr("Подключение…", "Connecting…") if connecting else tr("Подключиться", "Connect"))
        if connecting:
            self.disconnect.set_action("cancel", tr("Отменить подключение", "Cancel connection"))
        else:
            self.disconnect.set_action("disconnect", tr("Отключиться от VPS", "Disconnect from the VPS"))
        self.tab_changed()
        self.set_busy(self.owner.busy)

    def set_busy(self, busy):
        self.content.setEnabled(not busy)
        self.profile_busy.setVisible(busy)
        for control in self.header_buttons:
            control.setEnabled(not busy)
        if self.ready:
            for control in self.online_buttons:
                control.setEnabled(self.connected and not busy)
            for panel in self.remote_panels:
                panel.setEnabled(self.connected)
            self.connect_button.setEnabled(not busy and not self.connecting)
            reading = self.owner.snapshot_cancel is not None and self.owner.disconnect_job is None
            self.disconnect.setEnabled(not busy or (reading and not self.owner.closing_after_job))
            if self.has_panel:
                self.update_actions()


class InstallProgress(QWidget):
    phase_changed = Signal(str, str)

    def __init__(self, alias, host, journal, *, description=None, app_ids=applications.DEFAULT_APPS, adding=False,
                 request=None, on_retry=None, on_back=None):
        super().__init__()
        self.request = request
        self.attempt = 0
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        self.name = description or alias
        self.phases = install_phases(app_ids, adding=adding)
        self.restoring = bool(request and request.recovery)
        if self.restoring:
            self.phases["import"] = (12, "Восстановление данных VPS", "Restoring VPS data")
            self.phases["access"] = (5, "Проверка восстановленного VPS", "Verifying the recovered VPS")
        self.phase = next(iter(self.phases))
        self.steps_left = len(self.phases)
        heading = profile_heading(alias, description)
        self.title = heading.itemAt(0).widget()
        layout.addLayout(heading)
        details = QHBoxLayout()
        self.address = label(host, "muted")
        self.remaining = label("", "muted")
        details.addWidget(self.address)
        details.addStretch()
        details.addWidget(self.remaining)
        layout.addLayout(details)
        self.current = label("", "section")
        self.current.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout.addWidget(self.current)
        meter = QHBoxLayout()
        self.indicator = QProgressBar()
        self.indicator.setTextVisible(False)
        self.indicator.setRange(0, 100)
        self.indicator.setValue(0)
        self.percentage = label("")
        meter.addWidget(self.indicator, 1)
        meter.addWidget(self.percentage)
        layout.addLayout(meter)
        self.history = InstallLog()
        self.history.setReadOnly(True)
        self.history.setMaximumBlockCount(500)
        layout.addWidget(self.history, 1)
        actions = QHBoxLayout()
        self._retry = button("", "retryInstallation", on_retry, primary=True)
        self._retry.hide()
        actions.addWidget(self._retry)
        self._back = button("", "retryInstall", on_back)
        self._back.hide()
        actions.addWidget(self._back)
        self.log_button = button("", "openLog", journal)
        actions.addWidget(self.log_button)
        actions.addStretch()
        layout.addLayout(actions)
        self.phase_changed.connect(self.set_phase, Qt.ConnectionType.QueuedConnection)
        self.retranslate()

    def retranslate(self):
        self.title.setText(tr("Установка · {name}", "Installation · {name}").format(name=self.name))
        self._show_progress()
        self.indicator.setAccessibleName(tr("Выполнено", "Installation completion"))
        estimate = tr("Процент рассчитывается по завершённым этапам. Длительность зависит от VPS.",
                      "The percentage is based on completed stages. The duration depends on the VPS.")
        self.indicator.setToolTip(estimate)
        self.percentage.setToolTip(estimate)
        self.history.setAccessibleName(tr("Ход установки", "Installation progress"))
        self._retry.setText(tr("Повторить", "Retry") if self.restoring else tr("Повторить установку", "Retry installation"))
        self._back.setText(tr("Вернуться к параметрам", "Back to settings"))
        self.log_button.setText(tr("Журнал установки", "Installation log"))

    def append(self, text):
        self.history.appendPlainText(text)

    def _show_progress(self):
        title = (tr("Ожидание освобождения блокировки APT", "Waiting for the APT lock") if self.phase == "apt_wait"
                 else tr(*self.phases[self.phase][1:]))
        if not self.steps_left:
            title = tr("Установка завершена", "Installation complete")
        elif not self._back.isHidden():
            title = tr("Установка прервана · {}", "Installation interrupted · {}").format(title)
        self.current.setText(title)
        self.percentage.setText(f"{self.indicator.value()}%")
        self.remaining.setText(tr("Осталось шагов: {}", "Steps remaining: {}").format(self.steps_left))

    @Slot(str, str)
    def set_phase(self, phase, checkpoint):
        if not self.steps_left or not self._back.isHidden() or (phase not in self.phases and phase != "apt_wait"):
            return
        self.phase = phase
        percent, remaining = install_progress(checkpoint, self.phases)
        if percent > self.indicator.value():
            self.indicator.setValue(percent)
            self.steps_left = remaining
        self._show_progress()

    def begin(self):
        self.attempt += 1
        attempt = self.attempt
        self._retry.hide()
        self._back.hide()
        self.history.clear()
        self.phase = next(iter(self.phases))
        self.steps_left = len(self.phases)
        self.indicator.setValue(0)
        self._show_progress()

        def phase_changed(phase, checkpoint):
            if self.attempt == attempt and self.request is not None:
                self.phase_changed.emit(phase, checkpoint)

        return phase_changed

    def complete(self):
        self.request = None
        self.steps_left = 0
        self.indicator.setValue(100)
        self._show_progress()

    def interrupt(self, error):
        self.history.appendPlainText(str(error))
        self._retry.setVisible(self.request is not None)
        self._back.show()
        self._show_progress()

    def set_busy(self, busy):
        self._retry.setEnabled(not busy and self.request is not None and not self._retry.isHidden())
        self._back.setEnabled(not busy)


class MainWindow(QMainWindow):
    notification_clicked = Signal()

    def __init__(self, backend=None):
        super().__init__()
        self.settings = QSettings("SetupVPS", "Desktop")
        saved_language = self.settings.value("language", "system")
        self.language_preference = saved_language if saved_language in ("ru", "en") else "system"
        apply_language(self.language_preference)
        if backend is None:
            backend = DesktopBackend()
        self.backend = backend
        self.notification_clicked.connect(self.open_from_notification, Qt.ConnectionType.QueuedConnection)
        self.job = None
        self.active_file_dialog = None
        self.disconnect_job = None
        self.health_dialog = None
        self.switching_profile = False
        self.snapshot_cancel = None
        self.closing_after_job = False
        self.closing_backend = False
        self.closed = False
        self.page = None
        self.profile_states = {}
        self.setWindowTitle("SetupVPS")
        self.resize(1050, 690)
        self.setMinimumSize(730, 480)

        body = QWidget()
        body.setObjectName("body")
        self.setCentralWidget(body)
        shell = QHBoxLayout(body)
        shell.setSpacing(0)
        shell.setContentsMargins(0, 0, 0, 0)
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(202)
        shell.addWidget(sidebar)
        nav = QVBoxLayout(sidebar)
        nav.setContentsMargins(14, 20, 14, 12)
        nav.setSpacing(12)
        brand = QHBoxLayout()
        brand.setSpacing(4)
        brand.addWidget(label("SetupVPS", "brand"), 1)
        self.theme_button = IconButton("toggleTheme", "system", "")
        menu = QMenu(self.theme_button)
        self.theme_button.setMenu(menu)
        choices = QActionGroup(menu)
        for mode in themes():
            action = menu.addAction("")
            action.setData(mode)
            action.setCheckable(True)
            choices.addAction(action)
        choices.triggered.connect(self.choose_theme)
        brand.addWidget(self.theme_button)
        self.language_button = IconButton("chooseLanguage", "language", "")
        self.language_menu = QMenu(self.language_button)
        self.language_menu.setObjectName("languageMenu")
        self.language_button.setMenu(self.language_menu)
        languages = QActionGroup(self.language_menu)
        for code in ("system", "ru", "en"):
            action = self.language_menu.addAction("")
            action.setData(code)
            action.setCheckable(True)
            languages.addAction(action)
        languages.triggered.connect(self.choose_language)
        brand.addWidget(self.language_button)
        nav.addLayout(brand)
        self.dark = None
        self.theme_preference = self.settings.value("theme", "system")
        QApplication.styleHints().colorSchemeChanged.connect(self.apply_theme)
        QApplication.instance().paletteChanged.connect(self.palette_changed)
        self.profile_label = label("", "muted")
        nav.addWidget(self.profile_label)
        self.new = button("", "newVps", self.new_wizard, True)
        nav.addWidget(self.new)
        self.restore = button("", "restoreBackup", self.restore_backup)
        nav.addWidget(self.restore)
        self.profile_hint = label("", "alias")
        nav.addWidget(self.profile_hint)
        self.profiles = ProfileList()
        self.profiles.setItemDelegate(ProfileListDelegate(self.profiles))
        self.profiles.setObjectName("profiles")
        self.profiles.setSpacing(2)
        self.profiles.currentItemChanged.connect(self.select_profile)
        self.profiles.itemClicked.connect(self.reopen_profile)
        self.profiles.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.profiles.customContextMenuRequested.connect(self.profile_context_menu)
        nav.addWidget(self.profiles, 1)
        self.reload = button("", "reloadProfiles", self.reload_profiles)
        nav.addWidget(self.reload)
        main = self.main_layout = QVBoxLayout()
        main.setSpacing(10)
        shell.addLayout(main, 1)
        self.scroll = QScrollArea()
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setWidgetResizable(True)
        main.addWidget(self.scroll, 1)
        self.message = label("", "notice")
        self.message.hide()
        main.addWidget(self.message)
        self.unconfirmed = {}
        self.creation_warning = label("", "error")
        self.dismiss_warning = button("", "dismissCreationWarning", self.dismiss_creation_warning)
        reminder = QHBoxLayout()
        reminder.addWidget(self.creation_warning, 1)
        reminder.addWidget(self.dismiss_warning)
        main.addLayout(reminder)
        self.show_creation_warning()
        self.retranslate_sidebar()
        self.reload_profiles()
        self.connection_timer = QTimer(self)
        self.connection_timer.setInterval(1500)
        self.connection_timer.timeout.connect(self.check_connection)
        self.connection_timer.start()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        # Keep the card actions inside the viewport with larger desktop fonts.
        inset = 12 if event.size().width() < 800 else 24
        self.main_layout.setContentsMargins(inset, 22, inset, 16)

    @property
    def busy(self):
        return self.job is not None or self.disconnect_job is not None

    def retranslate_sidebar(self):
        title = tr("Язык", "Language")
        self.language_menu.setTitle(title)
        names = {"system": tr("Язык системы", "System language"), "ru": "Русский", "en": "English"}
        self.language_button.set_action("language", f"{title} · {names[self.language_preference]}")
        for action in self.language_menu.actions():
            action.setText(names[action.data()])
            action.setChecked(action.data() == self.language_preference)
        self.profile_label.setText(tr("Мои VPS", "My VPS"))
        self.new.setText(tr("Настроить VPS", "Set up VPS"))
        self.restore.setText(tr("Восстановить из файла", "Restore from file"))
        self.profile_hint.setText(profile_caption())
        self.reload.setText(tr("Обновить список", "Refresh list"))
        self.profiles.setAccessibleName(tr("Профили VPS", "VPS profiles"))
        self.set_theme(self.theme_preference)

    def choose_language(self, action):
        if self.busy:
            return
        self.language_preference = action.data()
        if self.language_preference == "system":
            self.settings.remove("language")
        else:
            self.settings.setValue("language", self.language_preference)
        self.settings.sync()
        previous = get_language()
        apply_language(self.language_preference)
        self.retranslate_sidebar()
        if previous == get_language():
            return
        page = self.page
        scroll_position = self.scroll.verticalScrollBar().value()
        if isinstance(page, SetupChoice):
            self.replace(SetupChoice(self))
        elif isinstance(page, InstallForm):
            form = page.retranslated()
            form.submitted.connect(self.install)
            self.replace(form)
        elif isinstance(page, ProfilePage):
            self.replace(page.retranslated())
        elif isinstance(page, InstallProgress):
            page.retranslate()
        current = self.profiles.currentItem()
        alias = current.data(Qt.ItemDataRole.UserRole)["alias"] if current is not None else None
        rows = [self.profiles.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.profiles.count())]
        item = self.sidebar_profiles(alias, rows=rows, select_first=current is not None)
        preserve_page = isinstance(page, (InstallForm, ProfilePage, InstallProgress))
        if any(row.get("error") for row in rows):
            # Read error messages again in the selected language without disturbing an open form or session.
            self.reload_profiles(preferred=alias, preserve_page=preserve_page, select_first=current is not None)
        elif not preserve_page:
            self.select_profile(item)
        self.scroll.verticalScrollBar().setValue(scroll_position)

    def set_theme(self, preference):
        choices = themes()
        self.theme_preference = preference if preference in choices else "system"
        title, symbol = choices[self.theme_preference]
        self.theme_button.set_action(symbol, tr("Тема оформления · {title}", "Theme · {title}").format(title=title))
        for action in self.theme_button.menu().actions():
            action.setText(choices[action.data()][0])
            if action.data() == self.theme_preference:
                action.setChecked(True)
        hints = QApplication.styleHints()
        if self.theme_preference == "system":
            hints.unsetColorScheme()
        else:
            hints.setColorScheme(Qt.ColorScheme.Dark if self.theme_preference == "dark" else Qt.ColorScheme.Light)
        self.apply_theme(hints.colorScheme())

    def choose_theme(self, action):
        self.settings.setValue("theme", action.data())
        self.settings.sync()
        self.set_theme(action.data())

    def palette_changed(self, palette):
        if QApplication.styleHints().colorScheme() == Qt.ColorScheme.Unknown:
            self.apply_theme(Qt.ColorScheme.Unknown)

    def apply_theme(self, scheme):
        dark = self.theme_preference == "dark"
        if self.theme_preference == "system":
            dark = (QApplication.palette().window().color().lightness() < 128
                    if scheme == Qt.ColorScheme.Unknown else scheme == Qt.ColorScheme.Dark)
        if dark != self.dark:
            self.dark = dark
            self.setStyleSheet(stylesheet(dark))

    def notice(self, text="", error=False):
        self.message.setProperty("role", "error" if error else "notice")
        self.message.style().unpolish(self.message)
        self.message.style().polish(self.message)
        self.message.setText(text)
        self.message.setVisible(bool(text))

    def show_creation_warning(self):
        installation = self.page.state.get("installation") if isinstance(self.page, ProfilePage) else None
        actions = self.unconfirmed.get(installation, ()) if isinstance(installation, str) else ()
        messages = []
        if "client.add" in actions:
            messages.append(tr(
                "Клиент мог быть создан. Перед повтором проверьте список клиентов и привязки ко входам.",
                "The client may have been created. Check clients and inbound assignments before trying again."
            ))
        if "trojan.create" in actions:
            messages.append(tr(
                "Вход Trojan мог быть создан. Перед повтором проверьте входы и открытые порты.",
                "The Trojan inbound may have been created. Check inbounds and open ports before trying again."
            ))
        self.creation_warning.setText("\n".join(messages))
        self.dismiss_warning.setText(tr("Скрыть", "Dismiss"))
        self.creation_warning.setVisible(bool(messages))
        self.dismiss_warning.setVisible(bool(messages))

    def dismiss_creation_warning(self):
        self.unconfirmed.pop(self.page.state.get("installation"), None)
        self.show_creation_warning()

    def show_system_message(self, title, text):
        if sys.platform != "win32":
            return
        try:
            send_windows_notification(title, text, self.notification_clicked.emit)
        except (ImportError, OSError, RuntimeError):
            # Windows notification availability is independent of the installation result.
            return

    def report_install_result(self, profile, success, result=None, *, added_apps=None):
        name = alias = profile["alias"]
        description = profile.get("description")
        if description and description != alias:
            name = tr("«{description}» ({alias})", "“{description}” ({alias})").format(
                description=description, alias=alias)

        if not success:
            title = (tr("Настройка VPS прервана", "VPS setup interrupted") if added_apps is None
                     else tr("Установка приложений прервана", "Application installation interrupted"))
            text = tr("Сервер {name}. Подробности в журнале установки.",
                      "Server {name}. See the installation log for details.").format(name=name)
        elif result and result.get("speedtest_status") == "failed" and (
                added_apps is None or applications.SPEEDTEST_APP in added_apps):
            title = tr("Установка завершена с предупреждением", "Installation finished with a warning")
            text = f"{name} · {speedtest_warning()}"
        elif added_apps is None:
            title = tr("Настройка VPS завершена", "VPS setup complete")
            text = tr("Сервер {name} готов к подключению.", "Server {name} is ready to connect.").format(name=name)
        else:
            title = tr("Приложения установлены", "Applications installed")
            app_names = ", ".join(applications.APPLICATIONS[app_id].name for app_id in added_apps)
            text = tr("Сервер {name} · {apps}", "Server {name} · {apps}").format(name=name, apps=app_names)
        self.show_system_message(title, text)

    @Slot()
    def open_from_notification(self):
        if self.closing_after_job:
            return
        if self.isMinimized():
            self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def replace(self, widget):
        if self.active_file_dialog:
            self.active_file_dialog.reject()
        if self.health_dialog:
            self.health_dialog.reject()
        old = self.scroll.takeWidget()
        if old is not None:
            if isinstance(old, InstallProgress):
                old.request = None
            old.hide()
            old.deleteLater()
        self.page = widget
        widget.setObjectName("scrollBody")
        self.scroll.setWidget(widget)
        self.show_creation_warning()
        self.scroll.verticalScrollBar().setValue(0)
        self.notice()

    def sidebar_profiles(self, preferred, *, rows, select_first=True, installing=None):
        with QSignalBlocker(self.profiles):
            self.profiles.clear()
            index = -1
            for i, row in enumerate(rows):
                status = (tr("Восстановление прервано", "Restore interrupted") if row.get("recovering") else
                          tr("Настроен", "Configured") if row.get("verified")
                          else tr("Установка прервана", "Installation interrupted"))
                if row.get("error"):
                    status = tr("Ошибка профиля", "Profile error")
                elif row["alias"] == installing:
                    status = tr("Идёт установка", "Installing")
                alias, description = row["alias"], row.get("description")
                item = QListWidgetItem(description or alias)
                item.setData(Qt.ItemDataRole.UserRole, row)
                caption = "\n".join(filter(None, (description, alias, status)))
                item.setData(Qt.ItemDataRole.AccessibleTextRole, caption)
                item.setToolTip(row.get("error") or caption + "\n" + row.get("host", ""))
                self.profiles.addItem(item)
                entry = QWidget()
                entry.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
                block = profile_heading(alias, description, compact=True)
                block.addWidget(label(status, "alias"))
                entry.setLayout(block)
                self.profiles.setItemWidget(item, entry)
                item.setSizeHint(QSize(145, max(block.sizeHint().height(), block.heightForWidth(145)) + 10))
                if preferred and row["alias"].casefold() == preferred.casefold():
                    index = i
            if rows and (index >= 0 or select_first):
                self.profiles.setCurrentRow(max(0, index))
        return self.profiles.currentItem()

    def reload_profiles(self, checked=False, preferred=None, *, preserve_page=False, select_first=True, after=None,
                        offline=False):
        current = self.profiles.currentItem()
        if preferred is None and current is not None:
            preferred = current.data(Qt.ItemDataRole.UserRole)["alias"]

        def loaded(snapshot):
            rows, self.profile_states = snapshot
            item = self.sidebar_profiles(preferred, rows=rows, select_first=select_first)
            if not preserve_page:
                if item is None:
                    self.new_wizard()
                else:
                    self.select_profile(item, offline=offline)
            if after is not None:
                after()

        def failed(error):
            if not preserve_page:
                self.new_wizard()
            self.notice(str(error), True)

        self.run_task(tr("Чтение локальных профилей", "Reading local profiles"),
                      lambda _: self.backend.profile_snapshot(), loaded, failed)

    def select_profile(self, item, *, offline=False):
        if self.job and self.health_dialog and self.health_dialog.checking:
            # The worker may have finished already, with its callback still queued.
            self.switching_profile = True
            self.health_dialog.reject()
        if item is None or self.busy:
            return
        summary = item.data(Qt.ItemDataRole.UserRole)
        try:
            if summary.get("error"):
                raise ValueError(summary["error"])
            state = self.profile_states[summary["alias"]]
            page = ProfilePage(self, state)
            self.replace(page)
            if not offline and page.ready and self.backend.is_connected(state["alias"], state.get("installation"),
                                                        app_ids=applications.installed_apps(state)):
                page.set_connection(True)
                self.refresh()
        except Exception as error:
            page = QWidget()
            layout = QVBoxLayout(page)
            layout.addWidget(label(summary["alias"], "title"))
            layout.addWidget(label(tr(
                "Не удалось прочитать локальный профиль.",
                "Could not read the local profile."
            ), "section"))
            layout.addWidget(label(str(error), "error"))
            layout.addWidget(button(tr(
                "Журнал установки",
                "Installation log"
            ), "openLog", lambda: self.open_log(summary["alias"])),
                             0, Qt.AlignmentFlag.AlignLeft)
            layout.addStretch()
            self.replace(page)

    def reopen_profile(self, item):
        if not isinstance(self.page, ProfilePage):
            self.select_profile(item)

    def profile_context_menu(self, pos):
        index = QPersistentModelIndex(self.profiles.indexAt(pos))
        summary = index.data(Qt.ItemDataRole.UserRole)
        if self.busy or self.active_file_dialog or not summary or summary.get("error"):
            return
        alias = summary["alias"]
        state = self.profile_states.get(alias)
        if not state:
            return

        def current():
            return (index.isValid() and self.profile_states.get(alias) is state and not self.busy
                    and not self.closing_after_job and not self.active_file_dialog)

        def connect():
            if not current():
                return
            self.profiles.setCurrentIndex(index)
            self.reopen_profile(self.profiles.currentItem())
            page = self.page
            if (isinstance(page, ProfilePage) and page.ready and page.state["alias"] == state["alias"]
                    and page.state.get("installation") == state.get("installation")):
                self.connect_profile()

        menu = QMenu(self.profiles)
        ready = summary.get("verified") is True and state.get("verified") is True
        if ready:
            action = menu.addAction(tr("Подключиться", "Connect"), connect)
            action.setEnabled(not self.backend.is_connected(alias, state.get("installation")))
        menu.addAction(create_title(), lambda: current() and self.create_backup(state)).setToolTip(profile_caption())
        menu.setToolTipsVisible(True)
        if ready:
            menu.addAction(tr("Удалить VPS…", "Remove VPS…"), lambda: current() and self.delete_profile(state))
        menu.aboutToHide.connect(menu.deleteLater)
        menu.popup(self.profiles.viewport().mapToGlobal(pos))

    def new_wizard(self):
        if self.busy:
            return
        self.profiles.setCurrentRow(-1)
        self.replace(SetupChoice(self))

    def wizard(self, profile=None, draft=None, recovery=None):
        if self.busy or self.active_file_dialog:
            return
        if profile and profile.get("server_recovery") and not recovery:
            return self.file_dialog(ServerDialog(self, profile, "fresh"))
        wizard = InstallForm(profile, draft, recovery)
        wizard.submitted.connect(self.install)
        self.replace(wizard)

    def set_busy(self, busy):
        for control in (self.language_button, self.new, self.restore, self.profiles, self.reload):
            control.setEnabled(not busy)
        if self.health_dialog:
            if self.health_dialog.checking:
                self.profiles.setEnabled(not self.closing_after_job)
            else:
                self.health_dialog.setEnabled(not busy)
        if isinstance(self.page, (ProfilePage, InstallProgress)):
            self.page.set_busy(busy)
        elif isinstance(self.page, InstallForm):
            self.page.setEnabled(not busy)

    def run_task(self, title, work, success=None, failure=None, unlock_state=None, *, report_result=None):
        if self.busy or self.closed:
            return
        job = Operation(self, title, work, success, failure, unlock_state, report_result)
        self.job = job
        self.set_busy(True)
        if title:
            self.notice(title + "…")
        job.progress.connect(self.progress, Qt.ConnectionType.QueuedConnection)
        job.finished.connect(self.finished, Qt.ConnectionType.QueuedConnection)
        job.start()

    @Slot(str)
    def progress(self, message):
        if self.job is None or self.sender() != self.job or self.job.cancelled or self.closing_after_job:
            return
        if isinstance(self.page, InstallProgress):
            self.page.append(message)
        elif hasattr(self.active_file_dialog, "stage"):
            self.active_file_dialog.stage(message)
        else:
            self.notice(message)

    @Slot()
    def finished(self):
        job = self.job
        if job is None or self.sender() != job:
            return
        self.job = None
        try:
            cancelled = self.health_dialog and self.health_dialog.cancelled
            if (job.unlock_state and isinstance(job.error, KeyUnlockRequired)
                    and not self.closing_after_job and not job.cancelled and not cancelled):
                self.ask_unlock(job.unlock_state, job.title, job.work, job.success, job.failure, job.report_result)
                return
            if job.report_result is not None and not job.cancelled:
                job.report_result(job.error is None, job.value)
            if self.closing_after_job and not self.closing_backend:
                self.close()
                return
            if job.cancelled:
                if self.switching_profile:
                    self.switching_profile = False
                    self.select_profile(self.profiles.currentItem())
                return
            if job.error is None:
                if job.title:
                    self.notice()
                if job.success is not None:
                    job.success(job.value)
            elif job.failure is not None:
                job.failure(job.error)
            else:
                self.notice(str(job.error), True)
        finally:
            job.dispose()
            # A completion callback can start a refresh before the profile becomes interactive.
            self.set_busy(self.busy)

    def dialog(self, widget, accepted=None):
        widget.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        if accepted is not None:
            widget.accepted.connect(accepted)
        widget.open()

    def ask_unlock(self, state, title, work, success, failure, report_result=None):
        alias = state["alias"]
        installation = state.get("installation")
        form = FormDialog(self, tr("Разблокировать SSH-ключ", "Unlock SSH key"))
        form.body.addWidget(label(tr(
            "Введите кодовую фразу ключа профиля {alias}.",
            "Enter the SSH key passphrase for profile {alias}."
        ).format(alias=alias)))
        phrase = line(secret=True)
        phrase.setAccessibleName(tr("Кодовая фраза SSH-ключа", "SSH key passphrase"))
        form.body.addWidget(phrase)
        form.add_buttons(tr("Разблокировать", "Unlock"))
        form.submit.setEnabled(False)
        phrase.textChanged.connect(lambda value: form.submit.setEnabled(bool(value)))
        self.notice(tr(
            "Для подключения требуется кодовая фраза SSH-ключа.",
            "An SSH key passphrase is required to connect."
        ))

        def unlock():
            secret = phrase.text()

            def report_unlock_failure(unlocked, _result):
                if not unlocked and report_result is not None:
                    report_result(False, None)

            self.run_task(tr(
                "Разблокировка SSH-ключа",
                "Unlocking SSH key"
            ), lambda _: self.backend.unlock(alias, secret, expected_installation=installation),
                          lambda _: self.run_task(title, work, success, failure, state, report_result=report_result),
                          failure, state, report_result=report_unlock_failure)

        def cancelled():
            if self.health_dialog and self.health_dialog.checking:
                self.health_dialog.stop_check()
                failure(ValueError(tr("Разблокировка ключа отменена.", "Key unlock cancelled.")))
                return
            if self.snapshot_cancel is not None and isinstance(self.page, ProfilePage):
                self.snapshot_cancel.set()
                self.snapshot_cancel = None
                if self.page.connecting:
                    self.page.set_connection(False)
                elif failure is not None:
                    failure(ValueError(tr("Обновление данных отменено.", "Refresh cancelled.")))
                    return
            if isinstance(self.page, InstallProgress) and failure is not None:
                self.page.request = None
                failure(ValueError(tr("Разблокировка ключа отменена.", "Key unlock cancelled.")))
                return
            self.notice()

        form.rejected.connect(cancelled)
        self.dialog(form, unlock)

    def install(self, settings):
        if self.busy or self.closing_after_job:
            return
        alias = settings["alias"]
        if not settings["resume"] and any(
            self.profiles.item(i).data(Qt.ItemDataRole.UserRole)["alias"].casefold() == alias.casefold()
            for i in range(self.profiles.count())
        ):
            self.notice(tr(
                "Алиас уже есть в списке. Откройте сохранённый профиль или выберите другое имя.",
                "This alias is already in the list. Open the saved profile or choose another name."
            ), True)
            return
        draft = {key: value for key, value in settings.items()
                 if key not in ("bootstrap_password", "bootstrap_key_passphrase", "key_passphrase", "recovery")}
        page = InstallProgress(alias, settings["host"], lambda: self.open_log(alias),
                               description=settings.get("description"), app_ids=applications.planned_apps(settings),
                               request=InstallRequest(settings), on_retry=self.start_installation,
                               on_back=lambda: self.retry_install(alias, draft))
        self.replace(page)
        self.start_installation()

    def choose_applications(self, state):
        dialog = AddApplicationsDialog(self, state, installed=self.backend.connected_apps(state))
        self.dialog(dialog, lambda: self.add_applications(state, dialog.requested, dialog.options))

    def add_applications(self, state, requested, options):
        if self.busy or self.closing_after_job:
            return
        alias = state["alias"]

        def back():
            def choose():
                if isinstance(self.page, ProfilePage) and self.page.state["alias"] == alias:
                    self.choose_applications(self.page.state)
            self.reload_profiles(preferred=alias, after=choose)

        page = InstallProgress(alias, state["host"], lambda: self.open_log(alias), app_ids=requested,
                               description=state.get("description"), adding=True,
                               request=InstallRequest(state, requested, options),
                               on_retry=self.start_installation, on_back=back)
        self.replace(page)
        self.start_installation()

    def start_installation(self):
        page = self.page
        if self.busy or self.closing_after_job or not isinstance(page, InstallProgress) or page.request is None:
            return
        request = page.request
        profile, requested = request.profile, request.added_apps
        alias = profile["alias"]
        adding = requested is not None
        on_phase = page.begin()
        if alias in self.profile_states:
            rows = [self.profiles.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.profiles.count())]
            self.sidebar_profiles(alias, rows=rows, installing=alias)

        def completed(result):
            page.complete()
            warning = result and result.get("speedtest_status") == "failed" and (
                not adding or applications.SPEEDTEST_APP in requested)
            message = (tr("Приложения установлены.", "Applications installed.") if adding else tr(
                "Установка завершена. Данные для входа сохранены на этом ПК.",
                "Installation complete. Your login details are saved on this PC."
            ))
            if request.recovery:
                message = tr("Данные восстановлены. SSH, панель и управление проверены. ",
                             "Data restored. SSH, panel and management verified. ") + endpoint_hint()
            if warning:
                message = message + " " + speedtest_warning() if request.recovery else speedtest_warning()
            def show_result():
                self.notice(message, bool(warning))
                if request.recovery and isinstance(self.page, ProfilePage) and self.page.state == result:
                    dialog = ServerDialog(self, result, "status")
                    self.file_dialog(dialog)
                    dialog.proceed()
            self.reload_profiles(preferred=alias, after=show_result)

        def failed(error):
            page.interrupt(error)
            self.notice()
            self.reload_profiles(preferred=alias, preserve_page=True)

        title = (tr("Установка приложений", "Installing applications") if adding
                 else tr("Настройка VPS", "Setting up VPS"))
        self.run_task(title, lambda progress: request.run(self.backend, progress, on_phase), completed, failed,
                      unlock_state=profile if adding and page.attempt == 1 else None,
                      report_result=lambda success, result: self.report_install_result(
                          profile, success, result, added_apps=requested))

    def retry_install(self, alias, draft):
        recovery = self.page.request.recovery if isinstance(self.page, InstallProgress) and self.page.request else None

        def resume():
            item = self.profiles.currentItem()
            row = item.data(Qt.ItemDataRole.UserRole) if item else None
            if row and row["alias"].casefold() == alias.casefold():
                if row.get("error"):
                    self.notice(row["error"], True)
                else:
                    state = self.profile_states[row["alias"]]
                    if recovery and state.get("server_recovery", {}).get("digest") != recovery.info["digest"]:
                        return self.notice(tr("Профиль изменился. Откройте его заново.",
                                              "The profile changed. Open it again."), True)
                    self.wizard(state, draft, recovery)
            else:
                self.wizard(draft=draft, recovery=recovery)
        self.reload_profiles(preferred=alias, preserve_page=True, select_first=False, after=resume)

    def open_log(self, alias):
        try:
            self.backend.open_log(alias)
        except Exception as error:
            self.notice(str(error), True)

    def open_console(self):
        if not self.page.connected:
            return
        state = self.page.state
        alias, installation = state["alias"], state.get("installation")
        self.run_task(tr("Открытие SSH-консоли", "Opening SSH console"),
                      lambda _: self.backend.open_console(alias, expected_installation=installation),
                      lambda _: self.notice(tr("SSH-консоль открыта.", "SSH console opened.")), unlock_state=state)

    def create_backup(self, state):
        from .backup import ExportDialog

        self.file_dialog(ExportDialog(self, state))

    def restore_backup(self):
        from .backup import RestoreDialog

        self.file_dialog(RestoreDialog(self))

    def verify_connection(self, state):
        from .backup import ConnectionDialog

        if self.busy or self.active_file_dialog:
            return
        dialog = ConnectionDialog(self, state)
        self.file_dialog(dialog)
        dialog.check()

    def file_dialog(self, widget):
        if self.busy or self.active_file_dialog:
            widget.deleteLater()
            return
        self.active_file_dialog = widget
        widget.finished.connect(lambda: setattr(self, "active_file_dialog", None))
        self.dialog(widget)

    def show_health(self):
        if self.health_dialog:
            self.health_dialog.raise_()
            return
        dialog = self.health_dialog = health.HealthDialog(self, self.page.state)

        def closed():
            if dialog.checking:
                dialog.stop_check()
                if self.job:
                    self.job.cancelled = True
                    self.profiles.setEnabled(False)
                self.notice()
            self.health_dialog = None

        dialog.finished.connect(closed)
        dialog.show()
        dialog.check()

    def change_password(self):
        if self.busy:
            return
        if self.health_dialog:
            self.health_dialog.reject()
        state = self.page.state
        form = PasswordDialog(self, state)

        def finished(error=None):
            def refreshed():
                if isinstance(self.page, ProfilePage) and self.page.state.get("installation") == state.get("installation"):
                    self.page.tabs.setCurrentWidget(self.page.credentials_page)
                    if error:
                        self.notice(str(error), True)
                    else:
                        self.notice(tr("Пароль на VPS изменён и сохранён. Подключитесь заново.",
                                       "Password changed on the VPS and saved. Reconnect to the VPS."))

            self.reload_profiles(preferred=state["alias"], after=refreshed)

        def change():
            target, password = form.values()
            self.run_task(tr("Смена пароля на VPS", "Changing password on VPS"),
                          lambda _: self.backend.change_password(state, target, password),
                          finished, finished, unlock_state=state)

        self.dialog(form, change)

    def update_panel_access(self):
        if self.busy:
            return
        state = self.page.state
        form = PanelAccessDialog(self, state["alias"])

        def saved(_):
            def refreshed():
                if isinstance(self.page, ProfilePage) and self.page.state.get("installation") == state.get("installation"):
                    self.page.tabs.setCurrentWidget(self.page.credentials_page)
                    self.notice(tr("Данные 3x-ui сохранены. Подключитесь заново.",
                                   "3x-ui details saved. Reconnect to the VPS."))

            self.reload_profiles(preferred=state["alias"], after=refreshed)

        def verify():
            password, path = form.password.text(), form.path.text()
            self.run_task(tr("Проверка входа в 3x-ui", "Verifying 3x-ui sign-in"),
                          lambda _: self.backend.update_panel_access(state, password, path),
                          saved, unlock_state=state)

        self.dialog(form, verify)

    def open_panel(self):
        if not self.page.connected:
            return
        state = self.page.state
        alias = state["alias"]
        self.run_task(tr("Подключение к 3x-ui", "Connecting to 3x-ui"), lambda _: self.backend.open_panel(alias),
                      lambda _: self.notice(tr("Панель открыта в браузере.", "Panel opened in the browser.")),
                      unlock_state=state)

    def check_connection(self):
        page = self.page
        if self.busy or self.closing_after_job or not isinstance(page, ProfilePage) or not page.connected:
            return
        if not self.backend.is_connected(page.state["alias"], page.state.get("installation")):
            self.disconnect_profile(error_message=tr(
                "SSH-соединение прервано. Подключитесь снова.",
                "SSH connection lost. Reconnect to the VPS."
            ))

    def connect_profile(self):
        if not self.busy and not self.page.connected:
            self.load_snapshot(connect=True)

    def disconnect_profile(self, *, error_message=""):
        page = self.page
        if self.disconnect_job is not None or not (page.connected or page.connecting):
            return
        alias = page.state["alias"]
        if self.job is not None:
            if not self.job.unlock_state or self.job.unlock_state["alias"] != alias:
                return
            self.job.cancelled = True
        if self.snapshot_cancel is not None:
            self.snapshot_cancel.set()
            self.snapshot_cancel = None
        installation = page.state.get("installation")
        title = tr("Отключение от VPS", "Disconnecting from the VPS")
        message = error_message or tr("Соединение с VPS закрыто.", "The connection to the VPS was closed.")
        job = Operation(self, title, lambda _: self.backend.disconnect(alias, installation),
                        lambda _: self.notice(message, bool(error_message)), None, None)
        self.disconnect_job = job
        page.set_connection(False)
        self.set_busy(True)
        self.notice(title + "…")
        job.finished.connect(self.disconnected, Qt.ConnectionType.QueuedConnection)
        job.start()

    @Slot()
    def disconnected(self):
        job = self.disconnect_job
        if job is None or self.sender() != job:
            return
        self.disconnect_job = None
        self.set_busy(self.busy)
        try:
            if self.closing_after_job:
                self.close()
            elif job.error is not None:
                self.notice(str(job.error), True)
            else:
                job.success(None)
        finally:
            job.dispose()

    def delete_profile(self, state):
        if self.busy:
            return
        alias, host = state["alias"], state["host"]
        reminder = tr(
            "Удалите VPS {host} самостоятельно в личном кабинете провайдера.",
            "Delete VPS {host} separately in your provider's control panel."
        ).format(host=host)
        dialog = QMessageBox(QMessageBox.Icon.Warning, tr("Удалить VPS с этого ПК?", "Remove VPS from this PC?"),
                             tr(
                                 "Удалить профиль «{alias}» ({host}) и все его данные из приложения?",
                                 "Remove profile “{alias}” ({host}) and all its data from the app?"
                             ).format(alias=alias, host=host),
                             parent=self)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setInformativeText(tr(
            "Мастер освободит SSH-алиас и перенесёт данные установки в локальный архив отката.\n\nСам "
            "сервер продолжит работать. {reminder}",
            "Setup will release the SSH alias and move the installation data to a local rollback "
            "archive.\n\nThe server will keep running. {reminder}"
        ).format(reminder=reminder))
        cancel = dialog.addButton(tr("Отмена", "Cancel"), QMessageBox.ButtonRole.RejectRole)
        remove = dialog.addButton(tr(
            "Удалить с этого ПК",
            "Remove from this PC"
        ), QMessageBox.ButtonRole.DestructiveRole)
        dialog.setDefaultButton(cancel)
        dialog.setEscapeButton(cancel)

        def removed(archive):
            message = tr(
                "Профиль «{alias}» удалён с этого ПК. {reminder}",
                "Profile “{alias}” was removed from this PC. {reminder}"
            ).format(alias=alias, reminder=reminder)
            if archive:
                message += tr(
                    "\nАрхив локального отката — {archive}",
                    "\nLocal rollback archive — {archive}"
                ).format(archive=archive)
            self.reload_profiles(after=lambda: self.notice(message))

        def failed(error):
            self.reload_profiles(preferred=alias, after=lambda: self.notice(str(error), True))

        def chosen(control):
            if control == remove:
                self.run_task(tr(
                    "Локальный откат ",
                    "Local rollback for "
                ) + alias, lambda progress: self.backend.delete_profile(state, progress),
                              removed, failed)

        dialog.buttonClicked.connect(chosen)
        self.dialog(dialog)

    def refresh(self):
        if not self.busy and self.page.connected and self.page.has_panel:
            self.load_snapshot()

    def load_snapshot(self, *, connect=False, message="", operation_failed=False):
        page = self.page
        backend, has_panel = self.backend, page.has_panel
        alias = page.state["alias"]
        installation = page.state.get("installation")
        cancel = self.snapshot_cancel = threading.Event()
        if connect:
            page.set_connection(False, connecting=True)
        else:
            page.refresh_status(tr("Обновление данных…", "Refreshing data…"))

        def prepare(data):
            try:
                return data, snapshot_rows(data)
            except (AttributeError, KeyError, TypeError, ValueError):
                raise ValueError(tr(
                    "VPS вернул неполные данные о входах, клиентах или портах.",
                    "The VPS returned incomplete data for inbounds, clients or ports."
                )) from None

        def work(progress):
            try:
                if connect:
                    data = backend.connect(alias, progress, cancel_event=cancel,
                                           expected_installation=installation)
                    return prepare(data) if has_panel else None
                return prepare(backend.manage(alias, "snapshot"))
            except Exception:
                # Only repeat the read on the same live SSH session. Disconnect interrupts the wait.
                if not has_panel or not backend.is_connected(alias, installation) or cancel.wait(SNAPSHOT_RETRY_DELAY):
                    raise
            return prepare(backend.manage(alias, "snapshot"))

        def loaded(result):
            self.snapshot_cancel = None
            if page.has_panel:
                page.show_snapshot(*result)
            if connect:
                page.set_connection(True)
            notice = message
            if operation_failed:
                notice = tr("{message}\nСписки обновлены.", "{message}\nLists refreshed.").format(message=message)
            self.notice(notice, operation_failed)

        def failed(error):
            self.snapshot_cancel = None
            reason = "\n".join(filter(None, (message, str(error))))
            if self.backend.is_connected(alias, installation):
                if connect:
                    page.set_connection(True)
                if page.has_panel:
                    page.require_refresh()
            elif connect:
                page.set_connection(False)
            else:
                self.disconnect_profile(error_message=reason)
                return
            self.notice(reason, True)

        title = (tr("Подключение к VPS", "Connecting to the VPS") if connect
                 else tr("Чтение данных с VPS", "Reading data from the VPS"))
        self.run_task(title, work, loaded, failed, page.state)
        if operation_failed:
            self.notice(message, True)

    def manage(self, title, action, params):
        page = self.page
        if not page.connected or page.snapshot is None or self.busy:
            return
        alias = page.state["alias"]

        def work(_):
            result = self.backend.manage(alias, action, **params)
            links = result.get("links") or []
            notes = result.get("notes") or []
            note = result.get("note")
            invalid = tr("VPS вернул неполный результат операции.", "The VPS returned an incomplete operation result.")
            if not isinstance(links, list) or not isinstance(notes, list):
                raise UnconfirmedResult(invalid)
            for link in links:
                if (not isinstance(link, dict) or not isinstance(link.get("label"), str)
                        or not isinstance(link.get("url"), str) or not isinstance(link.get("qr") or "", str)):
                    raise UnconfirmedResult(invalid)
            if note:
                notes = [*notes, note]
            if not all(isinstance(text, str) for text in notes):
                raise UnconfirmedResult(invalid)
            return links, notes

        def completed(details):
            links, notes = details
            if links or notes:
                self.dialog(LinksDialog(self, links, notes, title=None if links else title))
            if action == "client.show":
                if not (links or notes):
                    self.notice(tr("У клиента пока нет ссылок.", "This client has no links yet."))
            else:
                self.load_snapshot(message=tr("Изменения применены.", "Changes applied."))

        def failed(error):
            installation = page.state.get("installation")
            if (isinstance(error, UnconfirmedResult) and action in ("client.add", "trojan.create")
                    and isinstance(installation, str) and installation):
                self.unconfirmed.setdefault(installation, set()).add(action)
                self.show_creation_warning()
            if not self.backend.is_connected(alias, installation):
                self.disconnect_profile(error_message=str(error))
                return
            self.load_snapshot(message=str(error), operation_failed=True)

        self.run_task(title, work, completed, failed, page.state)

    def add_client(self):
        dialog = ClientDialog(self, self.page.available_inbounds())
        self.dialog(dialog, lambda: self.manage(tr("Добавление клиента", "Adding client"), "client.add", {
            "name": dialog.name.text().strip(), **dialog.targets(),
        }))

    def confirm_removal(self, title, question, impact, action, params):
        page = self.page
        dialog = QMessageBox(QMessageBox.Icon.Warning, title, question, parent=self)
        dialog.setTextFormat(Qt.TextFormat.PlainText)
        dialog.setInformativeText(impact)
        cancel = dialog.addButton(tr("Отмена", "Cancel"), QMessageBox.ButtonRole.RejectRole)
        remove = dialog.addButton(tr("Удалить", "Delete"), QMessageBox.ButtonRole.DestructiveRole)
        dialog.setDefaultButton(cancel)
        dialog.setEscapeButton(cancel)

        def chosen(control):
            if control == remove and self.page is page:
                self.manage(title, action, params)

        dialog.buttonClicked.connect(chosen)
        self.dialog(dialog)

    def delete_inbound(self):
        inbound = selected_record(self.page.inbounds)
        params = inbound_identity(inbound)
        if params:
            self.confirm_removal(
                tr("Удаление входа", "Delete inbound"),
                tr("Удалить вход «{}»?", "Delete inbound “{}”?").format(inbound_title(inbound)),
                inbound_deletion_impact(params["node_id"]),
                "inbound.delete", params,
            )

    def delete_client(self):
        client = selected_record(self.page.clients)
        if client and type(client.get("id")) is int:
            self.confirm_removal(
                tr("Удаление клиента", "Delete client"),
                tr("Удалить клиента «{}»?", "Delete client “{}”?").format(client["name"]),
                tr("Клиент потеряет доступ ко всем привязанным входам. Его ссылки и QR-коды перестанут работать.",
                   "The client will lose access to all assigned inbounds. Its links and QR codes will stop working."),
                "client.delete", client_identity(client),
            )

    def attach_client(self):
        client = selected_record(self.page.clients)
        if client:
            dialog = ClientDialog(self, self.page.available_inbounds(client), client["name"])
            self.dialog(dialog, lambda: self.manage(tr("Привязка клиента", "Attaching client"), "client.attach", {
                **client_identity(client), **dialog.targets(),
            }))

    def show_client(self):
        client = selected_record(self.page.clients)
        if client and self.job is None and self.page.snapshot is not None:
            self.manage(tr("Получение ссылок", "Retrieving links"), "client.show", client_identity(client))

    def add_port(self):
        dialog = PortDialog(self)
        self.dialog(dialog, lambda: self.manage(tr("Открытие порта", "Opening port"), "port.add", dialog.parameters()))

    def remove_port(self):
        port = selected_record(self.page.ports)
        if port:
            dialog = PortDialog(self, {"port": port["port"], "protocol": port["protocol"]})
            self.dialog(dialog, lambda: self.manage(tr(
                "Закрытие порта",
                "Closing port"
            ), "port.remove", dialog.parameters()))

    def create_trojan(self):
        dialog = TrojanDialog(self)
        self.dialog(dialog, lambda: self.manage(tr(
            "Создание входа Trojan",
            "Creating Trojan inbound"
        ), "trojan.create", dialog.parameters()))

    def closeEvent(self, event):
        if self.closed:
            super().closeEvent(event)
            return
        event.ignore()
        self.closing_after_job = True
        if self.active_file_dialog:
            self.active_file_dialog.reject()
        if self.health_dialog:
            self.health_dialog.reject()
        if isinstance(self.page, InstallProgress):
            self.page.request = None
            self.page.set_busy(True)
        if self.busy:
            if self.snapshot_cancel is not None:
                self.snapshot_cancel.set()
            if not self.closing_backend:
                self.notice(tr(
                    "Окно закроется после завершения текущей операции.",
                    "The window will close when the current operation finishes."
                ))
            return

        def closed(_):
            self.closed = True
            self.close()

        def failed(error):
            self.closing_after_job = self.closing_backend = False
            self.notice(str(error), True)

        self.closing_backend = True
        self.run_task(tr(
            "Закрытие SSH-туннелей",
            "Closing SSH tunnels"
        ), lambda _: self.backend.close(), closed, failed)
