"""Refresh visible server readings one check at a time, without retaining history."""

import threading

from PySide6.QtCore import QDateTime, QSignalBlocker, Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFrame, QGridLayout, QHBoxLayout, QProgressBar, QScrollArea, QWidget,
)

from .. import applications
from ..server.standalone.health import DISKS, ERRORS
from ..server.setup_i18n import tr
from .forms import FormDialog, button, label, wrap_name


def title():
    return tr("Состояние сервера", "Server health")


STATES = {
    "running": ("Работает", "Running"), "stopped": ("Остановлено", "Stopped"),
    "unavailable": ("Недоступно", "Unavailable"), "denied": ("Недостаточно прав", "Permission denied"),
    "missing": ("Не установлено", "Not installed"), "unknown": ("Не удалось определить", "Unknown"),
    "timeout": ("Время ожидания истекло", "Timed out"), "installed": ("Установлено", "Installed"),
    "private": ("Только 127.0.0.1", "Loopback only"), "public": ("Все интерфейсы", "All interfaces"),
    "open": ("Открыт", "Open"), "closed": ("Нет активного туннеля", "No active tunnel"),
    "pending": ("Не завершено", "Pending"), "clear": ("Нет незавершённых", "None pending"),
    "required": ("Требуется", "Required"), "unmarked": ("Нет отметки", "No marker"),
    "failed": ("Ошибка", "Failed"),
}


def size(n):
    if n < 2**30:
        return f"{n / 2**20:.0f} " + tr("МиБ", "MiB")
    return f"{n / 2**30:.1f} " + tr("ГиБ", "GiB")


def reading(key, data):
    value = data.get(key, "unknown")
    if isinstance(value, list):
        used, other = value
        if key in DISKS:
            return tr("{} занято ({:.0f}%) · {} свободно", "{} used ({:.0f}%) · {} free").format(
                size(used), 100 * used / (used + other), size(other))
        if other == 0:
            return tr("Не настроен", "Not configured")
        return tr("{} из {}", "{} of {}").format(size(used), size(other))
    if value in ERRORS:
        return tr(*STATES[value])
    if key == "uptime":
        return tr("{} д {} ч {} мин", "{}d {}h {}m").format(value // 86400, value // 3600 % 24, value // 60 % 60)
    if key == "cpu":
        return f"{value:g}%"
    text = tr(*STATES[value]) if value in STATES else value
    version = key + ("_image" if key in ("panel", "postgres") else "_version")
    if version in data or (key == "xray" and value == "running"):
        number = data.get(version, "unknown")
        if number in ERRORS:
            return text + tr(" · версия неизвестна", " · version unknown")
        qualifier = tr("образ", "image") if version.endswith("_image") else tr("версия", "version")
        text += f" · {qualifier} {number}"
    return text


def update_field(field, key, data):
    value = data.get(key)
    alert = isinstance(value, str) and value in (*ERRORS, "public", "required", "pending", "failed", "stopped")
    role = "error" if alert else None
    if field.property("role") != role:
        field.setProperty("role", role)
        field.style().unpolish(field)
        field.style().polish(field)
    text = reading(key, data)
    if field.text() != text:
        field.setText(text)


def results(state, data, narrow, fields):
    widget = QWidget()
    widget.setObjectName("scrollBody")
    layout = QGridLayout(widget)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(12)

    def group(position, heading, rows):
        card = QFrame()
        card.setProperty("card", True)
        grid = QGridLayout(card)
        grid.setContentsMargins(14, 12, 14, 12)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(9)
        grid.addWidget(label(heading, "profileName"), 0, 0, 1, 2)
        for row, (key, name) in enumerate(rows, 1):
            grid.addWidget(label(name, "muted"), row, 0)
            field = fields[key] = label()
            update_field(field, key, data)
            field.setObjectName("health_" + key)
            grid.addWidget(field, row, 1)
        grid.setColumnStretch(1, 1)
        grid.setRowStretch(len(rows) + 1, 1)
        layout.addWidget(card, *((layout.count(), 0) if narrow else position))

    group((0, 0), tr("Система", "System"), [
        ("os", tr("ОС", "OS")), ("arch", tr("Архитектура", "Architecture")),
        ("kernel", tr("Ядро", "Kernel")), ("uptime", tr("Время работы", "Uptime"))])
    resources = [("cpu", tr("Процессор за 1 с", "CPU over 1 s")), ("ram", tr("Память", "RAM")),
                 ("swap", "Swap"), ("disk", tr("Диск /", "Disk /"))]
    for key, path in (("project_disk", "/root/3x-ui"), ("docker_disk", "/var/lib/docker")):
        if key in data:
            resources.append((key, path))
    group((0, 1), tr("Ресурсы", "Resources"), resources)
    services = [("ssh", "SSH"), ("firewall", tr("Файрвол UFW", "UFW firewall")), ("fail2ban", "Fail2ban")]
    if "ingress" in data:
        services.append(("ingress", "setup-vps-ingress"))
    group((1, 0), tr("Службы", "Services"), services)
    group((2, 0), tr("Операции", "Operations"), [
        ("reboot", tr("Перезагрузка", "Reboot")), ("access", tr("Доступ SSH", "SSH access")),
        ("applications", tr("Установка", "Installation")), ("management", tr("Управление", "Management"))])
    plan = applications.planned_apps(state)
    apps = []
    if applications.PANEL_APP in plan:
        if "docker" in data or applications.PANEL_APP in applications.installed_apps(state):
            apps.extend([("docker", "Docker"), ("panel", "3x-ui"), ("xray", "Xray"),
                         ("postgres", "PostgreSQL"), ("isolation", tr("Порт панели", "Panel binding")),
                         ("tunnel", tr("Туннель панели", "Panel tunnel"))])
        else:
            apps.append(("panel", "3x-ui"))
    if applications.DOCKER_APP in plan and not any(key == "docker" for key, _ in apps):
        apps.append(("docker", "Docker"))
    if applications.SPEEDTEST_APP in plan:
        apps.append(("speedtest", "Speedtest CLI"))
    if apps:
        group((1, 1, 2, 1), tr("Приложения", "Applications"), apps)
    else:
        none = label(tr("Приложения не выбраны.", "No applications selected."), "muted")
        layout.addWidget(none, 4 if narrow else 1, 0 if narrow else 1)
    layout.setColumnStretch(0, 1)
    layout.setColumnStretch(1, 0 if narrow else 1)
    layout.setRowStretch(5 if narrow else 3, 1)
    return widget


class HealthDialog(FormDialog):
    def __init__(self, owner, state):
        super().__init__(owner, title() + " · " + wrap_name(state["alias"]), scrollable=False)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.state = state
        self._cancel = None
        status = QHBoxLayout()
        self.when = label("", "muted")
        status.addWidget(self.when, 1)
        self.period = QComboBox()
        self.period.setObjectName("healthInterval")
        self.period.setAccessibleName(tr("Интервал обновления", "Refresh interval"))
        self.period.addItem(tr("Вручную", "Manual"), 0)
        for seconds in (5, 10, 30, 60):
            self.period.addItem(tr("Каждые {} с", "Every {} s").format(seconds), seconds)
        saved = str(owner.settings.value("healthInterval", 5))
        index = next((i for i in range(self.period.count()) if str(self.period.itemData(i)) == saved), 1)
        self.period.setCurrentIndex(index)
        status.addWidget(self.period)
        self.body.addLayout(status)
        self.timer = QTimer(self)
        self.timer.setTimerType(Qt.TimerType.PreciseTimer)
        self.timer.timeout.connect(self.tick)
        self.period.currentIndexChanged.connect(self.schedule)
        self.period.currentIndexChanged.connect(
            lambda: owner.settings.setValue("healthInterval", self.period.currentData()))
        self.finished.connect(self.timer.stop)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        policy = self.progress.sizePolicy()
        policy.setRetainSizeWhenHidden(True)
        self.progress.setSizePolicy(policy)
        self.body.addWidget(self.progress)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.body.addWidget(self.scroll, 1)
        self.message = label("", "error")
        self.body.addWidget(self.message)
        buttons = QHBoxLayout()
        buttons.addStretch()
        self.stop = button(tr("Отмена", "Cancel"), "cancelHealth", self.stop_check)
        self.refresh = button(tr("Обновить", "Refresh"), "refreshHealth", self.check, True)
        buttons.addWidget(self.stop)
        buttons.addWidget(button(tr("Закрыть", "Close"), "closeHealth", self.reject))
        buttons.addWidget(self.refresh)
        self.body.addLayout(buttons)
        self.data = None
        self.fields = {}
        self.narrow = False
        self.resize(750, 590)

    def schedule(self):
        seconds = self.period.currentData()
        self.timer.stop()
        if seconds:
            self.timer.start(seconds * 1000)

    def tick(self):
        if self.timer.isActive() and self.isVisible() and not self.isMinimized() and not QApplication.activeModalWidget():
            self.check(automatic=True)

    def display(self, data, *, rebuild=False):
        optional = (*DISKS[1:], "ingress")
        if rebuild or self.data is None or any((k in data) != (k in self.data) for k in optional):
            self.fields.clear()
            self.scroll.setWidget(results(self.state, data, self.narrow, self.fields))
        else:
            for key, field in self.fields.items():
                update_field(field, key, data)
        self.data = data

    def resizeEvent(self, event):
        super().resizeEvent(event)
        narrow = self.width() < 660
        if narrow != self.narrow:
            self.narrow = narrow
            if self.data:
                self.display(self.data, rebuild=True)

    @property
    def checking(self):
        return self._cancel is not None

    @property
    def cancelled(self):
        return self.checking and self._cancel.is_set()

    def stop_check(self):
        if self._cancel:
            self._cancel.set()
            self.stop.setEnabled(False)

    def check(self, *, automatic=False):
        owner = self.parent()
        if self._cancel or owner.busy or owner.closing_after_job or owner.health_dialog is not self:
            return
        if not automatic:
            self.schedule()
        state = self.state
        cancel = self._cancel = threading.Event()
        self.progress.show()
        self.stop.show()
        self.stop.setEnabled(True)
        self.refresh.setEnabled(False)
        self.message.hide()
        if not self.scroll.widget():
            self.when.setText(tr("Проверка по SSH…", "Checking over SSH…"))

        def done(result=None, error=None):
            if owner.health_dialog is not self or self._cancel is not cancel:
                return
            self._cancel = None
            self.progress.hide()
            self.stop.hide()
            self.refresh.setEnabled(True)
            if not automatic:
                owner.notice()
            if cancel.is_set() or error:
                # A failed login must never become a repeated authentication attempt.
                self.timer.stop()
                with QSignalBlocker(self.period):
                    self.period.setCurrentIndex(0)
                message = tr("Проверка отменена.", "Check cancelled.") if cancel.is_set() else str(error)
                if self.scroll.widget():
                    message += tr(" Данные устарели.", " Data is stale.")
                else:
                    self.when.clear()
            else:
                data, complete = result
                self.display(data)
                self.when.setText(tr("Последняя проверка · ", "Last checked · ") +
                                  QDateTime.currentDateTime().toString("yyyy-MM-dd HH:mm:ss"))
                message = "" if complete else tr("Получена только часть данных.", "Only partial results received.")
            self.message.setText(message)
            self.message.setVisible(bool(message))

        owner.run_task("" if automatic else title(), lambda _: owner.backend.server_health(state, cancel), done,
                       lambda error: done(error=error), None if automatic else state)
