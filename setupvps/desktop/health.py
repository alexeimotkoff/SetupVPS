"""One explicit check at a time. Only the current dialog retains results."""

import threading

from PySide6.QtCore import QDateTime, Qt
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QProgressBar, QScrollArea, QWidget

from .. import applications
from ..server.health import DISKS, ERRORS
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


def results(state, data, narrow):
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
            value = data.get(key)
            alert = isinstance(value, str) and value in (*ERRORS, "public", "required", "pending", "failed", "stopped")
            field = label(reading(key, data), "error" if alert else None)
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
    group((1, 0), tr("Службы", "Services"), [
        ("ssh", "SSH"), ("firewall", tr("Файрвол UFW", "UFW firewall")), ("fail2ban", "Fail2ban")])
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
        super().__init__(owner, title() + " · " + wrap_name(state["alias"]))
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.state = state
        self._cancel = None
        self.when = label("", "muted")
        self.body.addWidget(self.when)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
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
        self.narrow = False
        self.resize(750, 590)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        narrow = self.width() < 660
        if narrow != self.narrow:
            self.narrow = narrow
            if self.data:
                self.scroll.setWidget(results(self.state, self.data, narrow))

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

    def check(self):
        owner = self.parent()
        if self._cancel or owner.busy or owner.closing_after_job:
            return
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
            owner.notice()
            if cancel.is_set() or error:
                message = tr("Проверка отменена.", "Check cancelled.") if cancel.is_set() else str(error)
                if self.scroll.widget():
                    message += tr(" Данные устарели.", " Data is stale.")
                else:
                    self.when.clear()
            else:
                data, complete = result
                self.data = data
                self.scroll.setWidget(results(state, data, self.narrow))
                self.when.setText(tr("Последняя проверка · ", "Last checked · ") +
                                  QDateTime.currentDateTime().toString("yyyy-MM-dd HH:mm:ss"))
                message = "" if complete else tr("Получена только часть данных.", "Only partial results received.")
            self.message.setText(message)
            self.message.setVisible(bool(message))

        owner.run_task(title(), lambda _: owner.backend.server_health(state, cancel), done,
                       lambda error: done(error=error), state)
