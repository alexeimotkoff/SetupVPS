"""Qt controls for the installation output, profile operations and themed icon buttons."""

import threading

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QIcon, QPainter, QPainterPath, QPen, QPixmap, QTextCursor
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QPlainTextEdit, QProgressBar, QPushButton, QSizePolicy, QVBoxLayout, QWidget,
)

from .. import applications
from .forms import button, endpoint_hint, label, summary, wrap_name
from .install import install_phases, install_progress

from ..server.setup_i18n import tr


class ProfileBusyOverlay(QFrame):
    def __init__(self):
        super().__init__()
        self.setObjectName("profileBusy")
        self.setAccessibleName(tr("Выполняется операция с VPS", "VPS operation in progress"))
        self.setAttribute(Qt.WidgetAttribute.WA_NoMousePropagation)
        self.angle = 0
        self.timer = QTimer(self)
        self.timer.setInterval(50)
        self.timer.timeout.connect(self.advance)
        self.hide()

    def advance(self):
        self.angle = (self.angle - 18) % 360
        center = self.rect().center()
        self.update(center.x() - 22, center.y() - 22, 44, 44)

    def showEvent(self, event):
        super().showEvent(event)
        self.timer.start()

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        super().paintEvent(event)
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.translate(QRectF(self.rect()).center())
            painter.setPen(QPen(self.palette().windowText().color(), 4, Qt.PenStyle.SolidLine,
                                Qt.PenCapStyle.RoundCap))
            painter.drawArc(QRectF(-17, -17, 34, 34), self.angle * 16, 260 * 16)


class InstallLog(QPlainTextEdit):
    def appendPlainText(self, text):
        bar = self.verticalScrollBar()
        top = None
        if bar.value() != bar.maximum():
            # The scrollbar counts wrapped lines. A hit at the top pixel can round to the line above.
            block = self.firstVisibleBlock()
            top = QTextCursor(block)
            line_number = bar.value() - block.firstLineNumber()
            layout = block.layout()
            if 0 < line_number < layout.lineCount():
                top.setPosition(block.position() + layout.lineAt(line_number).textStart())

        cursor = self.textCursor()
        anchor = None
        if cursor.hasSelection() and cursor.selectionEnd() == self.document().characterCount() - 1:
            # Qt would extend a selection ending at the old document end into the new entry.
            anchor = QTextCursor(cursor)
            anchor.setPosition(cursor.anchor())
            anchor.setKeepPositionOnInsert(True)
            cursor.clearSelection()
            cursor.setKeepPositionOnInsert(True)

        super().appendPlainText(text)
        if anchor is not None:
            anchor.clearSelection()
            anchor.setPosition(cursor.position(), QTextCursor.MoveMode.KeepAnchor)
            self.setTextCursor(anchor)
        if top is None:
            bar.setValue(bar.maximum())
        else:
            block = top.block()
            line = block.layout().lineForTextPosition(top.positionInBlock())
            bar.setValue(block.firstLineNumber() + (line.lineNumber() if line.isValid() else 0))

    def resizeEvent(self, event):
        # A newly visible scrollbar changes the wrapping after appendPlainText has returned.
        bar = self.verticalScrollBar()
        at_bottom = bar.value() == bar.maximum()
        super().resizeEvent(event)
        if at_bottom:
            bar.setValue(bar.maximum())


class IconButton(QPushButton):
    def __init__(self, name, symbol, description, action=None):
        super().__init__()
        self.setObjectName(name)
        self.setProperty("iconAction", True)
        self.setIconSize(QSize(18, 18))
        self.setFixedWidth(34)
        self.set_action(symbol, description)
        if action is not None:
            self.clicked.connect(action)

    def set_action(self, symbol, description):
        self.symbol = symbol
        self.setAccessibleName(description)
        self.setToolTip(description)
        self.update_icon()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() in (QEvent.Type.StyleChange, QEvent.Type.PaletteChange,
                            QEvent.Type.DevicePixelRatioChange):
            self.update_icon()

    def update_icon(self):
        path = QPainterPath()
        if self.symbol == "copy":
            path.moveTo(5.5, 16)
            path.lineTo(3.5, 16)
            path.lineTo(3.5, 3.5)
            path.lineTo(16, 3.5)
            path.lineTo(16, 5.5)
            path.addRoundedRect(QRectF(8, 8, 13, 13), 1.5, 1.5)
        elif self.symbol == "refresh":
            path.moveTo(19.8, 15)
            path.cubicTo(18.5, 19, 15.5, 21, 12, 21)
            path.cubicTo(7, 21, 3.5, 17, 3.5, 12)
            path.cubicTo(3.5, 7.5, 7.2, 4, 12, 4)
            path.cubicTo(15.5, 4, 18, 5.8, 20, 9)
            path.lineTo(20, 3.5)
            path.moveTo(20, 9)
            path.lineTo(14.5, 9)
        elif self.symbol == "disconnect":
            path.moveTo(10, 4)
            path.lineTo(4, 4)
            path.lineTo(4, 20)
            path.lineTo(10, 20)
            path.moveTo(9, 12)
            path.lineTo(21, 12)
            path.moveTo(16, 7)
            path.lineTo(21, 12)
            path.lineTo(16, 17)
        elif self.symbol == "cancel":
            path.moveTo(6, 6)
            path.lineTo(18, 18)
            path.moveTo(18, 6)
            path.lineTo(6, 18)
        elif self.symbol == "trash":
            path.moveTo(3.5, 6.5)
            path.lineTo(20.5, 6.5)
            path.moveTo(9, 6)
            path.lineTo(9, 3.5)
            path.lineTo(15, 3.5)
            path.lineTo(15, 6)
            path.moveTo(6, 7)
            path.lineTo(7, 20.5)
            path.lineTo(17, 20.5)
            path.lineTo(18, 7)
            for x in (10, 14):
                path.moveTo(x, 10)
                path.lineTo(x, 17)
        elif self.symbol == "language":
            path.addEllipse(QPointF(12, 12), 9, 9)
            path.addEllipse(QRectF(8, 3, 8, 18))
            path.moveTo(3, 12)
            path.lineTo(21, 12)
        elif self.symbol == "system":
            path.addRoundedRect(QRectF(2.5, 4, 19, 13), 1.5, 1.5)
            path.moveTo(12, 17)
            path.lineTo(12, 20)
            path.moveTo(8, 20)
            path.lineTo(16, 20)
        elif self.symbol == "sun":
            path.addEllipse(QPointF(12, 12), 4, 4)
            for start, end in (((12, 2), (12, 4)), ((19, 5), (17.5, 6.5)), ((22, 12), (20, 12)),
                               ((19, 19), (17.5, 17.5)), ((12, 22), (12, 20)), ((5, 19), (6.5, 17.5)),
                               ((2, 12), (4, 12)), ((5, 5), (6.5, 6.5))):
                path.moveTo(*start)
                path.lineTo(*end)
        elif self.symbol == "moon":
            path.moveTo(19.8, 15.6)
            path.cubicTo(16.1, 23.7, 3.5, 21.9, 3.5, 12)
            path.cubicTo(3.5, 7.4, 6.7, 3.9, 11.2, 3.3)
            path.cubicTo(7.7, 10.6, 12.8, 17.4, 19.8, 15.6)
            path.closeSubpath()
        else:
            path.moveTo(2, 12)
            path.cubicTo(7, 3.5, 17, 3.5, 22, 12)
            path.cubicTo(17, 20.5, 7, 20.5, 2, 12)
            path.addEllipse(QPointF(12, 12), 2.7, 2.7)
            if self.symbol == "hide":
                path.moveTo(3, 3)
                path.lineTo(21, 21)

        ratio = self.devicePixelRatioF()
        size = self.iconSize()
        pixmap = QPixmap(size * ratio)
        pixmap.setDevicePixelRatio(ratio)
        pixmap.fill(Qt.GlobalColor.transparent)
        with QPainter(pixmap) as painter:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            painter.scale(size.width() / 24, size.height() / 24)
            painter.setPen(QPen(self.palette().buttonText().color(), 1.8, Qt.PenStyle.SolidLine,
                                Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.drawPath(path)
        self.setIcon(QIcon(pixmap))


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
        if self.restoring:
            self.plan = label(summary(request.recovery.info) + "\n\n" + tr(
                "Проверены ресурсы, порты и источники установки. Мастер изменит SSH-доступ и пароли, "
                "запросит разрешение на перезагрузку VPS, установит приложения и заменит базу, файлы и порты VPN. "
                "Ожидается перерыв в работе VPN. ",
                "Resources, ports and installation sources checked. Setup will change SSH access and passwords, "
                "ask before rebooting, install applications and replace the database, files and VPN ports. Expect VPN downtime. ")
                + endpoint_hint(), "hint")
            layout.addWidget(self.plan)
            choices = QHBoxLayout()
            self.plan.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)
            self.approve = button(tr("Установить и восстановить", "Install and restore"),
                                  "confirmRecovery", lambda: self.decide(True), True)
            self.decline = button(tr("Отмена", "Cancel"), "cancelRecovery", lambda: self.decide(False))
            choices.addWidget(self.decline)
            choices.addWidget(self.approve)
            choices.addStretch()
            layout.addLayout(choices)
            self.show_plan(False)
        self.reboot_note = label("", "hint")
        self.reboot_now = button(tr("Перезагрузить сейчас", "Reboot now"), "rebootNow",
                                 lambda: self.reboot_choice(True))
        self.reboot_later = button(tr("Отложить перезагрузку", "Defer reboot"), "deferReboot",
                                   lambda: self.reboot_choice(False))
        layout.addWidget(self.reboot_note)
        decisions = QHBoxLayout()
        decisions.addWidget(self.reboot_later)
        decisions.addWidget(self.reboot_now)
        decisions.addStretch()
        layout.addLayout(decisions)
        self.show_reboot(False)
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
        title = tr("Восстановление · {name}", "Recovery · {name}") if self.restoring else tr(
            "Установка · {name}", "Installation · {name}")
        self.title.setText(title.format(name=self.name))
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

    def show_plan(self, visible):
        for widget in (self.plan, self.approve, self.decline):
            widget.setVisible(visible)

    def show_reboot(self, visible):
        for widget in (self.reboot_note, self.reboot_later, self.reboot_now):
            widget.setVisible(visible)

    def reboot_choice(self, now):
        if not self.reboot_answer.is_set():
            self.reboot_approved = now
            self.reboot_answer.set()
        self.show_reboot(False)

    def decide(self, approved):
        if not approved and hasattr(self, "reboot_answer"):
            self.reboot_choice(False)
        if self.restoring and not self.decision.is_set():
            self.approved = approved
            self.show_plan(False)
            self.decision.set()

    @Slot(str, str)
    def set_phase(self, phase, checkpoint):
        if phase == "ask_reboot":
            if self.request and not self.reboot_answer.is_set():
                self.reboot_note.setText(checkpoint)
                self.show_reboot(True)
                self.reboot_later.setFocus()
            return
        if self.restoring and phase == "confirm" and not self.decision.is_set():
            if checkpoint == "import":
                self.plan.setText(summary(self.request.recovery.info) + "\n\n" + tr(
                    "Состояние VPS изменилось. Сверьте адрес и копию. Приложения уже установлены. "
                    "Восстановление заменит базу, файлы и порты VPN с перерывом в работе.",
                    "The VPS state changed. Check the address and backup. Setup already finished. "
                    "Recovery will replace the database, files and VPN ports. Expect VPN downtime."))
                self.approve.setText(tr("Восстановить данные", "Restore data"))
            self.show_plan(True)
            self.current.setText(tr("Подтвердите план восстановления", "Confirm the recovery plan"))
            return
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
        self.reboot_answer = threading.Event()
        self.reboot_approved = False
        self.show_reboot(False)
        if self.restoring:
            self.approved = False
            self.decision = threading.Event()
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
                if phase == "ask_reboot":
                    return self.reboot_answer.wait(180) and self.reboot_approved
                if self.restoring and phase == "confirm":
                    # Initial approval waits under the setup lock. Import rechecks its plan under lock.
                    return self.decision.wait(300) and self.approved

        return phase_changed

    def complete(self):
        self.request = None
        self.steps_left = 0
        self.indicator.setValue(100)
        self._show_progress()

    def interrupt(self, error):
        self.decide(False)
        self.history.appendPlainText(str(error))
        self._retry.setVisible(self.request is not None)
        self._back.show()
        self._show_progress()

    def set_busy(self, busy):
        self._retry.setEnabled(not busy and self.request is not None and not self._retry.isHidden())
        self._back.setEnabled(not busy)
