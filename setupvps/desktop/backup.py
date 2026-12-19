"""Modal backup actions share the main window's cancellable worker."""

import threading
from datetime import date
from pathlib import Path, PureWindowsPath

from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtWidgets import (
    QBoxLayout, QCheckBox, QFrame, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QScrollArea, QSizePolicy,
    QVBoxLayout, QWidget,
)

from . import archive as backup
from .. import applications
from ..server.setup_i18n import tr
from .forms import FormDialog, button, endpoint_hint, fields, label, line, panel_access_title, summary, wrap_name


def create_title():
    return tr("Создать резервную копию", "Create backup")


def profile_caption():
    return tr("Профиль подключения · .setupvps", "Connection profile · .setupvps")


def formats():
    return tr(".setupvps сохраняет доступ с этого ПК. Данные приложений на VPS хранятся в .svbackup.",
              ".setupvps saves access from this computer. VPS application data is stored in .svbackup.")


def fit_caption(control, width):
    title = control.text().replace("\n", " ")
    control.setText(title)
    if control.sizeHint().width() > width:
        control.setText(title.replace(" ", "\n", 1))
        if control.sizeHint().width() > width:
            control.setText(title.replace(" ", "\n"))


class TaskDialog(FormDialog):
    def __init__(self, owner, title):
        super().__init__(owner, title, scrollable=False)
        self.setMinimumWidth(0)
        # Keep the title and actions in reach even when the form must scroll.
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        inner = QWidget()
        inner.setObjectName("scrollBody")
        self.content = QVBoxLayout(inner)
        self.content.setContentsMargins(0, 0, 0, 0)
        self.content.setSpacing(self.body.spacing())
        self.scroll.setWidget(inner)
        self.body.addWidget(self.scroll, 1)
        self.cancel = threading.Event()
        self.inputs = QWidget()
        self.rows = fields()
        self.rows.setContentsMargins(0, 0, 0, 0)
        self.inputs.setLayout(self.rows)
        self.content.addWidget(self.inputs)
        self.phrase = line(secret=True)
        self.rows.addRow(tr("Фраза SSH-ключа", "SSH key passphrase"), self.phrase)
        self.rows.setRowVisible(self.phrase, False)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        self.content.addWidget(self.progress)
        self.message = label("", "error")
        self.message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                             Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self.message.hide()
        self.content.addWidget(self.message)
        self.finished.connect(self.clear_secrets)

    def showEvent(self, event):
        super().showEvent(event)
        self.fit()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange and self.isVisible():
            self.fit()

    def fit(self):
        screen = self.screen().availableGeometry().adjusted(12, 12, -12, -12)
        screen.setHeight(screen.height() - max(0, self.frameGeometry().height() - self.height()))
        width = min(screen.width(), max(520, self.fontMetrics().averageCharWidth() * 74))
        if width < 420 or screen.height() < 360:
            self.body.setContentsMargins(8, 8, 8, 8)
            self.body.setSpacing(6)
            self.scroll.setMinimumHeight(self.fontMetrics().height() + 14)
        margins = self.body.contentsMargins()
        space = width - margins.left() - margins.right()
        available = space - self.scroll.verticalScrollBar().sizeHint().width() - 2 * self.scroll.frameWidth()
        for caption in self.scroll.widget().findChildren(QLabel):
            if not caption.wordWrap():
                fit_caption(caption, available)
            elif caption.minimumSizeHint().width() > available:
                caption.setText(wrap_name(caption.text()))
        body = self.scroll.widget()
        for option in body.findChildren(QCheckBox) + body.findChildren(QPushButton):
            fit_caption(option, available)
        # A form with a nested file row can compress Browse before wrapping.
        self.rows.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        if self.rows.sizeHint().width() > available:
            self.rows.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        fit_caption(self.submit, space)
        self.submit.setMinimumHeight(self.submit.sizeHint().height())
        self.button_row.setDirection(QBoxLayout.Direction.LeftToRight)
        if self.button_row.minimumSize().width() > space:
            self.button_row.setDirection(QBoxLayout.Direction.TopToBottom)
        self.setMinimumWidth(min(width, self.button_row.minimumSize().width() + margins.left() + margins.right()))
        height = self.content.totalHeightForWidth(space)
        fixed = self.body.minimumSize().height() - (self.scroll.minimumHeight() or self.scroll.minimumSizeHint().height())
        self.resize(width, min(screen.height(), fixed + height))
        frame = self.frameGeometry()
        self.move(max(screen.left(), min(frame.left(), screen.right() - frame.width() + 1)),
                  max(screen.top(), min(frame.top(), screen.bottom() - frame.height() + 1)))

    def clear_secrets(self):
        self.cancel.set()
        self.phrase.clear()

    def error(self, text):
        self.message.setText(text)
        self.message.show()
        self.fit()
        # A newly shown row may not have its final position until layout runs.
        QTimer.singleShot(0, self, lambda: self.scroll.verticalScrollBar().setValue(self.message.y()))

    def start(self, work, success):
        owner = self.parent()
        if owner.busy or self.cancel.is_set():
            return
        self.message.hide()
        self.inputs.setEnabled(False)
        self.submit.setEnabled(False)
        self.progress.show()
        self.fit()

        def done(value=None, error=None):
            if self.cancel.is_set():
                return
            self.progress.hide()
            self.inputs.setEnabled(True)
            self.submit.setEnabled(True)
            if error is None:
                success(value)
                return
            if isinstance(error, backup.PassphraseRequired):
                self.rows.setRowVisible(self.phrase, True)
                self.phrase.clear()
                self.phrase.setFocus()
            self.error(str(error) if isinstance(error, backup.BackupError) else
                       tr("Операция не выполнена. Проверьте файл и права доступа.",
                          "Operation failed. Check the file and permissions."))

        owner.run_task("", work, done, lambda error: done(error=error))


class FileDialog(TaskDialog):
    def __init__(self, owner, title):
        super().__init__(owner, title)
        self.file = line()
        self.file.setReadOnly(True)
        self.file.textChanged.connect(self.file.setToolTip)
        browse = QHBoxLayout()
        browse.setSpacing(6)
        browse.addWidget(self.file)
        browse.addWidget(button(tr("Выбрать…", "Browse…"), "browse", self.browse))
        self.rows.insertRow(0, tr("Файл", "File"), browse)
        self.password = line(secret=True)
        self.rows.insertRow(1, tr("Пароль копии", "Backup password"), self.password)
        self.finished.connect(self.password.clear)

    def choose(self, filename=None, *, suffix="setupvps"):
        picker = QFileDialog(self, self.windowTitle())
        picker.setNameFilter(f"SetupVPS (*.{suffix})" if filename else f"SetupVPS (*.{suffix})  ;;SetupVPS (*.svbackup *.setupvps)")
        picker.setDefaultSuffix(suffix)
        if filename:
            picker.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
            picker.selectFile(filename)
        else:
            picker.setFileMode(QFileDialog.FileMode.ExistingFile)
        if picker.exec():
            self.file.setText(picker.selectedFiles()[0])
            self.password.setFocus()
        picker.deleteLater()


class ExportDialog(FileDialog):
    def __init__(self, owner, state):
        super().__init__(owner, create_title())
        self.state = state
        self.content.insertWidget(0, label(tr(
            "Копия содержит профиль {} и данные доступа. Файлы VPS, клиенты и базы данных в неё не входят. "
            "Храните пароль отдельно. Забытый пароль восстановить невозможно. "
            "После смены данных для входа создайте новую копию.",
            "This backup contains the {} profile and access details. VPS files, clients and databases are excluded. "
            "Store the password separately. A forgotten password cannot be recovered. "
            "Create a new backup after changing credentials.",
        ).format(wrap_name(state["alias"]))))
        self.file.setPlaceholderText(tr("Выберите место сохранения", "Choose where to save"))
        self.password.setPlaceholderText(tr("От 12 символов", "At least 12 characters"))
        self.repeat = line(secret=True)
        self.rows.insertRow(2, tr("Повторите пароль", "Repeat password"), self.repeat)
        desktop = state.get("desktop", {})
        self.options = {}
        for name, title in zip(backup.OPTIONAL, (
            tr("Пароль провайдера", "Provider password"),
            tr("Фраза ключа провайдера", "Provider key passphrase"),
            tr("Фраза SSH-ключа VPS", "VPS SSH key passphrase"),
        )):
            if desktop.get("remember") and desktop.get(name):
                if not self.options:
                    self.rows.addRow(label(tr("Включить сохранённые данные", "Include remembered credentials"), "section"))
                self.options[name] = QCheckBox(title)
                self.rows.addRow(self.options[name])
        if state.get("layout") in (2, 4):
            hint = tr("Копия включает SSH-ключ VPS. Исключённые пароли и фразы потребуется ввести вручную. "
                      "Ключ провайдера перенесите отдельно, если установка прервана.",
                      "Includes the VPS SSH key. Enter omitted passwords and passphrases manually. "
                      "Transfer any provider key separately to resume setup.")
        else:
            hint = shared_key_hint()
        self.content.addWidget(label(hint, "hint"))
        self.button_row = self.add_buttons(create_title(), self.save)
        self.finished.connect(self.repeat.clear)

    def browse(self):
        alias = self.state["alias"]
        if PureWindowsPath(alias).is_reserved():
            alias = "vps-" + alias
        self.choose(f"{alias}-{date.today().isoformat()}.setupvps")

    def save(self):
        password, phrase = self.password.text(), self.phrase.text()
        if not self.file.text():
            return self.browse()
        if not password or password != self.repeat.text():
            return self.error(tr("Введите одинаковые пароли.", "Enter matching passwords."))
        path = Path(self.file.text())
        include = [name for name, check in self.options.items() if check.isChecked()]
        owner = self.parent()
        sshdir, state, cancel = owner.backend.sshdir, self.state, self.cancel

        def saved(result):
            separate, needs_phrase = result
            message = tr("Резервная копия создана.", "Backup created.")
            if separate:
                message += " " + shared_key_hint()
            if needs_phrase:
                message += tr(" Понадобится фраза SSH-ключа.", " You will need the SSH key passphrase.")
            self.accept()
            owner.notice(message)

        self.start(lambda _: backup.export_profile(sshdir, state, path, password, include=include,
                                                   phrase=phrase, cancel=cancel), saved)


def shared_key_hint():
    return tr("Общий или старый ключ исключён. Заранее перенесите исходную пару в ~/.ssh безопасным способом.",
              "Shared or legacy key excluded. Securely transfer the original pair to ~/.ssh in advance.")


def restore_title():
    return tr("Восстановить из файла", "Restore from file")


class RestoreDialog(FileDialog):
    def __init__(self, owner):
        super().__init__(owner, restore_title())
        self.file.setPlaceholderText(tr("Выберите копию .setupvps", "Choose a .setupvps backup"))
        self.info = label(profile_caption() + "\n" + tr(
            "Проверка доверенной копии выполняется без сети. Профиль появится только после подтверждения. "
            "Для отдельной проверки доступа к VPS нажмите «Проверить подключение» после восстановления.",
            "Verify a trusted backup offline. The profile is installed only after confirmation. "
            "After restoring, select Verify connection to check VPS access separately.",
        ), "hint")
        self.content.insertWidget(0, self.info)
        self.offline = button(tr("Проверить .svbackup", "Check .svbackup"), "checkServerFile", self.server_file)
        self.content.insertWidget(1, self.offline)
        self.preview = None
        self.button_row = self.add_buttons(tr("Проверить резервную копию", "Verify backup"), self.proceed)
        self.initial = self.info.text(), self.submit.text()

    def server_file(self):
        owner = self.parent()
        if owner.busy:
            return
        self.reject()
        dialog = ServerDialog(owner, None)
        if Path(self.file.text()).suffix.lower() == ".svbackup":
            dialog.file.setText(self.file.text())
        owner.file_dialog(dialog)

    def error(self, text):
        if self.preview:
            self.preview = None
            self.info.setText(self.initial[0])
            self.submit.setText(self.initial[1])
            self.password.clear()
            self.phrase.clear()
            self.inputs.show()
            self.offline.show()
            self.password.setFocus()
        super().error(text)

    def browse(self):
        self.choose()

    def proceed(self):
        from . import restore

        if not self.file.text():
            return self.browse()
        owner = self.parent()
        sshdir, path = owner.backend.sshdir, Path(self.file.text())
        if path.suffix.lower() == ".svbackup":
            return self.error(formats() + " " + tr("Нажмите «Проверить .svbackup».", "Select Check .svbackup."))
        password, phrase, cancel = self.password.text(), self.phrase.text(), self.cancel
        if not self.preview:
            self.start(lambda _: restore.preview(sshdir, path, password, phrase=phrase, cancel=cancel), self.review)
            return
        expected = self.preview.digest

        def restored(alias):
            self.accept()
            message = tr("Профиль восстановлен на этом ПК. Подключение к VPS ещё не проверено.",
                         "Profile restored on this computer. VPS access has not been checked yet.")

            def show_profile():
                page = owner.page
                if getattr(page, "state", {}).get("alias") != alias:
                    return
                page.tabs.setCurrentWidget(page.credentials_page)
                offer = page.ready and "password_change" not in page.state
                owner.notice(message + (tr(" Выберите «Проверить подключение».",
                                           " Select Verify connection.") if offer else ""))

            owner.reload_profiles(preferred=alias, after=show_profile, offline=True)

        self.start(lambda _: restore.restore_profile(sshdir, path, password, expected, phrase=phrase,
                                                     cancel=cancel), restored)

    def review(self, result):
        from ..applications import APPLICATIONS

        if result.conflict:
            self.error(tr("Целостность файла подтверждена. Восстановление на этом ПК заблокировано. ",
                          "File integrity verified. Restore is blocked on this computer. ") + result.conflict)
            return
        self.preview = result
        self.inputs.hide()
        self.offline.hide()
        apps = ", ".join(["SSH", *(APPLICATIONS[app].name for app in result.apps)])
        text = tr("Резервная копия исправна.", "Backup verified.") + f"  {wrap_name(result.alias)}  ·  {apps}\n"
        text += tr("Конфликтов нет. При восстановлении потребуется доступ к хранилищу паролей этого ПК. "
                   "VPS останется без изменений.",
                   "No local conflicts. Restore needs access to this account’s credential store. "
                   "The VPS will remain unchanged.")
        if result.pending:
            text += tr("\nЕсть незавершённые операции. Продолжите их отдельно.",
                       "\nPending operations will remain pending until you resume them.")
        if result.additional:
            text += tr("\nСохраните исходные ключи и фразы, которые не вошли в копию.",
                       "\nKeep any original keys and passphrases omitted from the backup.")
        self.info.setText(text)
        self.submit.setText(tr("Восстановить", "Restore"))
        self.fit()


class ConnectionDialog(TaskDialog):
    def __init__(self, owner, state):
        super().__init__(owner, tr("Проверить подключение", "Verify connection"))
        self.state = state
        self.info = label("")
        self.content.insertWidget(0, self.info)
        self.content.addWidget(label(tr(
            "Пароли root и пользователя ОС не проверяются. Они могут быть устаревшими.",
            "Root and OS user passwords are not checked and may be out of date.",
        ), "hint"))
        self.button_row = self.add_buttons(tr("Повторить", "Retry"), self.check)

    def check(self):
        owner = self.parent()
        verify, state, cancel = owner.backend.verify_connection, self.state, self.cancel
        phrase = self.phrase.text()
        self.phrase.clear()
        self.info.setText(tr("Проверка доступа к {} по SSH…", "Checking SSH access to {}…").format(wrap_name(state["alias"])))
        self.start(lambda _: verify(state, cancel, phrase), self.result_ready)

    def error(self, text):
        self.info.setText(wrap_name(self.state["alias"]))
        super().error(text)

    def result_ready(self, result):
        if result not in ("ssh", "panel", "unavailable", "rejected", "path"):
            self.error(tr("Не удалось подтвердить подключение. Повторите проверку.",
                          "Could not verify the connection. Please retry."))
            return
        self.inputs.hide()
        self.submit.hide()
        self.findChild(QPushButton, "cancel").setText(tr("Закрыть", "Close"))
        details = tr("SSH-ключ, идентичность сервера, пользователь и UUID установки подтверждены.",
                     "SSH key, host identity, OS user and installation UUID verified.")
        if result == "panel":
            details += tr("\nТуннель работает. Вход в 3x-ui подтверждён.",
                          "\nThe tunnel works. 3x-ui login verified.")
        elif result == "unavailable":
            details += tr("\nДоступ к 3x-ui не подтверждён. Повторите проверку позже.",
                          "\nCould not verify 3x-ui access. Try again later.")
        elif result in ("rejected", "path"):
            details += (tr("\n3x-ui отклонила вход. Пароль мог измениться.",
                           "\n3x-ui rejected the login. The password may have changed.")
                        if result == "rejected" else
                        tr("\nПуть к 3x-ui не подтверждён.", "\nCould not verify the 3x-ui path."))
            details += tr(" Выберите «{}».", " Select “{}”.").format(panel_access_title())
        self.info.setText(wrap_name(self.state["alias"]) + "\n" + details)
        self.fit()


def server_title():
    return tr("Данные сервера", "Server data")


def scope():
    return tr("Настройки 3x-ui и Xray, клиенты, маршруты, порты и сертификаты.",
              "3x-ui and Xray settings, clients, routes, ports and certificates.")


def action_title(action):
    return {
        "export": tr("Сохранить данные VPS", "Back up VPS data"),
        "plan": tr("Восстановить на этот VPS", "Restore to this VPS"),
        "verify": tr("Проверить файл", "Verify file"),
        "status": tr("Состояние восстановления", "Restore status"),
        "undo": tr("Откатить восстановление", "Undo restore"),
        "keep": tr("Оставить новые данные", "Keep new data"),
        "fresh": tr("Восстановить из копии сервера", "Restore from server backup"),
    }[action]


class SetupChoice(QWidget):
    def __init__(self, owner):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        layout.addWidget(label(tr("Настроить VPS", "Set up VPS"), "title"))
        for title, text, name, start in (
            (tr("Установить с нуля", "Install from scratch"),
             tr("Настроить новый VPS с ручным выбором приложений и параметров установки.",
                "Choose applications and settings for a new VPS."), "installScratch", lambda: owner.wizard()),
            (action_title("fresh"),
             tr("Установить приложения и восстановить их данные из файла .svbackup на чистом VPS.",
                "Install applications and recover their data from a .svbackup on a clean VPS."),
             "restoreFresh", lambda: owner.file_dialog(ServerDialog(owner, None, "fresh"))),
        ):
            card = QFrame()
            card.setProperty("card", True)
            choice = QVBoxLayout(card)
            choice.setContentsMargins(18, 18, 18, 18)
            choice.setSpacing(10)
            choice.addWidget(button(title, name, start, name == "installScratch"), 0, Qt.AlignmentFlag.AlignLeft)
            choice.addWidget(label(text, "muted"))
            layout.addWidget(card)
        layout.addStretch()


class ServerActions(QFrame):
    def __init__(self, owner, state, panel):
        super().__init__()
        self.setProperty("card", True)
        self.setObjectName("serverActions")
        # Let the card shrink below the single-row hint before reflowing its buttons.
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        layout = QVBoxLayout(self)
        layout.setSpacing(6)
        layout.setContentsMargins(8, 5, 8, 5)
        top = QHBoxLayout()
        top.addWidget(label(server_title() + " · .svbackup", "section"), 1)
        layout.addLayout(top)
        layout.addWidget(label(scope() if panel else tr(
            "Только сведения об установке. Базы 3x-ui на этом VPS нет.",
            "Installation metadata only. This VPS has no 3x-ui database."), "muted"))
        self.buttons = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        layout.addLayout(self.buttons)
        self.buttons.setAlignment(Qt.AlignmentFlag.AlignLeft)

        def open_action(action):
            if owner.busy or owner.active_file_dialog or getattr(owner.page, "state", None) is not state:
                return
            dialog = ServerDialog(owner, state, action)
            owner.file_dialog(dialog)
            if action == "status":
                dialog.proceed()

        self.buttons.addWidget(button(action_title("export"), "serverData", lambda: open_action("export"), True))
        if panel:
            top.addWidget(button(action_title("status"), "restoreStatus", lambda: open_action("status")))
            if state.get("server_recovery"):
                self.buttons.addWidget(button(tr("Продолжить восстановление", "Resume restore"),
                                              "resumeRestore", lambda: owner.wizard(state)))
            else:
                self.buttons.addWidget(button(action_title("plan"), "restoreServer", lambda: open_action("plan")))
        self.buttons.addWidget(button(action_title("verify"), "verifyServer", lambda: open_action("verify")))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        controls = [self.buttons.itemAt(i).widget() for i in range(self.buttons.count())]
        available = self.contentsRect().width() - 2 * self.layout().contentsMargins().left()
        available -= (len(controls) - 1) * self.buttons.spacing()
        for control in controls:
            control.setText(control.text().replace("\n", " "))
        if sum(c.sizeHint().width() for c in controls) > available:
            for control in controls:
                title = control.text()
                breaks = [i for i, char in enumerate(title) if char == " "]
                if breaks:
                    split = min(breaks, key=lambda i: abs(2 * i - len(title)))
                    control.setText(title[:split] + "\n" + title[split + 1:])
        if sum(c.sizeHint().width() for c in controls) <= available:
            self.buttons.setDirection(QBoxLayout.Direction.LeftToRight)
        else:
            for control in controls:
                control.setText(control.text().replace("\n", " "))
            self.buttons.setDirection(QBoxLayout.Direction.TopToBottom)
        for control in controls:
            control.setMinimumHeight(control.sizeHint().height())
        self.setMinimumHeight(self.layout().totalHeightForWidth(self.width()))


class ServerDialog(FileDialog):
    def __init__(self, owner, state, action="verify"):
        super().__init__(owner, action_title(action))
        self.state, self.action, self.writing = state, action, False
        self.preview = self.observed = None
        self.panel = state and applications.PANEL_APP in applications.installed_apps(state)
        self.repeat = line(secret=True)
        self.rows.insertRow(2, tr("Повторите пароль", "Repeat password"), self.repeat)
        self.finished.connect(self.repeat.clear)
        self.confirm = QCheckBox(tr("Подтверждаю", "I confirm"))
        self.rows.addRow(self.confirm)
        self.info = label("", "hint")
        self.result = label("")
        self.content.insertWidget(0, self.info)
        self.content.insertWidget(1, self.result)
        self.switch = button(restore_title(), "openProfileBackup", self.open_profile)
        self.content.addWidget(self.switch)
        self.decisions = {}
        for choice in ("undo", "keep"):
            control = button(action_title(choice), choice + "Restore", lambda _, c=choice: self.decide(c))
            self.decisions[choice] = control
            self.content.addWidget(control)
        self.button_row = self.add_buttons("", self.proceed)
        self.reset(action)

    def open_profile(self):
        owner = self.parent()
        if owner.busy:
            return
        dialog = RestoreDialog(owner)
        dialog.file.setText(self.file.text())
        self.reject()
        owner.file_dialog(dialog)

    def reset(self, action):
        self.action = action
        self.preview = None
        self.unlock()
        self.switch.hide()
        for control in self.decisions.values():
            control.hide()
        self.file.clear()
        self.password.clear()
        self.repeat.clear()
        self.rows.setRowVisible(self.phrase, False)
        with_file = action not in ("status", "undo", "keep")
        self.rows.setRowVisible(0, with_file)
        self.rows.setRowVisible(self.password, with_file)
        self.rows.setRowVisible(self.repeat, action == "export")
        self.rows.setRowVisible(self.confirm, action in ("undo", "keep") or (action == "export" and bool(self.panel)))
        self.message.hide()
        self.result.clear()
        self.submit.show()
        self.submit.setText(tr("Проверить", "Check") if action in ("plan", "fresh") else action_title(action))
        notice = {
            "export": (scope() + tr(" Панель и VPN ненадолго остановятся.", " Panel and VPN will stop briefly.")
                       if self.panel else tr("Только сведения об установке. Данные контейнеров и томов Docker не входят в копию.",
                                             "Installation metadata only. Docker container and volume data are excluded.")) + tr(
                " Пароль от 12 до 1024 символов. Сохраните его отдельно.",
                " Use 12 to 1024 characters for the password. Store it separately."),
            "verify": tr("Проверка .svbackup без подключения к VPS.", "Verify .svbackup without contacting a VPS."),
            "fresh": tr("Выберите доверенный файл .svbackup. Сначала проверим архив без подключения к VPS.",
                        "Select a trusted .svbackup. The first check is offline."),
            "plan": tr("Выберите доверенную копию .svbackup. Сначала проверим архив и VPS без замены данных.",
                       "Select a trusted .svbackup. Review the file and target VPS before replacement."),
            "status": tr("Проверка сохранённого состояния на VPS.", "Check the recovery state on the VPS."),
            "undo": tr("Вернуть прежнюю базу и файлы. Все изменения после восстановления будут потеряны. Возможен простой.",
                       "Revert database and files. All changes since restore will be lost. Expect downtime."),
            "keep": tr("Удалить прежнюю базу и файлы без возможности отката. Сначала проверьте новую установку.",
                       "Permanently remove previous database and files. Test the new installation first."),
        }
        name = ""
        if self.state and action != "verify":
            name = wrap_name(self.state["alias"]) + " · " + self.state["host"] + "\n"
        self.info.setText(name + notice[action])
        if self.isVisible():
            self.fit()

    def browse(self):
        filename = self.state["alias"] + ".svbackup" if self.action == "export" else None
        self.choose(filename, suffix="svbackup")

    def stage(self, message):
        self.result.setText(message)
        self.fit()

    def reject(self):
        if not self.writing or (self.parent().closing_after_job and not self.parent().busy):
            super().reject()

    def proceed(self):
        from .server_archive import operate

        owner = self.parent()
        if owner.busy or self.cancel.is_set():
            return
        action = "apply" if self.preview else self.action
        self.switch.hide()
        if action not in ("status", "keep", "undo"):
            if not self.file.text():
                return self.browse()
            if Path(self.file.text()).suffix.lower() == ".setupvps":
                self.switch.setVisible(action != "export")
                return self.error(formats())
        if not self.confirm.isHidden() and not self.confirm.isChecked():
            return self.error(tr("Подтвердите выбранное действие.", "Confirm the selected action."))
        if action == "export" and self.password.text() != self.repeat.text():
            return self.error(tr("Пароли не совпадают.", "Passwords do not match."))
        self.writing = action in ("apply", "undo", "keep", "export")
        self.findChild(QPushButton, "cancel").setEnabled(not self.writing)
        args = (owner.backend, self.state, action, self.file.text(),
                self.password.text(), self.phrase.text(), self.cancel)
        preview = self.preview or self.observed
        self.stage(tr("Проверка…", "Checking…"))
        self.start(lambda progress: operate(*args, progress, preview), lambda info: self.done_task(action, info))

    def unlock(self):
        self.writing = False
        self.findChild(QPushButton, "cancel").setEnabled(True)
        self.confirm.setChecked(False)
        self.file.setEnabled(True)
        self.password.setEnabled(True)
        self.findChild(QPushButton, "browse").setEnabled(True)

    def error(self, text):
        self.unlock()
        self.result.clear()
        if self.preview:
            self.preview = None
            self.rows.setRowVisible(self.confirm, False)
            self.submit.setText(tr("Проверить", "Check"))
        super().error(text)

    def decide(self, action):
        if not self.parent().busy and self.observed and action in self.observed["actions"]:
            self.reset(action)

    def done_task(self, action, info):
        self.unlock()
        if action == "fresh":
            from .server_archive import Recovery
            recovery = Recovery(Path(self.file.text()), self.password.text(), info)
            if self.state and self.state["server_recovery"]["digest"] != info["digest"]:
                return self.error(tr("Выберите тот же архив, с которого началось восстановление.",
                                     "Select the original archive used for this recovery."))
            owner = self.parent()
            self.accept()
            return owner.wizard(self.state, recovery=recovery)
        if action == "plan":
            self.preview = info
            self.rows.setRowVisible(self.confirm, True)
            self.file.setEnabled(False)
            self.password.setEnabled(False)
            self.findChild(QPushButton, "browse").setEnabled(False)
            self.submit.setText(tr("Восстановить", "Restore"))
            return self.stage(summary(info) + "\n\n" + scope() + "\n" + tr(
                "База, файлы и порты VPN будут заменены. Панель и VPN остановятся. Доступ SSH и вход администратора "
                "останутся прежними. До подтверждения результата доступен откат.",
                "Replace database, files and VPN ports. Panel and VPN will stop. Keep SSH and administrator login. "
                "Undo is available until you accept the result."))
        if action == "apply":
            self.reset("status")
            return self.proceed()
        if action == "status" and info.get("phase") == "rolled-back":
            action = "undo"
        if action == "status":
            self.observed = info
            if not info:
                return self.stage(tr("Незавершённых восстановлений нет.", "No restore is pending."))
            self.submit.hide()
            for name in info["actions"]:
                self.decisions[name].show()
            if self.state.get("server_recovery") and info["phase"] == "verified":
                return self.stage(tr("Продолжите восстановление для проверки SSH и панели или выполните откат.",
                                     "Resume recovery to verify SSH and the panel, or undo the restore."))
            if info["phase"] == "verified":
                return self.stage(tr("Сервисы проверены. Перед удалением прежних данных проверьте подключения. ",
                                     "Services verified. Test connections before removing previous data. ") + endpoint_hint())
            if info["phase"] == "accepted":
                return self.stage(tr("Завершите удаление прежних данных.", "Finish removing previous data."))
            return self.stage(tr("Восстановление прервано. Доступен только откат.",
                                 "Restore interrupted. Only undo is available."))
        messages = {
            "verify": tr("Архив проверен без сети.", "Archive verified offline."),
            "export": tr("Копия .svbackup сохранена и проверена.", ".svbackup saved and verified."),
            "undo": tr("Прежние данные возвращены.", "Previous data restored."),
            "keep": tr("Восстановление принято. Откат удалён.", "Restore accepted. Previous data removed."),
        }
        if action == "undo" and self.state.get("server_recovery"):
            owner = self.parent()
            self.accept()
            return owner.reload_profiles(preferred=self.state["alias"], after=lambda: owner.notice(messages[action]))
        self.reset("status" if action in ("undo", "keep") else action)
        self.phrase.clear()
        self.stage(messages[action] + ("\n" + summary(info) if info else ""))
