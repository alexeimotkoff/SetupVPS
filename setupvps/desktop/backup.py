"""Modal backup actions share the main window's cancellable worker."""

import threading
from datetime import date
from pathlib import Path, PureWindowsPath

from PySide6.QtCore import QEvent, Qt, QTimer
from PySide6.QtWidgets import (
    QBoxLayout, QCheckBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QProgressBar, QPushButton, QScrollArea,
    QVBoxLayout, QWidget,
)

from . import archive as backup
from ..server.setup_i18n import tr
from .forms import FormDialog, button, fields, label, line, panel_access_title, wrap_name


def create_title():
    return tr("Создать резервную копию", "Create backup")


def _fit_caption(control, width):
    title = control.text().replace("\n", " ")
    control.setText(title)
    if control.sizeHint().width() > width:
        control.setText(title.replace(" ", "\n", 1))
        if control.sizeHint().width() > width:
            control.setText(title.replace(" ", "\n"))


class TaskDialog(FormDialog):
    def __init__(self, owner, title):
        super().__init__(owner, title)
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
                _fit_caption(caption, available)
            elif caption.minimumSizeHint().width() > available:
                caption.setText(wrap_name(caption.text()))
        for option in self.inputs.findChildren(QCheckBox):
            _fit_caption(option, available)
        # A form with a nested file row can compress Browse before wrapping.
        self.rows.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        if self.rows.sizeHint().width() > available:
            self.rows.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapAllRows)
        _fit_caption(self.submit, space)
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

    def choose(self, filename=None):
        picker = QFileDialog(self, self.windowTitle())
        picker.setNameFilter("SetupVPS (*.setupvps)")
        picker.setDefaultSuffix("setupvps")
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
        self.info = label(tr(
            "Проверка доверенной копии выполняется без сети. Профиль появится только после подтверждения. "
            "Для отдельной проверки доступа к VPS нажмите «Проверить подключение» после восстановления.",
            "Verify a trusted backup offline. The profile is installed only after confirmation. "
            "After restoring, select Verify connection to check VPS access separately.",
        ), "hint")
        self.content.insertWidget(0, self.info)
        self.preview = None
        self.button_row = self.add_buttons(tr("Проверить резервную копию", "Verify backup"), self.proceed)
        self.initial = self.info.text(), self.submit.text()

    def error(self, text):
        if self.preview:
            self.preview = None
            self.info.setText(self.initial[0])
            self.submit.setText(self.initial[1])
            self.password.clear()
            self.phrase.clear()
            self.inputs.show()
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
