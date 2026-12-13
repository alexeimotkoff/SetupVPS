"""Modal backup actions share the main window's cancellable worker."""

import threading
from datetime import date
from pathlib import Path, PureWindowsPath

from PySide6.QtWidgets import QCheckBox, QFileDialog, QHBoxLayout, QProgressBar, QWidget

from . import archive as backup
from ..server.setup_i18n import tr
from .forms import FormDialog, button, fields, label, line


def create_title():
    return tr("Создать резервную копию", "Create backup")


class FileDialog(FormDialog):
    def __init__(self, owner, title):
        super().__init__(owner, title)
        self.cancel = threading.Event()
        self.inputs = QWidget()
        self.rows = fields()
        self.rows.setContentsMargins(0, 0, 0, 0)
        self.inputs.setLayout(self.rows)
        self.body.addWidget(self.inputs)
        self.file = line()
        self.file.setReadOnly(True)
        browse = QHBoxLayout()
        browse.addWidget(self.file)
        browse.addWidget(button(tr("Выбрать…", "Browse…"), "browse", self.browse))
        self.rows.addRow(tr("Файл", "File"), browse)
        self.password = line(secret=True)
        self.rows.addRow(tr("Пароль копии", "Backup password"), self.password)
        self.phrase = line(secret=True)
        self.rows.addRow(tr("Фраза SSH-ключа", "SSH key passphrase"), self.phrase)
        self.rows.setRowVisible(self.phrase, False)
        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.hide()
        self.body.addWidget(self.progress)
        self.message = label("", "error")
        self.message.hide()
        self.body.addWidget(self.message)
        self.finished.connect(self.clear_secrets)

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

    def clear_secrets(self):
        self.cancel.set()
        self.password.clear()
        self.phrase.clear()

    def error(self, text):
        self.message.setText(text)
        self.message.show()

    def start(self, work, success):
        owner = self.parent()
        if owner.busy or self.cancel.is_set():
            return
        self.message.hide()
        self.inputs.setEnabled(False)
        self.submit.setEnabled(False)
        self.progress.show()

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


class ExportDialog(FileDialog):
    def __init__(self, owner, state):
        super().__init__(owner, create_title())
        self.state = state
        self.body.insertWidget(1, label(tr(
            "Файл содержит конфиденциальные данные профиля {} и доступа к VPS. "
            "Храните пароль отдельно. Забытый пароль восстановить невозможно. "
            "После смены данных для входа создайте новую копию.",
            "The file contains sensitive profile and VPS access details for {}. "
            "Store the password separately. A forgotten password cannot be recovered. "
            "Create a new backup after changing credentials.",
        ).format(state["alias"])))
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
        self.body.addWidget(label(hint, "hint"))
        self.add_buttons(create_title(), self.save)
        self.finished.connect(self.repeat.clear)
        self.resize(520, self.body.totalHeightForWidth(520) + 10)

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
            "Откройте доверенную копию. Сначала проверьте профиль и возможные конфликты. "
            "Для восстановления подключение к VPS не требуется.",
            "Choose a trusted backup. Review the profile and local conflicts before restoring. "
            "The VPS can stay offline.",
        ), "hint")
        self.body.insertWidget(1, self.info)
        self.preview = None
        self.add_buttons(tr("Открыть копию", "Open backup"), self.proceed)
        self.initial = self.info.text(), self.submit.text()
        self.resize(520, self.body.totalHeightForWidth(520) + 10)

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
            owner.reload_profiles(preferred=alias, after=lambda: owner.notice(message), offline=True)

        self.start(lambda _: restore.restore_profile(sshdir, path, password, expected, phrase=phrase,
                                                     cancel=cancel), restored)

    def review(self, result):
        from ..applications import APPLICATIONS

        if result.conflict:
            self.error(result.conflict)
            return
        self.preview = result
        self.inputs.hide()
        apps = ", ".join(["SSH", *(APPLICATIONS[app].name for app in result.apps)])
        text = f"{result.alias}  ·  {apps}\n"
        text += tr("Профиль будет защищён учётной записью этого ПК. VPS останется без изменений.",
                   "This account will protect the restored profile. The VPS will remain unchanged.")
        if result.pending:
            text += tr("\nЕсть незавершённые операции. Продолжите их отдельно.",
                       "\nPending operations will remain pending until you resume them.")
        if result.additional:
            text += tr("\nСохраните исходные ключи и фразы, которые не вошли в копию.",
                       "\nKeep any original keys and passphrases omitted from the backup.")
        self.info.setText(text)
        self.submit.setText(tr("Восстановить", "Restore"))
        self.resize(self.width(), self.body.totalHeightForWidth(self.width()) + 10)
