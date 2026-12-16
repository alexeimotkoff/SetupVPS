"""Explicit maintenance on a selected, verified profile."""

from PySide6.QtWidgets import QCheckBox, QPushButton

from ...server.setup_i18n import tr
from ..backup import TaskDialog
from ..forms import label, line, wrap_name


def rotate_title():
    return tr("Заменить SSH-ключ", "Rotate SSH key")


class RotationDialog(TaskDialog):
    def __init__(self, owner, state):
        super().__init__(owner, rotate_title())
        self.state, self.review, self.writing = state, None, False
        self.content.insertWidget(0, label(wrap_name(state["alias"]) + " · " + state["host"], "section"))
        self.content.insertWidget(1, label(tr(
            "Новый ключ для входа с этого ПК. Сохраните новую фразу отдельно. "
            "Для продолжения прерванной замены введите ту же новую фразу.",
            "Replace the login key on this PC. Store the new passphrase separately. "
            "To resume an interrupted rotation, enter the same new passphrase.")))
        self.new = line(secret=True)
        self.repeat = line(secret=True)
        self.rows.addRow(tr("Новая фраза (от 12 символов)", "New passphrase (12+ characters)"), self.new)
        self.rows.addRow(tr("Повторите фразу", "Repeat passphrase"), self.repeat)
        self.remember = QCheckBox(tr("Запомнить на этом ПК", "Remember on this PC"))
        self.rows.addRow(self.remember)
        self.finished.connect(self.new.clear)
        self.finished.connect(self.repeat.clear)
        self.changed = False
        self.finished.connect(self.refresh_page)
        self.details = label("")
        self.content.insertWidget(2, self.details)
        self.details.hide()
        self.status = label("", "hint")
        self.content.addWidget(self.status)
        self.status.hide()
        self.button_row = self.add_buttons(tr("Проверить доступ", "Check access"), self.proceed)

    def stage(self, message):
        self.status.setVisible(bool(message))
        self.status.setText(message)
        self.fit()

    def reject(self):
        if not self.writing or (self.parent().closing_after_job and not self.parent().busy):
            super().reject()

    def refresh_page(self):
        # Replacing a profile page also closes its modal file dialog. Keep
        # the recovery instructions or backup reminder visible until Close.
        owner = self.parent()
        if self.changed and not owner.closing_after_job and not owner.busy:
            owner.reload_profiles(preferred=self.state["alias"], offline=True)

    def proceed(self):
        from .rotation import rotate

        owner = self.parent()
        if owner.busy:
            return
        if self.new.text() != self.repeat.text():
            return self.error(tr("Фразы не совпадают.", "Passphrases do not match."))
        self.writing = self.review is not None
        self.changed |= self.writing
        self.findChild(QPushButton, "cancel").setEnabled(not self.writing)
        args = (owner.backend, self.state, self.new.text(), self.phrase.text(), self.remember.isChecked(), self.review)
        self.stage(tr("Проверка…", "Checking…"))
        self.start(lambda progress: rotate(*args, progress), self.result)

    def error(self, text):
        if self.writing:
            owner = self.parent()
            alias = self.state["alias"]
            self.submit.setEnabled(False)
            self.review = None
            self.details.hide()
            self.inputs.show()
            self.submit.setText(tr("Повторить проверку", "Check again"))

            def refreshed():
                if self.cancel.is_set():
                    owner.reload_profiles(preferred=alias, offline=True)
                elif alias in owner.profile_states:
                    self.state = owner.profile_states[alias]
                    self.submit.setEnabled(True)

            owner.reload_profiles(preferred=alias, preserve_page=True, after=refreshed)
        self.writing = False
        self.findChild(QPushButton, "cancel").setEnabled(True)
        self.status.hide()
        super().error(text)

    def result(self, value):
        self.writing = False
        self.status.hide()
        self.inputs.hide()
        self.details.show()
        close = self.findChild(QPushButton, "cancel")
        close.setEnabled(True)
        if self.review is None:
            self.review = value
            text = tr("Прежний ключ", "Previous key") + "\n" + wrap_name(value.old)
            text += "\n\n" + tr("Новый ключ", "New key") + "\n" + wrap_name(value.new)
            text += "\n\n" + tr("Сеанс этого VPS закроется. Будут проверены новый вход, алиас и туннели.",
                                "This VPS session will close. SetupVPS will check the new login, alias and tunnels.")
            text += "\n" + (tr("Принадлежность прежнего ключа неоднозначна. Доступ сохранится.",
                               "Ownership is unclear. The previous authorization will remain.")
                            if value.keep else tr("После проверки прежний индивидуальный ключ будет отозван.",
                                                  "After verification the old dedicated key will be revoked."))
            self.details.setText(text)
            self.submit.setText(tr("Продолжить замену", "Resume rotation") if value.resume else rotate_title())
        else:
            text = (tr("Вход проверен. Прежний ключ отозван.", "Login verified. Previous key revoked.")
                    if value == "retired" else tr(
                        "Вход проверен. Прежний ключ сохранён. Проверьте общие ключи и другие подключения отдельно.",
                        "Login verified. Previous key retained. Review shared keys and other connections separately."))
            self.details.setText(text + "\n\n" + tr("Создайте новую резервную копию профиля .setupvps.",
                                                    "Create a new .setupvps profile backup."))
            self.submit.hide()
            close.setText(tr("Закрыть", "Close"))
        self.fit()


def upgrade_title():
    return tr("Обновить 3x-ui и Xray", "Upgrade 3x-ui and Xray")


class UpgradeDialog(TaskDialog):
    def __init__(self, owner, state):
        from ...server import provision

        super().__init__(owner, upgrade_title())
        self.state, self.token, self.writing = state, None, False
        self.reconnect = None
        self.content.insertWidget(0, label(wrap_name(state["alias"]) + " · " + state["host"], "section"))
        self.content.insertWidget(1, label(tr("Цель", "Target") +
                                          f"   3x-ui {provision.VERSION}   ·   Xray {provision.XRAY_VERSION}"))
        self.details = label(tr(
            "Проверка покажет версии и доступные действия. Соединение с VPS останется открытым.",
            "Check installed versions and available actions. Your VPS connection will stay open."))
        self.content.insertWidget(2, self.details)
        self.undo = QCheckBox(tr("Вернуть прежнюю версию и данные", "Restore previous release and data"))
        self.rows.addRow(self.undo)
        self.undo.hide()
        self.undo.toggled.connect(self.choose)
        self.confirm = QCheckBox(tr("Я понимаю последствия", "I understand the consequences"))
        self.rows.addRow(self.confirm)
        self.confirm.hide()
        self.status = label("", "hint")
        self.content.addWidget(self.status)
        self.status.hide()
        self.action = "check"
        self.button_row = self.add_buttons(tr("Проверить", "Check"), self.proceed)

    def choose(self, undo):
        self.confirm.setChecked(False)
        self.confirm.show()
        self.action = "undo" if undo else "keep"
        self.submit.setText(tr("Выполнить откат", "Roll back") if undo else
                            tr("Удалить точку отката", "Delete rollback copy"))
        self.fit()

    def stage(self, message):
        self.status.setText(message)
        self.status.setVisible(bool(message))
        self.fit()

    def reject(self):
        if not self.writing or (self.parent().closing_after_job and not self.parent().busy):
            super().reject()

    def proceed(self):
        from .upgrade import Reconnection, operate

        owner = self.parent()
        if owner.busy:
            return
        if self.action in ("undo", "keep") and not self.confirm.isChecked():
            return super().error(tr("Подтвердите действие.", "Confirm this action."))
        self.writing = self.action != "check"
        self.findChild(QPushButton, "cancel").setEnabled(not self.writing)
        reconnect = self.reconnect = Reconnection()
        args = (owner.backend, self.state, self.action, self.phrase.text(), self.cancel)
        expected = self.token
        self.stage(tr("Проверка VPS…", "Checking VPS…"))
        self.start(lambda progress: operate(*args, progress, expected, reconnect=reconnect), self.result)

    def finish_connection(self):
        reconnect, self.reconnect = self.reconnect, None
        if not reconnect or not reconnect.attempted:
            return ""
        owner = self.parent()
        data = reconnect.snapshot
        connected = data is not None and owner.backend.is_connected(self.state["alias"], self.state["installation"])
        if connected:
            owner.page.show_snapshot(data)
        owner.page.set_connection(connected)
        return reconnect.message(connected)

    def error(self, text):
        self.writing = False
        self.findChild(QPushButton, "cancel").setEnabled(True)
        self.status.hide()
        self.undo.hide()
        self.confirm.hide()
        self.details.hide()
        self.action, self.token = "check", None
        self.submit.setText(tr("Повторить проверку", "Check again"))
        super().error("\n\n".join(filter(None, (text, self.finish_connection()))))

    def result(self, value):
        self.writing = False
        close = self.findChild(QPushButton, "cancel")
        close.setEnabled(True)
        self.status.hide()
        self.details.show()
        self.token = value.get("token")
        phase = value["phase"]
        text = ""
        if "panel" in value:
            text = tr("Установлено", "Installed") + f"   3x-ui {value['panel']}   ·   Xray {value['xray']}\n\n"
        if phase == "ready":
            text += tr("Сначала сохраните копии профиля и данных сервера. До конца обновления не меняйте настройки. "
                       "После пробной миграции панель и VPN будут недоступны несколько минут. "
                       "Затем войдите в панель заново.",
                       "Back up the profile and server data first. Leave settings unchanged during the upgrade. "
                       "After a trial migration the panel and VPN will be offline for several minutes. "
                       "Sign in to the panel again afterwards.")
            self.action = "apply"
            self.submit.setText(tr("Подтвердить обновление", "Confirm upgrade"))
        elif phase == "interrupted":
            text += tr("Обновление прервано. Возврат прежней версии может временно прервать VPN и доступ к панели.",
                       "Upgrade interrupted. Recovery can briefly interrupt the VPN and panel.")
            self.choose(True)
        elif phase in ("retained", "cleanup"):
            text += tr("Версия актуальна. Удаление прежней копии необратимо.",
                       "Already current. Deleting the rollback copy is permanent.")
            if phase == "retained":
                text += "\n" + tr("Откат прервёт VPN и удалит изменения, сделанные после обновления. "
                                   "Перед откатом сохраните новую копию данных.",
                                   "Rolling back interrupts the VPN and discards changes since the upgrade. "
                                   "Make a new backup before rolling back.")
                self.undo.setChecked(False)
                self.undo.show()
            self.choose(False)
        else:
            text += {
                "upgraded": tr("Обновление проверено. Создайте новые копии. Откройте проверку снова, "
                               "чтобы выполнить откат или удалить прежнюю копию.",
                               "Upgrade verified. Make fresh backups. Check again to roll back or remove the old copy."),
                "restored": tr("Прежнее состояние восстановлено.", "Previous state restored."),
                "current": tr("Уже установлена актуальная версия.", "Already up to date."),
                "kept": tr("Точка отката удалена.", "Rollback copy deleted."),
            }[phase]
            self.inputs.hide()
            self.submit.hide()
            close.setText(tr("Закрыть", "Close"))
        if phase in ("ready", "interrupted", "retained"):
            text += "\n\n" + tr(
                "Если вы подключены к VPS, SetupVPS сам отключится перед обновлением или откатом "
                "и восстановит соединение после завершения.",
                "If you are connected, SetupVPS will disconnect before the upgrade or rollback "
                "and reconnect afterwards.")
        self.details.setText("\n\n".join(filter(None, (text, self.finish_connection()))))
        self.fit()
