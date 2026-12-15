"""Inspect before connecting. A new locked operation is required to recover."""

from PySide6.QtWidgets import QCheckBox

from ..server.setup_i18n import tr
from ..server.vps_ports import describe
from .backup import TaskDialog
from .forms import label, wrap_name


def title():
    return tr("Диагностика", "Diagnostics")


class RecoveryDialog(TaskDialog):
    def __init__(self, owner, state):
        super().__init__(owner, title())
        self.state = state
        self.content.insertWidget(0, label(wrap_name(state["alias"]), "profileName"))
        self.content.insertWidget(1, label(tr(
            "Проверка по SSH без изменений. Обычное подключение и обновление списков могут завершить операции.",
            "Inspect over SSH without changes. Normal connection and list refresh can recover pending operations."
        ), "hint"))
        self.report = label()
        self.content.insertWidget(2, self.report)
        self.confirm = QCheckBox(tr("Разрешаю восстановление и перерыв VPN", "Allow recovery and VPN interruption"))
        self.rows.addRow(self.confirm)
        self.confirm.hide()
        self.button_row = self.add_buttons("", self.check)
        self.confirm.toggled.connect(self.caption)
        self.caption(False)

    def caption(self, recover):
        self.submit.setText(tr("Восстановить", "Recover") if recover else tr("Проверить", "Inspect"))
        if self.isVisible():
            self.fit()

    def check(self):
        if self.parent().busy:
            return
        recover = self.confirm.isChecked()
        self.confirm.setChecked(False)
        self.confirm.hide()
        self.report.setText(tr("Восстановление…", "Recovering…") if recover else tr("Проверка…", "Inspecting…"))
        phrase = self.phrase.text()
        self.phrase.clear()
        operation, state, cancel = self.parent().backend.recovery, self.state, self.cancel
        self.start(lambda _: operation(state, recover, cancel, phrase), self.ready)

    def error(self, text):
        self.report.clear()
        super().error(text)

    def ready(self, result):
        self.report.setText(describe(result))
        self.confirm.setVisible(result["status"] == "pending" and
                                not {"journal", "edited", "initial"} & set(result["conflicts"]))
        self.fit()
