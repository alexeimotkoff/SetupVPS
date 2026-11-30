"""Qt controls for the installation output, profile operations and themed icon buttons."""

from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QIcon, QPainter, QPainterPath, QPen, QPixmap, QTextCursor
from PySide6.QtWidgets import QFrame, QPlainTextEdit, QPushButton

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
