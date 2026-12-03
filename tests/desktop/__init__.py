def delete_widget(widget):
    """Dispose a standalone Qt test widget on the GUI thread before the next test."""
    from PySide6.QtCore import QCoreApplication, QEvent

    widget.deleteLater()
    QCoreApplication.sendPostedEvents(widget, QEvent.Type.DeferredDelete)
