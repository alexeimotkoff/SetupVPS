"""Start the Windows desktop wizard."""

import os
import sys
from pathlib import Path


def main():
    from PySide6.QtCore import QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from desktop_ui import MainWindow

    # pythonw and a windowed executable have no console streams.
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    check_build = sys.argv[1:] == ["--self-test"]
    if check_build:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    if sys.platform == "win32":
        import ctypes
        from desktop_notifications import WINDOWS_APP_ID

        # Give desktop.cmd and the standalone executable the same taskbar identity.
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(WINDOWS_APP_ID)
    directory = Path(__file__).resolve().parent
    app = QApplication(sys.argv)
    app.setApplicationName("SetupVPS")
    app.setWindowIcon(QIcon(str(directory / "assets" / "setupvps.ico")))
    window = MainWindow()
    window.show()
    if check_build:
        from provision import SERVER_ASSETS
        if sys.platform == "win32":
            import windows_toasts  # Verify the frozen WinRT bindings without sending a notification.

        files = [*SERVER_ASSETS, "provision.py", "compose.yaml", "panel_probe.py", "desktop_askpass.cs"]
        if getattr(sys, "frozen", False):
            files.append("desktop_askpass.exe")
        if (any(not (directory / name).is_file() for name in files)
                or window.windowIcon().pixmap(16, 16).isNull()):
            return 1
        QTimer.singleShot(0, window.close)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
