"""Start the desktop application and integrate with the operating system."""

from functools import cache
from hashlib import sha256
import os
import sys
from pathlib import Path

from .. import server
from ..server.setup_i18n import tr


DIRECTORY = Path(__file__).resolve().parent
APP_ICON = DIRECTORY / "setupvps.ico"
WINDOWS_APP_ID = "SetupVPS.Desktop"


def _notification_icon():
    from PySide6.QtCore import QIODevice, QSaveFile
    from PySide6.QtGui import QIcon

    source = APP_ICON
    # The one-file bundle is temporary. Keep old notifications' images across app updates.
    version = sha256(source.read_bytes()).hexdigest()[:16]
    local_data = os.getenv("LOCALAPPDATA") or Path.home() / "AppData" / "Local"
    icon = Path(local_data) / "SetupVPS" / f"notification-{version}.png"
    if not icon.is_file():
        icon.parent.mkdir(parents=True, exist_ok=True)
        output = QSaveFile(str(icon))
        if not output.open(QIODevice.OpenModeFlag.WriteOnly):
            raise OSError(output.errorString())
        if not QIcon(str(source)).pixmap(256, 256).save(output, "PNG") or not output.commit():
            raise OSError(tr("Не удалось сохранить значок уведомления: {icon}",
                             "Could not save notification icon: {icon}").format(icon=icon))
    return icon


@cache
def _toaster():
    import winreg
    from windows_toasts import InteractableWindowsToaster, ToastDisplayImage, ToastImagePosition

    # Portable executables have no installer to register their notification sender.
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\AppUserModelId\{WINDOWS_APP_ID}") as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "SetupVPS")
        try:
            icon = _notification_icon()
            winreg.SetValueEx(key, "IconUri", 0, winreg.REG_SZ, str(icon))
            logo = ToastDisplayImage.fromPath(icon, position=ToastImagePosition.AppLogo)
            # Windows-Toasts unquotes file URIs, including literal '#' in profile paths.
            logo.image.path = icon.as_uri()
            images = (logo,)
        except OSError:
            # An unwritable icon cache should still allow delivery of the installation result.
            images = ()
    return InteractableWindowsToaster("SetupVPS", WINDOWS_APP_ID), images


def send_windows_notification(title, message, clicked):
    from windows_toasts import Toast

    toaster, images = _toaster()
    toast = Toast([title, message], images=images)
    toast.on_activated = lambda _: clicked()
    toaster.show_toast(toast)


def main():
    from PySide6.QtCore import QSettings, QTimer
    from PySide6.QtGui import QIcon
    from PySide6.QtWidgets import QApplication

    from .ui import MainWindow

    # pythonw and a windowed executable have no console streams.
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    check_build = sys.argv[1:] == ["--self-test"]
    if check_build:
        from .. import applications

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    if sys.platform == "win32":
        import ctypes

        # Give desktop.cmd and the standalone executable the same taskbar identity.
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(WINDOWS_APP_ID)
    app = QApplication(sys.argv)
    app.setApplicationName("SetupVPS")
    if sys.platform == "linux":
        app.setDesktopFileName("setupvps")
        if getattr(sys, "frozen", False):
            # The bootloader prepends its libraries. Child processes such as the system
            # ssh, secret-tool and the user's terminal must load their own libraries.
            if "LD_LIBRARY_PATH_ORIG" in os.environ:
                os.environ["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH_ORIG"]
            else:
                os.environ.pop("LD_LIBRARY_PATH", None)
            # Qt has resolved the bundle's plugin directories for this application.
            app.setLibraryPaths(app.libraryPaths())
            os.environ.pop("QT_PLUGIN_PATH", None)
            os.environ.pop("QML2_IMPORT_PATH", None)
    app.setWindowIcon(QIcon(str(APP_ICON)))
    if not check_build:
        window = MainWindow()
        window.show()
        return app.exec()

    import tempfile
    from .backend import DesktopBackend

    with tempfile.TemporaryDirectory() as directory:
        # Never inspect the operator's SSH profiles or unlock their keyring when testing a build.
        temp = Path(directory)
        settings = QSettings(str(temp / "desktop.ini"), QSettings.Format.IniFormat)
        window = MainWindow(DesktopBackend(temp / "ssh"), settings=settings)
        window.show()
        if sys.platform == "win32":
            import windows_toasts  # Verify the frozen WinRT bindings without sending a notification.

        if sys.platform == "linux":
            from cryptography.fernet import Fernet
            from .install import generate_key

            helper = DIRECTORY / "linux_askpass.py"
            generate_key(temp / "self-test-key", Fernet.generate_key().decode("ascii"))
        else:
            helper = DIRECTORY / ("desktop_askpass.exe" if getattr(sys, "frozen", False) else "desktop_askpass.cs")
        from .maintenance.self_test import exercise
        server_file, password = exercise(temp)
        from .backup import ServerDialog
        from .recovery import RecoveryDialog
        import time

        def wait_for_job():
            deadline = time.monotonic() + 30
            while window.busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.01)
            if window.busy:
                raise RuntimeError("Desktop self-test timed out")

        wait_for_job()
        dialog = ServerDialog(window, None)
        window.file_dialog(dialog)
        dialog.file.setText(str(server_file))
        dialog.password.setText(password)
        dialog.submit.click()
        wait_for_job()
        if dialog.message.isVisible() or dialog.file.text() or dialog.password.text():
            raise RuntimeError("Offline server backup verification failed")
        dialog.reject()
        from PySide6.QtWidgets import QPushButton
        from .server_archive import failure

        window.findChild(QPushButton, "newVps").click()
        window.findChild(QPushButton, "restoreFresh").click()
        dialog = window.active_file_dialog
        dialog.file.setText(str(server_file))
        dialog.password.setText(password)
        dialog.submit.click()
        wait_for_job()
        if not dialog.message.isVisible() or dialog.message.text() != str(failure("metadata")):
            raise RuntimeError("The wizard must reject a metadata-only file before setup")
        dialog.reject()
        window.findChild(QPushButton, "installScratch").click()
        if not window.findChild(QPushButton, "nextStep"):
            raise RuntimeError("Standard setup did not open")
        inspect = RecoveryDialog(window, {"alias": "test"})
        window.file_dialog(inspect)
        app.processEvents()
        if not inspect.isVisible() or not inspect.submit.isVisible() or not inspect.submit.text():
            raise RuntimeError("Inspection dialog did not open safely")
        inspect.reject()
        app_files = [
            item for module in applications.APPLICATIONS.values() if module.server_module
            for item in (module.server_module + ".py", *module.server_assets)
        ]
        if (not helper.is_file() or not Path(applications.__file__).is_file()
                or any(not (server.DIRECTORY / name).is_file() for name in (*server.FILES, *app_files))
                or window.windowIcon().pixmap(16, 16).isNull()):
            return 1
        QTimer.singleShot(0, window.close)
        return app.exec()
