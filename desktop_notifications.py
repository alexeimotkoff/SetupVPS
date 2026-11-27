"""Windows notifications for the portable desktop application."""

from functools import cache
from hashlib import sha256
import os
from pathlib import Path

from setup_i18n import tr


WINDOWS_APP_ID = "SetupVPS.Desktop"


def _notification_icon():
    from PySide6.QtCore import QIODevice, QSaveFile
    from PySide6.QtGui import QIcon

    source = Path(__file__).resolve().parent / "assets" / "setupvps.ico"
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
