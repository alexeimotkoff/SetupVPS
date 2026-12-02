# -*- mode: python ; coding: utf-8 -*-
"""Freeze the desktop app and its server payload on the target operating system."""

import sys
from pathlib import Path

root = Path(SPECPATH).resolve()
sys.path.insert(0, str(root))
from setupvps import desktop, server
from setupvps import applications
from setupvps.desktop.install import compile_askpass
from setupvps.server.setup_i18n import set_language, system_language

set_language(system_language())
windows = sys.platform == "win32"
if windows:
    helper = root / "build" / "askpass" / "desktop_askpass.exe"
    helper.parent.mkdir(parents=True, exist_ok=True)
    compile_askpass(helper, show_output=True)
elif sys.platform == "linux":
    helper = desktop.DIRECTORY / "linux_askpass.py"
else:
    raise SystemExit("Build SetupVPS on Windows or Linux.")

# Mirror the source tree so each package finds its files relative to __file__.
assets = [
    *(server.DIRECTORY / name for name in server.FILES),
    *(server.DIRECTORY / (app.server_module + ".py") for app in applications.APPLICATIONS.values() if app.server_module),
    *(server.DIRECTORY / name for app in applications.APPLICATIONS.values() for name in app.server_assets),
    Path(applications.__file__), desktop.APP_ICON,
]
data = [(str(path), str(path.parent.relative_to(root))) for path in dict.fromkeys(assets)]
data.append((str(helper), str(desktop.DIRECTORY.relative_to(root))))
analysis = Analysis([str(root / "setup_desktop.py")], pathex=[str(root)], binaries=[], datas=data,
                    # PyWinRT 3.x resolves these types inside its native extension.
                    hiddenimports=["winrt.windows.foundation", "winrt.windows.foundation.collections"] if windows else [],
                    hookspath=[])
archive = PYZ(analysis.pure)
if windows:
    exe = EXE(archive, analysis.scripts, analysis.binaries, analysis.datas, [],
              name="SetupVPS", icon=str(desktop.APP_ICON), console=False, debug=False, strip=False, upx=False)
else:
    exe = EXE(archive, analysis.scripts, [], exclude_binaries=True, name="SetupVPS", console=False, upx=False)
    bundle = COLLECT(exe, analysis.binaries, analysis.datas, name="SetupVPS", upx=False)
