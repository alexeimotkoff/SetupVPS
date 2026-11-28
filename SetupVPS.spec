# -*- mode: python ; coding: utf-8 -*-
"""Build a standalone Windows application. Run PyInstaller from the desktop venv."""

import sys
from pathlib import Path

root = Path(SPECPATH).resolve()
sys.path.insert(0, str(root))
from setupvps import desktop, server
from setupvps.desktop.install import compile_askpass
from setupvps.server.setup_i18n import set_language, system_language

set_language(system_language())
helper = root / "build" / "askpass" / "desktop_askpass.exe"
helper.parent.mkdir(parents=True, exist_ok=True)
compile_askpass(helper, show_output=True)

# Mirror the source tree so each package finds its files relative to __file__.
assets = [server.DIRECTORY / name for name in server.FILES] + [desktop.APP_ICON]
data = [(str(path), str(path.parent.relative_to(root))) for path in assets]
data.append((str(helper), str(desktop.DIRECTORY.relative_to(root))))
analysis = Analysis([str(root / "setup_desktop.py")], pathex=[str(root)], binaries=[], datas=data,
                    # PyWinRT 3.x resolves these types inside its native extension.
                    hiddenimports=["winrt.windows.foundation", "winrt.windows.foundation.collections"], hookspath=[])
archive = PYZ(analysis.pure)
exe = EXE(archive, analysis.scripts, analysis.binaries, analysis.datas, [],
          name="SetupVPS", icon=str(desktop.APP_ICON), console=False, debug=False, strip=False, upx=False)
