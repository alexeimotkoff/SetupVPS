# -*- mode: python ; coding: utf-8 -*-
"""Build a standalone Windows application. Run PyInstaller from the desktop venv."""

import os
import subprocess
import sys
from pathlib import Path

root = Path(SPECPATH)
sys.path.insert(0, str(root))
from provision import SERVER_ASSETS
from setup_i18n import system_language

helper = root / "build" / "askpass" / "desktop_askpass.exe"
helper.parent.mkdir(parents=True, exist_ok=True)
framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET"
compiler = next((path for family in ("Framework64", "Framework")
                 if (path := framework / family / "v4.0.30319" / "csc.exe").is_file()), None)
if compiler is None:
    raise SystemExit("Для сборки требуется компилятор .NET Framework 4.x (csc.exe)." if system_language() == "ru"
                     else "Building SetupVPS requires the .NET Framework 4.x compiler (csc.exe).")
subprocess.run([str(compiler), "/nologo", "/target:exe", "/optimize+", "/reference:System.Security.dll",
                "/out:" + str(helper), str(root / "desktop_askpass.cs")], check=True)

assets = [*SERVER_ASSETS, "provision.py", "compose.yaml", "panel_probe.py", "desktop_askpass.cs"]
data = [(str(root / name), str(Path(name).parent)) for name in assets]
app_icon = root / "assets" / "setupvps.ico"
analysis = Analysis([str(root / "setup_desktop.py")], pathex=[str(root)], binaries=[],
                    datas=[*data, (str(helper), "."), (str(app_icon), "assets")],
                    # PyWinRT 3.x resolves these types inside its native extension.
                    hiddenimports=["winrt.windows.foundation", "winrt.windows.foundation.collections"], hookspath=[])
archive = PYZ(analysis.pure)
exe = EXE(archive, analysis.scripts, analysis.binaries, analysis.datas, [],
          name="SetupVPS", icon=str(app_icon), console=False, debug=False, strip=False, upx=False)
