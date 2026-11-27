@echo off
setlocal
pushd "%~dp0" || exit /b 1
if exist ".venv\Scripts\pythonw.exe" goto dependencies
python -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
if not errorlevel 1 (
    python -m venv ".venv"
) else (
    py -3 -c "import sys; sys.exit(sys.version_info < (3,10))" >nul 2>&1
    if errorlevel 1 goto missing
    py -3 -m venv ".venv"
)
if errorlevel 1 goto failed
:dependencies
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --quiet -r "requirements-desktop.txt"
if errorlevel 1 goto failed
start "" ".venv\Scripts\pythonw.exe" -B "%~dp0setup_desktop.py"
popd
exit /b 0
:missing
for /f "tokens=2 delims=:" %%C in ('chcp') do set "setup_codepage=%%C"
chcp 65001 >nul
echo Установите Python 3.10 или новее с https://www.python.org/downloads/windows/ или запустите SetupVPS.exe. 1>&2
echo Install Python 3.10 or newer from https://www.python.org/downloads/windows/ or use SetupVPS.exe. 1>&2
if defined setup_codepage chcp %setup_codepage% >nul
:failed
popd
pause
exit /b 1
