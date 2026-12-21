@echo off
setlocal
python -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if errorlevel 1 goto launcher
python -X utf8 -B "%~dp0setup_vps.py" %*
goto finish
:launcher
py -3 -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if errorlevel 1 goto missing
py -3 -X utf8 -B "%~dp0setup_vps.py" %*
goto finish
:missing
for /f "tokens=2 delims=:" %%C in ('chcp') do set "setup_codepage=%%C"
chcp 65001 >nul
echo Установите Python 3.9 или новее с https://www.python.org/downloads/windows/ 1>&2
echo Отметьте Add python.exe to PATH и снова запустите setup.cmd. 1>&2
echo Install Python 3.9 or newer from https://www.python.org/downloads/windows/ 1>&2
echo Select Add python.exe to PATH and run setup.cmd again. 1>&2
if defined setup_codepage chcp %setup_codepage% >nul
set "setup_status=1"
goto wait_if_interactive
:finish
set "setup_status=%errorlevel%"
if "%setup_status%"=="0" exit /b 0
:wait_if_interactive
if "%~1"=="" (
    timeout /t 0 >nul 2>&1 && pause
)
exit /b %setup_status%
