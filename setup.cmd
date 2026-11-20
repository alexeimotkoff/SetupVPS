@echo off
setlocal
python -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if errorlevel 1 goto launcher
python -B "%~dp0setup_vps.py" %*
goto finish
:launcher
py -3 -c "import sys; sys.exit(sys.version_info < (3,9))" >nul 2>&1
if errorlevel 1 goto missing
py -3 -B "%~dp0setup_vps.py" %*
goto finish
:missing
echo SetupVPS requires Python 3.9+ and the Windows OpenSSH client. 1>&2
exit /b 1
:finish
set "setup_status=%errorlevel%"
if "%~1"=="" pause
exit /b %setup_status%
