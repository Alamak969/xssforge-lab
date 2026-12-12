@echo off
setlocal
cd /d "%~dp0"

rem XSSForge Lab - one-shot install into a local virtualenv (Windows).
rem Mirrors ./setup.sh on Linux/macOS. Nothing is installed system-wide.

set "PY=python"
where py >nul 2>nul && set "PY=py -3"

%PY% --version >nul 2>nul
if errorlevel 1 goto :no_python

if not exist ".venv\Scripts\python.exe" goto :make_venv
goto :install

:make_venv
echo ^>^> creating virtualenv (.venv)
%PY% -m venv .venv
if errorlevel 1 goto :venv_failed

:install
echo ^>^> installing requirements into .venv
".venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
if errorlevel 1 goto :pip_failed

where php >nul 2>nul
if errorlevel 1 goto :nophp
echo ^>^> PHP found - the real PHP sub-lab will start with start.bat on :8002
goto :done

:nophp
echo ^>^> php not found - the real PHP sub-lab is skipped; the emulated
echo ^>^> "php" challenges still work inside the main lab.

:done
echo.
echo XSSForge Lab ready.
echo   Start:  start.bat
echo   Open:   http://127.0.0.1:8000
echo   PHP:    http://127.0.0.1:8002   (real .php sinks, if php is installed)
pause
exit /b 0

:no_python
echo error: Python 3.12+ not found.
echo Install it from https://www.python.org/downloads/ and tick
echo "Add python.exe to PATH", then run setup.bat again.
pause
exit /b 1

:venv_failed
echo error: could not create the virtualenv.
echo Reinstall Python with the "venv"/"pip" components enabled.
pause
exit /b 1

:pip_failed
echo error: pip install failed.
pause
exit /b 1
