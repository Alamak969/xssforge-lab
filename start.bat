@echo off
setlocal
cd /d "%~dp0"
title XSSForge Lab

rem XSSForge Lab launcher for Windows. Mirrors ./start.sh on Linux/macOS:
rem   - if the lab is already up, just opens it (double-click friendly)
rem   - starts the optional real PHP storefront on :8002 when php is installed
rem   - a foreign program on the port gets a clear message, never a stack trace

if not exist ".venv\Scripts\python.exe" goto :no_venv

if not defined XSSFORGE_LAB_HOST set "XSSFORGE_LAB_HOST=127.0.0.1"
if not defined XSSFORGE_LAB_PORT set "XSSFORGE_LAB_PORT=8000"
rem --lan (or a wildcard XSSFORGE_LAB_HOST) shares both servers, not just Flask.
set "LAN=0"
if not "%~1"=="" for %%A in (%*) do if /i "%%A"=="--lan" set "LAN=1"
if /i "%XSSFORGE_LAB_HOST%"=="0.0.0.0" set "LAN=1"
if not defined XSSFORGE_PHP_HOST (
  if "%LAN%"=="1" (set "XSSFORGE_PHP_HOST=0.0.0.0") else (set "XSSFORGE_PHP_HOST=127.0.0.1")
)
set "PY=.venv\Scripts\python.exe"

rem Quiet by default (DVWA-style): no per-request log lines. --verbose shows them.
set "VERBOSE=0"
if not "%~1"=="" for %%A in (%*) do if /i "%%A"=="--verbose" set "VERBOSE=1"
if "%VERBOSE%"=="0" if not defined XSSFORGE_LAB_QUIET set "XSSFORGE_LAB_QUIET=1"

rem Always probe/open loopback: 0.0.0.0 is not a valid destination on Windows.
%PY% -c "import urllib.request;d=urllib.request.urlopen('http://127.0.0.1:%XSSFORGE_LAB_PORT%/health',timeout=1).read().decode();raise SystemExit(0 if 'xssforge-lab' in d else 1)" >nul 2>nul
if not errorlevel 1 goto :already

where php >nul 2>nul
if errorlevel 1 goto :nophp
if not exist "php-lab\index.php" goto :nophp
%PY% -c "import socket;raise SystemExit(0 if socket.socket().connect_ex(('127.0.0.1',8002))==0 else 1)" >nul 2>nul
if errorlevel 1 goto :start_php
echo ^>^> port 8002 already in use - reusing the running PHP storefront
echo ^>^> if it is an old loopback-only instance: taskkill /F /IM php.exe then rerun start.bat --lan
goto :run

:start_php
start "NovaShop PHP" /min /d "%~dp0php-lab" php -S %XSSFORGE_PHP_HOST%:8002
if "%XSSFORGE_PHP_HOST%"=="0.0.0.0" (
  echo ^>^> PHP storefront on port 8002 (all interfaces - open http://^<this-host^>:8002)
) else (
  echo ^>^> PHP storefront on http://%XSSFORGE_PHP_HOST%:8002 (real .php sinks + WAF levels 1-3)
)
goto :run

:nophp
echo ^>^> skipping PHP storefront (php not found, or php-lab/ missing)

:run
%PY% run.py %*
if errorlevel 1 pause
exit /b 0

:already
echo ^>^> XSSForge Lab is already running at http://127.0.0.1:%XSSFORGE_LAB_PORT%
start "" "http://127.0.0.1:%XSSFORGE_LAB_PORT%"
exit /b 0

:no_venv
echo no virtualenv yet - run setup.bat first (one time).
echo.
pause
exit /b 1
