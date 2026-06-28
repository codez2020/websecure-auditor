@echo off
title Building WebSecure Auditor Executable
cd /d "%~dp0"

echo ==================================================
echo  Building WebSecure Auditor Windows Executable
echo ==================================================
echo.

if not exist "venv\" (
    echo Creating virtual environment...
    python -m venv venv
)

call venv\Scripts\activate.bat

echo Installing dependencies...
pip install -q -r requirements.txt
pip install -q pyinstaller

echo.
echo Checking for a custom icon...
if not exist "icon.ico" (
    echo No icon.ico found, building without custom icon.
    set ICON_ARG=
) else (
    set ICON_ARG=--icon=icon.ico
)

echo.
echo Building executable (this may take a few minutes)...
echo.

pyinstaller ^
    --onedir ^
    --name "WebSecureAuditor" ^
    --windowed ^
    --add-data "static;static" ^
    --hidden-import flask ^
    --hidden-import flask_socketio ^
    --hidden-import python_socketio ^
    --hidden-import engineio ^
    --hidden-import requests ^
    --hidden-import urllib3 ^
    --hidden-import socketio ^
    --hidden-import plugins.base ^
    --hidden-import plugins.xss_scanner ^
    --hidden-import plugins.ssl_scanner ^
    --hidden-import plugins.sqli_scanner ^
    --hidden-import plugins.security_headers ^
    --hidden-import plugins.port_scanner ^
    --hidden-import plugins.fingerprint ^
    --hidden-import plugins.directory_enum ^
    --hidden-import plugins.csp_analyzer ^
    --hidden-import plugins.cors_scanner ^
    --hidden-import plugins.cookie_scanner ^
    --hidden-import core.scanner ^
    --hidden-import core.report ^
    --hidden-import core.plugin_manager ^
    --hidden-import api.routes ^
    --hidden-import api ^
    --collect-all flask_socketio ^
    --collect-all engineio ^
    --collect-all python_socketio ^
    --noconfirm ^
    %ICON_ARG% ^
    main.py

if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERROR] Build failed!
    pause
    exit /b 1
)

echo.
echo ==================================================
echo  Build complete!
echo.
echo  Executable is at: dist\WebSecureAuditor\WebSecureAuditor.exe
echo  Run it directly or create a shortcut.
echo.
echo  If you want a single .exe file, use --onefile
echo  (but startup will be slightly slower)
echo ==================================================

pause
