@echo off
title WebSecure Auditor v2.0
echo.
echo  ╔══════════════════════════════════════════╗
echo  ║      WebSecure Auditor v2.0.0           ║
echo  ║   Web Application Security Framework     ║
echo  ╚══════════════════════════════════════════╝
echo.

where python >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo ERROR: Python is not installed or not in PATH
    pause
    exit /b 1
)

if not exist "venv\" (
    echo Creating virtual environment...
    python -m venv venv
)

call venv\Scripts\activate.bat
pip install -q -r requirements.txt

echo Starting WebSecure Auditor GUI...
echo Dashboard: http://localhost:8443
echo.
python app.py
pause
