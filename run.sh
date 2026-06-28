#!/usr/bin/env bash
echo "╔══════════════════════════════════════════╗"
echo "║      WebSecure Auditor v2.0.0           ║"
echo "║   Web Application Security Framework     ║"
echo "╚══════════════════════════════════════════╝"
echo ""

if ! command -v python3 &> /dev/null; then
    echo "ERROR: Python 3 is not installed"
    exit 1
fi

if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

source venv/bin/activate
pip install -q -r requirements.txt

echo "Starting WebSecure Auditor GUI..."
echo "Dashboard: http://localhost:8443"
echo ""
python3 app.py
