#!/usr/bin/env bash
# XSSForge Lab — one-shot install into a local virtualenv.
# Fixes the PEP 668 "externally-managed-environment" pip error on modern
# Debian/Ubuntu/Kali by never touching the system Python.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "error: $PY not found. Install Python 3.12+ first." >&2
  exit 1
fi

if [ ! -d .venv ]; then
  echo ">> creating virtualenv (.venv) with $PY"
  "$PY" -m venv .venv || {
    echo ">> 'venv' failed. On Debian/Ubuntu: sudo apt install python3-venv python3-pip" >&2
    exit 1
  }
fi

echo ">> installing requirements into .venv"
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt

if command -v php >/dev/null 2>&1; then
  echo ">> PHP found — the real PHP sub-lab (php -S :8002) will start with ./start.sh"
else
  echo ">> php not found — the real PHP sub-lab is skipped; the emulated 'php'"
  echo ">> challenges still work inside the main lab. Install php-cli to enable it."
fi

echo
echo ">> payload audit (all documented payloads, levels and WAF source):"
.venv/bin/python tools/check_payloads.py --brief

echo
echo "XSSForge Lab ready."
echo "  Start:  ./start.sh        (or: .venv/bin/python run.py)"
echo "  Open:   http://127.0.0.1:8000"
echo "  PHP:    http://127.0.0.1:8002   (real .php sinks, if php is installed)"
