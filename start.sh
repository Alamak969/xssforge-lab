#!/usr/bin/env bash
# XSSForge Lab launcher (uses the .venv created by ./setup.sh).
#
# If a previous instance of *this lab* is still bound to the port, it is
# restarted cleanly instead of failing with "Address already in use".
# A foreign server on the port is never touched — you get a clear message.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "no virtualenv yet — run ./setup.sh first (one time)." >&2
  exit 1
fi

# Stop a stale instance of this exact checkout (matched by working dir).
for pid in $(pgrep -f "\.venv/bin/python run\.py( |$)" 2>/dev/null || true); do
  if [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$PWD" ]; then
    echo ">> restarting existing XSSForge Lab instance (pid $pid)"
    kill "$pid" 2>/dev/null || true
  fi
done
sleep 0.3

# If something else still holds the port, explain instead of failing obscurely.
PORT="${XSSFORGE_LAB_PORT:-8000}"
if command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -q ":$PORT "; then
  echo "port $PORT is in use by another program." >&2
  echo "stop it, or start on a different port:" >&2
  echo "  XSSFORGE_LAB_PORT=8001 ./start.sh" >&2
  exit 1
fi

# Real PHP storefront (:8002) — a standalone NovaShop Classic site served by
# php -S, with a 3-level WAF demo. Optional: only starts if PHP is installed
# and php-lab/ is present.
if command -v php >/dev/null 2>&1 && [ -d php-lab ]; then
  PHP_PORT="${XSSFORGE_PHP_LAB_PORT:-8002}"
  # Bind loopback by default; XSSFORGE_PHP_HOST=0.0.0.0 shares it with another OS.
  PHP_HOST="${XSSFORGE_PHP_HOST:-127.0.0.1}"
  if ! { command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -q ":$PHP_PORT "; }; then
    (cd php-lab && nohup php -S "$PHP_HOST:$PHP_PORT" >/dev/null 2>&1 &)
    echo ">> PHP storefront on http://$PHP_HOST:$PHP_PORT (real .php sinks + WAF levels 1-3)"
  fi
else
  echo ">> skipping PHP storefront (php not found, or php-lab/ missing)"
fi

exec .venv/bin/python run.py "$@"
