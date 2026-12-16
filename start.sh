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
  # --lan (or a wildcard XSSFORGE_LAB_HOST) shares both servers, not just Flask.
  LAN=0
  for arg in "$@"; do
    [ "$arg" = "--lan" ] && LAN=1
  done
  case "${XSSFORGE_LAB_HOST:-}" in
    0.0.0.0|::) LAN=1 ;;
  esac
  DEFAULT_PHP_HOST=127.0.0.1
  [ "$LAN" = 1 ] && DEFAULT_PHP_HOST=0.0.0.0
  PHP_HOST="${XSSFORGE_PHP_HOST:-$DEFAULT_PHP_HOST}"

  # Replace a stale PHP sub-lab from *this* checkout (e.g. one previously
  # started loopback-only) so --lan really binds all interfaces.
  for pid in $(pgrep -f "php -S .*:$PHP_PORT" 2>/dev/null || true); do
    if [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$PWD/php-lab" ]; then
      kill "$pid" 2>/dev/null || true
      sleep 0.3
    fi
  done

  if ! { command -v ss >/dev/null 2>&1 && ss -tln 2>/dev/null | grep -q ":$PHP_PORT "; }; then
    (cd php-lab && nohup php -S "$PHP_HOST:$PHP_PORT" >/dev/null 2>&1 &)
    if [ "$PHP_HOST" = "0.0.0.0" ]; then
      echo ">> PHP storefront on port $PHP_PORT (all interfaces — open http://<this-host>:$PHP_PORT)"
    else
      echo ">> PHP storefront on http://$PHP_HOST:$PHP_PORT (real .php sinks + WAF levels 1-3)"
    fi
  fi
else
  echo ">> skipping PHP storefront (php not found, or php-lab/ missing)"
fi

# Quiet by default (DVWA-style): no per-request log lines. --verbose shows them,
# and --quiet keeps working explicitly.
QUIET_FLAG=1
for arg in "$@"; do
  [ "$arg" = "--verbose" ] && QUIET_FLAG=0
done
if [ "$QUIET_FLAG" = 1 ]; then
  export XSSFORGE_LAB_QUIET="${XSSFORGE_LAB_QUIET:-1}"
fi

# Show that the shipped payloads still match every level on every start.
# Full per-feature table: .venv/bin/python tools/check_payloads.py
if [ -f tools/check_payloads.py ]; then
  .venv/bin/python tools/check_payloads.py --brief || {
    echo ">> WARNING: payload audit failed — run: .venv/bin/python tools/check_payloads.py" >&2
  }
fi

exec .venv/bin/python run.py "$@"
