#!/usr/bin/env bash
# Docker entrypoint: Flask lab (gunicorn :8000) + real PHP sub-lab (:8002).
set -euo pipefail
cd "$(dirname "$0")"

if command -v php >/dev/null 2>&1 && [ -d php-lab ]; then
  (cd php-lab && nohup php -S 0.0.0.0:8002 >/dev/null 2>&1 &)
  echo "PHP sub-lab on :8002 (real .php sinks)"
else
  echo "skipping PHP sub-lab (php-cli not installed in this image)"
fi

exec gunicorn -b 0.0.0.0:8000 -w 1 --threads 4 --access-logfile - app:create_app()
