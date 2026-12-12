"""XSSForge Lab — Flask application factory.

Run directly:  python run.py            (http://127.0.0.1:8000)
Or via gunicorn: gunicorn -b 127.0.0.1:8000 -w 1 app:create_app()
"""
from __future__ import annotations

import errno
import logging
import os
import socket
import sys

from flask import Flask

from . import db
from .challenges import FEATURES


def create_app() -> Flask:
    from . import views  # noqa: F401  (registers routes on import)

    app = views.app
    app.config["JSON_SORT_KEYS"] = False
    db.init_db()
    db.seed_challenges(FEATURES)
    return app


def _port_in_use(host: str, port: int) -> bool:
    """Best-effort check that mirrors Flask's bind failure without the stack."""
    try:
        with socket.create_connection((host, port), timeout=0.2):
            return True
    except OSError:
        return False


def main(quiet: bool = False) -> None:
    app = create_app()
    host = os.environ.get("XSSFORGE_LAB_HOST", "127.0.0.1")
    port = int(os.environ.get("XSSFORGE_LAB_PORT", "8000"))
    quiet = quiet or os.environ.get("XSSFORGE_LAB_QUIET") in ("1", "true", "yes")
    if quiet:
        # Silence per-request access logs; errors and warnings still show.
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    if _port_in_use(host, port):
        print(
            "error: port %d is already in use (host %s).\n"
            "Stop the other program, restart via ./start.sh (it replaces a stale\n"
            "lab instance automatically), or run on another port:\n"
            "  XSSFORGE_LAB_PORT=8001 .venv/bin/python run.py" % (port, host),
            file=sys.stderr,
        )
        raise SystemExit(1)
    print("XSSForge Lab running at http://%s:%d — authorized testing only" % (host, port))
    try:
        app.run(host=host, port=port, debug=False, threaded=True)
    except OSError as exc:
        if exc.errno in (errno.EADDRINUSE, errno.EADDRNOTAVAIL):
            print(
                "error: could not bind %s:%d (%s). Use XSSFORGE_LAB_PORT to "
                "pick another port, e.g. XSSFORGE_LAB_PORT=8001." % (host, port, exc),
                file=sys.stderr,
            )
            raise SystemExit(1) from exc
        raise


if __name__ == "__main__":
    main()
