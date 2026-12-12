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
    probe = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    try:
        with socket.create_connection((probe, port), timeout=0.2):
            return True
    except OSError:
        return False


def _is_this_lab(host: str, port: int) -> bool:
    """True when the process holding the port is this lab (same JSON marker)."""
    import urllib.request

    # Windows cannot connect to 0.0.0.0 as a destination; use loopback for the
    # wildcard bind (which also listens there anyway).
    probe = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    try:
        with urllib.request.urlopen(
                "http://%s:%d/health" % (probe, port), timeout=1.0) as resp:
            return "xssforge-lab" in resp.read().decode("utf-8", "replace")
    except Exception:
        return False


def _local_ips() -> list[str]:
    """Addresses on this machine that another OS can reach (no packets sent)."""
    ips: list[str] = []
    for target in ("192.0.2.1", "2001:db8::1"):  # TEST-NET ranges, never routed
        try:
            family = socket.AF_INET if ":" not in target else socket.AF_INET6
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((target, 80))
                ip = s.getsockname()[0]
                if ip and ip not in ips:
                    ips.append(ip)
        except OSError:
            pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and ip not in ips and not ip.startswith("127."):
            ips.append(ip)
    except OSError:
        pass
    return ips


def main(quiet: bool | None = None, host: str | None = None,
         port: int | None = None) -> None:
    app = create_app()
    host = host if host is not None else os.environ.get("XSSFORGE_LAB_HOST", "127.0.0.1")
    port = port if port is not None else int(os.environ.get("XSSFORGE_LAB_PORT", "8000"))
    if quiet is None:
        quiet = os.environ.get("XSSFORGE_LAB_QUIET") in ("1", "true", "yes")
    if quiet:
        # Silence per-request access logs; errors and warnings still show.
        logging.getLogger("werkzeug").setLevel(logging.ERROR)
    if _port_in_use(host, port):
        if _is_this_lab(host, port):
            # Same behaviour on every OS: it is already up, just point at it.
            print("XSSForge Lab is already running at http://%s:%d" % (host, port))
            return
        print(
            "error: port %d is already in use (host %s).\n"
            "Stop the other program, restart via ./start.sh (it replaces a stale\n"
            "lab instance automatically), or run on another port:\n"
            "  Linux/macOS: XSSFORGE_LAB_PORT=8001 .venv/bin/python run.py\n"
            "  Windows:     set XSSFORGE_LAB_PORT=8001 && .venv\\Scripts\\python run.py"
            % (port, host),
            file=sys.stderr,
        )
        raise SystemExit(1)
    print("XSSForge Lab running at http://%s:%d — authorized testing only" % (host, port))
    if host in ("0.0.0.0", "::", ""):
        # Explicitly shared: print every address the other OS can open.
        ips = _local_ips()
        for ip in ips:
            shown = "[%s]" % ip if ":" in ip else ip
            print("  reachable from Windows/Linux: http://%s:%d" % (shown, port))
        if not ips:
            ip = socket.gethostbyname(socket.gethostname())
            print("  reachable from Windows/Linux: http://%s:%d" % (ip, port))
        print("  warning: this lab is deliberately vulnerable — keep it on a "
              "trusted LAN only.")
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
