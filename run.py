#!/usr/bin/env python3
"""XSSForge Lab launcher.  python run.py  ->  http://127.0.0.1:8000"""
import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from app import main  # noqa: E402

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="XSSForge Lab server")
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="suppress per-request access logs (errors still shown)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show every request even when the launcher starts quiet",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("XSSFORGE_LAB_HOST", "127.0.0.1"),
        help="bind address (default 127.0.0.1; use 0.0.0.0 to share with another OS)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("XSSFORGE_LAB_PORT", "8000")),
        help="port (default 8000)",
    )
    parser.add_argument(
        "--lan",
        action="store_true",
        help="same as --host 0.0.0.0: reachable from Windows and Linux on your network",
    )
    args = parser.parse_args()
    main(quiet=None if args.verbose else (True if args.quiet else None),
         host="0.0.0.0" if args.lan else args.host,
         port=args.port)
