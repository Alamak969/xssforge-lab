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
    args = parser.parse_args()
    main(quiet=args.quiet)
