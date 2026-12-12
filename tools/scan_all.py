#!/usr/bin/env python3
"""Run the XSSForge scanner across every Nova Shop feature.

Usage:
    python tools/scan_all.py --scanner ../xssforge-release/xssforge.py
    python tools/scan_all.py --scanner ~/xssforge/xssforge.py --lab http://127.0.0.1:8000

The scanner's browser oracle executes payloads; every firing canary is beamed to
the lab's /api/report, so the /lab scoreboard fills itself as this runs. This
script just drives the scanner and prints a scoreboard-style table.

Authorization: XSSForge Lab is a local, deliberately vulnerable app you own.
Only scan systems you own or are authorized to test.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys

# feature id -> path with a trigger parameter the scanner can fuzz
FEATURES = [
    ("search", "/search?q=x"),
    ("login", "/login?user=x"),
    ("cart", "/cart?item=x"),
    ("news", "/news?q=x"),
    ("checkout", "/checkout?gift=x"),
    ("about", "/about?ref=x"),
    ("contact", "/contact?msg=x"),
    ("comments", "/blog/3"),
    ("reviews", "/product/2"),
    ("support", "/support"),
    ("profile", "/account"),
    ("settings", "/settings"),
    ("wishlist", "/wishlist"),
    ("orderlink", "/orders?ref=x"),
    
    ("csp-inline", "/csp/inline?q=x"),
    ("csp-nonce", "/csp/nonce?q=x"),
    ("csp-jsonp", "/csp/jsonp?q=x"),
    ("csp-gadget", "/csp/gadget?q=x"),
    ("jquery", "/help"),
    ("postmessage", "/embed"),
    ("csti", "/dashboard?q=x"),
    ("sanitizer", "/editor?html=x"),
    ("blind", "/reports"),
    ("prototype", "/preferences"),
    ("clobber", "/share?note=x"),
    ("upload", "/avatar"),
    ("productimg", "/product/3?image_ids=x"),
    ("chatbot", "/assistant"),
    ("react", "/react?msg=x"),
    ("vue", "/vue?msg=x"),
    ("mxss", "/mxss?html=x"),
]

COUNT_RE = re.compile(r"confirmed=(\d+) blind=(\d+) likely=(\d+)")


def find_scanner(explicit: str) -> str | None:
    if explicit:
        return explicit if os.path.exists(explicit) else None
    for cand in ("xssforge.py", "../xssforge-release/xssforge.py",
                 os.path.expanduser("~/xssforge/xssforge.py"),
                 os.path.expanduser("~/Desktop/xssforge-release/xssforge.py"),
                 os.path.expanduser("~/Desktop/xssforge/xssforge.py")):
        if os.path.exists(cand):
            return cand
    found = shutil.which("xssforge")
    return found


# The lab's own venv only installs Flask — the scanner needs its own deps
# (requests, selenium, …). Resolve an interpreter that can actually run it,
# preferring a venv sitting next to the scanner, then the system python3.
_scan_interp = None


def _scanner_interpreter(scanner: str) -> str:
    global _scan_interp
    if _scan_interp:
        return _scan_interp
    base = os.path.dirname(os.path.abspath(scanner))
    candidates = [os.path.join(base, ".venv", "bin", "python"),
                  os.path.join(base, "venv", "bin", "python"),
                  shutil.which("python3"), sys.executable]
    for cand in candidates:
        if not cand or not os.path.exists(cand):
            continue
        try:
            r = subprocess.run([cand, "-c", "import requests"], capture_output=True,
                               timeout=20)
        except Exception:
            continue
        if r.returncode == 0:
            _scan_interp = cand
            return cand
    _scan_interp = sys.executable  # last resort; scanner may then fail on deps
    return _scan_interp


def scan_one(scanner: str, target: str, timeout: int, browser: bool) -> dict:
    cmd = [_scanner_interpreter(scanner), scanner, "-u", target, "--authorized",
           "--quiet"]
    if browser:
        cmd += ["--browser", "--first-hit"]
    try:
        # run in the scanner's own directory so its report output never lands in
        # the lab repo
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             cwd=os.path.dirname(os.path.abspath(scanner)) or ".")
        text = out.stdout + out.stderr
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "confirmed": 0, "likely": 0, "blind": 0}
    m = COUNT_RE.search(text)
    if m:
        return {"status": "ok", "confirmed": int(m.group(1)),
                "blind": int(m.group(2)), "likely": int(m.group(3))}
    return {"status": "done?", "confirmed": 0, "likely": 0, "blind": 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="Scan all Nova Shop features with XSSForge.")
    ap.add_argument("--scanner", default="", help="path to xssforge.py")
    ap.add_argument("--lab", default=os.environ.get("XSSFORGE_LAB_URL",
                                 os.environ.get("LAB", "http://127.0.0.1:8000")))
    ap.add_argument("--timeout", type=int, default=180, help="seconds per feature")
    ap.add_argument("--no-browser", action="store_true", help="skip the browser oracle")
    ap.add_argument("--only", default="", help="comma-separated ids to scan")
    args = ap.parse_args()

    scanner = find_scanner(args.scanner)
    if not scanner:
        print("error: could not find xssforge.py — pass --scanner /path/to/xssforge.py",
              file=sys.stderr)
        return 2
    print("scanner:", scanner)
    print("lab    :", args.lab)
    print()

    only = {x.strip() for x in args.only.split(",") if x.strip()}
    rows, total_c = 0, 0
    print("%-12s %-34s %-6s %-9s %s" % ("FEATURE", "URL", "CONF", "BLIND", "LIKELY"))
    print("-" * 78)
    for fid, path in FEATURES:
        if only and fid not in only:
            continue
        target = args.lab.rstrip("/") + path
        res = scan_one(scanner, target, args.timeout, not args.no_browser)
        total_c += res["confirmed"] + res["blind"]
        flag = "✔" if (res["confirmed"] or res["blind"]) else " "
        print("%-12s %-34s %-6d %-9d %-6d %s" % (
            fid, path, res["confirmed"], res["blind"], res["likely"], flag))
        rows += 1
    print("-" * 78)
    print("%d features scanned · %d confirmed/blind by the scanner "
          "(see /lab for the scoreboard)" % (rows, total_c))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
