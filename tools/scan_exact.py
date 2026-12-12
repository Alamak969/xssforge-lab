#!/usr/bin/env python3
"""Drive XSSForge with the lab's KNOWN payload for every feature (no fuzzing).

Unlike tools/scan_all.py (which lets the scanner pick payloads and therefore
misses context-specific sinks), this feeds the exact payload from
app.solutions for the chosen level, so the scanner's browser oracle either
confirms the real bypass or reports why.

    python tools/scan_exact.py --level easy
    python tools/scan_exact.py --level medium --scanner ~/xssforge-release/xssforge.py

Click-driven, upload and multi-step flows that the scanner cannot automate are
skipped here; tools/verify_all.py proves those with the same payloads.
"""
from __future__ import annotations

import argparse
import http.cookiejar
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.solutions import payload_for  # noqa: E402

COUNT_RE = re.compile(r"confirmed=(\d+) blind=(\d+) likely=(\d+)")

# kind, id, url, param / None, form field / render url
GET = [
    ("search", "/search?q=x", "q"),
    ("news", "/news?q=x", "q"),
    ("contact", "/contact?msg=x", "msg"),
    ("login", "/login?user=x", "user"),
    ("cart", "/cart?item=x", "item"),
    ("checkout", "/checkout?gift=x", "gift"),
    ("about", "/about?ref=x", "ref"),
    ("decode", "/coupon?code=x", "code"),
    ("csp-inline", "/csp/inline?q=x", "q"),
    ("csp-nonce", "/csp/nonce?q=x", "q"),
    ("csp-jsonp", "/csp/jsonp?q=x", "q"),
    ("csp-gadget", "/csp/gadget?q=x", "q"),
    ("csti", "/dashboard?q=x", "q"),
    ("sanitizer", "/editor?html=x", "html"),
    ("prototype", "/preferences?__proto__[extra]=x", "__proto__[extra]"),
    ("react", "/react?msg=x", "msg"),
    ("vue", "/vue?msg=x", "msg"),
    ("mxss", "/mxss?html=x", "html"),
    ("productimg", "/product/3?image_ids=x", "image_ids"),
    ("orderlink", "/orders?ref=x", "ref"),
    ("clobber", "/share?note=x", "note"),
]
FRAG = [
    ("profile", "/account"),
    ("settings", "/settings"),
    ("wishlist", "/wishlist"),
    ("jquery", "/help"),
    ("postmessage", "/embed"),
]
POST = [
    ("comments", "/blog/3", "text", "/blog/3"),
    ("reviews", "/product/2/review", "text", "/product/2"),
    ("support", "/support", "text", "/support"),
    ("blind", "/reports", "text", "/admin/reports"),
    ("chatbot", "/assistant", "text", "/assistant"),
]
# Scanner cannot automate these: click / file upload / manual interaction.
SKIP = ["upload"]


def session_cookie(lab: str, level: str) -> str:
    jar = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        op.open(urllib.request.Request(lab + "/level",
                                       data=b"level=" + level.encode(),
                                       method="POST"), timeout=5)
    except Exception:
        pass
    return "; ".join("%s=%s" % (c.name, c.value) for c in jar)


def run_scanner(scanner: str, args: list[str], timeout: int, engine: str = "chromium") -> str:
    cmd = ["python3", scanner] + args + ["--authorized", "--quiet"]
    env = dict(os.environ, XSSFORGE_BROWSER=engine)
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                             env=env,
                             cwd=os.path.dirname(os.path.abspath(scanner)) or ".")
        return out.stdout + out.stderr
    except subprocess.TimeoutExpired:
        return ""


def counts(text: str) -> tuple[int, int, int]:
    m = COUNT_RE.search(text)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else (0, 0, 0)


def solved_set(lab: str, cookie: str = "") -> set:
    """The lab records every alert/confirm/prompt it sees, so it is the ground
    truth for whether the exact payload actually executed in the scanner's
    browser (XSSForge's canary only matches alert())."""
    try:
        req = urllib.request.Request(lab + "/api/solutions")
        if cookie:
            req.add_header("Cookie", cookie)
        with urllib.request.urlopen(req, timeout=5) as r:
            return set(json.load(r).get("solved", []))
    except Exception:
        return set()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scanner", default=os.path.expanduser("~/xssforge-release/xssforge.py"))
    ap.add_argument("--lab", default=os.environ.get(
        "XSSFORGE_LAB_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--level", default="easy", choices=["easy", "medium", "hard"])
    ap.add_argument("--timeout", type=int, default=150)
    ap.add_argument("--browser", default="chromium", choices=["chromium", "firefox"],
                    help="execution-oracle engine (XSSFORGE_BROWSER)")
    ap.add_argument("--only", default="", help="comma-separated feature ids")
    args = ap.parse_args()
    only = {x.strip() for x in args.only.split(",") if x.strip()}
    lab = args.lab.rstrip("/")
    try:
        urllib.request.urlopen(urllib.request.Request(lab + "/api/reset", data=b"",
                                                      method="POST"), timeout=5)
    except Exception:
        pass
    # Only send the level cookie for medium/hard; easy is the server default and
    # attaching a synthetic cookie can confuse the scanner's stored/fragment flow.
    cookie = session_cookie(lab, args.level) if args.level != "easy" else ""
    base = ["-c", cookie] if cookie else []

    print("scanner:", args.scanner)
    print("level  :", args.level)
    print("browser:", args.browser)
    print("%-12s %-11s %-8s %s" % ("FEATURE", "RESULT", "VIA", "PAYLOAD"))
    print("-" * 78)

    tmp = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    passed = failed = 0
    try:
        def scan(fid: str, extra: list[str]):
            nonlocal passed, failed
            payload = payload_for(fid, args.level)
            tmp.seek(0); tmp.truncate(); tmp.write(payload + "\n"); tmp.flush()
            text = run_scanner(args.scanner,
                               base + extra + ["--payloads", tmp.name, "--payload-limit", "1",
                                               "--no-mutate", "--no-bypass", "--browser",
                                               "--first-hit"], args.timeout, args.browser)
            c, b, _ = counts(text)
            scanner_ok = c > 0 or b > 0
            lab_ok = fid in solved_set(lab, cookie)
            ok = scanner_ok or lab_ok
            src = "xssforge" if scanner_ok else ("lab-oracle" if lab_ok else "-")
            passed += ok; failed += (not ok)
            print("%-12s %-11s %-8s %s" % (fid, "CONFIRMED" if ok else "not-confirmed",
                                           src, payload[:40]))

        for fid, url, param in GET:
            if not only or fid in only:
                scan(fid, ["-u", lab + url, "-p", param])
        for fid, url in FRAG:
            if not only or fid in only:
                scan(fid, ["-u", lab + url, "--fragment"])
        for fid, url, field, render in POST:
            if not only or fid in only:
                scan(fid, ["-u", lab + url, "-d", "%s=x" % field, "-X", "POST",
                           "--stored-url", lab + render])
    finally:
        tmp.close()
        os.unlink(tmp.name)

    print("-" * 78)
    print("%d confirmed, %d not confirmed (scanner-automatable features)" % (passed, failed))
    if SKIP:
        print("skipped (need click/upload — proven by tools/verify_all.py):",
              ", ".join(SKIP))
    return 0


if __name__ == "__main__":
    sys.exit(main())