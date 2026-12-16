#!/usr/bin/env python3
"""Every documented payload: does it survive its own level and die above it?

This is the fast, offline companion to tools/verify_level_matrix.py. It does
not launch a browser; it replays the *server-side* half of each sink, including
the URL-decoding stages that happen before the WAF:

  /coupon   (decode)   Werkzeug decodes once, the view decodes once more
  /wishlist (wishlist) the DOM script double-decodes location.hash
  /settings (settings) the DOM script decodes location.hash once

Checks, per feature:

  1. the three levels name three *different* filters;
  2. the payload documented for a level survives that level's filter;
  3. every weaker level's payload is neutralised by the stronger filter;
  4. the cheatsheet prints the exact payload for every feature and level;
  5. /waf and /waf.txt carry the source for every ladder.

    python tools/check_payloads.py
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from urllib.parse import unquote

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app import create_app, filters, solutions, views  # noqa: E402
from app.challenges import BY_ID, FEATURES, applied_filter  # noqa: E402

LEVELS = ("easy", "medium", "hard")

# How many URL-decode passes happen before the filter sees the value.
_PRE_DECODE = {"decode": 2, "wishlist": 2, "settings": 1}


def _decode(cid: str, value: str) -> str:
    out = value
    for _ in range(_PRE_DECODE.get(cid, 0)):
        out = unquote(out)
    return out


# Nested-tag challenge: the sanitizer's output is not the payload but the
# payload with one tag removed, reassembled into a live script element.
_NEST_EXPECT = {
    "easy": "<script>alert(1)</script>",
    "medium": "<script>alert('xss')</script>",
    "hard": "<script>window['ale'+'rt']('xss')</script>",
}
_SCRIPT_PAIR = re.compile(r"<script\b[^>]*>.*?</script>", re.I | re.S)
_LIVE_CALL = re.compile(r"alert|confirm|prompt|eval|atob|window\[|self\[", re.I)


def _nested_live(out: str) -> bool:
    """A reconstructed, closed script element carrying a call."""
    return bool(_SCRIPT_PAIR.search(out) and _LIVE_CALL.search(out))


def _filtered(cid: str, fname: str, payload: str) -> str:
    value = _decode(cid, payload)
    if fname in views._DOM_FILTERS:
        return views._apply_dom(fname, value)
    return filters.apply(fname, value)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--brief", action="store_true",
                    help="print only the summary line (used by setup.sh/start.sh)")
    args = ap.parse_args()
    problems: list[str] = []
    rows: list[tuple[str, str, str, bool]] = []

    for ch in FEATURES:
        cid = ch["id"]
        names = [applied_filter(ch, lvl) for lvl in LEVELS]
        if len(set(names)) != 3:
            problems.append("%s: levels share a filter: %s" % (cid, names))

        for lvl in LEVELS:
            payload = solutions.payload_for(cid, lvl)
            if not payload:
                problems.append("%s/%s: no payload" % (cid, lvl))
                continue
            if cid == "chatbot":
                continue  # indirect prompt injection: the reply carries it
            out = _filtered(cid, applied_filter(ch, lvl), payload)
            if cid == "nested":
                ok = out.lower() == _NEST_EXPECT[lvl]
            else:
                ok = out == _decode(cid, payload)
            rows.append((cid, lvl, "own", ok))
            if not ok:
                problems.append("%s/%s: own payload changed by %s: %r -> %r"
                                % (cid, lvl, applied_filter(ch, lvl), payload, out))

        if cid == "chatbot":
            continue
        for hi in LEVELS:
            fname = applied_filter(ch, hi)
            for lo in LEVELS:
                if LEVELS.index(lo) >= LEVELS.index(hi):
                    continue
                payload = solutions.payload_for(cid, lo)
                out = _filtered(cid, fname, payload)
                if cid == "nested":
                    survive = _nested_live(out)
                else:
                    # The weaker payload must not come out executable. Compare
                    # against its decoded form: an encoded payload that is simply
                    # left encoded was never live in the first place.
                    survive = out == _decode(cid, payload) and "alert" in out.lower()
                    survive = survive or out == _decode(cid, payload) and (
                        "confirm" in out.lower() or "prompt" in out.lower()
                        or "eval" in out.lower() or "ontoggle" in out.lower())
                rows.append((cid, hi, "reuse " + lo, not survive))
                if survive:
                    problems.append("%s: %s payload still live at %s (%s)"
                                    % (cid, lo, hi, fname))

    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as c:
        sheet = c.get("/cheatsheet").get_data(as_text=True)
        waf = c.get("/waf").get_data(as_text=True)
        waf_txt = c.get("/waf.txt").get_data(as_text=True)
    import html as _html
    sheet = _html.unescape(sheet)

    for cid in solutions.SOLUTIONS:
        if cid not in BY_ID:
            continue
        for lvl in LEVELS:
            payload = solutions.payload_for(cid, lvl)
            if payload and payload not in sheet:
                problems.append("%s/%s: payload missing from /cheatsheet" % (cid, lvl))

    for ch in FEATURES:
        for lvl in LEVELS:
            name = applied_filter(ch, lvl)
            if name and name != "raw":
                for page, body in (("/waf", waf), ("/waf.txt", waf_txt)):
                    if name not in body:
                        problems.append("%s/%s: %s missing %s" % (page, ch["id"], lvl, name))

    total = len(rows)
    if not args.brief:
        print("%-14s %-7s %-12s %s" % ("FEATURE", "LEVEL", "CHECK", "RESULT"))
        print("-" * 52)
        for cid, lvl, what, ok in rows:
            print("%-14s %-7s %-12s %s" % (cid, lvl, what, "ok" if ok else "FAIL"))
        print("-" * 52)
    print("payload audit: %d checks, %d failures" % (total, len(problems)))
    for p in problems:
        print("FAIL:", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
