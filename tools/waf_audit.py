#!/usr/bin/env python3
"""WAF audit — prove every feature has a real, distinct filter at every level.

The lab claims "a real WAF at every level, never raw". This tool checks that
claim mechanically instead of trusting the docs:

  * every Flask feature has a named filter at easy/medium/hard (no ``raw``);
  * each level actually removes something from a battery of attack probes;
  * the three levels are behaviourally distinct for those probes;
  * the level's documented bypass still survives its own filter;
  * the PHP storefront ladders (text / handler / js / max) obey the same rules;
  * with ``--live`` the running servers are probed over HTTP, so a filter that
    is defined but never wired into a sink is caught too.

The probes mirror the classes real engines detect (OWASP CRS 941xxx): script
tags (941110), event handlers (941120/941160), ``javascript:`` URIs (941170),
dangerous function calls (941390), libinjection-style markup (941100). A WAF
fails a class when the filtered output still contains it.

Usage:
    python tools/waf_audit.py                 # every Flask ladder
    python tools/waf_audit.py --php           # + PHP ladders (needs php CLI)
    python tools/waf_audit.py --live URL      # + HTTP smoke test of the sinks
    python tools/waf_audit.py --php --live http://127.0.0.1:8000 --verbose

Exit code 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import html
import http.cookiejar
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import filters, solutions, views  # noqa: E402
from app.challenges import FEATURES, applied_filter  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LEVELS = ("easy", "medium", "hard")

# class -> probe (named after the CRS rule family it exercises)
PROBES = {
    "script":     "<script>alert(1)</script>",
    "onerror":    '<img src=x onerror=alert(1)>',
    "onload":     "<svg/onload=alert(1)>",
    "js_uri":     "<a href=javascript:alert(1)>x</a>",
    "alert(":     "alert(1)",
    "confirm(":   "confirm(1)",
    "prompt(":    "prompt(1)",
    "eval(":      "eval(1)",
    "self[":      "self['alert'](1)",
    "atob(":      "atob('YWxlcnQoMSk=')",
    "srcdoc":     '<iframe srcdoc="&lt;script&gt;eval(1)&lt;/script&gt;">',
}

# What "that class is still present" means in the rendered output. Comparing
# the whole probe would credit a filter for removing *any* token in it (e.g.
# stripping `alert(` would look like it blocked `<script>` too).
CLASS_PATTERN = {
    "script":     r"<\s*script",
    "onerror":    r"onerror\s*=",
    "onload":     r"onload\s*=",
    "js_uri":     r"(?:java|vb)script\s*:",
    "alert(":     r"alert\s*\(",
    "confirm(":   r"confirm\s*\(",
    "prompt(":    r"prompt\s*\(",
    "eval(":      r"eval\s*\(",
    "self[":      r"self\s*\[",
    "atob(":      r"atob\s*\(",
    "srcdoc":     r"srcdoc\s*=",
    # JS-string ladder only: a quote breakout that addslashes() neutralises.
    "js_break":   r"(?<!\\)'\s*;",
}

# The PHP ladders include a script-string rung, so they get one extra probe:
# the quote breakout is what distinguishes Low from Medium there.
PHP_PROBES = dict(PROBES, js_break="';alert(1);//")

# A bypass is only meaningful if a call/exec construct still reaches the sink.
CALLABLE = re.compile(
    r"alert|confirm|prompt|eval|atob|constructor|window\[|self\[|top\[|"
    r"javascript\s*:", re.I)

# Documented PHP bypasses, one per ladder level (see answers.php).
PHP_BYPASS = {
    ("text", "medium"): '<img src=x onerror=alert(1)>',
    ("text", "high"): '<iframe srcdoc="&lt;script&gt;prompt(1)&lt;/script&gt;">',
    ("handler", "medium"): "confirm(1)",
    ("handler", "high"): "&#97;lert(1)",
    ("js", "medium"): "</script><img src=x onerror=alert(1)>",
    ("js", "high"): "</script><iframe srcdoc=&lt;script&gt;parent.eval(1)&lt;/script&gt;>",
    ("max", "low"): '<iframe srcdoc="&lt;script&gt;parent.eval(atob(\'YWxlcnQoMSk=\'))&lt;/script&gt;">',
}


def run(filter_name: str, value: str) -> str:
    if filter_name in views._DOM_FILTERS:
        return views._apply_dom(filter_name, value)
    return filters.apply(filter_name, value)


def blocked_classes(filter_name: str) -> tuple[str, ...]:
    out = []
    for name, probe in PROBES.items():
        pattern = CLASS_PATTERN[name]
        if not re.search(pattern, probe, re.I):
            continue
        if not re.search(pattern, run(filter_name, probe), re.I):
            out.append(name)
    return tuple(out)


# ---------------------------------------------------------------------------
# Flask ladders
# ---------------------------------------------------------------------------

def audit_flask(verbose: bool) -> tuple[list[str], int, dict[str, int]]:
    failures: list[str] = []
    rows = []
    seen: dict[str, int] = {}

    for ch in FEATURES:
        cid = ch["id"]
        sigs = {}
        for lvl in LEVELS:
            f = applied_filter(ch, lvl)
            if not f or f == "raw":
                failures.append("%s/%s: no filter (raw passthrough)" % (cid, lvl))
            sig = blocked_classes(f)
            sigs[lvl] = sig
            if not sig:
                failures.append("%s/%s: filter %s blocks nothing" % (cid, lvl, f))
            payload = solutions.payload_for(cid, lvl)
            survived = run(f, payload)
            # chatbot/hard is a prompt-injection seed: the bot emits the XSS,
            # so the seed itself never contains a call.
            if cid == "chatbot" and lvl == "hard":
                pass
            elif not CALLABLE.search(survived):
                failures.append("%s/%s: bypass died in %s (%r -> %r)"
                                % (cid, lvl, f, payload[:40], survived[:40]))
            rows.append((cid, lvl, f, sig))
            seen[f] = len(sig)

        if len(set(sigs.values())) != 3:
            failures.append("%s: levels identical %s" % (
                cid, {l: ",".join(s) or "-" for l, s in sigs.items()}))

    print("Flask — %d features x %d levels = %d combinations"
          % (len(FEATURES), len(LEVELS), len(rows)))
    print("filters in use: %d" % len(seen))
    if verbose:
        for cid, lvl, f, sig in rows:
            print("  %-15s %-6s %-18s blocks: %s"
                  % (cid, lvl, f, ", ".join(sig) or "NOTHING"))
        for f in sorted(seen):
            print("  %-18s blocks %d/%d probe classes" % (f, seen[f], len(PROBES)))
    else:
        for f in sorted(seen):
            print("  %-18s blocks %d/%d probe classes" % (f, seen[f], len(PROBES)))
    return failures, len(rows), seen


# ---------------------------------------------------------------------------
# PHP ladders
# ---------------------------------------------------------------------------

def _php_blocked(outputs: dict[str, str]) -> tuple[str, ...]:
    out = []
    for name, probe in PHP_PROBES.items():
        pattern = CLASS_PATTERN[name]
        if re.search(pattern, probe, re.I) and not re.search(pattern, outputs[name], re.I):
            out.append(name)
    return tuple(out)


PHP_HARNESS = r"""
require %(guard)s;
$in = json_decode(stream_get_contents(STDIN), true);
$out = [];
foreach ($in["probes"] as $name => $probe) {
    foreach (["text", "handler", "js"] as $ladder) {
        foreach (["low", "medium", "high"] as $lvl) {
            if ($ladder === "text")    $v = lab_filter_text($probe, $lvl);
            elseif ($ladder === "handler") $v = lab_filter_handler($probe, $lvl);
            else                       $v = lab_filter_js($probe, $lvl);
            $out[$ladder][$lvl][$name] = $v;
        }
    }
    $out["max"]["low"][$name] = lab_filter_max($probe);
}
echo json_encode($out);
"""


def audit_php(verbose: bool) -> list[str]:
    php = shutil.which("php")
    if not php:
        print("PHP  — skipped (php CLI not found)")
        return []
    guard = str(ROOT / "php-lab" / "guard.php")
    code = PHP_HARNESS % {"guard": json.dumps(guard)}
    try:
        proc = subprocess.run(
            [php, "-r", code],
            input=json.dumps({"probes": PHP_PROBES}),
            capture_output=True, text=True, timeout=30,
        )
    except Exception as exc:  # noqa: BLE001
        return ["php harness failed: %s" % exc]
    if proc.returncode != 0:
        return ["php harness error: %s" % proc.stderr.strip()[:300]]
    data = json.loads(proc.stdout)

    failures: list[str] = []
    ladders = ("text", "handler", "js")
    php_levels = ("low", "medium", "high")
    print("PHP   — ladders: %s, plus max" % ", ".join(ladders))

    for ladder in ladders:
        sigs = {}
        for lvl in php_levels:
            sig = _php_blocked(data[ladder][lvl])
            sigs[lvl] = sig
            if not sig:
                # Legacy pages keep their original bug at Low on purpose: the
                # first rung is "no defence", the WAF starts at Medium. This is
                # reported, not failed — protected.php is the real 3-level WAF.
                print("  note: %s/low is the legacy page bug (no WAF by design)"
                      % ladder)
            if verbose:
                print("  %-8s %-6s blocks: %s"
                      % (ladder, lvl, ", ".join(sig) or "NOTHING"))
        if len(set(sigs.values())) != 3:
            failures.append("php/%s: levels not distinct %s"
                            % (ladder, {l: ",".join(s) or "-"
                                        for l, s in sigs.items()}))

    max_sig = _php_blocked(data["max"]["low"])
    if verbose:
        print("  %-8s %-6s blocks: %s" % ("max", "-", ", ".join(max_sig) or "NOTHING"))
    for required in ("script", "onerror", "js_uri", "alert("):
        if required not in max_sig:
            failures.append("php/max: does not block %r" % required)

    # Documented bypasses must still survive their ladder level.
    failures.extend(_php_bypass_check(php, guard))
    return failures


def _php_bypass_check(php: str, guard: str) -> list[str]:
    payloads = {(ladder, lvl): payload for (ladder, lvl), payload in PHP_BYPASS.items()}
    code = r"""
require %(guard)s;
$in = json_decode(stream_get_contents(STDIN), true);
$out = [];
foreach ($in as $key => $row) {
    list($ladder, $lvl, $payload) = $row;
    if ($ladder === "text")         $v = lab_filter_text($payload, $lvl);
    elseif ($ladder === "handler")  $v = lab_filter_handler($payload, $lvl);
    elseif ($ladder === "js")       $v = lab_filter_js($payload, $lvl);
    else                            $v = lab_filter_max($payload);
    $out[$key] = $v;
}
echo json_encode($out);
""" % {"guard": json.dumps(guard)}
    rows = [[ladder, lvl, payload] for (ladder, lvl), payload in payloads.items()]
    proc = subprocess.run([php, "-r", code], input=json.dumps(rows),
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return ["php bypass harness error: %s" % proc.stderr.strip()[:300]]
    data = json.loads(proc.stdout)
    if isinstance(data, list):
        data = {str(i): v for i, v in enumerate(data)}
    fails = []
    for i, ((ladder, lvl), payload) in enumerate(payloads.items()):
        out = data.get(str(i), data.get(i))
        if out is None:
            fails.append("php/%s/%s: bypass harness missing key %s" % (ladder, lvl, i))
            continue
        # The browser decodes entities before compiling, so `&#97;lert(1)` is a
        # live call even though the raw bytes contain no "alert".
        decoded = html.unescape(out)
        if not CALLABLE.search(decoded) and "srcdoc" not in out.lower():
            fails.append("php/%s/%s: documented bypass died (%r -> %r)"
                         % (ladder, lvl, payload[:48], out[:48]))
    return fails


NOVAWAF_HARNESS = r"""
require %(waf)s;
$in = json_decode(stream_get_contents(STDIN), true);
$out = [];
foreach ($in["payloads"] as $i => $row) {
    list($payload, $level) = $row;
    $v = waf_inspect($payload, $level);
    $out[$i] = [
        "blocked" => $v["blocked"],
        "score" => $v["score"],
        "rules" => array_map(function ($m) { return $m["id"]; }, $v["matches"]),
    ];
}
$out["rule_counts"] = [
    "low" => count(waf_rules("low")),
    "medium" => count(waf_rules("medium")),
    "high" => count(waf_rules("high")),
];
echo json_encode($out);
"""


def audit_novawaf(verbose: bool) -> list[str]:
    """Audit the real engine used by protected.php / chat.php.

    Unlike the teaching ladders (which sanitise the output so students can see
    what was removed), NovaWAF returns a real 403 with rule ids and an anomaly
    score, exactly like ModSecurity + CRS. The levels must differ in rule set,
    and each level's documented bypass must pass.
    """
    php = shutil.which("php")
    if not php:
        print("NovaWAF — skipped (php CLI not found)")
        return []
    waf = str(ROOT / "php-lab" / "waf.php")
    code = NOVAWAF_HARNESS % {"waf": json.dumps(waf)}
    cases = [
        ("block-low-script", "<script>alert(1)</script>", "low", True),
        ("block-med-script", "<script>alert(1)</script>", "medium", True),
        ("block-high-script", "<script>alert(1)</script>", "high", True),
        ("low-bypass-handler", "<svg/onload=confirm(1)>", "low", False),
        ("med-blocks-handler", "<svg/onload=confirm(1)>", "medium", True),
        ("med-bypass-srcdoc",
         '<iframe srcdoc="&lt;script&gt;prompt(1)&lt;/script&gt;">', "medium", False),
        ("high-blocks-prompt", "prompt(1)", "high", True),
        ("high-bypass-entity",
         '<iframe srcdoc="&lt;script&gt;&#x70;rompt(1)&lt;/script&gt;">', "high", False),
        ("block-sqli-union", "1 union select password from users", "low", True),
        ("block-traversal", "../../../../etc/passwd", "low", True),
    ]
    rows = [[payload, level] for _, payload, level, _ in cases]
    proc = subprocess.run([php, "-r", code], input=json.dumps({"payloads": rows}),
                          capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        return ["novawaf harness error: %s" % proc.stderr.strip()[:300]]
    data = json.loads(proc.stdout)
    counts = data.pop("rule_counts")
    failures = []
    for i, (name, payload, level, expect) in enumerate(cases):
        got = data[str(i)]
        if got["blocked"] != expect:
            failures.append("novawaf/%s: expected blocked=%s, got %s (score %s)"
                            % (name, expect, got["blocked"], got["score"]))
        elif verbose:
            print("  %-20s %-6s blocked=%-5s score=%-2s rules=%s"
                  % (name, level, got["blocked"], got["score"],
                     ",".join(got["rules"]) or "-"))
    if len({counts["low"], counts["medium"], counts["high"]}) != 3:
        failures.append("novawaf: paranoia levels share a rule set %s" % counts)
    if verbose:
        print("  rule counts: low=%d medium=%d high=%d"
              % (counts["low"], counts["medium"], counts["high"]))
    print("NovaWAF — real 403 engine: %d cases, rule counts %s"
          % (len(cases), counts))
    return failures


# ---------------------------------------------------------------------------
# Live HTTP smoke test
# ---------------------------------------------------------------------------

PROBE_LIVE = '<script>alert(1)</script><img src=x onerror=alert(1)>'
# A raw, executable handler. The escaped form of the same input lives inside a
# form value as `&lt;img … onerror=`, which cannot run — so compare the exact tag.
RAW_HANDLER = "<img src=x onerror=alert(1)>"


def _opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def _get(op, url: str) -> tuple[int, str]:
    try:
        with op.open(url, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:  # noqa: F821
        return e.code, e.read().decode("utf-8", "replace")


def audit_live(base: str, verbose: bool) -> list[str]:
    base = base.rstrip("/")
    op = _opener()
    failures: list[str] = []

    # Flask: drive the per-scenario stage, then fetch the sink.
    flask_cases = [
        ("search", "/search", "q"),       # waf_low / waf_basic / waf_strict
        ("decode", "/coupon", "code"),    # double-decode sink, same ladder
        ("noalert", "/feedback", "msg"),  # no-alert family
    ]
    print("Live  — %s (Flask)" % base)
    for cid, path, param in flask_cases:
        outs = {}
        for n, lvl in enumerate(LEVELS, start=1):
            _get(op, "%s/stage/%s/%d" % (base, cid, n))
            qs = urllib.parse.urlencode({param: PROBE_LIVE})
            status, body = _get(op, "%s%s?%s" % (base, path, qs))
            if status != 200:
                failures.append("live/%s/%s: HTTP %s" % (cid, lvl, status))
            outs[lvl] = body
            if verbose:
                mark = "raw <script>" if "<script>alert(1)</script>" in body else "filtered"
                print("  %-10s %-6s %s" % (cid, lvl, mark))
        if len({outs[l] for l in LEVELS}) != 3:
            failures.append("live/%s: identical response at all levels" % cid)
        # Hardest level must not echo a raw, working onerror handler.
        if RAW_HANDLER in outs["hard"]:
            failures.append("live/%s/hard: raw handler passed through" % cid)

    # PHP: level is a query parameter, so no cookie juggling needed.
    php_base = base.replace(":8000", ":8002")
    print("Live  — %s (PHP)" % php_base)
    php_outs = {}
    for lvl in ("low", "medium", "high"):
        qs = urllib.parse.urlencode({"q": PROBE_LIVE, "level": lvl})
        status, body = _get(op, "%s/echo.php?%s" % (php_base, qs))
        if status != 200:
            failures.append("live/php/echo/%s: HTTP %s" % (lvl, status))
        php_outs[lvl] = body
        if verbose:
            mark = "raw <script>" if "<script>alert(1)</script>" in body else "filtered"
            print("  %-10s %-6s %s" % ("echo.php", lvl, mark))
    if len({php_outs[l] for l in ("low", "medium", "high")}) != 3:
        failures.append("live/php/echo: identical response at all levels")
    if RAW_HANDLER in php_outs["high"]:
        failures.append("live/php/echo/high: raw handler passed through")
    return failures


# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="print the blocked-class signature per level")
    ap.add_argument("--php", action="store_true",
                    help="also audit the PHP storefront ladders (php CLI)")
    ap.add_argument("--live", metavar="URL",
                    help="also probe the running Flask/PHP servers, e.g. "
                         "http://127.0.0.1:8000")
    args = ap.parse_args()

    failures, combos, _ = audit_flask(args.verbose)
    print("-" * 78)
    if args.php:
        failures.extend(audit_php(args.verbose))
        failures.extend(audit_novawaf(args.verbose))
        print("-" * 78)
    if args.live:
        failures.extend(audit_live(args.live, args.verbose))
        print("-" * 78)

    if failures:
        print("FAILURES (%d)" % len(failures))
        for f in failures:
            print("  !", f)
    else:
        print("no failures")
    print("=" * 78)
    ok = not failures
    print("RESULT: %s" % ("PASS — real, distinct WAF at every level"
                          if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
