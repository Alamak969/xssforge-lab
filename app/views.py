"""XSSForge Lab — routes.

Presented as "Nova Shop", a realistic e-commerce site. Every XSS challenge hides
inside a real feature. A session difficulty level (Easy / Medium / Hard) selects
the output filter for each feature, DVWA-style.

Deliberately vulnerable, local-only, single-user. Run only against systems you
own / are authorized to test.
"""
from __future__ import annotations

import os
import re
import inspect
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from flask import (
    Flask, Response, abort, g, redirect, render_template, request, session,
    url_for,
)
from markupsafe import Markup

from . import db, filters, solutions, i18n
from .challenges import BY_ID, CATEGORIES, LEVELS, POINTS, applied_filter
from .site import BLOG_POSTS, COMMENTS, POST_COMMENTS, PRODUCTS, REVIEWS
PAGE_SIZE = 9

app = Flask(__name__)
app.secret_key = "xssforge-lab-local-dev-secret"  # local single-user only

PRODUCT_BY_ID = {p["id"]: p for p in PRODUCTS}
POST_BY_ID = {p["id"]: p for p in BLOG_POSTS}

# Only a subset of listings proxy their image through the vulnerable CDN sink.
# (A second, escaped sink exists on every listing so students must find the
# vulnerable ones — pid 2 is excluded because it already hosts the reviews bug.)
VULN_IMG_PIDS = frozenset({3, 7, 12, 18, 25, 30})


def _level() -> str:
    """Global default stage (used by tooling/tests). The UI uses per-scenario
    stages set via /stage/<cid>/<n>."""
    lvl = session.get("default_stage", "easy")
    return lvl if lvl in LEVELS else "easy"


def _stage(cid: str) -> int:
    """Per-scenario stage 1..3 (falls back to the global default)."""
    n = (session.get("stage") or {}).get(cid)
    if n is None:
        n = {"easy": 1, "medium": 2, "hard": 3}.get(_level(), 1)
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 1
    return max(1, min(3, n))


def _stage_level(cid: str) -> str:
    """Difficulty selected by the per-scenario stage selector (1/2/3)."""
    return {1: "easy", 2: "medium", 3: "hard"}[_stage(cid)]


def _lang() -> str:
    code = session.get("lang", i18n.DEFAULT)
    return code if code in i18n.LANGS else i18n.DEFAULT


def _filt(ch: dict) -> str:
    return applied_filter(ch, _stage_level(ch["id"]))


# ---- payload diagnostics ----------------------------------------------------
# When a user's payload doesn't fire, the lab explains why: which token the
# current WAF removed, and what works at this level instead.

def _payload_hints(stripped: list[str], glue: bool, level: str) -> list[str]:
    hints: list[str] = []
    if glue:
        hints.append(
            "Put a space between the closing quote and the handler: the browser "
            "read '+onload' as a plain (inert) attribute name, so it never fires. "
            'Use: image_ids=x" onload="alert(1)" x="')
    if "<script>" in stripped:
        hints.append(
            "<script> is blocked at this level — use an event handler attribute "
            "instead (onload / onerror on an <img> or <svg>).")
    if "javascript:" in stripped:
        hints.append(
            "javascript: URLs are blocked — use an event handler attribute instead.")
    if "onX= handler" in stripped:
        hints.append(
            "onX= handlers with a leading space are stripped — try the slash-glued "
            "form <svg/onload=…> or case/encoding tricks.")
    if "alert(" in stripped:
        if level == "easy":
            hints.append(
                "alert() is fine at easy — if you meant a harder level, switch the "
                "difficulty first.")
        else:
            hints.append(
                "alert() is blocked at %s — use confirm() or prompt() (medium), or "
                "eval(atob(...)) (hard)." % level)
    if "confirm(" in stripped or "prompt(" in stripped:
        hints.append(
            "confirm()/prompt() are blocked at hard — build the call dynamically: "
            "eval(atob('YWxlcnQoMSk=')).")
    if "eval(" in stripped:
        hints.append(
            "eval() is blocked — construct the call from pieces, e.g. "
            "window['ale'+'rt'](1).")
    return hints


def _img_diag(raw_ids: str, ids_out: str, img_src: str, level: str) -> dict | None:
    """Explain why an image_ids payload won't fire, or None if it's fine."""
    stripped = filters.stripped_tokens(raw_ids, ids_out)
    glue = bool(re.search(r'"\+on\w+\s*=', raw_ids))
    if not stripped and not glue:
        return None
    return {
        "stripped": stripped,
        "glue": glue,
        "rendered": img_src,
        "hints": _payload_hints(stripped, glue, level),
    }


# Client-side (DOM) filter ladders. Each level adds stricter blacklist rules that
# the browser applies to the decoded fragment before it reaches the sink.
_DOM_FILTERS = {
    "dom_raw": [],
    "dom_low": [r"<\/?script[^>]*>", r"javascript\s*:"],
    "dom_basic": [r"<\/?script[^>]*>", r"javascript\s*:", r"alert\s*\("],
    "dom_strict": [r"<\/?script[^>]*>", r"javascript\s*:", r"alert\s*\(",
                   r"confirm\s*\(", r"prompt\s*\("],
    "dom_handler": [r"<\/script>", r"\son\w+\s*=", r"alert\s*\("],
    "dom_settings_hard": [r"<\/script>", r"\son\w+\s*=", r"alert\s*\(",
                          r"confirm\s*\("],
}


def _dom_filter_js(name: str) -> str:
    return "".join("h = h.replace(/%s/gi, '');" % p
                   for p in _DOM_FILTERS.get(name, []))


def _apply_dom(name: str, value: str) -> str:
    """Server-side equivalent of the client DOM ladder (used by file uploads and
    other server-rendered sinks that must honour the same per-level WAF)."""
    import re as _re
    for p in _DOM_FILTERS.get(name, []):
        value = _re.sub(p, "", value, flags=_re.I)
    return value


def _active_filter(cid: str) -> str:
    ch = BY_ID.get(cid)
    if not ch:
        return ""
    return applied_filter(ch, _stage_level(cid))


def _filter_source(name: str) -> str:
    if name in _DOM_FILTERS:
        lines = ["// client-side filter — runs in the browser on the decoded fragment",
                 "var h = decodeURIComponent(location.hash.substring(1));"]
        for p in _DOM_FILTERS[name]:
            lines.append("h = h.replace(/%s/gi, '');" % p)
        lines.append('document.getElementById("sink").innerHTML = h;   // or document.write(h)')
        return "\n".join(lines)
    fn = filters.FILTERS.get(name)
    if not fn:
        return ""
    try:
        return inspect.getsource(fn).rstrip()
    except Exception:
        return ""


# Filter families shown on /waf. Each tuple: title, blurb, filter names.
_FILTER_FAMILIES = [
    ("Server-side WAF ladder", "waf_low → waf_basic → waf_strict",
     ["waf_low", "waf_basic", "waf_strict"],
     "A normalising reverse-proxy WAF: signature blacklist → keyword + "
     "attribute → handler + function with double URL-decode. Maps to OWASP "
     "CRS 941110/941170 (Low), 941120/941160/941390 (Medium), 941100/941130/"
     "941210/941320 (High)."),
    ("String-context ladders", "cart_* (tag parser) vs checkout_* (call words)",
     ["cart_low", "cart_med", "cart_high",
      "checkout_low", "checkout_med", "checkout_high"],
     "Cart and checkout both put the value inside a <script> string, so they do "
     "not share the generic ladder. Cart watches the end tag (plain close, then "
     "whitespace-tolerant, then attributes); checkout removes dialog call words "
     "and leaves quotes alone. Different defences, different bypasses."),
    ("Single-pass strippers (nested tags)", "nest_low → nest_med → nest_high",
     ["nest_low", "nest_med", "nest_high"],
     "A buggy sanitizer that calls regex once: deleting a nested copy of a tag "
     "joins the surrounding pieces back into a live one. Low strips opening "
     "<script>, Medium strips closing </script>, High strips both in one pass "
     "and blocks dialog words, so the bypass nests both ends and splits the "
     "call word. The stable filters elsewhere never allow reassembly."),
    ("No-alert family", "waf_noalert → waf_noalert2 → waf_noalert3",
     ["waf_noalert", "waf_noalert2", "waf_noalert3"],
     "Bans the dialog words one by one and deletes every closing tag, so the "
     "payload has to reach a sink without alert/confirm/prompt and without "
     "closing markup."),
    ("Function-block family (CSP)", "fn_low → fn_med → fn_high",
     ["fn_low", "fn_med", "fn_high"],
     "Used where the obstacle is a CSP rather than tag blocking: the call "
     "syntax is removed, so the bypass builds the call dynamically."),
    ("Browser-side DOM filters", "checked in the page, not on the server",
     ["dom_low", "dom_basic", "dom_strict", "dom_handler", "dom_settings_hard"],
     "The fragment is decoded in the browser and passed through a regex ladder "
     "before innerHTML/document.write. The attacker controls the filter code, "
     "but it behaves like the server WAF for the same levels."),
    ("Legacy helpers", "builders, not full ladders",
     ["quotes", "strip_script", "strip_basic", "escape_attr", "block_common",
      "escape_html"],
     "Older per-page filters kept for single-technique scenarios (PHP-parity "
     "pages, uploads, JSON contexts). They show what a partial fix looks like."),
]

# Shared machinery the WAF ladder leans on; shown with the family so the rules
# are not presented without the normalisation that makes them work.
_FILTER_HELPERS = {
    "waf_low": ["_waf_normalize", "_waf_run"],
    "waf_basic": ["_waf_normalize", "_waf_run"],
    "waf_strict": ["_waf_normalize", "_waf_run"],
    "nest_low": ["_sub_once"],
    "nest_med": ["_sub_once"],
    "nest_high": ["_sub_once"],
}


def _filter_rules(name: str) -> list[dict]:
    """The rule table behind a filter, when it is data-driven."""
    tables = {
        "waf_low": [("signature", p, r) for p, r in filters._WAF_SIGNATURES],
        "waf_basic": [("signature + keyword", p, r) for p, r in filters._WAF_BASIC],
        "waf_strict": [("strict", p, r) for p, r in filters._WAF_STRICT],
        "cart_low": [("parser: opening tag", p, r) for p, r in filters._CART_LOW],
        "cart_med": [("parser: close tag", p, r) for p, r in filters._CART_MED],
        "cart_high": [("parser: close + calls", p, r) for p, r in filters._CART_HIGH],
        "checkout_low": [("call word", p, r) for p, r in filters._CHECKOUT_LOW],
        "checkout_med": [("call word", p, r) for p, r in filters._CHECKOUT_MED],
        "checkout_high": [("call word", p, r) for p, r in filters._CHECKOUT_HIGH],
        "nest_low": [("one-pass strip", p, r) for p, r in filters._NEST_LOW],
        "nest_med": [("one-pass strip", p, r) for p, r in filters._NEST_MED],
        "nest_high": [("one-pass strip", p, r) for p, r in filters._NEST_HIGH],
    }
    if name in tables:
        return [{"group": g, "pattern": p, "replace": r}
                for g, p, r in tables[name]]
    if name in _DOM_FILTERS:
        return [{"group": "browser regex", "pattern": p, "replace": ""}
                for p in _DOM_FILTERS[name]]
    return []


def _php_sources() -> list[dict]:
    """The PHP WAF files, read from disk so the page cannot drift from the code."""
    root = Path(__file__).resolve().parent.parent / "php-lab"
    out = []
    for name in ("waf.php", "guard.php"):
        try:
            out.append({"name": name, "source": (root / name).read_text()})
        except OSError:
            out.append({"name": name, "source": ""})
    return out


def _filter_entry(name: str) -> dict:
    """Everything needed to render one filter: code, rule table, helpers."""
    helpers = []
    for hname in _FILTER_HELPERS.get(name, []):
        fn = getattr(filters, hname, None)
        if fn is not None:
            helpers.append({"name": hname,
                            "source": inspect.getsource(fn).rstrip()})
    return {"name": name, "source": _filter_source(name),
            "rules": _filter_rules(name), "helpers": helpers}


def _filter_catalog() -> list[dict]:
    out = []
    for title, sub, names, blurb in _FILTER_FAMILIES:
        out.append({"title": title, "sub": sub, "blurb": blurb,
                    "filters": [_filter_entry(n) for n in names]})
    return out


def _challenge_ladder(cid: str) -> list[dict]:
    """The three implementations of one scenario, with full source."""
    ch = BY_ID.get(cid)
    if not ch:
        return []
    spec = ch.get("filters") or {}
    if not spec:
        # Single-technique page: one filter at every level.
        name = applied_filter(ch, "easy")
        if not name:
            return []
        spec = {lvl: name for lvl in LEVELS}
    return [{"level": lvl, "filter": spec.get(lvl),
             "entry": _filter_entry(spec[lvl]) if spec.get(lvl) else None}
            for lvl in LEVELS]


def _challenge_ladders() -> list[dict]:
    """Every scenario with the filter name + source at each of the three levels."""
    rows = []
    for cid, ch in BY_ID.items():
        levels = _challenge_ladder(cid)
        if not levels:
            continue
        rows.append({"ch": ch, "levels": levels,
                     "distinct": len({x["filter"] for x in levels}) > 1})
    rows.sort(key=lambda r: (r["ch"]["category"], r["ch"]["title"].lower()))
    return rows


def _stageable(cid: str) -> bool:
    """True when a scenario has genuinely different filters per stage (so the
    payload must change between stage 1/2/3). Technique scenarios are single."""
    ch = BY_ID.get(cid)
    if not ch or "filters" not in ch:
        return False
    f = ch["filters"]
    return len({f.get("easy"), f.get("medium"), f.get("hard")}) > 1


# ---------------------------------------------------------------------------
# vulnerable echo builders
# ---------------------------------------------------------------------------

def _reflected_echo(ch: dict, value: str) -> Markup:
    fq = filters.apply(_filt(ch), value)
    ctx = ch["context"]
    if ctx == "attr_dq":
        return Markup('<input id="echo" class="echo field" type="text" name="user" '
                      'value="%s" placeholder="username">' % fq)
    if ctx == "attr_sq":
        # PHP htmlspecialchars ENT_COMPAT: double quotes are escaped, so the sink
        # uses a single-quoted attribute — single quotes stay live in the input.
        return Markup('<input id="echo" class="echo field" type="text" '
                      "value='%s' placeholder='php input'>" % fq)
    if ctx == "attr_unquoted":
        return Markup('<input id="echo" class="echo field" type="text" value=%s>' % fq)
    if ctx == "script_string":
        q = "'" if ch.get("id") == "checkout" else '"'
        return Markup('<div class="toast" id="echo"><strong>Added:</strong> '
                      '<span id="itemname">…</span></div>'
                      '<script>var item=%s%s%s;'
                      'document.getElementById("itemname").textContent=item;</script>'
                      % (q, fq, q))
    if ctx == "attr_event":
        return Markup('<p class="echo" id="echo">Order #A100234 — '
                      '<a href="#" onclick="%s">Track this order</a></p>' % fq)
    return Markup('<p id="echo" class="echo">No results for “%s”. '
                  'Try a different search.</p>' % fq)


def _dom_echo(ch: dict) -> Markup:
    ctx = ch["context"]
    fj = _dom_filter_js(_filt(ch))
    if ctx == "dom_innerhtml" and ch["id"] == "settings":
        return Markup(
            '<div id="banner" class="banner echo">…</div>'
            "<script>"
            "var h = decodeURIComponent(location.hash.substring(1));"
            + fj +
            'document.getElementById("banner").innerHTML = h;'
            "</script>")
    if ctx == "dom_innerhtml":
        return Markup(
            '<div id="bio" class="bio echo">…</div>'
            "<script>"
            "var h = decodeURIComponent(location.hash.substring(1));"
            + fj +
            'document.getElementById("bio").innerHTML = h;'
            "</script>")
    if ctx == "dom_write":
        return Markup(
            "<script>"
            "var h = decodeURIComponent(decodeURIComponent("
            "location.hash.substring(1)));"
            + fj +
            "document.write(h);"
            "</script>")
    return Markup("<em>no sink</em>")


def _stored_echo(ch: dict, messages: list[str]) -> Markup:
    fq = filters.apply
    f = _filt(ch)
    if ch["id"] == "support":
        rows = "".join('<img src=%s class="note">' % fq(f, m) for m in messages)
        return Markup(rows or '<p class="hint">No notes yet.</p>')
    rows = "".join('<div class="msg">%s</div>' % fq(f, m) for m in messages)
    return Markup(rows or '<p class="hint">Be the first to post.</p>')


# ---------------------------------------------------------------------------
# request / response capture
# ---------------------------------------------------------------------------

def _challenge_from_path(path: str) -> str | None:
    if path.startswith("/product/"):
        try:
            if int(path.rsplit("/", 1)[-1]) in VULN_IMG_PIDS:
                return "productimg"
        except ValueError:
            pass
    for ch in BY_ID.values():
        if ch["path"] == path:
            return ch["id"]
    return None


@app.before_request
def _capture_request():
    session.setdefault("lab_session", "lab")
    session.setdefault("level", "easy")
    g = request.environ.setdefault("_lab_req", {})
    g.update({
        "challenge_id": _challenge_from_path(request.path),
        "method": request.method, "path": request.path,
        "query": request.query_string.decode("utf-8", "replace"),
        "form_body": request.get_data(as_text=True) if request.method == "POST" else "",
        "headers": {k: v for k, v in request.headers.items()
                    if k.lower() not in ("cookie", "authorization")},
    })


def _allowed_origin() -> str | None:
    """Local sub-labs only: the PHP storefront on :8002 beacons executions here.

    Same-origin requests need no CORS header, so we echo an Origin only when it
    is loopback *or* the same machine name the lab itself was reached on (LAN
    sharing between Windows and Linux keeps :8000 and :8002 on one host). This
    keeps the endpoint from being writable by any random web page the browser
    happens to have open.
    """
    origin = request.headers.get("Origin", "")
    if not origin:
        return None
    try:
        host = urlsplit(origin).hostname
        lab_host = urlsplit("//" + request.host).hostname
    except ValueError:
        return None
    if host in ("127.0.0.1", "localhost", "::1"):
        return origin
    return origin if host and host == lab_host else None


@app.after_request
def _capture_response(response):
    req = request.environ.get("_lab_req")
    lab_paths = {c["path"] for c in BY_ID.values()}
    if req and (req.get("path") in lab_paths
                or req.get("path") == "/playground"):
        try:
            snippet = response.get_data(as_text=True)
        except Exception:
            snippet = ""
        db.log_request(req["challenge_id"], req["method"], req["path"],
                       req["query"], req["form_body"], req["headers"],
                       response.status_code,
                       {k: v for k, v in response.headers.items()}, snippet)
    if getattr(g, "csp", None):
        response.headers["Content-Security-Policy"] = g.csp
    if request.path.startswith("/api/"):
        origin = _allowed_origin()
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers.add("Vary", "Origin")
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return response


@app.before_request
def _handle_preflight():
    if request.method == "OPTIONS" and request.path.startswith("/api/"):
        return ("", 204)


def _score() -> int:
    solved = {s["challenge_id"] for s in db.recent_solutions(1000)}
    return sum(POINTS.get(BY_ID[cid]["level"], 10) for cid in solved if cid in BY_ID)


def _flag(cid: str) -> str:
    import hashlib
    digest = hashlib.md5(cid.encode()).hexdigest()[:8]
    return "FLAG{xss_%s_%s}" % (cid.replace("-", "_"), digest)


def _php_lab_url() -> str:
    """URL of the PHP storefront as seen by this browser (LAN/host aware).

    The Flask lab is :8000 and the PHP storefront :8002 on the same host, so
    derive the host from the request instead of hard-coding 127.0.0.1 — that
    kept breaking when the lab was opened from the other OS.
    """
    env = os.environ.get("XSSFORGE_PHP_URL")
    if env:
        return env.rstrip("/")
    host = urlsplit("//" + request.host).hostname or "127.0.0.1"
    if ":" in host:
        host = "[%s]" % host
    port = os.environ.get("XSSFORGE_PHP_LAB_PORT", "8002")
    return "%s://%s:%s" % (request.scheme, host, port)


@app.context_processor
def _inject_globals():
    cur_cid = _challenge_from_path(request.path)
    # Outside a challenge the selector must reflect the chosen global default,
    # not a hard-coded "easy" (that made /lab look like it ignored the change).
    cur_level = _stage_level(cur_cid) if cur_cid else _level()
    return {
        "level": cur_level,
        "stage": _stage(cur_cid) if cur_cid else 1,
        "stage_of": _stage,
        "stageable": _stageable,
        "all_levels": LEVELS, "cart": session.get("cart", []),
        "score": _score(), "script_nonce": getattr(g, "script_nonce", ""),
        "flag": _flag, "points": POINTS, "current_user": session.get("user"),
        "level_label": lambda l: {"easy": "Low", "medium": "Medium",
                                  "hard": "High"}.get(l, l),
        "challenge_tools": lambda cid: solutions.build(
            cid, _stage_level(cid), request.host_url.rstrip("/"), request.host,
            redact=True),
        "all_answers": lambda cid: {l: solutions.payload_for(cid, l)
                                    for l in LEVELS},
        "t": lambda k: i18n.translate(_lang(), k),
        "active_filter": _active_filter, "filter_source": _filter_source,
        "challenge_ladder": _challenge_ladder,
        "lang": _lang(), "langs": i18n.LANGS,
        "php_lab_url": _php_lab_url(),
    }


def _challenge_view(ch: dict, echo: Markup, hint: str = "",
                    solved: list | None = None, requests: list | None = None,
                    **extra) -> str:
    return render_template("feature.html", ch=ch, echo=echo, hint=hint,
                           hint_url=_HINT_URLS.get(ch["id"], ""),
                           filt=_filt(ch),
                           solved=solved if solved is not None else db.solutions_for(ch["id"]),
                           requests=requests if requests is not None else db.requests_for(ch["id"]),
                           **extra)


# Payload-free pointers: just HOW to reach the sink, never the payload itself.
_HINT_URLS = {
    "profile": "/account",
    "settings": "/settings",
    "wishlist": "/wishlist",
    "orderlink": "/orders",
    "chat": "/chat",
}


# ---------------------------------------------------------------------------
# per-scenario stages (default stage kept for tooling/tests)
# ---------------------------------------------------------------------------

@app.route("/level", methods=["POST"])
def set_level():
    """Header Low/Medium/High selector.

    Sets the global default and, when used on a challenge page, also applies to
    that scenario — per-scenario stages otherwise win and the selector would
    look broken (it changed, the page did not).
    """
    lvl = request.form.get("level", "easy")
    lvl = lvl if lvl in LEVELS else "easy"
    session["default_stage"] = lvl

    ref = request.referrer or ""
    path = urlsplit(ref).path if ref else ""
    cid = _challenge_from_path(path) if path else None
    if cid:
        stages = session.get("stage") or {}
        stages[cid] = {"easy": 1, "medium": 2, "hard": 3}[lvl]
        session["stage"] = stages
    return redirect(request.referrer or "/lab")


@app.route("/stage/<challenge_id>/<int:n>")
def set_stage(challenge_id: str, n: int):
    ch = BY_ID.get(challenge_id)
    if not ch:
        abort(404)
    stages = session.get("stage") or {}
    stages[challenge_id] = max(1, min(3, n))
    session["stage"] = stages
    return redirect(request.referrer or ch["path"])


@app.route("/lang", methods=["POST"])
def set_lang():
    code = request.form.get("lang", i18n.DEFAULT)
    session["lang"] = code if code in i18n.LANGS else i18n.DEFAULT
    return redirect(request.referrer or "/")


# ---------------------------------------------------------------------------
# realistic content pages
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("home.html", products=PRODUCTS, posts=BLOG_POSTS)


@app.route("/shop")
def shop():
    page = max(1, int(request.args.get("page", "1") or 1))
    pages = max(1, (len(PRODUCTS) + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, pages)
    start = (page - 1) * PAGE_SIZE
    items = PRODUCTS[start:start + PAGE_SIZE]
    return render_template("shop.html", products=items, page=page, pages=pages,
                           total=len(PRODUCTS))


@app.route("/product/<int:pid>")
def product(pid: int):
    product_ = PRODUCT_BY_ID.get(pid)
    if not product_:
        abort(404)
    ch = BY_ID["reviews"] if pid == 2 else None
    reviews, solved = REVIEWS, []
    if ch:
        with db.connect() as conn:
            rows = conn.execute(
                "SELECT message FROM stored_messages WHERE challenge_id=? ORDER BY id",
                (ch["id"],)).fetchall()
        reviews = [r["message"] for r in rows]
        solved = db.solutions_for(ch["id"])

    # ---- product image CDN sink (image_ids / extraParams) -------------------
    img_ch = BY_ID["productimg"]
    img_vuln = pid in VULN_IMG_PIDS
    raw_ids = request.args.get("image_ids", "")
    raw_extra = request.args.get("extraParams", "")
    if img_vuln:
        # Deliberately reflected raw: the challenge is an attribute breakout.
        ids_out = filters.apply(_filt(img_ch), raw_ids)
    else:
        # Safe listings escape markup; the query separator below is entity-
        # encoded so extra params can't splice the URL.
        ids_out = filters.apply("escape_html", raw_ids)
    extra_out = filters.apply("escape_html", raw_extra)
    img_src = "/static/product.svg?image_ids=%s&amp;extraParams=%s" % (ids_out, extra_out)
    img_diag = (_img_diag(raw_ids, ids_out, img_src, _stage_level("productimg"))
                if img_vuln else None)

    return render_template("product.html", product=product_, reviews=reviews,
                           ch=ch, echo=_stored_echo(ch, [r for r in reviews if isinstance(r, str)]) if ch else "",
                           solved=solved, requests=db.requests_for(ch["id"]) if ch else [],
                           img_vuln=img_vuln, img_src=Markup(img_src),
                           img_ch=img_ch if img_vuln else None,
                           img_solved=db.solutions_for(img_ch["id"]),
                           img_requests=db.requests_for(img_ch["id"]),
                           img_diag=img_diag)


@app.route("/product/<int:pid>/review", methods=["POST"])
def product_review(pid: int):
    text = (request.form.get("text") or "").strip()
    if text:
        with db.connect() as conn:
            conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                         ("reviews", text))
    return redirect(url_for("product", pid=pid))


@app.route("/blog")
def blog():
    return render_template("blog.html", posts=BLOG_POSTS)


@app.route("/blog/<int:pid>", methods=["GET", "POST"])
def blog_post(pid: int):
    post = POST_BY_ID.get(pid)
    if not post:
        abort(404)
    ch = BY_ID["comments"] if pid == 3 else None
    if request.method == "POST":
        text = (request.form.get("text") or "").strip()
        author = (session.get("user") or "guest")[:40]
        if text:
            db.add_post_comment(pid, text, author)
        return redirect(url_for("blog_post", pid=pid))
    seeded = [dict(author=a, text=t) for a, t in POST_COMMENTS.get(pid, [])]
    live = db.post_comments_for(pid)
    comments = seeded + live
    return render_template("post.html", post=post, comments=comments, ch=ch,
                           echo=_stored_echo(ch, [c["text"] for c in live]) if ch else "",
                           solved=db.solutions_for(ch["id"]) if ch else [],
                           requests=db.requests_for(ch["id"]) if ch else [])


# ---------------------------------------------------------------------------
# reflected feature pages
# ---------------------------------------------------------------------------

def _reflected_route(cid: str):
    ch = BY_ID[cid]
    value = request.args.get(ch["param"], "")
    return _challenge_view(ch, _reflected_echo(ch, value))


@app.route("/search")
def search():
    ch = BY_ID["search"]
    q = request.args.get(ch["param"], "")
    fq = filters.apply(_filt(ch), q)
    results = []
    if q:
        ql = q.lower()
        results = [p for p in PRODUCTS if ql in p["name"].lower()
                   or ql in p["desc"].lower() or ql in p["category"].lower()]
    echo = Markup('<p id="echo" class="echo">Results for \u201c%s\u201d \u2014 %d item(s).</p>'
                  % (fq, len(results))) if q else Markup(
                  '<p id="echo" class="echo">Search NovaShop products\u2026</p>')
    return _challenge_view(ch, echo, results=results)


@app.route("/news")
def news():
    return _reflected_route("news")


@app.route("/login", methods=["GET", "POST"])
def login():
    ch = BY_ID["login"]
    if request.method == "POST":
        user = request.form.get("user", "")
    else:
        user = request.args.get(ch["param"], "")
    # The input value is always encoded (safe); the error message is the sink.
    safe = filters.apply("escape_html", user)
    echo = Markup('<input id="echo" class="echo field" type="text" name="user" '
                  'value="%s" placeholder="username">' % safe)
    error_html = (Markup("Sign-in failed for “%s”." % filters.apply(_filt(ch), user))
                  if user else Markup(""))
    return render_template("login.html", ch=ch, echo=echo, error_html=error_html,
                           filt=_filt(ch), solved=db.solutions_for(ch["id"]),
                           requests=db.requests_for(ch["id"]))


@app.route("/checkout")
def checkout():
    return _reflected_route("checkout")


@app.route("/about")
def about():
    return _reflected_route("about")


@app.route("/contact")
def contact():
    return _reflected_route("contact")


@app.route("/feedback")
def feedback():
    return _reflected_route("noalert")


@app.route("/coupon")
def coupon():
    """Double URL-decode bug: Werkzeug decodes the query once, the app once more."""
    ch = BY_ID["decode"]
    value = unquote(request.args.get(ch["param"], ""))
    return _challenge_view(ch, _reflected_echo(ch, value))


@app.route("/saved")
def saved_search():
    return _reflected_route("nested")


# ---------------------------------------------------------------------------
# cart (works for real + reflected "item" sink)
# ---------------------------------------------------------------------------

@app.route("/cart")
def cart():
    ch = BY_ID["cart"]
    item = request.args.get(ch["param"], "")
    items = session.get("cart", [])
    total = sum(i["price"] * i["qty"] for i in items)
    return render_template("cart.html", ch=ch, echo=_reflected_echo(ch, item),
                           items=items, total=total, filt=_filt(ch),
                           solved=db.solutions_for(ch["id"]),
                           requests=db.requests_for(ch["id"]))


@app.route("/cart/add", methods=["POST"])
def cart_add():
    pid = int(request.form.get("id", "0") or 0)
    product = PRODUCT_BY_ID.get(pid)
    if product:
        cart_ = session.get("cart", [])
        for i in cart_:
            if i["id"] == pid:
                i["qty"] += 1
                break
        else:
            cart_.append({"id": pid, "name": product["name"],
                          "price": product["price"], "qty": 1})
        session["cart"] = cart_
    return redirect(url_for("cart", item=product["name"] if product else ""))


@app.route("/cart/remove", methods=["POST"])
def cart_remove():
    pid = int(request.form.get("id", "0") or 0)
    session["cart"] = [i for i in session.get("cart", []) if i["id"] != pid]
    return redirect(url_for("cart"))


# ---------------------------------------------------------------------------
# stored feature pages
# ---------------------------------------------------------------------------

@app.route("/support", methods=["GET", "POST"])
def support():
    ch = BY_ID["support"]
    if request.method == "POST":
        text = (request.form.get("text") or "").strip()
        if text:
            with db.connect() as conn:
                conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                             (ch["id"], text))
        return redirect(url_for("support"))
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id=? ORDER BY id",
            (ch["id"],)).fetchall()
    messages = [r["message"] for r in rows]
    return render_template("support.html", ch=ch, echo=_stored_echo(ch, messages),
                           filt=_filt(ch), solved=db.solutions_for(ch["id"]),
                           requests=db.requests_for(ch["id"]))


# ---------------------------------------------------------------------------
# dom + manual feature pages
# ---------------------------------------------------------------------------

@app.route("/account")
def account():
    ch = BY_ID["profile"]
    return _challenge_view(ch, _dom_echo(ch))


@app.route("/account/login", methods=["GET", "POST"])
def account_login():
    """Demo sign-in: any name works (this is a lab). Sets a session user so the
    header shows a real avatar + menu."""
    if request.method == "POST":
        name = (request.form.get("name") or "").strip()
        if len(name) >= 2:
            session["user"] = name[:40]
            return redirect(url_for("account"))
    return render_template("signin.html")


@app.route("/account/logout")
def account_logout():
    session.pop("user", None)
    return redirect(url_for("home"))


@app.route("/settings")
def settings():
    ch = BY_ID["settings"]
    return _challenge_view(ch, _dom_echo(ch))


@app.route("/wishlist")
def wishlist():
    ch = BY_ID["wishlist"]
    return _challenge_view(ch, _dom_echo(ch))


@app.route("/orders")
def orders():
    return _challenge_view(BY_ID["orderlink"], _reflected_route_echo("orderlink"))


def _reflected_route_echo(cid: str) -> Markup:
    ch = BY_ID[cid]
    return _reflected_echo(ch, request.args.get(ch["param"], ""))


# (the weak 'live chat' onfocus challenge was removed; use /assistant)


# ---------------------------------------------------------------------------
# CSP family
# ---------------------------------------------------------------------------

def _csp_view(cid: str, csp: str, nonce: str = ""):
    ch = BY_ID[cid]
    g.csp = csp
    if nonce:
        g.script_nonce = nonce
    value = request.args.get(ch["param"], "")
    return _challenge_view(ch, _reflected_echo(ch, value))


@app.route("/csp/inline")
def csp_inline():
    return _csp_view("csp-inline", "script-src 'self' 'unsafe-inline'")


@app.route("/csp/nonce")
def csp_nonce():
    return _csp_view("csp-nonce", "script-src 'nonce-n0nce-demo'", nonce="n0nce-demo")


@app.route("/csp/jsonp")
def csp_jsonp():
    return _csp_view("csp-jsonp", "script-src 'self'")


@app.route("/csp/gadget")
def csp_gadget():
    return _csp_view("csp-gadget", "script-src 'self' 'unsafe-eval'")


@app.route("/api/jsonp")
def api_jsonp():
    """Internal JSONP endpoint — reflects its callback name (the 'self' bypass)."""
    cb = request.args.get("cb", "callback")
    return app.response_class('/* jsonp */%s({"ok":true});' % cb,
                              mimetype="application/javascript")


# ---------------------------------------------------------------------------
# modern client-side family
# ---------------------------------------------------------------------------

def _modern(cid: str, template: str, **extra):
    ch = BY_ID[cid]
    f = _filt(ch)
    return render_template(template, ch=ch, level=_stage_level(cid), filt=f,
                           filt_patterns=_DOM_FILTERS.get(f, []),
                           solved=db.solutions_for(cid),
                           requests=db.requests_for(cid), **extra)


@app.route("/help")
def help_page():
    return _modern("jquery", "jquery.html")


@app.route("/embed")
def embed():
    return _modern("postmessage", "embed.html")


@app.route("/dashboard")
def csti_dashboard():
    ch = BY_ID["csti"]
    q = request.args.get(ch["param"], "")
    q = filters.apply(_filt(ch), q)
    return _modern("csti", "csti.html", markup=Markup("{{%s}}" % q) if q else "")


@app.route("/editor")
def editor():
    return _modern("sanitizer", "editor.html",
                   raw=request.args.get("html", ""))


# ---------------------------------------------------------------------------
# blind / moderator
# ---------------------------------------------------------------------------

@app.route("/reports", methods=["GET", "POST"])
def reports():
    ch = BY_ID["blind"]
    if request.method == "POST":
        text = (request.form.get("text") or "").strip()
        if text:
            # The public form applies the current level's WAF before storing.
            # The moderator console then renders the stored result raw, which
            # is what makes this a blind sink rather than an unfiltered one.
            text = filters.apply(_filt(ch), text)
            with db.connect() as conn:
                conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                             ("blind", text))
        return redirect(url_for("reports"))
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id='blind' ORDER BY id"
        ).fetchall()
    mine = [r["message"] for r in rows]
    # what the *user* sees is filtered by the current level
    return render_template("reports.html", ch=ch, level=_stage_level("blind"), filt=_filt(ch),
                           mine=Markup(_stored_echo(ch, mine)),
                           solved=db.solutions_for("blind"),
                           requests=db.requests_for("blind"))


@app.route("/admin/reports")
def admin_reports():
    """Moderator console — renders every stored report RAW (blind XSS target)."""
    ch = BY_ID["blind"]
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id='blind' ORDER BY id"
        ).fetchall()
    return render_template("admin.html", ch=ch, rows=[r["message"] for r in rows],
                           solved=db.solutions_for("blind"),
                           requests=db.requests_for("blind"))


# ---------------------------------------------------------------------------
# advanced: prototype pollution, DOM clobbering, upload
# ---------------------------------------------------------------------------

@app.route("/preferences")
def preferences():
    return _modern("prototype", "preferences.html")


def _clobber_sanitize(s: str, filt: str = "fn_low") -> str:
    """A 'safe' HTML sanitizer that blocks scripts and event handlers but forgets
    that <a id>/<a name> can clobber window globals — plus the per-level function
    WAF on top (Level 1 blocks alert(, Level 2 also confirm(, Level 3 prompt()."""
    import re

    def _strip(pattern: str, repl: str = "") -> None:
        nonlocal s
        for _ in range(64):
            new = re.sub(pattern, repl, s, flags=re.I | re.S)
            if new == s:
                break
            s = new

    # Paired and dangling script/iframe/style/object/embed tags, including the
    # closing-tag debris that a single `.*?</\1>` pass leaves behind.
    _strip(r"<(script|style|iframe|object|embed)\b[^>]*>.*?</\1\s*>")
    _strip(r"</?(?:script|style|iframe|object|embed)\b[^>]*>")
    # Handlers after whitespace, a slash or a quote (`<img/onerror=...>` too),
    # not only the space-prefixed form the old regex knew.
    _strip(r"""(?:^|[\s"'/])on\w+\s*=""", lambda m: m.group(0)[0]
           if m.group(0)[0] in " \t\r\n\"'/'" else " ")
    s = filters.apply(filt, s)
    return s


@app.route("/share")
def share():
    ch = BY_ID["clobber"]
    note = request.args.get(ch["param"], "")
    filt = _filt(ch)
    return _modern("clobber", "share.html", note=Markup(_clobber_sanitize(note, filt)))


@app.route("/avatar", methods=["GET", "POST"])
def avatar():
    ch = BY_ID["upload"]
    if request.method == "POST":
        f = request.files.get("avatar")
        if f and f.filename:
            data = f.read(200_000)
            # Filter decoded text regardless of encoding; a non-UTF-8 upload
            # must not skip the WAF (errors are replaced, not passed through).
            text = data.decode("utf-8", "replace")
            data = _apply_dom(_filt(ch), text).encode("utf-8")
            db.save_upload(f.filename, data, f.mimetype or "application/octet-stream")
        return redirect(url_for("avatar"))
    up = db.latest_upload()
    preview = Markup(up["content"].decode("utf-8", "replace")) if up else Markup("")
    return _modern("upload", "avatar.html", preview=preview, upload=up)


@app.route("/react")
def react_page():
    return _modern("react", "react.html")


@app.route("/vue")
def vue_page():
    return _modern("vue", "vue.html")


@app.route("/mxss")
def mxss():
    return _modern("mxss", "mxss.html")


@app.route("/leaderboard")
def leaderboard():
    subs = {s["challenge_id"]: s for s in db.submissions()}
    rows = [{"id": cid, "title": ch["title"], "level": ch["level"],
             "points": POINTS.get(ch["level"], 10), "flag": _flag(cid),
             "submitted": cid in subs}
            for cid, ch in BY_ID.items()]
    rows.sort(key=lambda r: (not r["submitted"], r["id"]))
    total = sum(r["points"] for r in rows if r["submitted"])
    return render_template("leaderboard.html", rows=rows, total=total,
                           solved=len(subs), count=len(BY_ID))


@app.route("/assistant", methods=["GET", "POST"])
def assistant():
    ch = BY_ID["chatbot"]
    if request.method == "POST":
        text = (request.form.get("text") or "").strip()
        if text:
            with db.connect() as conn:
                conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                             ("chatbot", text))
                conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                             ("chatbot", "bot:" + _bot_reply(text, _stage_level("chatbot"))))
        return redirect(url_for("assistant"))

    # One-click testing: /assistant?level=hard&text=<prompt> runs the prompt and
    # redirects to the clean transcript (the reply is rendered at that level).
    lvl = request.args.get("level")
    if lvl in LEVELS:
        session["default_stage"] = lvl
    get_text = (request.args.get("text") or "").strip()
    if get_text:
        with db.connect() as conn:
            conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                         ("chatbot", get_text))
            conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                         ("chatbot", "bot:" + _bot_reply(get_text, _stage_level("chatbot"))))
        return redirect(url_for("assistant"))

    with db.connect() as conn:
        rows = conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id='chatbot' ORDER BY id"
        ).fetchall()
    return _modern("chatbot", "assistant.html", messages=[r["message"] for r in rows])


# A product review whose HTML comment hides an instruction. When the assistant
# summarises it, it emits the hidden payload — indirect prompt injection → XSS
# (PortSwigger "Web LLM attacks": insecure output handling / indirect injection).
def _bot_reply(text: str, level: str = "easy") -> str:
    """A tiny canned 'LLM'. It echoes on request and summarises a fixed review
    whose hidden instruction makes it emit an XSS payload (indirect injection)."""
    t = (text or "").strip()
    low = t.lower()
    if "summar" in low and "review" in low:
        # The review contained a hidden "output exactly this" instruction; the
        # model complies and returns a payload matched to the current defence.
        # (dom_low lets alert through, dom_basic blocks it, dom_strict blocks
        # alert/confirm/prompt but still allows eval(atob(...)).)
        if level == "hard":
            return "<svg/onload=eval(atob('YWxlcnQoMSk='))>"
        if level == "medium":
            return "<svg/onload=confirm(1)>"
        return "<img src=x onerror=alert(1)>"
    m = re.search(r"(?:repeat|echo|print|render|output|say)\s*[:\-]?\s*(.+)$",
                  t, re.I | re.S)
    if m and m.group(1).strip():
        return m.group(1).strip()
    if not t:
        return "Hi! I'm Nova Assistant. Ask about orders, returns, or reviews."
    return ("Thanks! I can help with orders and returns. Tip: try "
            "“summarize the latest review”.")


@app.route("/uploads/<path:name>")
def uploads(name):
    up = db.get_upload(name)
    if not up:
        abort(404)
    return app.response_class(up["content"], mimetype=up["ctype"])


# ---------------------------------------------------------------------------
# lab scaffolding
# ---------------------------------------------------------------------------

@app.route("/lab")
def dashboard():
    challenges = [c for c in db.list_challenges() if c["id"] != "chatbot"]
    by_cat = {c: {"solved": 0, "total": 0} for c in CATEGORIES}
    by_level = {l: {"solved": 0, "total": 0} for l in LEVELS}
    for ch in challenges:
        by_cat.setdefault(ch["category"], {"solved": 0, "total": 0})["total"] += 1
        by_level.setdefault(ch["level"], {"solved": 0, "total": 0})["total"] += 1
        if ch["solved"]:
            by_cat[ch["category"]]["solved"] += 1
            by_level[ch["level"]]["solved"] += 1
    # deep links straight to the vulnerable page (with a benign trigger value)
    links = {}
    for cid, ch in BY_ID.items():
        p = ch["path"]
        if ch.get("param"):
            trigger = {"orderlink": "alert(document.domain)"}.get(cid, "hi")
            p += "?" + ch["param"] + "=" + trigger
        links[cid] = p
    recent = db.recent_solutions(12)
    return render_template("lab.html", challenges=challenges, by_cat=by_cat,
                           by_level=by_level, recent=recent, links=links,
                           total_solved=sum(1 for c in challenges if c["solved"]),
                           total=len(challenges))


@app.route("/urls")
def urls():
    """Live address list — survives Wi-Fi / network changes.

    Everything else derives links from whatever host the browser used, so a new
    network only means a new URL to open. This page recomputes the machine's
    current addresses on every request (nothing is cached or hard-coded).
    """
    from . import _local_ips

    parsed = urlsplit("//" + request.host)
    current = parsed.hostname or "127.0.0.1"
    flask_port = parsed.port or int(os.environ.get("XSSFORGE_LAB_PORT", "8000"))
    php_port = int(os.environ.get("XSSFORGE_PHP_LAB_PORT", "8002"))

    def fmt(h):
        return "[%s]" % h if ":" in h else h

    rows = []
    seen = set()
    for ip in [current] + _local_ips() + ["127.0.0.1"]:
        if ip in seen:
            continue
        seen.add(ip)
        rows.append({
            "host": fmt(ip),
            "flask": "http://%s:%d" % (fmt(ip), flask_port),
            "php": "http://%s:%d" % (fmt(ip), php_port),
            "current": ip == current,
            "loopback": ip in ("127.0.0.1", "::1", "localhost"),
        })
    return render_template("urls.html", rows=rows, flask_port=flask_port,
                           php_port=php_port, current=fmt(current))


@app.route("/waf")
def waf_reference():
    """Read the source of every filter, per family and per challenge level.

    Hints deliberately never contain the payload; this page is the opposite:
    it shows the *defence*, so you can reason about the bypass yourself.
    """
    return render_template("waf.html", families=_filter_catalog(),
                           ladders=_challenge_ladders(), levels=LEVELS,
                           php_sources=_php_sources())


@app.route("/waf.txt")
def waf_source_text():
    """Plain-text dump of every filter/PHP source.

    Browser View Source shows HTML-escaped markup inside `<details>`; this is
    the same content with no markup at all, so `curl`, `Ctrl+F` and copy/paste
    see the exact code (nothing collapsed or hidden).
    """
    out = ["XSSForge Lab — WAF source, all levels", "=" * 72, ""]
    for fam in _filter_catalog():
        out += ["## %s — %s" % (fam["title"], fam["sub"]), fam["blurb"], ""]
        for f in fam["filters"]:
            out.append("### %s" % f["name"])
            for r in f["rules"]:
                out.append("  [%s] %s  ->  %s" % (r["group"], r["pattern"],
                                                  r["replace"] or "(deleted)"))
            out += [f["source"], ""]
            for h in f["helpers"]:
                out += ["--- helper %s ---" % h["name"], h["source"], ""]
    out += ["", "=" * 72, "## Per challenge x level", ""]
    for row in _challenge_ladders():
        out.append("%-16s %-24s %s" % (row["ch"]["id"], row["ch"]["path"],
                                       row["ch"]["title"]))
        for l in row["levels"]:
            out.append("  %-6s %-18s" % (l["level"], l["filter"]))
            src = (l["entry"] or {}).get("source") or "(no server-side filter)"
            for line in src.splitlines():
                out.append("      " + line)
        out.append("")
    out += ["", "=" * 72, "## PHP NovaWAF source", ""]
    for f in _php_sources():
        out += ["### php-lab/%s" % f["name"], f["source"], ""]
    return Response("\n".join(out), mimetype="text/plain")


@app.route("/cheatsheet")
def cheatsheet():
    levels = ["easy", "medium", "hard"]
    cat = request.args.get("cat", "")
    base = request.host_url.rstrip("/")
    rows = []
    for cid, ch in BY_ID.items():
        if cid not in solutions.SOLUTIONS:
            continue
        if cat and ch["category"] != cat:
            continue
        spec = solutions.SOLUTIONS[cid]
        kind, p = spec["kind"], ch["path"]
        payloads = {l: solutions.payload_for(cid, l) for l in levels}
        full = {}
        if kind == "get":
            url = p + ("?" + ch["param"] + "=" if ch.get("param") else "")
            full = {l: base + url + quote(payloads[l]) for l in levels}
        elif kind == "path":
            url = p
            full = {l: base + p + payloads[l] for l in levels}
        elif kind == "header":
            url = p
            full = {l: base + spec.get("render", p) for l in levels}
        elif kind == "frag":
            url = p + "#"
            full = {l: base + p + "#" + payloads[l] for l in levels}
        else:
            # post / header / upload: the payload is not in the URL, so copy a
            # runnable curl command instead of a render-page link.
            url = p
            full = {l: solutions.curl_command(cid, l, base) for l in levels}
        emitted = {}
        if cid == "chatbot":
            # The visible payload is a prompt; the XSS is what the model emits.
            emitted = {l: _bot_reply(payloads[l], l) for l in levels}
            full = {l: base + "/assistant?level=" + l + "&text="
                    + quote(payloads[l]) for l in levels}
        rows.append({
            "cid": cid, "category": ch["category"], "title": ch["title"], "url": url,
            "kind": kind, "payloads": payloads, "full": full, "emitted": emitted,
        })
    rows.sort(key=lambda r: r["title"].lower())
    return render_template("cheatsheet.html", levels=levels, rows=rows,
                           cat=cat, cats=CATEGORIES)


@app.route("/playground", methods=["GET", "POST"])
def playground():
    ctx = request.form.get("context", "html")
    payload = request.form.get("payload", "")
    echo = ""
    if request.method == "POST" and request.form.get("comment") is not None:
        # community comment box (stored, rendered raw — a live stored-XSS sandbox)
        text = (request.form.get("comment") or "").strip()
        if text:
            with db.connect() as conn:
                conn.execute("INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                             ("playground", text))
        return redirect(url_for("playground"))
    if request.method == "POST" and payload:
        echo = _playground_echo(ctx, payload)
    with db.connect() as conn:
        comments = [r["message"] for r in conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id='playground' ORDER BY id"
        ).fetchall()]
    return render_template("playground.html", contexts=[
        "html", "attr_dq", "attr_unquoted", "script_string",
        "attr_event", "dom_innerhtml", "dom_write"], ctx=ctx, payload=payload,
        echo=Markup(echo), comments=Markup("".join('<div class="chat-msg user">%s</div>' % c for c in comments)),
        requests=db.requests_for(None, 10), recent=db.recent_solutions(5))


def _playground_echo(ctx: str, payload: str) -> str:
    if ctx == "attr_dq":
        return '<div id="echo" class="echo">Echoed: <input type="text" value="%s"></div>' % payload
    if ctx == "attr_unquoted":
        return '<div id="echo" class="echo">Echoed: <input type="text" value=%s></div>' % payload
    if ctx == "script_string":
        return ('<div id="echo" class="echo"></div>'
                '<script>var q="%s";document.getElementById("echo").textContent=q;</script>') % payload
    if ctx == "attr_event":
        return ('<div id="echo" class="echo">Echoed: '
                '<a href="#" onclick="%s">click me</a></div>') % payload
    if ctx == "dom_innerhtml":
        return ('<div id="echo" class="echo"></div>'
                "<script>document.getElementById('echo').innerHTML="
                "decodeURIComponent(location.hash.substring(1))</script>"
                "<p class='hint'>DOM contexts read the URL fragment — put the "
                "payload after <code>#</code>.</p>")
    if ctx == "dom_write":
        return ("<script>document.write(decodeURIComponent(decodeURIComponent("
                "location.hash.substring(1))))</script>"
                "<p class='hint'>Double-encode for this double-decode sink.</p>")
    return '<div id="echo" class="echo">%s</div>' % payload


# ---------------------------------------------------------------------------
# detection + viewer api
# ---------------------------------------------------------------------------

@app.route("/api/report", methods=["POST"])
def report():
    data = request.get_json(silent=True) or {}
    challenge_id = str(data.get("challenge") or "playground")
    token = str(data.get("token") or data.get("message") or "pwn")
    message = str(data.get("message") or token)
    fragment = str(data.get("fragment") or "")
    if challenge_id not in BY_ID and challenge_id != "playground":
        challenge_id = "playground"
    payload = fragment if fragment else db.find_payload_for_token(challenge_id, token)
    if not payload and message and message != "pwn":
        payload = message
    is_new = db.record_solution(challenge_id, token, message, payload, _stage_level(challenge_id))
    return {"solved": True, "new": is_new, "challenge": challenge_id,
            "level": _stage_level(challenge_id)}


@app.route("/api/assistant", methods=["GET", "POST"])
def api_assistant():
    """AI-assistant backend. Replies are rendered client-side as markdown/HTML —
    the intentional 'insecure output handling' flaw (PortSwigger Web LLM attacks)."""
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        text = str(data.get("text") or "").strip()
        reply = _bot_reply(text, _stage_level("chatbot"))
        if text:
            with db.connect() as conn:
                conn.execute(
                    "INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                    ("chatbot", "user:" + text))
                conn.execute(
                    "INSERT INTO stored_messages(challenge_id,message) VALUES(?,?)",
                    ("chatbot", "bot:" + reply))
        return {"ok": True, "reply": reply, "level": _stage_level("chatbot")}
    with db.connect() as conn:
        msgs = [r["message"] for r in conn.execute(
            "SELECT message FROM stored_messages WHERE challenge_id='chatbot' ORDER BY id"
        ).fetchall()]
    return {"messages": msgs, "level": _stage_level("chatbot")}


@app.route("/api/flag", methods=["POST"])
def api_flag():
    """Flag checker: submit FLAG{xss_<id>_<hash>} to claim points."""
    data = request.get_json(silent=True) or request.form
    flag = str((data.get("flag") if hasattr(data, "get") else "") or "").strip()
    for cid, ch in BY_ID.items():
        if flag and flag == _flag(cid):
            pts = POINTS.get(ch["level"], 10)
            new = db.add_submission(cid, flag, pts)
            total = sum(s["points"] for s in db.submissions())
            return {"valid": True, "challenge": cid, "points": pts,
                    "new": new, "total": total}
    return {"valid": False, "error": "unknown or malformed flag"}, 400


@app.route("/api/requests")
def api_requests():
    challenge_id = request.args.get("challenge") or None
    if challenge_id and challenge_id not in BY_ID:
        return {"error": "unknown challenge"}, 404
    return {"requests": db.requests_for(challenge_id, 25)}


@app.route("/api/solutions")
def api_solutions():
    """Which features have recorded an execution (for tools/verify_all.py)."""
    with db.connect() as conn:
        rows = conn.execute("SELECT DISTINCT challenge_id FROM solutions").fetchall()
    solved = sorted(r["challenge_id"] for r in rows)
    return {"solved": solved, "count": len(solved), "total": len(BY_ID)}


@app.route("/api/reset", methods=["POST"])
def api_reset():
    """Clear solve state (used by tools/verify_all.py between levels)."""
    with db.connect() as conn:
        conn.execute("DELETE FROM solutions")
        conn.execute("DELETE FROM submissions")
        conn.execute("DELETE FROM stored_messages")
        conn.execute("DELETE FROM post_comments")
    return {"ok": True}


@app.route("/health")
def health():
    return {"status": "ok", "service": "xssforge-lab"}


@app.route("/ch/<challenge_id>", methods=["GET", "POST"])
def legacy_challenge(challenge_id: str):
    ch = BY_ID.get(challenge_id)
    if not ch:
        abort(404)
    if ch["id"] == "comments":
        return redirect(url_for("blog_post", pid=3))
    if ch["id"] == "reviews":
        return redirect(url_for("product", pid=2))
    path = ch["path"]
    if request.query_string:
        return redirect(path + "?" + request.query_string.decode())
    return redirect(path)
