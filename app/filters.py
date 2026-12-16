"""Per-level output filters.

Each challenge renders user input through one of these. They model the levels:

  raw            no filtering at all (beginner)
  quotes         escapes only " and ' (breaks attribute quotes, leaves tags)
  strip_script   case-insensitive removal of <script>/</script>, until stable
  strip_basic    removes <script, </script and onX= handlers, until stable
  escape_attr    html-escapes < > " ' (attribute context, unquoted breakout)
  block_common   blocks <script, onX=, alert(, javascript: (advanced WAF)
  escape_html    full html.escape(quote=True) (used where the trick is
                 double-decoding or a JSON string, see challenge notes)

The filters are intentionally imperfect in specific, documented ways so every
challenge has a real bypass. ``filter_name`` in the registry selects one.

Deletion is applied until the string stops changing. A single pass would let
nested tokens reassemble after removal (``<scr<script>ipt>`` -> ``<script>``),
so the shared filters never do that. The one exception is the explicit
``nest_low``/``nest_med``/``nest_high`` ladder: it models a buggy one-pass
sanitizer on purpose, and the nested-tag reconstruction is its documented
bypass.
"""
from __future__ import annotations

import html
import re
from urllib.parse import unquote

_MAX_PASSES = 64


def _sub_stable(value: str, pattern: str, repl: str, flags: int = re.I) -> str:
    """Apply ``re.sub`` repeatedly until the value stops changing."""
    for _ in range(_MAX_PASSES):
        new = re.sub(pattern, repl, value, flags=flags)
        if new == value:
            break
        value = new
    return value


def _apply_regex(value: str, pattern: str, flags: int = re.I) -> str:
    return _sub_stable(value, pattern, "", flags)


def _sub_stable_any(value: str, rules: list[tuple[str, str]]) -> str:
    """Apply every (pattern, replacement) rule to a fixed point."""
    for pattern, repl in rules:
        value = _sub_stable(value, pattern, repl)
    return value


def _waf_normalize(value: str, deep: bool = False) -> str:
    """Pre-match normalisation, the way a real reverse-proxy WAF works.

    - strip NUL bytes (parser differential)
    - URL-decode once (twice at Level 3) so ``%3Cscript%3E`` is seen as code
    - fold SQL comment blocks and collapse whitespace

    HTML entities are intentionally **not** decoded: real WAFs match the bytes
    on the wire, while the browser decodes entities later. That differential is
    the documented Level-3 bypass.
    """
    value = value.replace("\x00", "")
    for _ in range(2 if deep else 1):
        value = unquote(value)
    value = re.sub(r"/\*.*?\*/", " ", value, flags=re.S)
    value = re.sub(r"[ \t\r\n]+", " ", value)
    return value


def raw(value: str) -> str:
    return value


def quotes(value: str) -> str:
    """Escape only quote characters: attribute-quote breakout dies, tags don't."""
    return value.replace('"', "&quot;").replace("'", "&#x27;")


def strip_script(value: str) -> str:
    """Remove <script>/</script> tags, case-insensitive, until stable."""
    value = _apply_regex(value, r"</?script[^>]*>")
    return value


def strip_basic(value: str) -> str:
    """Beginner-intermediate: strip script tags and common onX= handlers.

    Bypassable: no case/space/entity normalisation, leaves <img onerror>,
    <svg onload> and case-mangled <ScRiPt> intact. Nested tokens cannot
    reassemble into a deleted one — deletion runs to a fixed point.
    """
    value = _apply_regex(value, r"</?script[^>]*>")
    value = _apply_regex(value, r"\son\w+\s*=")
    value = _apply_regex(value, r"javascript\s*:")
    return value


def escape_attr(value: str) -> str:
    """Escape < > " ' but NOT spaces: unquoted-attribute breakout is the trick."""
    return (value.replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;"))


def block_common(value: str) -> str:
    """Advanced WAF-ish blacklist: <script, space-prefixed onX=, javascript:,
    alert( and eval(. Note the blind spots, exactly like a regex WAF:
    handler names attached WITHOUT a leading space (`<svg/onload=...>`) and
    confirm()/atob() pass through.
    """
    value = _apply_regex(value, r"</?script[^>]*>")
    value = _apply_regex(value, r"\son\w+\s*=")
    value = _apply_regex(value, r"javascript\s*:")
    value = _apply_regex(value, r"alert\s*\(")
    value = _apply_regex(value, r"eval\s*\(")
    return value


_WAF_SIGNATURES = [
    (r"</?script\b[^>]*>", ""),
    (r"(?:java|vb)script\s*:", ""),
]

_WAF_BASIC = _WAF_SIGNATURES + [
    # handlers only when preceded by whitespace or a quote — slash-glued forms
    # (``<svg/onload=...>``) are the documented Level-2 bypass.
    (r"""([\s"'])on\w+\s*=""", r"\1"),
    (r"alert\s*\(", ""),
    (r"eval\s*\(", ""),
    (r"document\s*\.\s*cookie", ""),
]

_WAF_STRICT = _WAF_SIGNATURES + [
    (r"\bon\w+\s*=", ""),
    (r"\b(?:alert|confirm|prompt)\b", "dialog"),
    (r"document\s*\.\s*cookie", ""),
    (r"data\s*:\s*text/html", ""),
    (r"<\s*(?:object|embed|base)\b[^>]*>", ""),
]


def _waf_run(value: str, rules: list[tuple[str, str]], deep: bool = False) -> str:
    """Inspect a normalised *copy*, render the original unless a rule fires.

    A real reverse proxy URL-decodes the request for matching but forwards the
    original bytes. Decoding every input for output would corrupt harmless
    prose (``50%25 off`` -> ``50% off``) and would silently turn an encoded
    attack into live markup. So:

    * no rule matched the decoded copy -> return the untouched original;
    * a rule matched -> return the filtered decoded copy (the attack is
      neutralised and the student can see what the WAF removed).
    """
    seen = _waf_normalize(value, deep=deep)
    out = seen
    for pattern, repl in rules:
        out = _sub_stable(out, pattern, repl)
    return value if out == seen else out


def waf_low(value: str) -> str:
    """Level 1 — signature blacklist (structural).

    Blocks only script tags and ``javascript:``/``vbscript:`` URIs after one
    pass of normalisation. It has no keyword or event-handler rule, so
    ``<img src=x onerror=alert(1)>`` is the intact bypass.
    """
    return _waf_run(value, _WAF_SIGNATURES)


def waf_basic(value: str) -> str:
    """Level 2 — keyword + attribute blacklist (lexical).

    Adds function-word rules (``alert(``, ``eval(``, ``document.cookie``) and
    strips handlers only when they follow whitespace or a quote
    (`` onerror=``). A handler glued to a tag with ``/`` never matches, and
    ``confirm()`` is not on the keyword list:
    ``<svg/onload=confirm(1)>`` is the bypass.
    """
    return _waf_run(value, _WAF_BASIC)


def waf_strict(value: str) -> str:
    """Level 3 — handler + function blacklist with deep normalisation.

    Blocks every ``on*=`` handler (glued or spaced), the words
    ``alert``/``confirm``/``prompt``, script tags, JS URIs, ``data:text/html``
    and object/embed/base tags — after URL-decoding **twice**. ``eval(`` and
    ``atob(`` are still allowed, so the bypass is a parser differential:
    ``<iframe srcdoc="&lt;script&gt;parent.eval(atob('…'))&lt;/script&gt;">``.
    The WAF never decodes the HTML entities inside ``srcdoc``; the browser does.
    """
    return _waf_run(value, _WAF_STRICT, deep=True)


def waf_noalert(value: str) -> str:
    """Level 1 no-alert WAF. Blocks the word `alert` and ALL closing tags
    (</a>, </script>, </div> …). You must execute without the word 'alert' and
    without a closing tag — e.g. `<img src=x onerror=confirm(1)>`."""
    value = _apply_regex(value, r"</\s*[a-z][^>]*>")   # block every closing tag
    value = _apply_regex(value, r"alert")              # block the word 'alert'
    value = _apply_regex(value, r"</?script[^>]*>")
    value = _apply_regex(value, r"javascript\s*:")
    return value


def waf_noalert2(value: str) -> str:
    """Level 2 no-alert WAF: also blocks the word `confirm`. Bypass with
    `prompt(1)` (still no closing tag, still no 'alert')."""
    value = waf_noalert(value)
    value = _apply_regex(value, r"confirm")
    return value


def waf_noalert3(value: str) -> str:
    """Level 3 no-alert WAF: also blocks `prompt`. You must reach a real sink
    without any of alert/confirm/prompt and without a closing tag — e.g.
    `<object data=1 onerror=eval(atob('YWxlcnQoMSk='))>`."""
    value = waf_noalert2(value)
    value = _apply_regex(value, r"prompt")
    return value


def fn_low(value: str) -> str:
    """Function-block WAF (level 1): strips `alert(`. Structural tags are left
    intact — used where the real obstacle is a CSP, not tag blocking. Bypass
    with confirm()/prompt() or an encoded function call."""
    return _apply_regex(value, r"alert\s*\(")


def fn_med(value: str) -> str:
    """Function-block WAF (level 2): also strips `confirm(`. Bypass with
    prompt() or eval(atob(...))."""
    return _apply_regex(fn_low(value), r"confirm\s*\(")


def fn_high(value: str) -> str:
    """Function-block WAF (level 3): also strips `prompt(` and the `self[` form.
    Bypass by building the call dynamically without any blocked token, e.g.
    `window['ale'+'rt'](1)`."""
    return _apply_regex(fn_med(value), r"(?:prompt\s*\(|self\s*\[)")


# --- JS-string sinks: two different defences, not one shared ladder ---------
#
# Both cart and checkout interpolate the value into `<script>var item="..."`.
# The shared server WAF looks at payload bytes and cannot tell that the
# surrounding context is JavaScript, so each page gets a parser-aware ladder
# instead of reusing waf_low/basic/strict.

_CART_LOW = [
    # Opening tag only: a closing </script> still ends the element.
    (r"<script\b[^>]*>", ""),
    (r"alert\s*\(", ""),
]
_CART_MED = _CART_LOW + [
    # Literal close only. The parser also accepts whitespace: </script >.
    (r"</script>", ""),
    (r"confirm\s*\(", ""),
]
_CART_HIGH = [
    (r"<script\b[^>]*>", ""),
    # Whitespace-tolerant close. The parser also accepts attributes:
    # </script x> still ends the script element.
    (r"</script\s*>", ""),
    (r"\b(?:alert|confirm|prompt)\s*\(", ""),
]


def cart_low(value: str) -> str:
    """Cart Low — strips opening <script> and alert(.

    The closing tag is untouched, so the documented escape is
    ``</script><img src=x onerror=confirm(1)>`` (confirm is not filtered).
    """
    return _sub_stable_any(value, _CART_LOW)


def cart_med(value: str) -> str:
    """Cart Medium — also removes the literal ``</script>`` and confirm(.

    The HTML parser accepts whitespace inside an end tag, so the bypass is
    ``</script ><img src=x onerror=prompt(1)>``.
    """
    return _sub_stable_any(value, _CART_MED)


def cart_high(value: str) -> str:
    """Cart High — remove whitespace-tolerant closes and all dialog calls.

    The parser also accepts attributes on an end tag, so
    ``</script x><img src=x onerror=eval(atob('...'))>`` still ends the
    script element and eval/atob are not on the word list.
    """
    return _sub_stable_any(value, _CART_HIGH)


_CHECKOUT_LOW = [(r"alert\s*\(", "")]
_CHECKOUT_MED = [(r"alert\s*\(", ""), (r"confirm\s*\(", "")]
_CHECKOUT_HIGH = [(r"\b(?:alert|confirm|prompt)\s*\(", "")]


def checkout_low(value: str) -> str:
    """Checkout Low — keyword filter: removes only ``alert(``.

    Quotes are untouched, so ``';confirm(1);//`` breaks out and calls a word
    the list does not name.
    """
    return _sub_stable_any(value, _CHECKOUT_LOW)


def checkout_med(value: str) -> str:
    """Checkout Medium — also removes ``confirm(``; use ``prompt(1)``."""
    return _sub_stable_any(value, _CHECKOUT_MED)


def checkout_high(value: str) -> str:
    """Checkout High — removes all three dialog calls.

    The list matches the call syntax only, so a built-up reference works:
    ``';window["ale"+"rt"](1)//``.
    """
    return _sub_stable_any(value, _CHECKOUT_HIGH)


# --- nested-tag reconstruction (single-pass strippers) ---------------------
#
# Deliberately different from the stable filters above: some real "sanitizers"
# call re.sub/replace exactly once. Removing one occurrence of a tag from a
# nested input can reassemble the removed tag from the surrounding pieces:
#   <scr<script>ipt>  --strip <script> once-->  <script>
# Each rung strips a different part of the script element, so the bypass shape
# changes: nested opening tag (Low), nested closing tag (Medium), both at once
# with a split call word (High).

_NEST_LOW = [
    (r"<script\b[^>]*>", ""),
]
_NEST_MED = [
    (r"</script\b[^>]*>", ""),
    (r"confirm\s*\(", ""),
    (r"eval\s*\(", ""),
]
_NEST_HIGH = [
    (r"</?script\b[^>]*>", ""),
    (r"\b(?:alert|confirm|prompt)\b", "dialog"),
    (r"javascript\s*:", ""),
    (r"\son\w+\s*=", ""),
]


def _sub_once(value: str, rules: list[tuple[str, str]]) -> str:
    """One regex pass per rule — the bug being taught, not an accident."""
    for pattern, repl in rules:
        value = re.sub(pattern, repl, value, flags=re.I)
    return value


def nest_low(value: str) -> str:
    """Nested-tag Low — one pass that deletes opening ``<script>`` tags.

    ``<scr<script>ipt>alert(1)</script>``: deleting the inner ``<script>``
    joins ``<scr`` + ``ipt>`` back into a live script element.
    """
    return _sub_once(value, _NEST_LOW)


def nest_med(value: str) -> str:
    """Nested-tag Medium — one pass that deletes closing ``</script>`` tags.

    The inner close in ``<SCRIPT>alert('xss')</scri</Script>pt>`` is deleted,
    and the outer fragments ``</scri`` + ``pt>`` reassemble into ``</script>``.
    """
    return _sub_once(value, _NEST_MED)


def nest_high(value: str) -> str:
    """Nested-tag High — one pass over both tags + dialog words + handlers.

    Nest both ends so the same pass reconstructs both tags, and split the
    call word so the dialog rule never sees it:
    ``<scr<script>ipt>window['ale'+'rt']('xss')</scr</script>ipt>``.
    """
    return _sub_once(value, _NEST_HIGH)


def escape_html(value: str) -> str:
    """Full entity escaping. Only reachable where the sink re-decodes."""
    return html.escape(value, quote=True)


_STRIP_PROBES = {
    "onX= handler": r"(?:^|[\s\"'/])on\w+\s*=",
    "<script>": r"</?script\b[^>]*>",
    "javascript:": r"(?:java|vb)script\s*:",
    "alert(": r"alert\s*\(",
    "confirm(": r"confirm\s*\(",
    "prompt(": r"prompt\s*\(",
    "eval(": r"eval\s*\(",
}


def stripped_tokens(raw: str, filtered: str) -> list[str]:
    """Attack tokens present in the raw input that this filter removed.

    Used to explain *why* a payload didn't fire: compare what you sent with
    what the page actually rendered.
    """
    if not raw:
        return []
    removed = []
    for label, pattern in _STRIP_PROBES.items():
        if re.search(pattern, raw, re.I) and not re.search(pattern, filtered, re.I):
            removed.append(label)
    return removed


FILTERS = {
    "raw": raw,
    "quotes": quotes,
    "strip_script": strip_script,
    "strip_basic": strip_basic,
    "escape_attr": escape_attr,
    "block_common": block_common,
    "waf_low": waf_low,
    "waf_basic": waf_basic,
    "waf_strict": waf_strict,
    "waf_noalert": waf_noalert,
    "waf_noalert2": waf_noalert2,
    "waf_noalert3": waf_noalert3,
    "fn_low": fn_low,
    "fn_med": fn_med,
    "fn_high": fn_high,
    "cart_low": cart_low,
    "cart_med": cart_med,
    "cart_high": cart_high,
    "checkout_low": checkout_low,
    "checkout_med": checkout_med,
    "checkout_high": checkout_high,
    "nest_low": nest_low,
    "nest_med": nest_med,
    "nest_high": nest_high,
    "escape_html": escape_html,
}


def apply(filter_name: str, value: str) -> str:
    return FILTERS.get(filter_name, raw)(value or "")
