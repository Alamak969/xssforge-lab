"""Feature registry for XSSForge Lab.

The lab presents as a realistic web site — "Nova Shop". Each entry maps to a
real feature and supports three difficulty variants (Easy / Medium / Hard) that
select the output filter, DVWA-style:

  filters = {"easy": <filter>, "medium": <filter>, "hard": <filter>}

DOM / manual features are client-side only (``filter_name`` informational).

manual features require interaction (a click or focus) so they cannot be
auto-confirmed — you click the link, or use Burp Repeater to drive them.

Contexts: html, attr_dq, attr_unquoted, script_string, attr_event, url,
dom_innerhtml, dom_write, stored.
"""
from __future__ import annotations

# fmt: off
FEATURES = [
    # ---------------------------- reflected -------------------------------
    dict(id="search", category="reflected", level="easy", order_no=1,
         path="/search", param="q", feature="Search", context="html",
         title="Product search", recommended="medium",
         description="The search results page echoes your query into the "
                     "'no results' message.",
         goal="Make alert(1) fire from the search box (no plain <script> at Level 1).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Always HTML-encode contextually: < > & \" ' become entities."),
    dict(id="login", category="reflected", level="easy", order_no=2,
         path="/login", param="user", feature="Login", context="html",
         title="Login error echo", recommended="medium",
         description="After a failed login the username is echoed into the error "
                     "message (the input value itself is correctly encoded).",
         goal="Break out of the error message and fire alert(1) — works at all levels.",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Encode the username before echoing it anywhere, including error messages."),
    dict(id="cart", category="reflected", level="easy", order_no=3,
         path="/cart", param="item", feature="Cart", context="script_string",
         title="Cart add line", recommended="medium",
         description='The cart builds JavaScript: var item="...". Its filter is '
                     "parser-aware: it tries to stop the script element from ending.",
         goal="End the script element, then inject markup; each level closes one "
              "parser gap (plain close, whitespace, attribute).",
         filters={"easy": "cart_low", "medium": "cart_med", "hard": "cart_high"},
         fix="Never interpolate user data into JavaScript; JSON-encode it, or put "
             "the value in a data attribute and read it as text."),
    dict(id="news", category="reflected", level="medium", order_no=4,
         path="/news", param="q", feature="News search", context="html",
         title="News search", recommended="medium",
         description="The news search echoes your query into the results line.",
         goal="Execute alert(1) without a script tag (Level 1 strips <script>).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Blacklists are never complete; encode output instead."),
    dict(id="checkout", category="reflected", level="medium", order_no=5,
         path="/checkout", param="gift", feature="Checkout", context="script_string",
         title="Checkout gift note", recommended="hard",
         description="The checkout builds a JS string and filters dialog call words, "
                     "not quotes.",
         goal="Break the string and reach a call the keyword list does not name.",
         filters={"easy": "checkout_low", "medium": "checkout_med", "hard": "checkout_high"},
         fix="Never interpolate user data into JavaScript; a word blacklist is not an "
             "encoder — JSON-encode the value or render it as text."),
    dict(id="about", category="reflected", level="hard", order_no=6,
         path="/about", param="ref", feature="About", context="attr_unquoted",
         title="Referral code", recommended="hard",
         description="The referral code is echoed into an unquoted attribute.",
         goal="Execute alert(1) with no angle brackets and no quotes.",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Unquoted attributes can be broken with a space + handler. Quote them."),
    dict(id="contact", category="reflected", level="hard", order_no=7,
         path="/contact", param="msg", feature="Contact", context="html",
         title="Contact preview", recommended="hard",
         description="The contact form previews your message behind a WAF.",
         goal="Execute confirm(1) or alert(1) through an unblocked vector.",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Signature blacklists lose to <svg/onload=confirm(1)>. Encode output."),
    # ----------------------------- stored ---------------------------------
    dict(id="comments", category="stored", level="easy", order_no=1,
         path="/blog/3", feature="Blog comments", context="stored",
         title="Blog comments",
         description="Anyone can comment; the comment renders for every visitor.",
         goal="Store a payload that fires alert(1) when the page loads (script stripped).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Store as data, encode at render — stored XSS hits every user."),
    dict(id="reviews", category="stored", level="medium", order_no=2,
         path="/product/2", feature="Product reviews", context="stored",
         title="Product reviews",
         description="Product reviews render for every shopper.",
         goal="Persist a review that fires without a script tag (and past the WAF).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Strip-on-store is bypassable (SVG, img onerror). Encode on output."),
    dict(id="support", category="stored", level="hard", order_no=3,
         path="/support", feature="Support notes", context="stored",
         title="Support ticket notes",
         description="Support notes render for the whole team.",
         goal="Persist a note that fires without tags or quotes.",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Attribute injection persists. Quote attributes AND encode."),
    # ------------------------------ dom ------------------------------------
    dict(id="profile", category="dom", level="easy", order_no=1,
         path="/account", feature="Profile", context="dom_innerhtml",
         title="Profile bio",
         filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="The profile 'bio' is rendered from the URL fragment into innerHTML.",
         goal="Trigger alert(1) using only the URL fragment.",
         fix="innerHTML parses markup: use textContent, or escape before assigning."),
    dict(id="settings", category="dom", level="medium", order_no=2,
         path="/settings", feature="Settings preview", context="dom_innerhtml",
         title="Settings live preview",
         filters={"easy": "dom_low", "medium": "dom_handler",
                  "hard": "dom_settings_hard"},
         description="The settings banner preview applies a client-side blacklist to the fragment.",
         goal="Bypass the client-side filter and fire alert(1).",
         fix="Client-side blacklists run in the page an attacker controls. Use safe sinks."),
    dict(id="wishlist", category="dom", level="hard", order_no=3,
         path="/wishlist", feature="Wishlist share", context="dom_write",
         title="Wishlist share link",
         filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="The share page decodes the URL fragment twice into document.write.",
         goal="Double-encode your payload until alert(1) fires.",
         fix="document.write is a script sink: never write user data into it."),
    # ---------------------------- manual -----------------------------------
    dict(id="orderlink", category="manual", level="medium", order_no=1,
         path="/orders", param="ref", feature="Order tracking", context="attr_event",
         title="Order tracking link (needs a click)", recommended="medium",
         description="The order id is echoed into an onclick handler. Nothing fires "
                     "until the link is clicked — use Burp/your mouse.",
         goal="Click the tracking link to fire alert(document.domain).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Inline event handlers execute on interaction; never build them from input."),
    # ------------------------------ csp ------------------------------------
    dict(id="csp-inline", category="csp", level="easy", order_no=1,
         path="/csp/inline", param="q", feature="Support search", context="html",
         title="CSP: unsafe-inline", recommended="easy",
         description="A Content-Security-Policy header allows 'unsafe-inline' scripts.",
         goal="Execute alert(1) — inline scripts are not blocked here.",
         csp="script-src 'self' 'unsafe-inline'",
         filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         fix="'unsafe-inline' defeats most of CSP's XSS protection. Use nonces/hashes."),
    dict(id="csp-nonce", category="csp", level="medium", order_no=2,
         path="/csp/nonce", param="q", feature="Promo banner", context="html",
         title="CSP: static nonce reuse", recommended="medium",
         description="script-src is nonce-only, but the nonce is static and visible in "
                     "the page source — reuse it.",
         goal="Inject a <script> carrying the page's nonce.",
         csp="script-src 'nonce-n0nce-demo'",
         filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         fix="A static/reused nonce is as good as no CSP. Generate a fresh nonce per response."),
    dict(id="csp-jsonp", category="csp", level="hard", order_no=3,
         path="/csp/jsonp", param="q", feature="Stock status", context="html",
         title="CSP: 'self' + JSONP", recommended="hard",
         description="script-src 'self' blocks inline scripts, but a same-origin JSONP "
                     "endpoint reflects its callback — load it with <script src>.",
         goal="Execute alert(1) via /api/jsonp?cb=...",
         csp="script-src 'self'",
         filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         fix="'self' is only as strong as the scripts it trusts. Kill JSONP endpoints."),
    dict(id="csp-gadget", category="csp", level="hard", order_no=4,
         path="/csp/gadget", param="q", feature="Analytics", context="html",
         title="CSP: 'self' + script gadget", recommended="hard",
         description="script-src 'self' 'unsafe-eval' and an internal analytics script "
                     "evaluates its ?cb= parameter — a script gadget.",
         goal="Execute alert(1) by loading the analytics gadget.",
         csp="script-src 'self' 'unsafe-eval'",
         filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         fix="Script gadgets turn 'self' into 'self-XSS'. Remove dangerous sinks, drop unsafe-eval."),
    # ---------------------------- modern -----------------------------------
    dict(id="jquery", category="modern", level="medium", order_no=1,
         path="/help", feature="Help centre", context="dom_jquery",
         title="jQuery selector sink", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="The help page passes the URL fragment to jQuery's $() — HTML "
                     "strings become live elements.",
         goal="Trigger alert(1) with $(location.hash).",
         fix="$() parses HTML and scripts. Never pass user input to $()."),
    dict(id="postmessage", category="modern", level="hard", order_no=2,
         path="/embed", feature="Embedded widget", context="dom_postmessage",
         title="postMessage without origin check", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="An embed widget renders any message it receives, from any origin.",
         goal="Get the widget to render your markup and fire alert(1).",
         fix="Always validate event.origin and never innerHTML untrusted messages."),
    dict(id="csti", category="modern", level="hard", order_no=3,
         path="/dashboard", param="q", feature="Dashboard", context="csti_angular",
         title="Client-side template injection", filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         description="The dashboard renders your input inside an AngularJS template.",
         goal="Break out of the template: {{constructor.constructor('alert(1)')()}}",
         fix="Never reflect input into client templates; sandbox or drop the templating."),
    dict(id="sanitizer", category="modern", level="hard", order_no=4,
         path="/editor", param="html", feature="Comment editor", context="dom_sanitizer",
         title="Sanitizer bypass", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="The editor runs a naive clientside sanitizer before innerHTML.",
         goal="Slip a handler past the regex and fire alert(1).",
         fix="Regex sanitizing is unsafe. Use a maintained library (DOMPurify) + CSP."),
    # ----------------------------- blind -----------------------------------
    dict(id="blind", category="blind", level="hard", order_no=1,
         path="/reports", feature="Bug reports", context="stored",
         title="Blind / stored for the moderator", filter_name="waf_strict", level_gated=False,
         description="Reports you submit are reviewed by staff at /admin/reports — a "
                     "back-office page you never see. Your stored payload fires there.",
         goal="Store a payload in a report; it fires when the moderator opens the queue.",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="Data echoed in an admin console is still XSS. Encode everywhere, add CSP."),
    # --------------------------- advanced ----------------------------------
    dict(id="prototype", category="modern", level="hard", order_no=5,
         path="/preferences", feature="Preferences", context="dom_prototype",
         title="Preferences (prototype pollution)", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="Preferences deep-merge URL parameters into a config object, then "
                     "render a field that isn't set.",
         goal="Pollute Object.prototype so the page renders your HTML: "
              "?__proto__[extra]=<img src=x onerror=alert(1)>",
         fix="Block __proto__/constructor/prototype keys; use Object.create(null) and a Map."),
    dict(id="chatbot", category="modern", level="hard", order_no=6,
         path="/assistant", feature="Nova Assistant", context="stored",
         title="AI assistant (LLM output XSS)", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="The AI assistant renders its replies as markdown/HTML. A crafted "
                     "prompt (or a booby-trapped review it summarises) makes it emit an "
                     "XSS payload — PortSwigger's 'insecure output handling'.",
         goal="Fire alert(1): the durable route is indirect prompt injection — ask "
              "it to 'summarize the latest review'. A hidden instruction in the "
              "review makes the bot emit a payload that beats the current filter.",
         fix="Sanitize model and user output (DOMPurify) before rendering; use text, not "
             "innerHTML, for untrusted model output; add CSP."),
    dict(id="react", category="modern", level="hard", order_no=7,
         path="/react", param="msg", feature="Product comments (React)", context="react_sink",
         title="React dangerouslySetInnerHTML", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="A React component renders your comment with dangerouslySetInnerHTML.",
         goal="Fire alert(1) through the React sink: ?msg=<img src=x onerror=alert(1)>",
         fix="dangerouslySetInnerHTML is XSS by name; sanitize the HTML first."),
    dict(id="vue", category="modern", level="hard", order_no=8,
         path="/vue", param="msg", feature="Product reviews (Vue)", context="vue_sink",
         title="Vue v-html", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="A Vue app renders your review with v-html.",
         goal="Fire alert(1) through v-html: ?msg=<img src=x onerror=alert(1)>",
         fix="v-html is innerHTML; sanitize or use text interpolation."),
    dict(id="mxss", category="modern", level="hard", order_no=9,
         path="/mxss", param="html", feature="Rich text (sanitized)", context="dom_sanitizer",
         title="Sanitizer bypass (mXSS)", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="Rich text goes through DOMPurify, but the allowlist was widened to "
                     "keep event handlers.",
         goal="Get a handler past the sanitizer and fire alert(1): "
              "?html=<img src=x onerror=alert(1)>",
         fix="Never widen DOMPurify's allowlist; keep defaults and add a strict CSP."),
    dict(id="clobber", category="manual", level="hard", order_no=3,
         path="/share", param="note", feature="Share widget", context="dom_clobber",
         title="Share widget (DOM clobbering — needs a click)", filters={"easy": "fn_low", "medium": "fn_med", "hard": "fn_high"},
         description="The share button reads a global config named like the element id; "
                     "an injected anchor clobbers it into a javascript: URL.",
         goal="Inject <a id=SHARE><a id=SHARE name=url href=javascript:alert(1)> then click Share.",
         fix="Never trust globals that share a name with element ids; validate types; use modules."),
    dict(id="upload", category="stored", level="hard", order_no=4,
         path="/avatar", feature="Avatar upload", context="stored",
         title="Avatar upload (SVG XSS)", filters={"easy": "dom_low", "medium": "dom_basic", "hard": "dom_strict"},
         description="An uploaded avatar is previewed as live markup — an SVG avatar runs script.",
         goal="Upload a file containing <svg onload=alert(1)>; it fires on the preview.",
         fix="Validate content type, serve uploads from a sandbox origin, never inline them."),
    dict(id="noalert", category="reflected", level="hard", order_no=8,
         path="/feedback", param="msg", feature="Feedback", context="html",
         title="Feedback (no-alert WAF)", filters={"easy": "waf_noalert", "medium": "waf_noalert2", "hard": "waf_noalert3"},
         description="A WAF blocks the word 'alert' and every closing tag (</a>, "
                     "</script>, </div> …).",
         goal="Fire a dialog without the word 'alert' and without any closing tag.",
         fix="Blocklisting 'alert' is theatre — use confirm/prompt/atob. Encode output."),
    dict(id="decode", category="reflected", level="medium", order_no=9,
         path="/coupon", param="code", feature="Coupon", context="html",
         title="Coupon (double URL-decode)", filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         description="The coupon code is URL-decoded twice before it is reflected — "
                     "a classic double-decode bug.",
         goal="Double-encode so it decodes to executable HTML: "
              "%253Cimg%2520src%253Dx%2520onerror%253Dalert(1)%253E",
         fix="Decode once, validate, encode on output. Never reflect decoded input raw."),
    dict(id="productimg", category="reflected", level="medium", order_no=10,
         path="/product/3", param="image_ids", feature="Product image CDN",
         context="attr_dq", title="Product image URL (image_ids)",
         description="Listing images are proxied through a CDN URL that echoes the "
                     "image_ids query parameter into the <img src> attribute. Only "
                     "some listings are vulnerable — find one and break out of the "
                     "attribute.",
         goal="Break out of the img src attribute and fire alert(1).",
         filters={"easy": "waf_low", "medium": "waf_basic", "hard": "waf_strict"},
         fix="URL-encode the parameter and HTML-encode it before writing it into "
             "an attribute; never build src from raw input."),
    dict(id="nested", category="reflected", level="hard", order_no=11,
         path="/saved", param="q", feature="Saved search", context="html",
         title="Saved search (nested-tag sanitizer)",
         description="A legacy 'sanitizer' strips script tags with a single regex "
                     "pass. Pieces of a tag it leaves behind can reassemble into "
                     "one the browser executes.",
         goal="Nest tags so the single-pass stripper rebuilds a live script element "
              "while removing the nested copy you gave it.",
         filters={"easy": "nest_low", "medium": "nest_med", "hard": "nest_high"},
         fix="Sanitize a parsed DOM with an allow-list, never one regex or "
             "str.replace pass; repeating the same strip still loses to mutation."),
]
# fmt: on

BY_ID = {c["id"]: c for c in FEATURES}
CATEGORIES = ["reflected", "stored", "dom", "manual", "csp", "modern", "blind"]
LEVELS = ["easy", "medium", "hard"]
POINTS = {"easy": 10, "medium": 20, "hard": 30}


def applied_filter(ch: dict, level: str) -> str:
    """Filter name for a feature at the current difficulty level."""
    if "filters" in ch:
        return ch["filters"].get(level) or ch["filters"].get("medium") or "raw"
    return ch.get("filter_name", "raw")

