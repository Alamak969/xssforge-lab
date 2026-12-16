# The WAF ladder

Every scenario has three distinct, non-raw filters (Easy / Medium / High), so
the same feature needs a different payload per level. Several families cover
the whole lab; cart and checkout deliberately do **not** share one.

## Server-side WAF (`waf_low` → `waf_basic` → `waf_strict`)

A normalising WAF ladder with a different block category and bypass category at
every stage:

- **L1 signature** — blocks `<script>` and `javascript:`/`vbscript:` after a URL
  decode. Bypass: any event handler the list never named, e.g.
  `<img src=x onerror=alert(1)>`.
- **L2 keyword + attribute** — adds `alert(`, `eval(`, `document.cookie` and
  strips handlers only when they follow whitespace or a quote (` onerror=`).
  Bypass: separate the handler with `/` and use `confirm()`:
  `<svg/onload=confirm(1)>`.
- **L3 handler + function + deep decode** — blocks every `on*=`, the words
  `alert`/`confirm`/`prompt`, `data:text/html` and object/embed/base tags, after
  URL-decoding **twice**. Bypass: a parser differential the WAF cannot see —
  `<iframe srcdoc="&lt;script&gt;parent.eval(atob('…'))&lt;/script&gt;">`
  (entities are decoded by the browser, not the WAF).

Implementation rules:

- deletions are applied until the value stops changing, so nested tokens cannot
  reassemble (`<scr<script>ipt>` → `<script>`) — that is a filter bug, not a
  challenge;
- matching happens on a normalised copy, but the original bytes are rendered
  unless a rule actually fires, so `50%25 off` stays `50%25 off`;
- HTML entities are deliberately **not** decoded by the WAF; the browser decodes
  them later. That is the documented L3 differential.

## String-context ladders (`cart_*` and `checkout_*`)

Cart and checkout both interpolate the value into `<script>var item="…"`, but
they are not the same challenge:

- `cart_low → cart_med → cart_high` watches the **end tag**: a plain
  `</script>`, then whitespace (`</script >`), then any close the parser accepts
  (`</script x>`); call words are also removed per rung. The bypass is always a
  parser gap, never a quote trick.
- `checkout_low → checkout_med → checkout_high` leaves quotes alone and removes
  dialog **call words** (`alert(`, then `confirm(`, then `prompt(`). The bypass
  breaks the string and builds the call dynamically:
  `';window["ale"+"rt"](1)//`.

## Single-pass strippers (`nest_low` → `nest_med` → `nest_high`)

A different bug class: a naive sanitizer calls `re.sub`/`replace` **once**.
Deleting a nested copy of a tag joins the surrounding pieces back into a live
one, so the bypass is *reconstruction*, not encoding:

- `nest_low` strips opening `<script>` once. Bypass:
  `<scr<script>ipt>alert(1)</script>` → `<script>alert(1)</script>`.
- `nest_med` strips closing `</script>` once (and `confirm(`/`eval(`). Bypass:
  `<SCRIPT>alert('xss')</scri</Script>pt>` → `<SCRIPT>alert('xss')</script>`.
- `nest_high` strips both tags in one pass plus dialog words, handlers and
  `javascript:`. Bypass nests both ends and splits the call word:
  `<scr<script>ipt>window['ale'+'rt']('xss')</scr</script>ipt>`.

The stable filters elsewhere repeat until nothing changes and cannot be
reassembled; `tests/test_lab.py` keeps both properties apart.

## Client-side sinks (`dom_low` → `dom_basic` → `dom_strict`)

Filters that run in the browser on the decoded fragment (DOM + modern sinks:
jQuery, postMessage, React, Vue, mXSS, sanitizer, prototype pollution, chatbot,
upload).

## Function blocks (`fn_low` → `fn_med` → `fn_high`)

Used where the real obstacle is a CSP rather than tag blocking (CSP family,
CSTI, DOM clobbering): `alert(` → `confirm(` → `self['…']`/`window['…']`
dynamic calls.

## No-alert family (`waf_noalert` → `waf_noalert2` → `waf_noalert3`)

Bans the words `alert`, then `confirm`, then `prompt`, and removes every closing
tag; execution has to happen without any of those words or a closing tag.

## Real-world mapping (OWASP CRS 4.x)

The ladders are modelled on how production WAFs behave, not on "strip the word
XSS". Rule IDs below are from the OWASP Core Rule Set
`REQUEST-941-APPLICATION-ATTACK-XSS.conf` (CRS 4.32).

| Lab rule | Real rule it models | Behaviour reproduced |
|---|---|---|
| `waf_low` signature pass | 941110 script tag, 941170 `javascript:`/`vbscript:` | signature blacklist after one URL-decode; content between the matched tags is **not** analysed, so any unlisted handler passes |
| `waf_basic` keyword pass | 941120 event handler, 941160 HTML injection, 941180 node-validator deny list, 941390 dangerous JS functions | lexical keywords (`alert(`, `eval(`, `document.cookie`) plus handlers matched with a word boundary — real CRS needs whitespace/quote separators, which is exactly why `<svg/onload=…>` slips through |
| `waf_strict` deep pass | 941100 libinjection + 941130 attribute vectors + 941210 encoded `javascript:` + PL2 941150/941320 tag handlers | double URL-decode, handler and function blocklist, tag blocklist; entities are not decoded, mirroring CRS `t:none` transform ordering |
| `dom_low`…`dom_strict` | same rule classes, enforced client-side on the decoded fragment | a DOM sink with a JS-side regex filter — same blind spots, but the attacker controls the filter code |
| `fn_low`…`fn_high` | 941390 (`alert|confirm|prompt|eval|atob` call syntax) | blocks call syntax only; dynamic construction (`window['ale'+'rt']`) is the real-world bypass |
| `waf_noalert`… | 941180/941390 keyword deny lists | bans specific function words and closing tags, forcing a different sink |

Normalisation order matters and is reproduced deliberately: CRS runs
`utf8toUnicode, urlDecodeUni, htmlEntityDecode, jsDecode, cssDecode,
removeNulls` **before** matching, so an encoded payload is evaluated in its
decoded form while the browser later decodes entities again — the parser
differential used by the Level 3 `srcdoc` bypass.

Verify the whole claim mechanically:

```bash
python tools/waf_audit.py --php --live http://127.0.0.1:8000
# Flask   — 34 features x 3 levels = 102 combinations
# PHP     — ladders: text, handler, js, plus max
# NovaWAF — real 403 engine: 10 cases, rule counts {'low': 19, 'medium': 23, 'high': 26}
# Live    — http://127.0.0.1:8000 (Flask) / :8002 (PHP)
# RESULT: PASS — real, distinct WAF at every level
```

It asserts, per combination: a named non-raw filter exists, it removes at least
one probe class, the three levels are behaviourally distinct, and the documented
bypass still survives its own filter. `--php` also checks the four PHP ladders
(text / handler / js / max) and the real NovaWAF engine used by
`protected.php` and `chat.php` (rule ids, anomaly threshold, expected bypass).
`--live` replays the probes over HTTP so a filter that is defined but never
wired into a sink fails the audit.

For the stronger claim — *the payload for Easy must not fire at Medium or High* —
run the browser matrix:

```bash
python tools/verify_level_matrix.py                       # all 34 features
python tools/verify_level_matrix.py --only cart,checkout   # one family
```

It resets `/api/solutions` before every delivery, sends that level's payload and
expects a dialog, then sends every weaker level's payload at the stronger level
and expects none. 201 checks, 0 failures on the shipped lab.

For a fast offline pass (no browser) that also proves the cheatsheet and the
`/waf` + `/waf.txt` source pages agree with the WAF, run:

```bash
python tools/check_payloads.py           # full per-feature table
python tools/check_payloads.py --brief   # one line: payload audit: 198 checks, 0 failures
```

`./setup.sh` and `./start.sh` both run the brief audit and print its summary, so
a start-up that says `payload audit: 198 checks, 0 failures` has confirmed the
documented payloads, the WAF ladders and the source pages agree.

It replays the decode stages that happen before filtering: `/coupon` double
URL-decodes, `/wishlist` double-decodes the fragment, `/settings` decodes once.
Skipping those is how a "payload survives the next level" false positive is
born — the filter never saw the raw encoded string.

PHP `Low` is a real signature pass on every page (`script`/`js_uri`/`alert(`),
not a raw mode. `protected.php` and `chat.php` use the full 19/23/26-rule
NovaWAF engine, covered by the NovaWAF section.

### Rule IDs you can compare with your own WAF

`waf.php` ships the same rule ids as CRS, so a bypass that works here works
against a real ModSecurity deployment (and vice versa):

| Rule | Detects | Introduced at |
|---|---|---|
| 941100 | `<script>` tag | Low |
| 941110 | `javascript:` / `vbscript:` URI | Low |
| 941170 | `alert()` call | Low |
| 941180 | `eval()` call | Low |
| 941160 | any inline `on*=` handler | Medium |
| 941150 | `confirm()` call | Medium |
| 941240 | `<svg>` / `<math>` vector | Medium |
| 941161 | `prompt()` call | High |
| 941250 | `<iframe>` tag | High |
| 930100/930110 | `../` traversal / sensitive path | Low |
| 932100/932110 | shell function / interpreter | Low |
| 942100–942230 | UNION/time/stacked SQLi | Low → High |
| 913100 | scanner User-Agent | All |

The engine is an anomaly scorer: every match adds its CRS severity weight
(critical 5, error 4, warning 2) and the request is denied at the CRS default
threshold of 5.
