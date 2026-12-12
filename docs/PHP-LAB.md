# PHP lab (port 8002)

The main Flask lab is **XSS-only** and does not emulate PHP. PHP lives in its own
real application: `php-lab/` is a complete **NovaShop Classic** storefront served
by `php -S` (started automatically by `./start.sh` when PHP is installed),
styled like a real shop — home, catalogue, product pages, journal, guestbook,
reviews, support, order tracking, visitor log, staff console and an answers page.

Every page has a **"View this page's source (real PHP)"** panel so you can read
the buggy line. The flaws are real PHP behaviour, not emulation:

[Open the PHP challenge dashboard](http://127.0.0.1:8002/lab.php) while the lab
is running: it lists every sink, filters by category, and turns a card green
when `hook.js` sees a dialog fire on that page (progress is stored per browser).

## Difficulty — Low / Medium / High (like the Flask lab)

The storefront has the same three-stage idea as the `:8000` lab. Pick a level on
the dashboard or on any challenge page; it is stored in a cookie so reloads and
links keep it. The rung changes the *defence category*, not its strength:

| Level | Defence applied to stageable sinks | Bypass family |
|-------|-----------------------------------|---------------|
| Low | the page's original bug (`echo`, `addslashes`, `strip_tags`, raw `$_REQUEST`) | the documented payload |
| Medium | removes `<script>` tags and `javascript:`/`vbscript:` URIs | any event handler, e.g. `<img src=x onerror=confirm(1)>` |
| High | also strips every `on*=` handler and `alert`/`confirm`/`prompt`, plus plugin tags | entities are never decoded: `<iframe srcdoc="&lt;script&gt;parent.eval(atob('…'))&lt;/script&gt;">` |

`handler.php` uses the attribute-specific rung: Low `alert(1)`, Medium
`confirm(1)` (the word `alert` is removed), High `&#97;lert(1)` (the browser
decodes the character reference inside the `onclick` attribute).

Stageable pages: `echo.php`, `sanitize.php`, `strip_tags.php`, `request.php`,
`handler.php`, and the blind `User-Agent` rendered in `admin.php`. Technique
pages keep their single context (PHP_SELF path, `ENT_COMPAT` single-quoted
attribute, `onclick`, LFI) and are labelled **single technique** on the
dashboard. `protected.php` follows the same global level by default, and still
accepts `?level=low|medium|high` explicitly.

| Page | The bug |
|---|---|
| `echo.php?q=` | raw `echo $_GET["q"]` into the results line |
| `self.php/<path>` | `$_SERVER["PHP_SELF"]` into a form `action` |
| `legacy.php?msg=` | `htmlspecialchars(…, ENT_COMPAT)` inside a single-quoted attribute |
| `sanitize.php?msg=` | `addslashes()` used as XSS defence |
| `strip_tags.php?msg=` | allowlist `strip_tags()` keeps whole tags and handlers |
| `request.php?note=` | `$_REQUEST` merges GET + POST + COOKIE |
| `handler.php?msg=` | input becomes an inline `onclick` handler (click to fire) |
| `ua.php` → `admin.php` | blind XSS: the raw `User-Agent` is rendered in the staff console |
| `page.php?page=` | LFI: `include("pages/" . $page . ".php")` → log poisoning |
| `script.php?q=` | live suggestions: the query is interpolated into an inline `<script>`; `</script>` breaks out of it |
| `chat.php` | **Nova Assistant**: a real live chat (session history, intent replies) that renders the shopper's message as HTML behind the hardest WAF |
| `protected.php?level=low` / `medium` / `high` | regex WAF, three real paranoia levels |

The assistant is self-contained — no API key, no network model. It keeps the
conversation in the PHP session, answers order/return/product intents from the
catalogue, and runs `lab_filter_max()` on every message: script tags (open
*and* close), all `on*=` handlers, `alert/confirm/prompt/eval/Function`,
`javascript:`/`vbscript:`, `srcdoc`, `data:text/html` and plugin tags, to a
fixed point. The blind spot is the same one real WAFs have: it inspects bytes
only. `<iframe src=javas&#99;ript:parent[&apos;ale&apos;+&apos;rt&apos;](1)>`
passes the filter and the browser decodes the entity into `javascript:` — the
dialog fires in the hooked parent window.

## WAF demo — levels 1/2/3

`protected.php` runs **NovaWAF**, a ModSecurity/OWASP-CRS-style signature +
**anomaly-scoring** proxy. Every match adds points (critical 5 · error 4 ·
warning 2), input is normalised first (NUL strip, URL-decode, comment/space
folding; level 3 decodes twice), and the request is denied at the CRS default
inbound threshold of **5**. Denies are real **403**s with a transaction id,
matched rule ids, anomaly score and an entry in the **WAF audit log**
(`waf-log.php`). Rule `913100` also denies hostile scanner User-Agents
(sqlmap/nikto/nuclei/nmap/masscan…); Burp and curl stay allowed.

The three levels are **different categories**, not the same blacklist made
stronger:

- **Level 1** covers XSS (`<script>`, JS URIs, `alert()`, `eval()`), SQLi, LFI/RFI,
  RCE, CRLF — but has no event-handler rule → bypass `<svg/onload=confirm(1)>`
- **Level 2** adds every inline `on*=` handler, `confirm()`, SQLi time/stacked
  tricks → bypass with `<iframe srcdoc="&lt;script&gt;prompt(1)&lt;/script&gt;">`
- **Level 3** adds `prompt()`, `data:text/html`, `<object>/<embed>/<base>`,
  `expression()` → bypass by entity-encoding the call:
  `<iframe srcdoc="&lt;script&gt;&#x70;rompt(1)&lt;/script&gt;">`

The hardest real-only chain is **LFI → log poisoning → code execution**:
`ua.php` writes the raw `User-Agent` into `visitors.log.php`; a UA of
`<?php echo '<script>alert(1)</script>'; ?>` becomes executable PHP when
`page.php?page=../visitors.log` includes it out of `pages/`.

```bash
./start.sh                       # also starts the PHP storefront on :8002
open http://127.0.0.1:8002       # NovaShop Classic — real .php sinks
open http://127.0.0.1:8002/answers.php   # every page, URL and payload
```
