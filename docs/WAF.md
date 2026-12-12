# The WAF ladder

Every scenario has three distinct, non-raw filters (Easy / Medium / Hard), so
the same feature needs a different payload per level. Three families cover the
whole lab.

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
