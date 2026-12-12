# Development and verification

## Verify every challenge actually works

`tools/verify_all.py` drives a real headless browser, delivers the
level-appropriate payload to **every** feature, and confirms the lab recorded an
execution via `/api/solutions`. Payloads come from `app/solutions.py` (single
source of truth), so the harness always matches the WAF ladder.

```bash
.venv/bin/python tools/verify_all.py --level easy      # all features, stage 1
.venv/bin/python tools/verify_all.py --level medium
.venv/bin/python tools/verify_all.py --level hard      # all features, stage 3
.venv/bin/python tools/verify_all.py --level hard --only search,react
```

Expected: `33 passed, 0 failed` at every level. The verifier needs Selenium and
Chromium; install them separately from the Flask runtime:

```bash
.venv/bin/pip install selenium pytest
```

## Tests

```bash
.venv/bin/python -m pytest -q
```

PHP syntax check:

```bash
for f in php-lab/*.php php-lab/pages/*.php; do php -l "$f"; done
```

## Scan every feature automatically

`tools/scan_all.py` drives the XSSForge scanner across every feature. Because
the lab's `alert` hook records each firing canary to `/api/report`, **the `/lab`
scoreboard fills itself as the scanner runs**.

```bash
python tools/scan_all.py --scanner ~/xssforge/xssforge.py
python tools/scan_all.py --scanner ~/xssforge/xssforge.py --only search,csp-inline
python tools/scan_all.py --scanner ~/xssforge/xssforge.py --no-browser   # faster
```

The scanner is run with an interpreter that has its own dependencies
(`requests`, `selenium`…) — the lab's venv only ships Flask, so `scan_all.py`
auto-detects a usable python (a venv next to the scanner, then system
`python3`).

## How detection works

Each page includes `static/lab.js`, which replaces `window.alert` /
`window.confirm` with a version that fires the original dialog **and** POSTs
`{challenge, token, message, fragment}` to `/api/report`. The endpoint joins the
token against the request/response log to reconstruct the raw payload, marks the
feature solved, and the dashboard/challenge page shows the result with an
explanation.

## Notes

- Single-user, no authentication — like DVWA. Local / authorized testing only.
- SQLite state lives in `xssforge-lab.db` (override with `XSSFORGE_LAB_DB`).
- The per-level filters live in `app/filters.py` (server-side) and `app/views.py`
  `_DOM_FILTERS` (client-side sinks). They are intentionally imperfect in
  documented ways so every challenge has a genuine bypass; payloads that beat
  each ladder are in `app/solutions.py`.
- Deletions run to a fixed point: nested tokens such as `<scr<script>ipt>` cannot
  reassemble into a live tag. The WAF matches a URL-decoded copy but renders the
  original value unless a rule fires, so benign percent-encoded prose is not
  corrupted.
