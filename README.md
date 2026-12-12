# XSSForge Lab — "Nova Shop"

A DVWA-style, **XSS-focused**, deliberately-vulnerable web application presented
as a realistic e-commerce site (**Nova Shop**). The challenges hide inside real
features — search, login, cart, blog comments, product reviews, support notes,
profile, settings and more — across three difficulty stages.

> **XSSForge** = the scanner. **XSSForge Lab** = the vulnerable target you scan.
> They are separate projects on purpose — like Burp and DVWA.

> [!WARNING]
> This application is **intentionally insecure**. It has real XSS, WAF-bypass,
> LFI and blind-XSS sinks and no authentication. Run it on `127.0.0.1` only, on a
> machine you own or are authorized to test. Never expose it publicly. See
> [SECURITY.md](SECURITY.md).

## What is inside

- **Realistic shop** — catalogue, product pages and reviews, blog with comments,
  support, working cart, checkout, contact, orders, live chat, profile, settings,
  wishlist, account menu, site-wide search and dark mode.
- **Three-stage WAF ladder per scenario** — signature blacklist → keyword +
  attribute blacklist → handler/function blacklist with double URL-decode. Each
  stage needs a genuinely different payload family. See [docs/WAF.md](docs/WAF.md).
- **Per-scenario stages** — every feature has its own **Stage 1 / 2 / 3**
  control. Technique scenarios (CSP, React/Vue, postMessage, prototype
  pollution, upload…) are labelled **Single technique**.
- **Reflected, stored, DOM, blind and manual XSS** — including a double
  URL-decode coupon, product-image CDN breakout, SVG avatar upload, DOM
  clobbering and an `onclick` order link.
- **CSP bypass family** — `'unsafe-inline'`, static nonce reuse, `'self'` +
  JSONP, and `'self' 'unsafe-eval'` + a script gadget, with real headers.
- **Framework sinks** — React `dangerouslySetInnerHTML`, Vue `v-html`, DOMPurify
  sanitizer/mXSS bypass, using the real libraries.
- **AI assistant** — a markdown-rendering LLM-style chatbot modelling insecure
  output handling and indirect prompt injection.
- **Scoring, flags and a dashboard** at `/lab`; a request/response viewer, a
  payload playground, and a **"why didn't my payload fire?"** WAF feedback panel.
- **Real PHP storefront on port 8002** — separate `php-lab/` with real PHP sinks
  and NovaWAF (CRS-style anomaly scoring, 403s, audit log). See
  [docs/PHP-LAB.md](docs/PHP-LAB.md).
- **Verification tooling** — headless-browser verification of all 33 scenarios
  at every level, plus scanner integration. See
  [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Screenshots

| Shop | Challenge dashboard | PHP WAF |
|------|---------------------|---------|
| ![Nova Shop home](docs/screenshots/home.png) | ![Lab dashboard](docs/screenshots/lab.png) | ![NovaWAF block](docs/screenshots/php-waf.png) |

| PHP challenge dashboard | |
|-------------------------|---|
| ![PHP challenge dashboard](docs/screenshots/php-dashboard.png) | Twelve real PHP sinks with per-browser, per-level progress at `http://127.0.0.1:8002/lab.php`. |
| ![Nova Assistant](docs/screenshots/php-chat.png) | **Nova Assistant** — a real live chat with session history and the hardest WAF, at `http://127.0.0.1:8002/chat.php`. |

## Quick start (no Docker)

`pip install` on modern Debian/Ubuntu/Kali is blocked by **PEP 668**
(`externally-managed-environment`), so the lab installs into its own virtualenv:

```bash
git clone https://github.com/Alamak969/xssforge-lab.git
cd xssforge-lab
./setup.sh            # one time: creates .venv and installs requirements
./start.sh            # Flask lab on http://127.0.0.1:8000 (quiet by default)
./start.sh --verbose  # show every request in the console again
```

**Windows** — same lab, same WAF levels, no WSL or Docker needed:

```bat
git clone https://github.com/Alamak969/xssforge-lab.git
cd xssforge-lab
setup.bat            :: one time: creates .venv and installs requirements
start.bat            :: Flask lab on http://127.0.0.1:8000 (quiet by default)
start.bat --verbose  :: show every request in the console
```

Requirements: Python 3.12+ from [python.org](https://www.python.org/downloads/)
(tick *Add python.exe to PATH*). `php` is optional — if `php.exe` is on `PATH`
(e.g. XAMPP/Laragon), `setup.bat`/`start.bat` also bring up the real PHP
storefront on `http://127.0.0.1:8002`.

`start.bat` is double-click friendly: if the lab is already running it just
opens the browser, and if another program owns port 8000 it prints a clear
message instead of a Python stack trace. Use `XSSFORGE_LAB_PORT=8001` (or
`set XSSFORGE_LAB_PORT=8001`) to move it.

Manual (any OS):

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip
.venv/bin/python run.py                       # Windows: .venv\Scripts\python
```

## Open the same lab from Windows and Linux

Run it once and open it from either OS — like DVWA on a shared host. Bind all
interfaces instead of loopback:

```bash
./start.sh --lan                      # Linux/macOS/WSL: 0.0.0.0:8000 + :8002
start.bat --lan                       # Windows: 0.0.0.0:8000 + :8002
```

`--lan` shares **both** servers: Flask on `:8000` and the PHP storefront on
`:8002` (a stale loopback-only `php -S` from an earlier start is replaced).
The banner then prints every address the other OS can use, e.g.
`reachable from Windows/Linux: http://192.168.1.20:8000` — open that URL from
the other machine, and the PHP storefront at `http://192.168.1.20:8002`.

- Firewall: allow TCP 8000/8002 once. On Linux:
  `sudo ufw allow 8000/tcp && sudo ufw allow 8002/tcp`
  (`sudo firewall-cmd --add-port=8000/tcp --add-port=8002/tcp --permanent` on
  Fedora/RHEL). On Windows accept the Defender prompt, or run
  `netsh advfirewall firewall add rule name="XSSForgeLab" dir=in action=allow protocol=TCP localport=8000,8002`.
- Overrides if you do not want the pair shared: `XSSFORGE_LAB_HOST` (Flask) and
  `XSSFORGE_PHP_HOST` (PHP) take any bind address, e.g.
  `XSSFORGE_PHP_HOST=127.0.0.1 ./start.sh --lan` keeps PHP local.
- WSL2: `./start.sh --lan` inside WSL is reachable from Windows at
  `http://localhost:8000` with no extra setup.
- **PHP challenges on `:8002` follow whatever host you opened**: the dashboard
  links, the "← Lab" link and the execution beacon all point back at
  `http://<same-host>:8000`, so alerts fired from the PHP storefront are still
  recorded by the Flask lab when you browse from the other OS. Set
  `XSSFORGE_FLASK_URL=http://192.168.1.20:8000` to pin it explicitly.
  PHP challenge progress itself is per-browser `localStorage`, so each browser
  (Windows Chrome, Linux Firefox) keeps its own green cards.
- Progress lives in `xssforge-lab.db` **per running instance**. Share one
  server (one DB, one scoreboard) instead of running two copies side by side;
  `XSSFORGE_LAB_DB` can point at a shared path if you really need to.

### Changing networks (no IP to edit)

Nothing in the lab stores an address. Every link, beacon and scanner target is
derived from the host the browser/scanner actually used, so a new Wi-Fi, hotspot
or VPN only means opening a new URL:

- Run `--lan` once; the server listens on all interfaces and keeps working when
  the IP changes.
- Open `/urls` (linked from the footer and the lab dashboard) — it recomputes
  the machine's current IPv4/IPv6 addresses on every request and lists both the
  Flask and PHP URLs.
- Tools take the target from `XSSFORGE_LAB_URL`, e.g.
  `XSSFORGE_LAB_URL=http://192.168.0.114:8000 python3 tools/verify_all.py`,
  so nothing needs editing when the network changes.
- `XSSFORGE_FLASK_URL` / `XSSFORGE_PHP_URL` exist only to pin a URL if you use a
  reverse proxy; leave them unset for normal LAN use.

The lab is deliberately vulnerable: `--lan` defaults stay opt-in, so use it
only on a trusted network.

`./start.sh` also starts the real PHP storefront on `http://127.0.0.1:8002`
when `php` is installed, and restarts a stale instance of this checkout if port
8000 is already held by it. The Windows launcher skips the stale-instance kill
(port ownership is not inspectable the same way) and opens the running lab
instead.

## Docker

```bash
docker compose up --build   # binds 127.0.0.1:8000 only
```

## Documentation

- [Challenge map](docs/CHALLENGES.md) — every ID, feature, URL and per-stage vector.
- [WAF ladder](docs/WAF.md) — how the three filter families work.
- Verify the claim mechanically: `python tools/waf_audit.py --php --live
  http://127.0.0.1:8000` checks all 99 Flask combinations, the four PHP
  ladders, the real NovaWAF engine and the live sinks (see below).
- [PHP lab](docs/PHP-LAB.md) — real PHP sinks and the NovaWAF levels.
- [Development](docs/DEVELOPMENT.md) — tests, headless verification, scanner integration.

## Using it with the XSSForge scanner

```bash
# beginner/intermediate — scanner confirms with --browser
python3 xssforge.py -u 'http://127.0.0.1:8000/search?q=x' --authorized --browser --first-hit

# stored — post a comment, then scan the render page
python3 xssforge.py -u 'http://127.0.0.1:8000/blog/3' --authorized --browser --first-hit
```

Every canary the scanner fires appears in the lab's *Detected executions* log
with the exact payload it sent.

## Notes

- Single-user, no authentication — like DVWA. Local / authorized testing only.
- SQLite state lives in `xssforge-lab.db` (override with `XSSFORGE_LAB_DB`).
- Filters live in `app/filters.py` and `app/views.py`; payloads live in
  `app/solutions.py`. They are intentionally imperfect in documented ways so
  every challenge has a genuine bypass.

## License

[MIT](LICENSE) © 2026 Alamak969
