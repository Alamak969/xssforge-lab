#!/usr/bin/env python3
"""Verify EVERY Nova Shop challenge fires — at a chosen level, with the real
payload for that level (L2/L3 include a WAF, so the payload differs).

    python tools/verify_all.py --level easy
    python tools/verify_all.py --level medium
    python tools/verify_all.py --level hard

Checks the lab's /api/solutions to confirm each execution was recorded.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.solutions import payload_for as _pf  # noqa: E402

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.common.alert import Alert
    from selenium.webdriver.common.by import By
except ImportError:
    sys.exit("selenium not installed: pip install selenium")

# id -> (kind, path, {level: payload}, extra). Payloads come from app.solutions
# (the single source of truth) so the harness always matches the real WAF ladder.
_LEVELS = ("easy", "medium", "hard")


def _p(cid):
    return {lvl: _pf(cid, lvl) for lvl in _LEVELS}


FEATURES = [
    ("search", "get", "/search?q={p}", _p("search"), ""),
    ("news", "get", "/news?q={p}", _p("news"), ""),
    ("contact", "get", "/contact?msg={p}", _p("contact"), ""),
    ("login", "get", "/login?user={p}", _p("login"), ""),
    ("noalert", "get", "/feedback?msg={p}", _p("noalert"), ""),
    ("decode", "get", "/coupon?code={p}", _p("decode"), ""),
    ("nested", "get", "/saved?q={p}", _p("nested"), ""),
    ("cart", "get", "/cart?item={p}", _p("cart"), ""),
    ("checkout", "get", "/checkout?gift={p}", _p("checkout"), ""),
    ("about", "get", "/about?ref={p}", _p("about"), ""),
    ("comments", "post", "/blog/3", _p("comments"), ("text", "/blog/3")),
    ("reviews", "post", "/product/2/review", _p("reviews"), ("text", "/product/2")),
    ("support", "post", "/support", _p("support"), ("text", "/support")),
    ("profile", "frag", "/account#{p}", _p("profile"), ""),
    ("settings", "frag", "/settings#{p}", _p("settings"), ""),
    ("wishlist", "frag", "/wishlist#{p}", _p("wishlist"), ""),
    ("orderlink", "click", "/orders?ref={p}", _p("orderlink"), "#echo a"),
    ("csp-inline", "get", "/csp/inline?q={p}", _p("csp-inline"), ""),
    ("csp-nonce", "get", "/csp/nonce?q={p}", _p("csp-nonce"), ""),
    ("csp-jsonp", "get", "/csp/jsonp?q={p}", _p("csp-jsonp"), ""),
    ("csp-gadget", "get", "/csp/gadget?q={p}", _p("csp-gadget"), ""),
    ("jquery", "frag", "/help#{p}", _p("jquery"), ""),
    ("postmessage", "frag", "/embed#{p}", _p("postmessage"), ""),
    ("csti", "get", "/dashboard?q={p}", _p("csti"), ""),
    ("sanitizer", "get", "/editor?html={p}", _p("sanitizer"), ""),
    ("prototype", "get", "/preferences?__proto__[extra]={p}", _p("prototype"), ""),
    ("chatbot", "pageform", "/assistant", _p("chatbot"), ""),
    ("react", "get", "/react?msg={p}", _p("react"), ""),
    ("vue", "get", "/vue?msg={p}", _p("vue"), ""),
    ("mxss", "get", "/mxss?html={p}", _p("mxss"), ""),
    ("clobber", "click", "/share?note={p}", _p("clobber"), "#shareBtn"),
    ("upload", "upload", "/avatar", _p("upload"), ""),
    ("productimg", "get", "/product/3?image_ids={p}", _p("productimg"), ""),
    ("blind", "post", "/reports", _p("blind"), ("text", "/admin/reports")),
]


def solved(lab):
    try:
        with urllib.request.urlopen(lab.rstrip("/") + "/api/solutions", timeout=5) as r:
            return set(json.load(r).get("solved", []))
    except Exception:
        return set()


def wait_solved(lab, fid, timeout=8.0):
    """Poll until the lab has recorded a firing for `fid`.

    The lab's alert hook beacons to /api/report asynchronously, so a single
    sleep-and-check can race the beacon (page load + payload fire + fetch).
    Polling makes the verifier deterministic instead of flaky.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fid in solved(lab):
            return True
        time.sleep(0.25)
    return False


def dismiss(d):
    try:
        Alert(d).accept()
    except Exception:
        pass


def _cookie_header(driver):
    """The lab session cookie, even when the driver is on about:blank.

    get_cookies() is origin-scoped, so it returns nothing after the harness
    navigates away. CDP exposes the whole profile instead; without this the
    urllib POST uses a fresh session (default level) while the browser is on
    the level under test.
    """
    cookies = []
    try:
        cookies = driver.execute_cdp_cmd("Network.getAllCookies", {}).get("cookies", [])
    except Exception:
        try:
            cookies = driver.get_cookies()
        except Exception:
            cookies = []
    jar = "; ".join("%s=%s" % (c["name"], c["value"]) for c in cookies)
    return {"Cookie": jar} if jar else {}


def deliver(driver, lab, kind, path, payload, extra):
    """Send one payload to one feature (a single verification attempt)."""
    if kind in ("get", "path", "click"):
        driver.get(lab + path.format(p=urllib.parse.quote(payload, safe="%")))
        if kind == "click":
            time.sleep(0.5)
            driver.find_element(By.CSS_SELECTOR, extra).click()
    elif kind == "frag":
        driver.get(lab + path.format(p=payload))
    elif kind == "post":
        field, render = extra
        urllib.request.urlopen(urllib.request.Request(
            lab + path, data=urllib.parse.urlencode({field: payload}).encode(),
            method="POST", headers=_cookie_header(driver)), timeout=5)
        time.sleep(0.3)
        driver.get(lab + render)
    elif kind == "header":
        # payload travels in the User-Agent header (stored/blind sink)
        _field, render = extra
        urllib.request.urlopen(urllib.request.Request(
            lab + path, data=b"", method="POST",
            headers=dict({"User-Agent": payload}, **_cookie_header(driver))), timeout=5)
        time.sleep(0.3)
        driver.get(lab + render)
    elif kind == "pageform":
        driver.get(lab + path)
        time.sleep(0.4)
        driver.find_element(By.CSS_SELECTOR, "input[name=text]").send_keys(payload)
        driver.find_element(By.CSS_SELECTOR, ".chat-form button").click()
    elif kind == "upload":
        b = "----nova"
        body = ("--%s\r\nContent-Disposition: form-data; name=\"avatar\"; "
                "filename=\"a.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n%s\r\n--%s--\r\n"
                % (b, payload, b)).encode()
        urllib.request.urlopen(urllib.request.Request(
            lab + path, data=body, method="POST",
            headers=dict({"Content-Type": "multipart/form-data; boundary=" + b},
                         **_cookie_header(driver))), timeout=5)
        time.sleep(0.3)
        driver.get(lab + "/avatar")
    elif kind == "widget":
        driver.get(lab + path)
        time.sleep(0.5)
        driver.find_element(By.ID, "chat-fab").click()
        time.sleep(0.4)
        driver.find_element(By.ID, "chat-text").send_keys(payload)
        driver.find_element(By.CSS_SELECTOR, "#chat-form button").click()
        time.sleep(1.4)
    time.sleep(1.1)
    dismiss(driver)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", default=os.environ.get(
        "XSSFORGE_LAB_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--level", default="easy", choices=["easy", "medium", "hard"])
    ap.add_argument("--only", default="")
    ap.add_argument("--browser", default="chromium", choices=["chromium", "firefox"])
    args = ap.parse_args()
    lab = args.lab.rstrip("/")
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    if args.browser == "firefox":
        from selenium.webdriver.firefox.options import Options as FFOptions
        from selenium.webdriver.firefox.service import Service as FFService
        opts = FFOptions()
        opts.add_argument("-headless")
        opts.binary_location = "/usr/bin/firefox"
        try:
            opts.set_capability("unhandledPromptBehavior", "ignore")
        except Exception:
            pass
        driver = webdriver.Firefox(
            service=FFService(executable_path="/usr/bin/geckodriver"), options=opts)
    else:
        opts = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage"):
            opts.add_argument(a)
        # Local Debian/Ubuntu uses /usr/bin/chromium. CI (setup-chrome) can point
        # CHROME_BINARY at a matching Chrome so Selenium never mixes versions.
        chrome_binary = os.environ.get("CHROME_BINARY")
        if not chrome_binary and os.path.exists("/usr/bin/chromium"):
            chrome_binary = "/usr/bin/chromium"
        if chrome_binary:
            opts.binary_location = chrome_binary
        driver = webdriver.Chrome(options=opts)
    driver.set_page_load_timeout(20)
    try:
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {
            "source": "window.alert=function(){};window.confirm=function(){return true};window.prompt=function(){return ''};"})
    except Exception:
        pass

    try:
        urllib.request.urlopen(urllib.request.Request(lab + "/api/reset", data=b"",
                                                      method="POST"), timeout=5)
    except Exception:
        pass
    driver.get(lab + "/lab")
    driver.execute_async_script(
        "var cb=arguments[arguments.length-1];"
        "fetch('/level',{method:'POST',headers:{'Content-Type':"
        "'application/x-www-form-urlencoded'},body:'level=%s'})"
        ".then(function(r){cb(r.status)});" % args.level)
    time.sleep(0.6)

    ok = bad = 0
    print("LEVEL: %s" % args.level)
    print("%-12s %-6s %s" % ("FEATURE", "RESULT", "PAYLOAD"))
    print("-" * 80)
    for fid, kind, path, pls, extra in FEATURES:
        if only and fid not in only:
            continue
        payload = pls.get(args.level) or pls.get("all")
        hit = False
        # One retry absorbs a slow CI navigation / beacon without hiding a
        # genuine regression (a broken payload fails both attempts).
        for _attempt in range(2):
            dismiss(driver)
            try:
                driver.get("about:blank")
            except Exception:
                pass
            try:
                deliver(driver, lab, kind, path, payload, extra)
            except Exception:
                dismiss(driver)
            hit = wait_solved(lab, fid)
            if hit:
                break
        print("%-12s %-6s %s" % (fid, "PASS" if hit else "FAIL", str(payload)[:48]))
        ok += hit
        bad += (not hit)

    driver.quit()
    print("-" * 80)
    print("%d passed, %d failed (level %s)" % (ok, bad, args.level))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())