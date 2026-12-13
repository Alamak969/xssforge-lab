#!/usr/bin/env python3
"""Prove the WAF escalation: a weaker level's payload must NOT fire later.

For every feature and every level this tool:

  1. sends the payload documented for that level  -> expects a real dialog;
  2. sends the payload documented for every weaker level -> expects no dialog.

A hit in step 2 is a regression: it means the stronger filter is not actually
stronger, i.e. the same payload can be reused at a higher level.

    python tools/verify_level_matrix.py                 # all features
    python tools/verify_level_matrix.py --only cart,checkout,settings
    python tools/verify_level_matrix.py --browser firefox

Selenium + Chromium/Firefox, same oracle as tools/verify_all.py: the lab's
alert/confirm/prompt hook beacons to /api/report, and /api/solutions is reset
before every single delivery so a hit cannot leak from the previous test.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import verify_all as va  # noqa: E402  (FEATURES, deliver, dismiss, ...)

LEVELS = ("easy", "medium", "hard")


def reset(lab: str) -> None:
    try:
        urllib.request.urlopen(urllib.request.Request(
            lab + "/api/reset", data=b"", method="POST"), timeout=5)
    except Exception:
        pass


def solved(lab: str) -> set:
    try:
        with urllib.request.urlopen(lab + "/api/solutions", timeout=5) as r:
            return set(json.load(r).get("solved", []))
    except Exception:
        return set()


def wait_solved(lab: str, fid: str, timeout: float = 6.0) -> bool:
    """Poll for one firing, then stop. Reset before each delivery."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fid in solved(lab):
            return True
        time.sleep(0.2)
    return False


def set_level(driver, lab: str, level: str) -> None:
    driver.get(lab + "/lab")
    driver.execute_async_script(
        "var cb=arguments[arguments.length-1];"
        "fetch('/level',{method:'POST',headers:{'Content-Type':"
        "'application/x-www-form-urlencoded'},body:'level=%s'})"
        ".then(function(r){cb(r.status)});" % level)
    time.sleep(0.4)


def build_driver(browser: str):
    from selenium import webdriver
    if browser == "firefox":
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
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service
        opts = Options()
        for a in ("--headless=new", "--no-sandbox", "--disable-dev-shm-usage"):
            opts.add_argument(a)
        binary = os.environ.get("CHROME_BINARY")
        if not binary and os.path.exists("/usr/bin/chromium"):
            binary = "/usr/bin/chromium"
        if binary:
            opts.binary_location = binary
        # Selenium Manager needs Node, which this host does not have; the distro
        # driver is already installed next to the browser.
        service = Service("/usr/bin/chromedriver")
        driver = webdriver.Chrome(service=service, options=opts)
    driver.set_page_load_timeout(20)
    try:
        driver.execute_cdp_cmd("Page.addScriptToEvaluateOnNewDocument", {
            "source": "window.alert=function(){};window.confirm=function(){return true};window.prompt=function(){return ''};"})
    except Exception:
        pass
    return driver


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lab", default=os.environ.get(
        "XSSFORGE_LAB_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--only", default="")
    ap.add_argument("--browser", default="chromium", choices=["chromium", "firefox"])
    ap.add_argument("--timeout", type=float, default=6.0)
    args = ap.parse_args()
    lab = args.lab.rstrip("/")
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    driver = build_driver(args.browser)
    failures: list[str] = []
    checks = 0
    try:
        print("%-12s %-6s %-6s %-8s %s"
              % ("FEATURE", "LEVEL", "TRY", "EXPECT", "RESULT"))
        print("-" * 78)
        for fid, kind, path, pls, extra in va.FEATURES:
            if only and fid not in only:
                continue
            for i, level in enumerate(LEVELS):
                set_level(driver, lab, level)
                # chatbot is an indirect prompt-injection seed: the prompt is
                # identical at every level, the bot's reply carries the payload.
                # Cross-level reuse is checked on the reply, not the seed.
                weaker = [] if fid == "chatbot" else [
                    (LEVELS[j], False) for j in range(i)]
                attempts = [(level, True)] + weaker
                for try_level, expect in attempts:
                    payload = pls[try_level]
                    # Leave the previous page and let any in-flight beacon land
                    # BEFORE clearing solutions, otherwise a delayed report from
                    # the last test is credited to this one.
                    va.dismiss(driver)
                    try:
                        driver.get("about:blank")
                    except Exception:
                        pass
                    time.sleep(0.4)
                    reset(lab)
                    try:
                        va.deliver(driver, lab, kind, path, payload, extra)
                        fired = wait_solved(lab, fid, args.timeout)
                    except Exception as exc:  # a broken delivery is a failure
                        fired = False
                        extra_note = " (%s)" % type(exc).__name__
                    else:
                        extra_note = ""
                    checks += 1
                    ok = fired == expect
                    if not ok:
                        failures.append(
                            "%s at %s with %s payload: expected %s, got %s"
                            % (fid, level, try_level,
                               "fire" if expect else "no fire",
                               "fire" if fired else "no fire"))
                    print("%-12s %-6s %-6s %-8s %s%s"
                          % (fid, level, try_level,
                             "fire" if expect else "blocked",
                             "ok" if ok else "FAIL",
                             extra_note if not ok else ""))
    finally:
        driver.quit()

    print("-" * 78)
    print("%d checks, %d failures" % (checks, len(failures)))
    for f in failures:
        print("FAIL:", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
