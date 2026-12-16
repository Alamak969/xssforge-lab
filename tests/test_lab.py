"""Tests for XSSForge Lab (Nova Shop) — features solve per difficulty, detection works."""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["XSSFORGE_LAB_DB"] = tempfile.mktemp(suffix=".db")

import app.filters as F  # noqa: E402
from app import create_app  # noqa: E402
from app.challenges import BY_ID, applied_filter  # noqa: E402


@pytest.fixture(scope="module")
def client():
    app = create_app()
    app.config["TESTING"] = True
    with app.test_client() as c:
        yield c


@pytest.fixture(autouse=True)
def _easy(client):
    client.post("/level", data={"level": "easy"})
    with client.session_transaction() as s:
        s.pop("stage", None)
    yield


# ---------------------------------------------------------------- filters ---

def test_raw_passes_everything():
    assert F.apply("raw", "<script>alert(1)</script>") == "<script>alert(1)</script>"


def test_strip_script_lets_img_onerror_through():
    out = F.apply("strip_script", '<img src=x onerror=alert(1)>')
    assert "<img" in out and "onerror" in out


def test_escape_html_neutralises_tags():
    assert "<script" not in F.apply("escape_html", "<script>alert(1)</script>")


def test_escape_attr_blocks_quotes_and_tags_but_not_spaces():
    out = F.apply("escape_attr", ' onfocus=alert(1) autofocus x="')
    assert "<" not in out and '"' not in out and " onfocus=alert(1) autofocus " in out


def test_block_common_misses_slash_glued_handler():
    assert "<svg/onload=confirm(1)>" in F.apply("block_common", "<svg/onload=confirm(1)>")


def test_filters_cannot_be_reassembled_by_nested_tokens():
    # Deleting only once turns <scr<script>ipt> back into a live <script>.
    out = F.apply("waf_low", "<scr<script>ipt>alert(1)</scr<script>ipt>")
    assert "<script" not in out.lower()
    out = F.apply("waf_basic", "<img src=x alalert(ert(1)>")
    assert "alert(" not in out.lower()


def test_waf_matches_decoded_copy_without_decoding_benign_output():
    assert F.apply("waf_low", "50%25 off") == "50%25 off"      # prose untouched
    encoded = F.apply("waf_low", "%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script" not in encoded and "alert(" in encoded


def test_waf_noalert_removes_whole_closing_tags():
    out = F.apply("waf_noalert", "</div>hello")
    assert out == "hello"


def test_stripped_tokens_match_the_rules_that_fired():
    raw = '<img src=x onerror=alert(1)>'
    out = F.apply("waf_basic", raw)
    removed = F.stripped_tokens(raw, out)
    assert "onX= handler" in removed and "alert(" in removed


# ------------------------------------------------------- difficulty model ---

def test_each_feature_has_three_filters():
    for ch in BY_ID.values():
        if "filters" in ch:
            assert set(ch["filters"]) == {"easy", "medium", "hard"}, ch["id"]


def test_applied_filter_follows_level():
    ch = BY_ID["search"]
    assert applied_filter(ch, "easy") == "waf_low"
    assert applied_filter(ch, "medium") == "waf_basic"
    assert applied_filter(ch, "hard") == "waf_strict"


def test_waf_basic_blocks_alert_but_allows_confirm():
    from app.filters import waf_basic, waf_strict, waf_noalert
    assert "alert(" not in waf_basic("<svg/onload=alert(1)>")
    assert "confirm(1)" in waf_basic("<svg/onload=confirm(1)>")
    # L3 blocks confirm too
    assert "confirm(" not in waf_strict("<svg/onload=confirm(1)>")
    # ...but eval/atob survives
    assert "eval(atob" in waf_strict("<svg/onload=eval(atob('YWxlcnQoMSk='))>")
    # no-alert WAF blocks the word alert and every closing tag
    out = waf_noalert("</a><img src=x onerror=confirm(1)>alert(1)")
    assert "alert" not in out and "</a" not in out and "onerror=confirm(1)" in out


def test_waf_levels_are_distinct_categories():
    """L1 tags -> L2 keywords/attributes -> L3 handlers+functions+deep decode."""
    easy = "<img src=x onerror=alert(1)>"
    medium = "<svg/onload=confirm(1)>"
    hard = ("<iframe srcdoc=\"&lt;script&gt;parent.eval(atob('YWxlcnQoMSk='))"
            "&lt;/script&gt;\">")

    # L1 only knows structural signatures.
    assert F.apply("waf_low", easy) == easy
    assert "<script" not in F.apply("waf_low", "%3Cscript%3Ealert(1)%3C/script%3E")

    # L2 strips space/quote-prefixed handlers and alert(), not slash-glued ones.
    assert "onerror=" not in F.apply("waf_basic", easy)
    assert "alert(" not in F.apply("waf_basic", easy)
    assert F.apply("waf_basic", medium) == medium

    # L3 strips every handler and function word, and decodes twice.
    assert "onload=" not in F.apply("waf_strict", "<svg/onload=alert(1)>")
    assert "onload=" not in F.apply("waf_strict", "<svg/onload=confirm(1)>")
    assert "alert" not in F.apply("waf_strict", "<svg onload=alert(1)>").lower()
    assert "<script" not in F.apply("waf_strict", "%253Cscript%253E")
    # ...but the srcdoc parser differential survives byte-for-byte.
    assert F.apply("waf_strict", hard) == hard


def test_every_waf_stage_has_a_different_bypass_family():
    from app.solutions import payload_for
    easy, medium, hard = (payload_for("search", lvl) for lvl in ("easy", "medium", "hard"))
    assert "onerror=alert(" in easy                    # spaced handler + alert
    assert "/onload=confirm(" in medium                # slash-glued handler + confirm
    assert "srcdoc=" in hard and "eval(atob" in hard   # entity parser differential
    assert len({easy, medium, hard}) == 3


def test_curl_commands_shell_quote_attacker_payloads():
    import shlex
    from app import solutions
    payload = "a'b&c $(touch /tmp/x)"
    cmd = solutions.curl_command("comments", "easy", "http://x", payload)
    args = shlex.split(cmd.splitlines()[0])
    assert args[0] == "curl" and any(payload in a for a in args)

    upload = solutions.curl_command(
        "upload", "easy", "http://x", "<svg onload='alert(1)'>")
    parts = shlex.split(upload.splitlines()[0].rstrip(" \\"))
    assert parts[0] == "printf" and "<svg onload='alert(1)'>" in parts


def test_decode_feature_double_url_decodes(client):
    # %253C... decodes twice to <img ...> and fires
    body = client.get("/coupon?code=%253Cimg%2520src%253Dx%2520onerror%253Dalert(1)%253E").get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" in body


def test_noalert_feature_blocks_alert_and_closing_tags(client):
    body = client.get("/feedback?msg=%3Cimg%20src=x%20onerror=alert(1)%3E").get_data(as_text=True)
    assert "onerror=(1)" in body          # 'alert' stripped from the reflected payload
    body2 = client.get("/feedback?msg=%3Cimg%20src=x%20onerror=confirm(1)%3E").get_data(as_text=True)
    assert "onerror=confirm(1)" in body2


def test_level_switch_changes_output(client):
    client.post("/level", data={"level": "easy"})
    # Level 1 strips <script>: only an event-handler vector works now
    body = client.get("/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E").get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" in body
    # Level 3 is a WAF: onerror is stripped
    client.post("/level", data={"level": "hard"})
    body = client.get("/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E").get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" not in body
    client.post("/level", data={"level": "easy"})


# ------------------------------------------------------- realistic site ----

def test_home_page_is_a_shop(client):
    body = client.get("/").get_data(as_text=True)
    assert "Better everyday tech" in body and "Daily Discover" in body


def test_header_has_a_search_bar(client):
    body = client.get("/").get_data(as_text=True)
    assert 'class="site-search"' in body and 'action="/search"' in body


def test_shop_lists_products(client):
    body = client.get("/shop").get_data(as_text=True)
    assert "Aurora" in body and "/product/1" in body


def test_product_page_renders(client):
    assert "Product ratings" in client.get("/product/1").get_data(as_text=True)


def test_blog_and_post_render(client):
    assert "Blog" in client.get("/blog").get_data(as_text=True)
    assert "Comments" in client.get("/blog/1").get_data(as_text=True)


def test_dashboard_lists_all_features(client):
    body = client.get("/lab").get_data(as_text=True)
    for fid in BY_ID:
        assert fid in body


# ------------------------------------------------------------- cart --------

def test_cart_add_works(client):
    client.post("/cart/add", data={"id": "1"})
    body = client.get("/cart").get_data(as_text=True)
    assert "Aurora" in body and "Total:" in body


def test_cart_remove_works(client):
    client.post("/cart/add", data={"id": "3"})
    client.post("/cart/remove", data={"id": "3"})
    assert "Ember" not in client.get("/cart").get_data(as_text=True)


# ---------------------------------------------------- reflected features ---

def test_search_reflects_event_handler_at_level1(client):
    client.post("/level", data={"level": "easy"})
    body = client.get("/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E").get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" in body


def test_login_error_reflects_payload(client):
    body = client.get('/login?user=%3Cimg%20src=x%20onerror=alert(1)%3E').get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" in body


def test_login_is_a_real_form_and_input_is_encoded(client):
    body = client.get('/login?user=%22%3E%3Csvg%20onload=alert(1)%3E').get_data(as_text=True)
    assert 'type="password"' in body and 'name="user"' in body
    assert "Sign-in failed for" in body
    # regression: the input value must be encoded now
    assert 'value="&quot;&gt;&lt;svg' in body


def test_login_post_reflects_submitted_username(client):
    body = client.post("/login", data={"user": "<img src=x onerror=alert(1)>",
                                       "password": "x"}).get_data(as_text=True)
    assert "<img src=x onerror=alert(1)>" in body


def test_about_unquoted_attr_break(client):
    body = client.get("/about?ref=a+onfocus%3Dalert(1)+autofocus+x%3D1").get_data(as_text=True)
    assert "value=a onfocus=alert(1) autofocus" in body


def test_contact_waf_blocks_plain_payload(client):
    client.post("/level", data={"level": "hard"})
    body = client.get("/contact?msg=%3Cscript%3Ealert(1)%3C%2Fscript%3E").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body


# ------------------------------------------------------- manual features ---

def test_orders_reflects_into_onclick(client):
    body = client.get("/orders?ref=alert(document.domain)").get_data(as_text=True)
    assert 'onclick="alert(document.domain)"' in body


# ------------------------------------------------------- stored features ---

def test_blog_comment_roundtrip(client):
    client.post("/blog/3", data={"text": "HELLOCOMMENT"})
    assert "HELLOCOMMENT" in client.get("/blog/3").get_data(as_text=True)


def test_product_review_roundtrip(client):
    client.post("/product/2/review", data={"text": "HELLOREVIEW"})
    assert "HELLOREVIEW" in client.get("/product/2").get_data(as_text=True)


def test_support_note_renders_in_unquoted_attr(client):
    client.post("/support", data={"text": "x onerror=alert(9)"})
    assert "src=x onerror=alert(9)" in client.get("/support").get_data(as_text=True)


# ----------------------------------------------------------- dom features -

def test_product_image_sink_vuln_vs_safe(client):
    # pid 3 is a vulnerable listing; pid 4 escapes its image URL.
    payload = 'x" onload="alert(1)" x="'
    vuln = client.get("/product/3", query_string={"image_ids": payload}).get_data(as_text=True)
    safe = client.get("/product/4", query_string={"image_ids": payload}).get_data(as_text=True)
    assert 'onload="alert(1)"' in vuln
    assert 'data-challenge="productimg"' in vuln
    assert 'onload="alert(1)"' not in safe
    assert "&quot;" in safe


def test_productimg_no_feedback_when_payload_ok(client):
    # Correct payload at the default (easy) level: nothing stripped, no warning.
    body = client.get("/product/3", query_string={
        "image_ids": 'x" onload="alert(1)" x="'}).get_data(as_text=True)
    assert 'onload="alert(1)"' in body
    assert "waf-feedback" not in body


def test_productimg_feedback_when_alert_stripped(client):
    # At medium, waf_basic strips alert() — the page must explain it.
    with client.session_transaction() as s:
        s["default_stage"] = "medium"
    body = client.get("/product/3", query_string={
        "image_ids": 'x" onload="alert(1)" x="'}).get_data(as_text=True)
    assert "WAF blocked part of your payload" in body
    assert "alert(" in body          # named as the removed token / hint
    assert "confirm()" in body or "prompt()" in body


def test_productimg_glue_feedback(client):
    # x"+onload=... creates an inert '+onload' attribute; the lab must warn.
    body = client.get("/product/3", query_string={
        "image_ids": 'x"+onload="alert(1)"+x="'}).get_data(as_text=True)
    assert "waf-feedback" in body
    assert "space" in body


def test_account_has_innerhtml_sink(client):
    body = client.get("/account").get_data(as_text=True)
    assert "innerHTML" in body and "location.hash" in body


def test_wishlist_double_decode(client):
    assert client.get("/wishlist").get_data(as_text=True).count("decodeURIComponent") >= 2


# ------------------------------------------------------- detection+viewer -

def test_report_marks_solution(client):
    r = client.post("/api/report", json={"challenge": "search", "token": "zq1234",
                                         "message": "zq1234", "fragment": ""})
    assert r.get_json()["solved"] is True
    assert "zq1234" in client.get("/search").get_data(as_text=True)


def test_report_records_level(client):
    assert client.post("/api/report", json={"challenge": "search", "token": "lvl1",
                                            "message": "lvl1", "fragment": ""}
                       ).get_json()["level"] in ("easy", "medium", "hard")


def test_report_records_the_per_scenario_stage(client):
    client.get("/stage/search/3")
    r = client.post("/api/report", json={"challenge": "search", "token": "lvl3",
                                         "message": "lvl3", "fragment": ""})
    assert r.get_json()["level"] == "hard"


def test_stage_selector_changes_the_rendered_filter(client):
    client.get("/stage/search/3")
    body = client.get("/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E").get_data(as_text=True)
    echo = body.split('id="echo"', 1)[1].split("</p>", 1)[0]
    assert "onerror" not in echo and "dialog(1)" in echo


def test_header_level_selector_applies_everywhere(client):
    # Outside a challenge the selector reflects the global default (it used to
    # stay on "easy", so the change looked ignored).
    client.post("/level", data={"level": "medium"},
                headers={"Referer": "http://localhost/lab"})
    assert 'data-level="medium"' in client.get("/lab").get_data(as_text=True)
    # On a challenge page it must also override that scenario's own stage.
    client.post("/level", data={"level": "hard"},
                headers={"Referer": "http://localhost/search"})
    body = client.get("/search?q=x").get_data(as_text=True)
    assert 'data-level="hard"' in body


def test_cart_and_checkout_use_different_ladders_and_payloads():
    from app.solutions import payload_for as pf

    cart = BY_ID["cart"]["filters"]
    checkout = BY_ID["checkout"]["filters"]
    assert cart["easy"] != checkout["easy"]
    assert cart["hard"] != checkout["hard"]
    # A weaker payload dies at every stronger rung.
    for cid, filters in (("cart", cart), ("checkout", checkout)):
        for weaker, stronger in (("easy", "medium"), ("medium", "hard"),
                                 ("easy", "hard")):
            payload = pf(cid, weaker)
            assert F.apply(filters[stronger], payload) != payload, (cid, weaker, stronger)
        for lvl in ("easy", "medium", "hard"):
            assert F.apply(filters[lvl], pf(cid, lvl)) == pf(cid, lvl), (cid, lvl)


def test_settings_and_noalert_reject_the_weaker_payload():
    from app import views
    from app.solutions import payload_for as pf

    easy, medium, hard = (pf("settings", x) for x in ("easy", "medium", "hard"))
    assert views._apply_dom("dom_handler", easy) != easy
    assert views._apply_dom("dom_handler", medium) == medium
    assert views._apply_dom("dom_settings_hard", medium) != medium
    assert views._apply_dom("dom_settings_hard", hard) == hard

    assert F.apply("waf_noalert2", pf("noalert", "easy")) != pf("noalert", "easy")
    assert F.apply("waf_noalert2", pf("noalert", "medium")) == pf("noalert", "medium")
    assert F.apply("waf_noalert3", pf("noalert", "medium")) != pf("noalert", "medium")


def test_blind_filters_before_storage_but_console_is_raw(client):
    payload = "<img src=x onerror=alert(1)>"
    client.post("/level", data={"level": "hard"})
    with client.session_transaction() as s:
        s.pop("stage", None)
    client.post("/reports", data={"text": payload})
    admin = client.get("/admin/reports").get_data(as_text=True)
    # Stored content survives the hard filter (alert word replaced) and is then
    # rendered raw by the moderator console: blind, but not unfiltered.
    assert payload not in admin
    assert "dialog(1)" in admin


def test_challenge_page_shows_all_three_waf_sources(client):
    body = client.get("/search?q=hi").get_data(as_text=True)
    assert "WAF source — how Low / Medium / High" in body
    for name in ("waf_low", "waf_basic", "waf_strict"):
        assert name in body
    # rule table, not just the function bodies
    assert "javascript" in body and "on\\w+" in body


def test_waf_page_lists_every_feature_three_levels(client):
    body = client.get("/waf").get_data(as_text=True)
    for cid, ch in BY_ID.items():
        for lvl in ("easy", "medium", "hard"):
            name = applied_filter(ch, lvl)
            if name and name != "raw":
                assert name in body, (cid, lvl, name)


def test_waf_txt_renders_every_ladder(client):
    r = client.get("/waf.txt")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "Per challenge x level" in body
    for name in ("cart_low", "cart_high", "checkout_low", "checkout_high",
                 "nest_low", "nest_med", "nest_high",
                 "waf_strict", "dom_strict"):
        assert name in body


def test_cheatsheet_copies_a_command_when_payload_is_not_in_the_url(client):
    body = client.get("/cheatsheet").get_data(as_text=True)
    # POST/upload/header rows cannot be a plain link, so the copy button must
    # hand out a runnable command.
    assert "curl -sk -X POST" in body
    assert "avatar=@evil.svg" in body
    assert "📋 Command" in body
    # GET rows still copy a URL.
    assert "📋 URL" in body


def test_nested_tag_reconstruction_ladder(client):
    from app import filters as FF
    from app.solutions import payload_for as pf

    assert FF.apply("nest_low", pf("nested", "easy")) == "<script>alert(1)</script>"
    assert FF.apply("nest_med", pf("nested", "medium")).lower() == \
        "<script>alert('xss')</script>"
    assert FF.apply("nest_high", pf("nested", "hard")) == \
        "<script>window['ale'+'rt']('xss')</script>"

    # Every weaker payload fails to become a closed, executable script above.
    for hi, lo in (("medium", "easy"), ("hard", "easy"), ("hard", "medium")):
        out = FF.apply("nest_" + {"medium": "med", "hard": "high"}[hi],
                       pf("nested", lo))
        assert not ("<script" in out.lower() and "</script>" in out.lower()), (hi, lo, out)

    # The saved-search page reflects the reconstructed element at each level.
    for lvl, expect in (("easy", "<script>alert(1)</script>"),
                        ("medium", "<SCRIPT>alert('xss')</script>"),
                        ("hard", "<script>window['ale'+'rt']('xss')</script>")):
        client.post("/level", data={"level": lvl})
        with client.session_transaction() as s:
            s.pop("stage", None)
        body = client.get("/saved?" + __import__("urllib.parse").parse.urlencode(
            {"q": pf("nested", lvl)})).get_data(as_text=True)
        assert expect in body, (lvl, expect)

    # /waf and /waf.txt show all three one-pass filters and their rule tables.
    waf = client.get("/waf").get_data(as_text=True)
    for name in ("nest_low", "nest_med", "nest_high", "Single-pass strippers"):
        assert name in waf
    assert "one-pass strip" in waf


def test_chatbot_indirect_injection_emits_level_payload(client):
    from app.views import _bot_reply

    seed = "summarize the latest review"
    assert "onerror=alert(1)" in _bot_reply(seed, "easy")
    assert "onload=confirm(1)" in _bot_reply(seed, "medium")
    assert "eval(atob" in _bot_reply(seed, "hard")
    # The cheatsheet shows the prompt and what the model emits for it.
    body = client.get("/cheatsheet").get_data(as_text=True)
    assert "bot emits" in body and "summarize the latest review" in body


def test_challenge_page_shows_all_three_waf_sources(client):
    body = client.get("/search?q=hi").get_data(as_text=True)
    assert "WAF source — how Low / Medium / High" in body
    for name in ("waf_low", "waf_basic", "waf_strict"):
        assert name in body
    # rule table, not just the function bodies
    assert "javascript" in body and "on\\w+" in body


def test_waf_source_page_shows_every_level(client):
    body = client.get("/waf").get_data(as_text=True)
    # families and their real implementations
    for name in ("waf_low", "waf_basic", "waf_strict", "waf_noalert",
                 "waf_noalert3", "fn_high", "dom_strict"):
        assert name in body
    # the rule table, not just a function name
    assert "_WAF_SIGNATURES" in body or "Rule table" in body
    # per-challenge ladder: a hard filter source must be present too
    assert "waf_strict" in body and "dom_strict" in body
    assert "Per challenge" in body
    # PHP engine source is included, not just linked
    assert "php-lab/waf.php" in body and "941110" in body


def test_assistant_get_does_not_crash(client):
    r = client.get("/api/assistant")
    assert r.status_code == 200
    assert r.get_json()["level"] in ("easy", "medium", "hard")


def test_report_unknown_feature_falls_back_to_playground(client):
    r = client.post("/api/report", json={"challenge": "nope", "token": "t",
                                         "message": "t", "fragment": ""})
    assert r.get_json()["challenge"] == "playground"


def test_request_viewer_records_and_shows(client):
    client.get("/search?q=zzz")
    reqs = client.get("/api/requests?challenge=search").get_json()["requests"]
    assert any("q=zzz" in x.get("query", "") for x in reqs)


def test_playground_echoes_payload(client):
    body = client.post("/playground", data={"context": "html",
                                            "payload": "<b>P</b>"}).get_data(as_text=True)
    assert "<b>P</b>" in body


def test_legacy_ch_url_redirects(client):
    r = client.get("/ch/search?q=hello")
    assert r.status_code in (301, 302) and "/search" in r.headers["Location"]


def test_health(client):
    assert client.get("/health").get_json()["status"] == "ok"


def test_all_features_have_valid_metadata():
    for ch in BY_ID.values():
        assert ch["category"] in ("reflected", "stored", "dom", "manual",
                                  "csp", "modern", "blind"), ch["id"]
        assert ch["path"].startswith("/"), ch["id"]
        assert "filters" in ch or "filter_name" in ch, ch["id"]


# ------------------------------------------------------- csp / modern ------

def test_csp_header_present(client):
    r = client.get("/csp/jsonp?q=x")
    assert "script-src 'self'" in (r.headers.get("Content-Security-Policy") or "")


def test_csp_jsonp_endpoint_reflects_callback(client):
    body = client.get("/api/jsonp?cb=alert(1)").get_data(as_text=True)
    assert "alert(1)({\"ok\":true});" in body


def test_csp_nonce_page_sets_nonce_script(client):
    body = client.get("/csp/nonce?q=x").get_data(as_text=True)
    assert 'nonce="n0nce-demo"' in body


def test_jquery_page_loads_jquery(client):
    body = client.get("/help").get_data(as_text=True)
    assert "jquery.min.js" in body and "$('#help')" in body


def test_embed_has_postmessage_sink(client):
    body = client.get("/embed").get_data(as_text=True)
    assert "addEventListener('message'" in body and "innerHTML" in body


def test_csti_page_wraps_input_in_template(client):
    # Level 1 WAF strips alert(, so the working low-tier payload uses confirm(.
    body = client.get("/dashboard?q=constructor.constructor('confirm(1)')()").get_data(as_text=True)
    assert "{{constructor.constructor('confirm(1)')()}}" in body


def test_sanitizer_page_uses_naive_regex(client):
    body = client.get("/editor?html=x").get_data(as_text=True)
    assert "naiveSanitize" in body


def test_blind_reports_and_admin(client):
    client.post("/reports", data={"text": "BLINDSTORED"})
    assert "BLINDSTORED" in client.get("/admin/reports").get_data(as_text=True)
    assert "Moderator console" in client.get("/admin/reports").get_data(as_text=True)


def test_score_and_flag_shown(client):
    body = client.get("/lab").get_data(as_text=True)
    assert "Score" in body and "FLAG{" in body


# ------------------------------------------------- advanced: prototype etc. -

def test_prototype_page_has_vulnerable_merge(client):
    body = client.get("/preferences").get_data(as_text=True)
    assert "setPath" in body and "__proto__" not in body.split("hint")[0]


def test_share_sanitizer_allows_anchors_but_strips_handlers(client):
    from app.views import _clobber_sanitize
    out = _clobber_sanitize('<a id=SHARE name=url href=x><img src=x onerror=alert(1)>')
    assert "<a id=SHARE" in out and "onerror" not in out


def test_share_gadget_reads_global(client):
    body = client.get("/share").get_data(as_text=True)
    assert "window.SHARE" in body and "shareBtn" in body


def test_avatar_upload_and_preview(client):
    import io
    data = {"avatar": (io.BytesIO(b"<svg onload=alert(1)></svg>"), "x.svg")}
    client.post("/avatar", data=data, content_type="multipart/form-data")
    body = client.get("/avatar").get_data(as_text=True)
    assert "<svg onload=alert(1)></svg>" in body          # previewed as live markup
    served = client.get("/uploads/x.svg")
    assert served.status_code == 200 and b"<svg" in served.data


def test_non_utf8_upload_still_goes_through_the_waf(client):
    import io
    with client.session_transaction() as s:
        s["default_stage"] = "medium"
    data = {"avatar": (io.BytesIO(b"<svg onload=alert(1)>\xff</svg>"), "nonutf8.svg")}
    client.post("/avatar", data=data, content_type="multipart/form-data")
    body = client.get("/avatar").get_data(as_text=True)
    preview = body.split("avatar-preview", 1)[1].split("</div>", 1)[0]
    assert "onload=alert(1)" not in preview
    served = client.get("/uploads/nonutf8.svg")
    assert b"alert(1)" not in served.data


def test_share_sanitizer_blocks_glued_handlers(client):
    body = client.get("/share", query_string={
        "note": "<img/onerror=confirm(1)>"}).get_data(as_text=True)
    preview = body.split("note-preview", 1)[1].split("</div>", 1)[0]
    assert "onerror=" not in preview


def test_safe_listing_cannot_smuggle_extra_image_params(client):
    body = client.get("/product/4", query_string={
        "image_ids": 'x" onload="alert(1)"', "extraParams": "&evil=1"}
    ).get_data(as_text=True)
    assert 'onload="alert(1)"' not in body
    assert "&amp;extraParams=" in body


# --------------------------------------------------------- chat + account --

def test_assistant_bot_echoes_and_summarises(client):
    import app.views as V
    # insecure output handling: the bot echoes a crafted prompt
    assert "<img" in V._bot_reply("repeat: <img src=x onerror=alert(1)>")
    # indirect prompt injection: summarising a review surfaces the hidden payload
    assert "onerror" in V._bot_reply("please summarize the latest review", "easy")
    # POST stores and returns the bot reply
    r = client.post("/api/assistant", json={"text": "repeat: <b>hi</b>"})
    assert r.status_code == 200 and "hi" in r.get_json()["reply"]


def test_signin_sets_user_and_header_avatar(client):
    with client.session_transaction() as s:
        s.pop("user", None)
    client.post("/account/login", data={"name": "Alex", "password": "x"})
    body = client.get("/").get_data(as_text=True)
    assert "class=\"avatar\"" in body and ">A<" in body


def test_header_has_signin_icon_when_logged_out(client):
    with client.session_transaction() as s:
        s.pop("user", None)
    body = client.get("/").get_data(as_text=True)
    assert "/account/login" in body


def test_playground_comment_is_stored(client):
    client.post("/playground", data={"comment": "PLAYCOMMENT"})
    assert "PLAYCOMMENT" in client.get("/playground").get_data(as_text=True)


def test_lab_links_go_to_challenge_pages(client):
    body = client.get("/lab").get_data(as_text=True)
    assert "/search?q=" in body and "/csp/jsonp?q=" in body


def test_dark_mode_toggle_present(client):
    body = client.get("/").get_data(as_text=True)
    assert "theme.js" in body and 'id="theme-btn"' in body


# ----------------------------------------------------------- paging/blog ---

def test_shop_pagination(client):
    p1 = client.get("/shop?page=1").get_data(as_text=True)
    assert "page 1 of" in p1 and 'href="/shop?page=2"' in p1
    p4 = client.get("/shop?page=4").get_data(as_text=True)
    assert "page 4 of" in p4


def test_blog_has_images_and_all_posts_commentable(client):
    body = client.get("/blog").get_data(as_text=True)
    assert "blog-cover" in body and "XSS characters" in body
    post = client.get("/blog/1").get_data(as_text=True)
    assert 'name="text"' in post and "Post comment" in post


def test_comment_on_any_post_persists(client):
    client.post("/blog/5", data={"text": "POST5COMMENT"})
    assert "POST5COMMENT" in client.get("/blog/5").get_data(as_text=True)


# ------------------------------------------------------- frameworks/mxss ---

def test_react_page_uses_dangerously_set_inner_html(client):
    body = client.get("/react").get_data(as_text=True)
    assert "react.production.min.js" in body and "dangerouslySetInnerHTML" in body


def test_vue_page_uses_v_html(client):
    body = client.get("/vue").get_data(as_text=True)
    assert "vue.global.prod.js" in body and "v-html" in body


def test_mxss_uses_dompurify_with_widened_attr(client):
    body = client.get("/mxss").get_data(as_text=True)
    assert "purify.min.js" in body and "ADD_ATTR" in body


# ------------------------------------------------------- leaderboard/flags -

def test_leaderboard_and_flag_checker(client):
    assert "Leaderboard" in client.get("/leaderboard").get_data(as_text=True)
    from app.views import _flag
    r = client.post("/api/flag", json={"flag": _flag("search")})
    assert r.status_code == 200 and r.get_json()["valid"] is True
    r2 = client.post("/api/flag", json={"flag": "FLAG{nope}"})
    assert r2.status_code == 400 and r2.get_json()["valid"] is False
