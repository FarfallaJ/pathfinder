from pathfinder import challenge, score

CF_HTML = ('<html><head><title>Just a moment...</title></head><body>'
           '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1">'
           '</script></body></html>')


def test_cloudflare_static_403():
    r = challenge.detect(status=403, headers={"Server": "cloudflare",
                                              "cf-mitigated": "challenge"},
                         body=CF_HTML)
    assert r and r["vendor"] == "cloudflare"
    assert any("cf-mitigated" in e for e in r["evidence"])


def test_cloudflare_browser_title_only():
    r = challenge.detect(status=200, title="Just a moment...",
                         body="<html></html>",
                         url="https://shop.example/testchallengepage?next=x")
    assert r and r["vendor"] == "cloudflare"


def test_turnstile_widget_on_normal_page_is_not_a_block():
    html = ('<html><title>Sign in | Example</title>'
            '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js">'
            '</script><div class="cf-turnstile"></div></html>')
    assert challenge.detect(status=200, headers={"Server": "cloudflare"},
                            body=html) is None


def test_datadome_block():
    r = challenge.detect(status=403, headers={"x-datadome": "protected"},
                         body='<script src="https://geo.captcha-delivery.com/x.js">')
    assert r and r["vendor"] == "datadome"


def test_plain_page_not_flagged():
    assert challenge.detect(status=200, headers={"Server": "nginx"},
                            body="<title>Hello</title>") is None


def _base(bp):
    return {"url": {"reachable": True}, "infra": {"tls": {"issuer": "Let's Encrypt"}},
            "brand": {"impersonates": [], "analyzed": False}, "typosquat": {},
            "render": {}, "email": {}, "bot_protection": bp}


def test_blocked_page_is_inconclusive_with_info_signal():
    bp = {"detected": True, "vendor": "cloudflare", "vendor_name": "Cloudflare",
          "content_analyzed": False}
    s, v, sigs = score.compute(_base(bp))
    assert s == 0 and v == "inconclusive"
    sig = [x for x in sigs if x["code"] == "bot-challenge-blocked"]
    assert sig and "Cloudflare" in sig[0]["detail"] and sig[0]["weight"] == 0


def test_challenge_bypassed_by_browser_adds_no_signal():
    bp = {"detected": True, "vendor": "cloudflare", "vendor_name": "Cloudflare",
          "content_analyzed": True}
    _, _, sigs = score.compute(_base(bp))
    assert not any(x["code"] == "bot-challenge-blocked" for x in sigs)


def test_cloudflare_edge_403_without_markers():
    r = challenge.detect(status=403, headers={"Server": "cloudflare",
                                              "CF-RAY": "8f1-SJC"}, body="")
    assert r and r["vendor"] == "cloudflare"


def test_backmarket_like_run_is_not_analyzed(monkeypatch):
    # static: bare 403 with no vendor fingerprint; browser: CF challenge page
    from pathfinder import analyze, redirect, browser, infra, safebrowsing, phishtank
    U = "https://www.example-shop.com/p/1"
    monkeypatch.setattr(redirect, "follow", lambda u: {
        "final_url": U, "redirect_chain": [{"url": U, "status": 403}], "hops": 0,
        "final_status": 403, "final_headers": {}, "final_body": "",
        "shortener_in_chain": False, "error": None})
    monkeypatch.setattr(browser, "render", lambda u, screenshot_dir=None: {
        "available": True, "error": None, "status": 200,
        "title": "Just a moment...", "html": CF_HTML,
        "final_url": "https://www.example-shop.com/testchallengepage?next=x"})
    monkeypatch.setattr(infra, "resolve", lambda h: [])
    monkeypatch.setattr(infra, "domain_age", lambda d: 5000)
    monkeypatch.setattr(infra, "tls_cert", lambda h: {"issuer": "Let's Encrypt"})
    monkeypatch.setattr(safebrowsing, "check", lambda u: {})
    monkeypatch.setattr(phishtank, "check", lambda u: {})
    a = analyze.analyze_url(U, do_browser=True)
    bp = a["bot_protection"]
    assert bp["content_analyzed"] is False and a["brand"]["analyzed"] is False
    assert "NOT analyzed" in bp["note"] and "HTTP 403" in bp["note"]
    assert a["verdict"] == "inconclusive"
    assert any(s["code"] == "bot-challenge-blocked" for s in a["signals"])
