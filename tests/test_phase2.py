"""Phase 2: context-aware brand detection, free-cert gating, well-known
dampener, challenge-on-new-lookalike, Wayback fallback, summary/screenshot.
No live network — injected fakes only."""
from pathfinder import brand, score, wayback, wellknown, analyze


# ----------------------------- 2c: brand context ----------------------------- #
def test_brand_mention_without_context_is_not_impersonation():
    html = "<title>Acme Store — Checkout</title><body>We accept PayPal and Visa.</body>"
    r = brand.analyze_page(html, "acme-store.com")
    assert r["impersonates"] == []


def test_brand_in_title_is_impersonation():
    r = brand.analyze_page("<title>PayPal — Log in</title><body>hello</body>",
                           "paypal-secure.tk")
    assert "paypal" in r["impersonates"]


def test_brand_logo_is_impersonation():
    html = "<body><img src='/assets/paypal-logo.svg' alt='PayPal'><p>welcome</p></body>"
    r = brand.analyze_page(html, "login-portal.tk")
    assert "paypal" in r["impersonates"]


def test_brand_with_credential_form_is_impersonation():
    html = ("<title>Account</title><body>Paypal<form>"
            "<input type='password'></form></body>")
    r = brand.analyze_page(html, "x.tk")
    assert r["login_form"] and "paypal" in r["impersonates"]


def test_legit_domain_never_impersonates():
    html = "<title>PayPal — Log in</title><body><form><input type=password></form></body>"
    assert brand.analyze_page(html, "www.paypal.com")["impersonates"] == []


# ----------------------------- 2a: free-cert gate ---------------------------- #
def _base(**over):
    a = {"url": {"reachable": True}, "infra": {}, "brand": {}, "typosquat": {},
         "render": {}, "email": {}}
    a.update(over)
    return a


def test_free_cert_ignored_on_established_domain():
    a = _base(infra={"domain_age_days": 3000, "tls": {"issuer": "Let's Encrypt"}},
              brand={"impersonates": ["paypal"]},
              typosquat={"is_lookalike": True, "nearest_brand": "paypal",
                         "technique": "combo"})
    codes = {x["code"] for x in score.compute(a)[2]}
    assert "free-cert-on-new-lookalike" not in codes


def test_free_cert_counts_on_new_lookalike():
    a = _base(infra={"domain_age_days": 10, "tls": {"issuer": "Let's Encrypt"}},
              brand={"impersonates": ["paypal"]},
              typosquat={"is_lookalike": True, "nearest_brand": "paypal",
                         "technique": "combo"})
    codes = {x["code"] for x in score.compute(a)[2]}
    assert "free-cert-on-new-lookalike" in codes


# ----------------------------- 2b: dampener ---------------------------------- #
def test_wellknown_established_dampens_soft_heuristics():
    a = _base(infra={"domain": "backmarket.com", "domain_age_days": 8000, "tls": {}},
              brand={"login_form": True, "impersonates": ["paypal"]})
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "well-known-established" in codes
    assert s < 30 and v == "likely-benign"   # 42 raw -> 17 after -25


def test_dampener_never_overrides_authoritative():
    a = _base(infra={"domain": "backmarket.com", "domain_age_days": 8000, "tls": {}},
              brand={"login_form": True, "impersonates": ["paypal"]},
              reputation={"safe_browsing": {"listed": True, "threat_types": ["SOCIAL_ENGINEERING"]}})
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "well-known-established" not in codes
    assert v == "phishing"


def test_unknown_domain_not_dampened():
    a = _base(infra={"domain": "totally-not-known-xyz.tk", "domain_age_days": 8000, "tls": {}},
              brand={"login_form": True, "impersonates": ["paypal"]})
    codes = {x["code"] for x in score.compute(a)[2]}
    assert "well-known-established" not in codes


# ----------------------------- 2e: challenge+new+lookalike ------------------- #
def test_challenge_on_new_lookalike_is_real_signal():
    a = _base(infra={"domain_age_days": 5},
              typosquat={"is_lookalike": True, "nearest_brand": "paypal",
                         "technique": "combo"},
              bot_protection={"detected": True, "content_analyzed": False,
                              "vendor_name": "Cloudflare"})
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "challenge-on-new-lookalike" in codes and v == "phishing"


def test_challenge_on_established_is_info_only():
    a = _base(infra={"domain_age_days": 4000},
              typosquat={"is_lookalike": False},
              bot_protection={"detected": True, "content_analyzed": False,
                              "vendor_name": "Cloudflare"})
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "bot-challenge-blocked" in codes
    assert "challenge-on-new-lookalike" not in codes
    assert v == "inconclusive"


# ----------------------------- 2d: Wayback ----------------------------------- #
class _R:
    def __init__(self, data=None, text="", status=200):
        self._d, self.text, self.status_code = data, text, status

    def json(self):
        return self._d


def _wb_http(avail_url, html):
    def http(url, **kw):
        if "archive.org/wayback/available" in url:
            return _R(data={"archived_snapshots": {"closest": {
                "available": True, "url": avail_url, "timestamp": "20200101000000"}}})
        return _R(text=html, status=200)
    return http


def test_wayback_latest_snapshot():
    http = _wb_http("http://web.archive.org/web/2020/http://evil.tld", "<html>x</html>")
    snap = wayback.latest_snapshot("http://evil.tld", http=http)
    assert snap and snap["snapshot_url"].endswith("evil.tld")


def test_wayback_none_when_not_archived():
    def http(url, **kw):
        return _R(data={"archived_snapshots": {}})
    assert wayback.latest_snapshot("http://nope.tld", http=http) is None


def test_wayback_fetch_returns_html():
    http = _wb_http("http://web.archive.org/web/2020/http://evil.tld",
                    "<title>PayPal Login</title>")
    out = wayback.fetch("http://evil.tld", http=http)
    assert out and "PayPal" in out["html"] and out["timestamp"] == "20200101000000"


# ----------------------------- 2f: summary / screenshot ---------------------- #
def test_summary_names_verdict_score_and_top_reason():
    a = {"verdict": "phishing", "score": 80, "url": {"host": "evil.tld"},
         "signals": [{"code": "typosquat", "weight": 30, "severity": "high",
                      "detail": "Lookalike of paypal"},
                     {"code": "bot-challenge-blocked", "weight": 0,
                      "severity": "info", "detail": "blocked"}]}
    out = analyze._summary(a)
    assert out.startswith("PHISHING (80/100)") and "paypal" in out.lower()


def test_screenshot_prefers_browser_then_urlscan():
    assert analyze._screenshot({"browser": {"screenshot_path": "/s/x.png"}}) == "/s/x.png"
    assert analyze._screenshot({"render": {"screenshot_url": "https://u/x.png"}}) == "https://u/x.png"
    assert analyze._screenshot({}) is None


# ----------------------------- wellknown module ------------------------------ #
def test_is_well_known():
    assert wellknown.is_well_known("backmarket.com")
    assert wellknown.is_well_known("paypal.com")
    assert not wellknown.is_well_known("totally-not-known-xyz.tk")
