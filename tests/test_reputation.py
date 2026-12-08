"""Safe Browsing + PhishTank checks and their scoring — HTTP mocked."""
from pathfinder import safebrowsing, phishtank, score, config


class FakeResp:
    def __init__(self, data, status=200):
        self._d = data
        self.status_code = status

    def json(self):
        return self._d


# ---- Google Safe Browsing ----------------------------------------------
def test_gsb_listed(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: "k")
    monkeypatch.setattr(safebrowsing.requests, "post", lambda u, **k: FakeResp(
        {"matches": [{"threatType": "SOCIAL_ENGINEERING",
                      "threat": {"url": "http://bad.tld"}}]}))
    r = safebrowsing.check("http://bad.tld")
    assert r["listed"] is True and "SOCIAL_ENGINEERING" in r["threat_types"]


def test_gsb_clean(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: "k")
    monkeypatch.setattr(safebrowsing.requests, "post", lambda u, **k: FakeResp({}))
    r = safebrowsing.check("http://good.tld")
    assert r["listed"] is False and r["configured"] is True


def test_gsb_no_key(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    r = safebrowsing.check("http://x.tld")
    assert r["configured"] is False and r["listed"] is False


# ---- PhishTank ---------------------------------------------------------
def test_phishtank_verified(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    monkeypatch.setattr(phishtank.requests, "post", lambda u, **k: FakeResp(
        {"results": {"in_database": True, "verified": "y", "valid": "y",
                     "phish_id": "12345",
                     "phish_detail_page": "https://phishtank.com/phish/12345"}}))
    r = phishtank.check("http://bad.tld/login")
    assert r["in_database"] and r["verified"] and r["phish_id"] == "12345"


def test_phishtank_clean(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    monkeypatch.setattr(phishtank.requests, "post", lambda u, **k: FakeResp(
        {"results": {"in_database": False}}))
    assert phishtank.check("http://good.tld")["in_database"] is False


def test_phishtank_rate_limited(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    monkeypatch.setattr(phishtank.requests, "post",
                        lambda u, **k: FakeResp({}, status=509))
    r = phishtank.check("http://x.tld")
    assert r["rate_limited"] is True and r["in_database"] is False


# ---- scoring -----------------------------------------------------------
def test_reputation_signals_drive_verdict():
    a = {"url": {}, "infra": {}, "brand": {}, "typosquat": {}, "render": {},
         "email": {}, "reputation": {
             "safe_browsing": {"listed": True, "threat_types": ["SOCIAL_ENGINEERING"]},
             "phishtank": {"in_database": True, "verified": True, "phish_id": "9"}}}
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "gsb-listed" in codes and "phishtank-verified" in codes
    assert v == "phishing" and s >= 60


def test_authoritative_hit_floors_verdict():
    # GSB hit alone scores 35 (< 60), but an authoritative hit must read phishing.
    a = {"url": {}, "infra": {}, "brand": {}, "typosquat": {}, "render": {},
         "email": {}, "reputation": {
             "safe_browsing": {"listed": True, "threat_types": ["SOCIAL_ENGINEERING"]},
             "phishtank": {"in_database": False}}}
    s, v, _ = score.compute(a)
    assert s < 60 and v == "phishing"


# --- "checked" vs "not listed" -------------------------------------------- #
from pathfinder.cli import _render_text  # noqa: E402


def _rep_lines(gsb, pt):
    a = {"input": {"type": "url", "value": "http://x.example"}, "url": {},
         "reputation": {"safe_browsing": gsb, "phishtank": pt},
         "signals": [], "iocs": []}
    return [l.strip() for l in _render_text(a).splitlines()
            if l.strip().startswith(("Safe Browsing:", "PhishTank:"))]


def test_phishtank_checked_flag(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    monkeypatch.setattr(phishtank.requests, "post", lambda u, **k: FakeResp(
        {"results": {"in_database": False}}))
    assert phishtank.check("http://good.example")["checked"] is True

    def boom(u, **k):
        raise OSError("network down")
    monkeypatch.setattr(phishtank.requests, "post", boom)
    r = phishtank.check("http://good.example")
    assert r["checked"] is False and r["in_database"] is False and "network down" in r["error"]


def test_gsb_checked_flag_and_key_redacted(monkeypatch):
    monkeypatch.setattr(config, "get_key", lambda n: None)
    assert safebrowsing.check("http://x.example")["checked"] is False
    monkeypatch.setattr(config, "get_key", lambda n: "SECRETKEY")

    def boom(u, **k):
        raise OSError(f"failed to reach {u}")
    monkeypatch.setattr(safebrowsing.requests, "post", boom)
    r = safebrowsing.check("http://x.example")
    assert r["checked"] is False and "SECRETKEY" not in r["error"]


def test_render_listed_not_listed_not_checked():
    listed = _rep_lines({"configured": True, "checked": True, "listed": True,
                         "threat_types": ["SOCIAL_ENGINEERING"]},
                        {"checked": True, "in_database": True, "verified": True})
    assert "LISTED" in listed[0] and "in database" in listed[1]

    clean = _rep_lines({"configured": True, "checked": True, "listed": False},
                       {"checked": True, "in_database": False})
    assert clean == ["Safe Browsing: not listed", "PhishTank: not listed"]

    unchecked = _rep_lines({"configured": False, "checked": False, "listed": False,
                            "note": "GSB_API_KEY not set"},
                           {"checked": False, "in_database": False, "error": "timeout"})
    assert unchecked == ["Safe Browsing: not checked (GSB_API_KEY not set)",
                         "PhishTank: not checked (timeout)"]

    limited = _rep_lines({"configured": True, "checked": False, "listed": False,
                          "error": "HTTP 503"},
                         {"checked": False, "in_database": False, "rate_limited": True})
    assert limited == ["Safe Browsing: not checked (HTTP 503)",
                       "PhishTank: not checked (rate-limited)"]


def test_render_shortens_long_network_errors():
    err = ("HTTPSConnectionPool(host='checkurl.phishtank.com', port=443): Max retries "
           "exceeded with url: /checkurl/ (Caused by NameResolutionError(...))")
    lines = _rep_lines({"configured": True, "checked": True, "listed": False},
                       {"checked": False, "in_database": False, "error": err})
    assert lines[1] == "PhishTank: not checked (network error)"
