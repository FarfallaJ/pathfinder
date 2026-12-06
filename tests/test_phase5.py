"""Phase 5 (Pathfinder): extensible brands + retailers, TLS cert-anomaly signal."""
import json

from pathfinder import typosquat, score


# ---- 5a: brand coverage ----
def test_backmarket_is_now_a_known_lookalike():
    r = typosquat.analyze("backmarket2014.com")
    assert r["is_lookalike"] and r["nearest_brand"] == "backmarket"


def test_retailer_combosquat_detected():
    r = typosquat.analyze("walmart-rewards.com")
    assert r["is_lookalike"] and r["nearest_brand"] == "walmart"


def test_extensible_brands_file(monkeypatch, tmp_path):
    f = tmp_path / "brands.json"
    f.write_text(json.dumps({"acmebank": ["acmebank.com"]}))
    monkeypatch.setenv("PATHFINDER_BRANDS_FILE", str(f))
    typosquat._load_extra_brands()
    try:
        assert "acmebank" in typosquat.BRANDS
        assert typosquat.analyze("acmebank-login.com")["nearest_brand"] == "acmebank"
    finally:
        typosquat.BRANDS.pop("acmebank", None)


# ---- 5b: cert anomaly ----
def test_cert_anomaly_fires_on_junk_san_sprawl():
    tls = {"subject": "32816.sbs",
           "san": ["*.32816.sbs", "*.853381.vip", "*.92273.loan", "*.kuxsc.win",
                   "*.e1xf7s.top", "*.backmarket2014.com"]}
    assert score._cert_anomaly(tls, "backmarket2014.com")


def test_cert_anomaly_quiet_on_normal_cert():
    tls = {"subject": "backmarket.com",
           "san": ["backmarket.com", "www.backmarket.com", "*.backmarket.com"]}
    assert score._cert_anomaly(tls, "backmarket.com") == []


def test_scam_lookalike_now_scores():
    a = {"url": {"reachable": True, "host": "backmarket2014.com"},
         "infra": {"domain": "backmarket2014.com", "domain_age_days": 394,
                   "tls": {"issuer": "R10", "subject": "32816.sbs",
                           "san": ["*.32816.sbs", "*.backmarket2014.com",
                                   "*.853381.vip", "*.92273.loan", "*.e1xf7s.top",
                                   "*.kuxsc.win", "*.djpum.vip"]}},
         "brand": {"login_form": False, "impersonates": []},
         "typosquat": {"is_lookalike": True, "nearest_brand": "backmarket",
                       "technique": "brand keyword in domain (combo-squat)"},
         "render": {}, "email": {}}
    s, v, sigs = score.compute(a)
    codes = {x["code"] for x in sigs}
    assert "cert-anomaly" in codes and "typosquat" in codes
    assert v in ("suspicious", "phishing") and s >= 35


# ---- 5c: lookalike-domain finder ----
def test_generate_covers_techniques():
    from pathfinder import lookalike
    doms = {v["domain"] for v in lookalike.generate("backmarket.com")}
    assert "backmarket.sbs" in doms          # tld-swap
    assert "backmarket-login.com" in doms    # combo-squat
    assert "backm4rket.com" in doms          # homoglyph a->4


def test_find_returns_registered_lookalikes():
    from pathfinder import lookalike
    live = {"backmarket-login.com", "backmarket.sbs"}

    def resolver(d):
        return ["1.2.3.4"] if d in live else []

    out = lookalike.find("backmarket.com", resolver=resolver, limit=300)
    regd = {r["domain"] for r in out["registered"]}
    assert regd == live and out["registered_count"] == 2
    bl = [r for r in out["registered"] if r["domain"] == "backmarket-login.com"][0]
    assert bl["mimics_brand"] == "backmarket" and bl["technique"] == "combo-squat"


def test_find_none_registered():
    from pathfinder import lookalike
    out = lookalike.find("backmarket.com", resolver=lambda d: [], limit=50)
    assert out["registered_count"] == 0 and out["registered"] == []
