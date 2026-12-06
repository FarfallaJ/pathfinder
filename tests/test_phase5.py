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
