"""Unreachable / unresolvable targets and registration status (RDAP + DNS).

Network fully mocked. Example values are documentation-reserved
(.example / .test, 192.0.2.0/24, 2001:db8::/32).
"""
import pytest

from pathfinder import analyze, records


# ---- records: RDAP status flags + current A/AAAA ----
def _rdap(status=(), found=True, changed="2026-12-01T10:00:00Z"):
    def f(url):
        if not found:
            return {}
        return {"status": list(status),
                "entities": [{"roles": ["registrar"],
                              "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]]}],
                "events": [{"eventAction": "registration", "eventDate": "2026-11-20T00:00:00Z"},
                           {"eventAction": "last changed", "eventDate": changed}],
                "nameservers": [{"ldhName": "ns1.example.net"}]}
    return f


def _lookup(table):
    """table: {(name, rtype): (rcode, answers)}; default NXDOMAIN."""
    return lambda name, rtype: table.get((name, rtype), ("NXDOMAIN", []))


def test_records_includes_status_flags_and_addresses():
    lk = _lookup({("live.example", "A"): ("NOERROR", ["192.0.2.10"]),
                  ("live.example", "AAAA"): ("NOERROR", ["2001:db8::10"])})
    out = records.records("live.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap(["client transfer prohibited", "active"]), lookup=lk)
    assert out["status"] == ["active", "clientTransferProhibited"]
    assert out["a"] == ["192.0.2.10"] and out["aaaa"] == ["2001:db8::10"]
    assert out["dns"] == "NOERROR" and out["resolves"] is True
    assert out["findings"] == []


def test_records_flags_client_hold_as_suspended():
    out = records.records("dead.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap(["client hold", "client transfer prohibited"]),
                          lookup=_lookup({}))
    assert "clientHold" in out["status"] and out["dns"] == "NXDOMAIN"
    codes = {f["code"]: f for f in out["findings"]}
    assert "on-hold" in codes and "registrar" in codes["on-hold"]["detail"]
    assert "2026-12-01" in codes["on-hold"]["detail"]          # when it changed
    assert codes["registered-not-resolving"]["severity"] == "high"
    assert "NXDOMAIN" in codes["registered-not-resolving"]["detail"]


def test_records_server_hold_names_registry():
    out = records.records("dead.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap(["serverHold"]), lookup=_lookup({}))
    hold = [f for f in out["findings"] if f["code"] == "on-hold"][0]
    assert "serverHold" in hold["detail"] and "registry" in hold["detail"]


@pytest.mark.parametrize("st", ["redemption period", "pending delete"])
def test_records_flags_lapsing_registration(st):
    out = records.records("old.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap([st]), lookup=_lookup({}))
    assert any(f["code"] == "being-deleted" for f in out["findings"])


def test_records_registered_not_resolving_without_hold():
    lk = _lookup({("bare.example", "A"): ("SERVFAIL", []),
                  ("bare.example", "AAAA"): ("SERVFAIL", [])})
    out = records.records("bare.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap(["active"]), lookup=lk)
    f = [x for x in out["findings"] if x["code"] == "registered-not-resolving"][0]
    assert "SERVFAIL" in f["detail"] and f["severity"] == "medium"


def test_records_no_finding_when_dns_unchecked_or_rdap_missing():
    out = records.records("x.example", dns_query=lambda n, t: [],
                          rdap_http=_rdap([], found=False), lookup=_lookup({}))
    assert out["rdap_found"] is False and out["findings"] == []
    out = records.records("x.example", dns_query=lambda n, t: [], rdap_http=_rdap(["active"]),
                          lookup=lambda n, t: ("UNCHECKED", []))
    assert out["resolves"] is None and out["findings"] == []


def test_resolution_fails_soft_on_lookup_error():
    def boom(n, t):
        raise RuntimeError("x")
    assert records.resolution("x.example", lookup=boom)["rcode"] == "ERROR"


def test_epp_normalisation():
    assert records._epp("client hold") == "clientHold"
    assert records._epp("redemption period") == "redemptionPeriod"
    assert records._epp("serverHold") == "serverHold"


# ---- analyze_url: unreachable target gets a status, not a clean score ----
def _dead_follow(url, **kw):
    return {"final_url": url, "redirect_chain": [], "hops": 0, "final_status": None,
            "final_headers": {}, "final_body": "", "shortener_in_chain": False,
            "error": "HTTPSConnectionPool: Failed to resolve 'dead.example'"}


def _reset_follow(url, **kw):
    return {**_dead_follow(url), "error": "Connection reset by peer"}


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(analyze.infra, "resolve", lambda h: [])
    monkeypatch.setattr(analyze.infra, "domain_age", lambda d: None)
    monkeypatch.setattr(analyze.infra, "tls_cert", lambda h: None)
    monkeypatch.setattr(analyze.safebrowsing, "check", lambda u: {"configured": False})
    monkeypatch.setattr(analyze.phishtank, "check", lambda u: {"in_database": False})
    monkeypatch.setattr(analyze.wayback, "fetch", lambda u: None)
    monkeypatch.setattr(analyze.config, "require_vpn", lambda: False)
    return monkeypatch


def test_nxdomain_on_hold_is_could_not_resolve_with_no_score(offline):
    offline.setattr(analyze.redirect, "follow", _dead_follow)
    offline.setattr(records, "_default_lookup", _lookup({}))
    offline.setattr(records, "_default_rdap", _rdap(["client hold"]))
    out = analyze.analyze_url("https://dead.example/login")
    ra = out["url"]["reachability"]
    assert ra["status"] == "could-not-resolve"
    assert "NXDOMAIN" in ra["reason"] and "clientHold" in ra["reason"]
    assert any(f["code"] == "on-hold" for f in ra["findings"])
    assert out["verdict"] == "inconclusive" and out["score"] is None
    assert "not a clean result" in out["score_note"]
    assert "COULD NOT RESOLVE" in out["summary"] and "/100" not in out["summary"]


def test_connection_reset_is_unreachable_not_clean(offline):
    offline.setattr(analyze.redirect, "follow", _reset_follow)
    offline.setattr(records, "_default_lookup",
                    _lookup({("dead.example", "A"): ("NOERROR", ["192.0.2.20"])}))
    out = analyze.analyze_url("https://dead.example/")
    ra = out["url"]["reachability"]
    assert ra["status"] == "unreachable" and "reset" in ra["reason"]
    assert out["score"] is None and "UNREACHABLE" in out["summary"]


def test_reachable_page_keeps_numeric_score(offline):
    def ok(url, **kw):
        return {**_dead_follow(url), "final_status": 200, "error": None,
                "final_body": "<title>Hello</title>"}
    offline.setattr(analyze.redirect, "follow", ok)
    out = analyze.analyze_url("https://live.example/")
    assert out["url"]["reachability"]["status"] == "reachable"
    assert isinstance(out["score"], int) and "score_note" not in out


def test_unreachable_but_listed_keeps_verdict_and_score(offline):
    offline.setattr(analyze.redirect, "follow", _dead_follow)
    offline.setattr(analyze.safebrowsing, "check",
                    lambda u: {"listed": True, "threat_types": ["SOCIAL_ENGINEERING"]})
    out = analyze.analyze_url("https://dead.example/")
    assert out["verdict"] == "phishing" and isinstance(out["score"], int)


def test_passive_only_is_not_contacted_and_unscored(offline):
    out = analyze.analyze_url("https://dead.example/", passive_only=True)
    assert out["url"]["reachability"]["status"] == "not-contacted"
    assert out["score"] is None and "NOT CONTACTED" in out["summary"]
