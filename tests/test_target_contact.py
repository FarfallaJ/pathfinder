"""Target-contact gate: passive_only and the PATHFINDER_REQUIRE_VPN egress guard.

Network fully mocked. Any call that would touch the target raises.
"""
import pytest

from pathfinder import analyze, egress


def _fake_follow(url, **kw):
    return {
        "final_url": "https://paypal-secure-login.tk/signin",
        "redirect_chain": [{"url": "https://bit.ly/x", "status": 301},
                           {"url": "https://paypal-secure-login.tk/signin", "status": 200}],
        "hops": 1, "final_status": 200, "final_headers": {},
        "final_body": "<title>PayPal - Log In</title><input type='password'> PayPal",
        "shortener_in_chain": True, "error": None,
    }


HOME = "AS64500"
VPN = {"ip": "203.0.113.10", "asn": "AS64511", "org": "Example VPN"}


def _guard(lookup=VPN, ifaces=None):
    ifaces = {"WireGuard Tunnel": True} if ifaces is None else ifaces
    return egress.EgressGuard([HOME], lambda: lookup, lambda: ifaces)


def _touch(*a, **k):
    raise AssertionError("target was contacted")


@pytest.fixture
def offline(monkeypatch):
    """Third-party lookups mocked; the target-touching calls are tripwires."""
    monkeypatch.setattr(analyze.infra, "resolve", lambda h: ["203.0.113.45"])
    monkeypatch.setattr(analyze.infra, "domain_age", lambda d: 2)
    monkeypatch.setattr(analyze.safebrowsing, "check", lambda u: {"configured": False})
    monkeypatch.setattr(analyze.phishtank, "check", lambda u: {"in_database": False})
    monkeypatch.setattr(analyze.wayback, "fetch", lambda u: None)
    monkeypatch.setattr(analyze.redirect, "follow", _touch)
    monkeypatch.setattr(analyze.infra, "tls_cert", _touch)
    monkeypatch.setattr(analyze.browser, "render", _touch)
    monkeypatch.delenv("PATHFINDER_REQUIRE_VPN", raising=False)
    return monkeypatch


def test_passive_only_never_touches_target(offline):
    a = analyze.analyze_url("https://login-paypa1.example/x", do_browser=True,
                            passive_only=True)
    assert a["target_contact"]["mode"] == "passive_only"
    assert a["url"]["reachable"] is False
    assert a["verdict"] != "likely-benign"          # unseen page is never benign
    assert a["infra"]["tls"] is None


def test_egress_refused_drops_to_passive(offline):
    g = _guard(lookup={"ip": "198.51.100.7", "asn": HOME})
    a = analyze.analyze_url("https://x.example/", guard=g)
    tc = a["target_contact"]
    assert tc["mode"] == "egress_refused" and "home ASN" in tc["reason"]
    assert "not fetched" in a["url"]["fetch_error"]


def test_egress_ok_fetches_and_records_vantage(offline):
    offline.setattr(analyze.redirect, "follow", _fake_follow)
    offline.setattr(analyze.infra, "tls_cert", lambda h: {"issuer": "LE"})
    a = analyze.analyze_url("hxxps://bit[.]ly/x", guard=_guard())
    assert a["target_contact"]["mode"] == "vpn"
    assert a["target_contact"]["egress"]["asn"] == "AS64511"
    assert a["verdict"] == "phishing"


def test_require_vpn_env_builds_guard(offline):
    offline.setenv("PATHFINDER_REQUIRE_VPN", "1")
    offline.setattr(analyze.egress, "from_config",
                    lambda get: _guard(ifaces={"Ethernet": True}))
    a = analyze.analyze_url("https://x.example/")
    assert a["target_contact"]["mode"] == "egress_refused"
    assert "tunnel" in a["target_contact"]["reason"]


def test_default_is_direct_and_unchanged(offline):
    offline.setattr(analyze.redirect, "follow", _fake_follow)
    offline.setattr(analyze.infra, "tls_cert", lambda h: None)
    a = analyze.analyze_url("hxxps://bit[.]ly/x")
    assert a["target_contact"] == {"allowed": True, "mode": "direct",
                                   "egress_checked": False}


def test_guard_exception_fails_closed(offline):
    class Bad:
        def check(self):
            raise RuntimeError
    a = analyze.analyze_url("https://x.example/", guard=Bad())
    assert a["target_contact"]["mode"] == "egress_refused"


def test_email_link_respects_passive_only(offline):
    raw = (b"From: PayPal <x@evil.example>\r\nTo: v@example.com\r\nSubject: hi\r\n"
           b"Content-Type: text/plain\r\n\r\nclick https://evil.example/login\r\n")
    a = analyze.analyze_email(raw, passive_only=True)
    assert a["link_analysis"]["target_contact"]["mode"] == "passive_only"


@pytest.mark.parametrize("raw,ok", [
    ({"WireGuard Tunnel": True}, True), ({"Ethernet": True}, False),
    ({"Teredo Tunneling Pseudo-Interface": True}, False), (None, False),
])
def test_guard_tunnel_detection(raw, ok):
    g = egress.EgressGuard([HOME], lambda: VPN, lambda: raw)
    assert g.check()["ok"] is ok
