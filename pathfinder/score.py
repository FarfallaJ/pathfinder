"""Weighted phishing score and verdict from the assembled analysis."""
from __future__ import annotations
from urllib.parse import urlparse

from .typosquat import registrable
from . import wellknown


def _sig(signals, code, weight, severity, detail):
    signals.append({"code": code, "weight": weight, "severity": severity,
                    "detail": detail})


def compute(analysis: dict) -> tuple[int, str, list[dict]]:
    """Return (score 0-100, verdict, signals) from an analysis dict."""
    signals: list[dict] = []
    url = analysis.get("url") or {}
    infra = analysis.get("infra") or {}
    brand = analysis.get("brand") or {}
    typo = analysis.get("typosquat") or {}
    render = analysis.get("render") or {}
    email = analysis.get("email") or {}
    rep = analysis.get("reputation") or {}

    # Authoritative blocklist hits (strongest signals).
    gsb = rep.get("safe_browsing") or {}
    if gsb.get("listed"):
        tt = ", ".join(gsb.get("threat_types") or []) or "listed"
        _sig(signals, "gsb-listed", 35, "high",
             f"Google Safe Browsing flagged it ({tt})")
    pt = rep.get("phishtank") or {}
    if pt.get("in_database") and pt.get("verified"):
        _sig(signals, "phishtank-verified", 35, "high",
             f"PhishTank verified phish (id {pt.get('phish_id')})")
    elif pt.get("in_database"):
        _sig(signals, "phishtank-listed", 15, "medium",
             "Listed in PhishTank (unverified)")

    # Station enrichment of a discovered indicator came back malicious.
    enr = analysis.get("enrichment") or {}
    enr_malicious = any(x.get("verdict") == "malicious"
                        for x in (enr.get("assessments") or []))
    if enr_malicious:
        _sig(signals, "enrichment-malicious", 35, "high",
             "Station scored a discovered indicator malicious")

    age = infra.get("domain_age_days")
    new_domain = age is not None and age < 30
    if age is not None and age < 7:
        _sig(signals, "very-new-domain", 30, "high",
             f"Domain registered {age} day(s) ago")
    elif age is not None and age < 30:
        _sig(signals, "new-domain", 22, "high",
             f"Domain registered {age} day(s) ago")

    if brand.get("login_form"):
        _sig(signals, "credential-form", 22, "high",
             "Password/login form present on the landing page")

    if typo.get("is_lookalike"):
        _sig(signals, "typosquat", 30, "high",
             f"Lookalike of {typo.get('nearest_brand') or 'a known brand'}: "
             f"{typo.get('technique')}")
    if typo.get("punycode"):
        _sig(signals, "punycode", 15, "high", "Punycode / IDN homograph domain")

    if brand.get("impersonates"):
        _sig(signals, "brand-impersonation", 20, "high",
             "Page content impersonates: " + ", ".join(brand["impersonates"]))

    br = analysis.get("browser") or {}
    if br.get("cloaking"):
        _sig(signals, "cloaking", 18, "high",
             "Headless browser landed on a different domain than the static "
             "fetch — cloaking / evasion")

    hops = url.get("hops") or 0
    if hops > 3:
        _sig(signals, "long-redirect-chain", 10, "medium",
             f"{hops} redirect hops before landing")
    if url.get("cross_site_redirect"):
        _sig(signals, "cross-site-redirect", 10, "medium",
             "Redirect crossed to an unrelated registrable domain")
    if url.get("shortener_in_chain"):
        _sig(signals, "shortener", 6, "low", "URL shortener used in the chain")

    # Free TLS certs are now the web-wide default (Let's Encrypt). A free cert is
    # only a signal on a *newly-registered* brand-impersonating domain; on an
    # established site it says nothing, so it is gated on domain age.
    tls = infra.get("tls") or {}
    issuer = (tls.get("issuer") or "").lower()
    free_cert = bool(issuer and ("let's encrypt" in issuer or "zerossl" in issuer
                                 or "buypass" in issuer or "google trust" in issuer))
    if free_cert and new_domain and (typo.get("is_lookalike") or brand.get("impersonates")):
        _sig(signals, "free-cert-on-new-lookalike", 10, "medium",
             f"Free TLS cert ({tls.get('issuer')}) on a newly-registered "
             f"brand-impersonating domain ({age}d old)")

    rv = (render.get("urlscan_verdict") or "").lower()
    if rv == "malicious":
        _sig(signals, "urlscan-malicious", 25, "high", "urlscan.io scored it malicious")
    elif rv == "suspicious":
        _sig(signals, "urlscan-suspicious", 12, "medium", "urlscan.io flagged it suspicious")

    # Email authentication signals
    if email:
        if (email.get("dmarc") or "").lower() == "fail":
            _sig(signals, "dmarc-fail", 20, "high", "DMARC failed")
        if (email.get("spf") or "").lower() == "fail":
            _sig(signals, "spf-fail", 10, "medium", "SPF failed")
        if email.get("display_name_spoof"):
            _sig(signals, "display-name-spoof", 15, "high",
                 "Sender display name impersonates a brand/domain it isn't")
        if email.get("reply_to_mismatch"):
            _sig(signals, "reply-to-mismatch", 10, "medium",
                 "Reply-To domain differs from the From domain")

    # Bot protection (Cloudflare etc.) hid the page. On its own this is
    # informational: big legitimate sites challenge scanners constantly. But a
    # *newly-registered lookalike* hiding behind a challenge is a known phishing-
    # kit pattern, so that specific combination is a real signal.
    bp = analysis.get("bot_protection") or {}
    blocked = bool(bp.get("detected") and not bp.get("content_analyzed"))
    if blocked:
        _sig(signals, "bot-challenge-blocked", 0, "info",
             f"{bp.get('vendor_name') or 'Bot protection'} blocked the scanner "
             "with a challenge page; page content (forms, brand mentions) was "
             "not analyzed")
        if new_domain and (typo.get("is_lookalike") or brand.get("impersonates")):
            _sig(signals, "challenge-on-new-lookalike", 25, "high",
                 "A bot challenge is hiding a newly-registered lookalike / "
                 "brand-impersonating domain — a common phishing-kit tactic")

    # Dampener: a mature, widely-known domain (curated list / Tranco) that has
    # existed for years is almost never the phishing site itself. Discount soft
    # heuristics for it. This never cancels an authoritative hit (those floor the
    # verdict to phishing below), and the score floors at 0.
    reg = infra.get("domain") or typo.get("registrable")
    authoritative = bool(gsb.get("listed")
                         or (pt.get("in_database") and pt.get("verified"))
                         or enr_malicious)
    if (reg and not authoritative and age is not None and age > 1825
            and wellknown.is_well_known(reg)):
        _sig(signals, "well-known-established", -25, "info",
             f"{reg} is a well-known domain registered ~{age // 365}+ years ago; "
             "soft heuristics discounted")

    score = max(0, min(100, sum(s["weight"] for s in signals)))
    if score >= 60:
        verdict = "phishing"
    elif score >= 30:
        verdict = "suspicious"
    elif signals:
        verdict = "likely-benign"
    else:
        verdict = "inconclusive"

    # A page we couldn't load wasn't tested — absence of page signals is not
    # evidence of safety, so never call an unreachable page "likely-benign".
    if not url.get("reachable", True) and verdict == "likely-benign":
        verdict = "inconclusive"
    # Same for a page hidden behind a bot challenge: untested, not benign.
    if blocked and verdict == "likely-benign":
        verdict = "inconclusive"

    # Authoritative confirmation floors the verdict at phishing, regardless of
    # the heuristic score — certainty overrides heuristics.
    if authoritative:
        verdict = "phishing"
    return score, verdict, signals


def cross_site(chain: list[dict]) -> bool:
    regs = {registrable(urlparse(h.get("url", "")).hostname) for h in chain}
    regs.discard("")
    return len(regs) > 1
