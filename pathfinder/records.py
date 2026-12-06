"""WHOIS/DNS/mail OSINT: registrar + dates (RDAP), nameservers, MX, SPF, DMARC.

All network is injectable (dns_query, rdap_http) so this is testable offline. The
real DNS path uses dnspython when present and degrades to empty results if not.
"""
from __future__ import annotations

from typing import Callable

from .typosquat import registrable


def _default_dns(name: str, rtype: str) -> list[str]:
    try:
        import dns.resolver
        ans = dns.resolver.resolve(name, rtype, lifetime=8)
        return [r.to_text().strip('"').strip() for r in ans]
    except Exception:  # noqa: BLE001 — no dnspython, NXDOMAIN, timeout, etc.
        return []


def _default_rdap(url: str) -> dict:
    import requests
    try:
        r = requests.get(url, timeout=12, headers={"Accept": "application/rdap+json"})
        return r.json() if r.status_code == 200 else {}
    except Exception:  # noqa: BLE001
        return {}


def _vcard_name(entity: dict) -> str | None:
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            if item and item[0] == "fn":
                return item[3]
    except Exception:  # noqa: BLE001
        pass
    return entity.get("handle")


def _dmarc_policy(txt: str) -> str | None:
    for part in txt.split(";"):
        part = part.strip().lower()
        if part.startswith("p="):
            return part[2:].strip()
    return None


def records(domain: str, dns_query: Callable[[str, str], list] | None = None,
            rdap_http: Callable[[str], dict] | None = None) -> dict:
    """Return registrar/date/NS (RDAP) + MX/SPF/DMARC (DNS) for a domain."""
    dns_query = dns_query or _default_dns
    rdap_http = rdap_http or _default_rdap
    reg = registrable(domain)
    out: dict = {"domain": reg, "registrar": None, "created": None, "expires": None,
                 "nameservers": [], "mx": [], "spf": None, "dmarc": None,
                 "dmarc_policy": None, "mail_auth": None}

    data = rdap_http(f"https://rdap.org/domain/{reg}") or {}
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            out["registrar"] = _vcard_name(ent)
            break
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == "registration":
            out["created"] = ev.get("eventDate")
        elif ev.get("eventAction") == "expiration":
            out["expires"] = ev.get("eventDate")
    out["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".")
                                 for ns in data.get("nameservers", []) or []
                                 if ns.get("ldhName")})

    out["mx"] = sorted(m for m in dns_query(reg, "MX"))
    for t in dns_query(reg, "TXT"):
        if t.lower().startswith("v=spf1"):
            out["spf"] = t
    for t in dns_query(f"_dmarc.{reg}", "TXT"):
        if t.lower().startswith("v=dmarc1"):
            out["dmarc"] = t
            out["dmarc_policy"] = _dmarc_policy(t)

    # quick posture read for an analyst
    if out["spf"] and out["dmarc_policy"] in ("quarantine", "reject"):
        out["mail_auth"] = "enforced"
    elif out["spf"] or out["dmarc"]:
        out["mail_auth"] = "partial"
    else:
        out["mail_auth"] = "none"
    return out
