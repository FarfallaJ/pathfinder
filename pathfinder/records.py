"""WHOIS/DNS/mail OSINT: registrar + dates + status flags (RDAP), nameservers,
current A/AAAA (with the DNS response code), MX, SPF, DMARC, and a "registered
but not resolving / on hold" finding.

All network is injectable (dns_query, rdap_http, lookup) so this is testable
offline. The real DNS path uses dnspython when present and degrades to empty
results if not.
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


def _default_lookup(name: str, rtype: str) -> tuple[str, list[str]]:
    """(rcode, answers) for one query. Unlike _default_dns this keeps *why* a
    lookup came back empty: NXDOMAIN vs SERVFAIL vs timeout vs no record."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        return "UNCHECKED", []
    try:
        ans = dns.resolver.resolve(name, rtype, lifetime=8)
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", []
    except dns.resolver.NoAnswer:
        return "NOERROR", []
    except dns.resolver.NoNameservers:
        return "SERVFAIL", []
    except dns.exception.Timeout:
        return "TIMEOUT", []
    except Exception:  # noqa: BLE001
        return "ERROR", []
    return "NOERROR", sorted({r.to_text() for r in ans})


def resolution(host: str | None,
               lookup: Callable[[str, str], tuple[str, list]] | None = None) -> dict:
    """Current A/AAAA for a host plus the DNS response code.

    ``resolves`` is True/False, or None when DNS couldn't be checked.
    rcode: NOERROR | NXDOMAIN | SERVFAIL | TIMEOUT | ERROR | UNCHECKED."""
    lookup = lookup or _default_lookup
    out = {"host": host, "rcode": "UNCHECKED", "a": [], "aaaa": [], "resolves": None}
    if not host:
        return out
    try:
        rcode, a = lookup(host, "A")
        aaaa_rcode, aaaa = ("NXDOMAIN", []) if rcode == "NXDOMAIN" else lookup(host, "AAAA")
    except Exception:  # noqa: BLE001 - an injected lookup must fail soft too
        return {**out, "rcode": "ERROR"}
    if rcode == "NOERROR" and aaaa_rcode not in ("NOERROR",) and not a:
        rcode = aaaa_rcode  # e.g. no A, and AAAA timed out: report the failure
    out.update(rcode=rcode, a=list(a), aaaa=list(aaaa))
    if out["a"] or out["aaaa"]:
        out["resolves"] = True
    elif rcode in ("NOERROR", "NXDOMAIN", "SERVFAIL", "TIMEOUT"):
        out["resolves"] = False
    return out


def resolution_reason(res: dict | None) -> str | None:
    """Why a host has no address, in words; None if it resolves or is unknown."""
    if not res or res.get("resolves") is not False:
        return None
    return {
        "NXDOMAIN": "NXDOMAIN (name does not exist in DNS)",
        "SERVFAIL": "SERVFAIL (its nameservers failed or refused)",
        "TIMEOUT": "timeout (no answer from its nameservers)",
        "NOERROR": "no A/AAAA record (name exists but has no address)",
    }.get(res.get("rcode"), f"resolution failed ({res.get('rcode')})")


# EPP status codes (RFC 5731 / RDAP RFC 8056 mapping) that matter for triage.
_HOLD = {"clientHold", "serverHold"}
_DELETING = {"redemptionPeriod", "pendingDelete", "pendingRestore"}
_SUSPENDED_WORDS = ("suspend", "abuse", "takedown", "hold")


def _epp(status: str) -> str:
    """RDAP 'client hold' -> EPP 'clientHold'; already-EPP values pass through."""
    words = (status or "").strip().split()
    if len(words) <= 1:
        return (status or "").strip()
    return words[0].lower() + "".join(w[:1].upper() + w[1:].lower() for w in words[1:])


def registration(domain: str, rdap_http: Callable[[str], dict] | None = None) -> dict:
    """RDAP registration facts: registrar, dates, nameservers and EPP status."""
    rdap_http = rdap_http or _default_rdap
    reg = registrable(domain)
    out: dict = {"domain": reg, "rdap_found": False, "registrar": None,
                 "created": None, "expires": None, "last_changed": None,
                 "status": [], "status_raw": [], "nameservers": []}
    try:
        data = rdap_http(f"https://rdap.org/domain/{reg}") or {}
    except Exception:  # noqa: BLE001
        data = {}
    if not isinstance(data, dict):
        data = {}
    out["rdap_found"] = bool(data)
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            out["registrar"] = _vcard_name(ent)
            break
    for ev in data.get("events", []) or []:
        act = ev.get("eventAction")
        if act == "registration":
            out["created"] = ev.get("eventDate")
        elif act == "expiration":
            out["expires"] = ev.get("eventDate")
        elif act == "last changed":
            out["last_changed"] = ev.get("eventDate")
    raw = [str(x) for x in (data.get("status") or []) if x]
    out["status_raw"] = raw
    out["status"] = sorted({_epp(x) for x in raw})
    out["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".")
                                 for ns in data.get("nameservers", []) or []
                                 if ns.get("ldhName")})
    return out


def findings(reg: dict, res: dict) -> list[dict]:
    """Analyst findings from registration status + current resolution.

    A domain that is registered but on hold / not resolving is itself
    intelligence: it usually means a registrar or registry pulled it (abuse
    takedown, suspension) or it lapsed. These are leads, not verdicts."""
    out: list[dict] = []
    status = set(reg.get("status") or [])
    since = f" (RDAP last changed {reg['last_changed']})" if reg.get("last_changed") else ""
    hold = sorted(status & _HOLD)
    if hold:
        who = "registry" if "serverHold" in hold else "registrar"
        out.append({"code": "on-hold", "severity": "high",
                    "detail": f"Registered but on hold ({', '.join(hold)}): the {who} "
                              "has pulled it from DNS. Domain likely suspended or taken "
                              f"down{since}; it will not resolve while the hold stands."})
    deleting = sorted(status & _DELETING)
    if deleting:
        out.append({"code": "being-deleted", "severity": "medium",
                    "detail": f"Registration is lapsing ({', '.join(deleting)}): "
                              f"expired or deleted, not yet released{since}."})
    if "inactive" in status:
        out.append({"code": "inactive", "severity": "medium",
                    "detail": "RDAP status 'inactive': no nameservers delegated."})
    remarks = [x for x in (reg.get("status_raw") or [])
               if any(w in x.lower() for w in _SUSPENDED_WORDS)
               and _epp(x) not in _HOLD]
    if remarks:
        out.append({"code": "suspension-status", "severity": "medium",
                    "detail": "Non-standard RDAP status suggests suspension: "
                              + ", ".join(remarks)})
    why = resolution_reason(res)
    if reg.get("rdap_found") and why:
        out.append({"code": "registered-not-resolving", "severity": "high" if hold else "medium",
                    "detail": f"Registered (RDAP record exists) but not resolving: {why}"
                              + ("; consistent with the hold above." if hold else
                                 ". Check for a takedown, suspension or lapsed DNS hosting.")})
    return out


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
            rdap_http: Callable[[str], dict] | None = None,
            lookup: Callable[[str, str], tuple[str, list]] | None = None) -> dict:
    """Return registrar/dates/status/NS (RDAP), current A/AAAA with the DNS
    response code, MX/SPF/DMARC, and findings such as "registered but on hold"."""
    dns_query = dns_query or _default_dns
    reg = registrable(domain)
    r = registration(reg, rdap_http=rdap_http)
    out: dict = {"domain": reg, "registrar": r["registrar"], "created": r["created"],
                 "expires": r["expires"], "last_changed": r["last_changed"],
                 "status": r["status"], "status_raw": r["status_raw"],
                 "rdap_found": r["rdap_found"], "nameservers": r["nameservers"],
                 "dns": None, "a": [], "aaaa": [],
                 "mx": [], "spf": None, "dmarc": None,
                 "dmarc_policy": None, "mail_auth": None, "findings": []}
    res = resolution(reg, lookup=lookup)
    out.update(dns=res["rcode"], resolves=res["resolves"], a=res["a"], aaaa=res["aaaa"])
    out["findings"] = findings(r, res)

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
