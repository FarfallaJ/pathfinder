"""Exposed-hostname enumeration from Certificate Transparency.

Pull a domain's subdomains from crt.sh (Certspotter fallback) and flag the ones
that expose sensitive surface — non-prod, admin panels, databases, remote access,
CI/DevOps, monitoring, mail, auth, secrets. Fetch is injectable for testing.
"""
from __future__ import annotations

from typing import Callable

from .typosquat import registrable

# leftmost-label (or any label) -> category of exposed surface
SENSITIVE = {
    "dev": "non-prod", "develop": "non-prod", "staging": "non-prod",
    "stage": "non-prod", "test": "non-prod", "testing": "non-prod",
    "uat": "non-prod", "qa": "non-prod", "preprod": "non-prod", "sandbox": "non-prod",
    "admin": "admin-panel", "administrator": "admin-panel", "cpanel": "admin-panel",
    "whm": "admin-panel", "plesk": "admin-panel", "manage": "admin-panel",
    "phpmyadmin": "database", "adminer": "database", "db": "database",
    "database": "database", "mysql": "database", "postgres": "database",
    "mongo": "database", "redis": "database",
    "vpn": "remote-access", "remote": "remote-access", "rdp": "remote-access",
    "ssh": "remote-access", "sftp": "remote-access", "ftp": "remote-access",
    "citrix": "remote-access", "anydesk": "remote-access",
    "owa": "mail", "webmail": "mail", "mail": "mail", "exchange": "mail",
    "smtp": "mail", "imap": "mail", "autodiscover": "mail",
    "jenkins": "ci-devops", "gitlab": "ci-devops", "git": "ci-devops",
    "jira": "ci-devops", "confluence": "ci-devops", "sonar": "ci-devops",
    "nexus": "ci-devops", "artifactory": "ci-devops", "bamboo": "ci-devops",
    "grafana": "monitoring", "kibana": "monitoring", "prometheus": "monitoring",
    "nagios": "monitoring", "zabbix": "monitoring", "elastic": "monitoring",
    "vault": "secrets", "sso": "auth", "auth": "auth", "idp": "auth",
    "login": "auth", "adfs": "auth", "portal": "portal", "internal": "internal",
    "intranet": "internal", "corp": "internal", "backup": "backup",
}


def _default_fetch(domain: str) -> set[str]:
    import requests
    names: set[str] = set()
    try:
        r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                         timeout=10, headers={"User-Agent": "pathfinder"})
        r.raise_for_status()
        for e in r.json() or []:
            for n in (e.get("name_value") or "").split("\n"):
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain):
                    names.add(n)
    except Exception:  # noqa: BLE001 — crt.sh flaky; fall back to Certspotter
        try:
            r = requests.get("https://api.certspotter.com/v1/issuances",
                             params={"domain": domain, "include_subdomains": "true",
                                     "expand": "dns_names"},
                             timeout=12, headers={"User-Agent": "pathfinder"})
            for item in r.json() or []:
                for n in item.get("dns_names", []) or []:
                    n = n.strip().lower().lstrip("*.")
                    if n.endswith(domain):
                        names.add(n)
        except Exception:  # noqa: BLE001
            pass
    return names


def find(domain: str, fetch: Callable[[str], set] | None = None) -> dict:
    """Enumerate CT subdomains and flag the sensitive/exposed ones."""
    reg = registrable(domain)
    names = (fetch or _default_fetch)(reg) or set()
    sensitive = []
    for host in sorted(names):
        sub = host[: -len(reg)].rstrip(".") if host != reg else ""
        cat = None
        for label in (sub.split(".") if sub else []):
            if label in SENSITIVE:
                cat = SENSITIVE[label]
                break
        if cat:
            sensitive.append({"host": host, "category": cat})
    return {
        "domain": reg,
        "total": len(names),
        "sensitive_count": len(sensitive),
        "sensitive": sensitive,
        "hostnames": sorted(names)[:200],
    }
