"""dnstwist-style lookalike-domain finder.

Generate typo / homoglyph / TLD-swap / combo-squat variants of a domain, then
check which ones are actually registered (they resolve). Registered variants are
run back through the typosquat analyzer so the output says which known brand each
mimics. Resolution is concurrent and injectable, so it's fast and testable.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .typosquat import registrable, analyze as _ts_analyze

# keywords attackers glue to a brand
_COMBO = ["login", "secure", "account", "verify", "support", "help", "official",
          "app", "online", "shop", "store", "pay", "billing", "update", "service",
          "security", "signin", "auth", "portal", "mail", "my", "us", "fr", "uk"]
# TLDs lookalikes love (legit alternates + bulk-scam TLDs)
_ALT_TLDS = ["com", "net", "org", "co", "io", "info", "shop", "store", "online",
             "site", "xyz", "top", "vip", "sbs", "live", "click", "app", "us"]
_HG = {"o": "0", "l": "1", "e": "3", "a": "4", "s": "5", "i": "1", "b": "8", "g": "9"}


def _label_tld(domain: str) -> tuple[str, str]:
    reg = registrable(domain)
    label, _, tld = reg.partition(".")
    return label, (tld or "com")


def _typos(label: str) -> set[str]:
    out: set[str] = set()
    n = len(label)
    for i in range(n):                       # omission
        out.add(label[:i] + label[i + 1:])
    for i in range(n):                       # repetition
        out.add(label[:i] + label[i] + label[i] + label[i + 1:])
    for i in range(n - 1):                   # transposition
        out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])
    for i, ch in enumerate(label):           # homoglyph
        if ch in _HG:
            out.add(label[:i] + _HG[ch] + label[i + 1:])
    for i in range(1, n):                     # hyphenation
        out.add(label[:i] + "-" + label[i:])
    out.discard(label)
    out.discard("")
    return out


def generate(domain: str, combos: bool = True, tlds: list[str] | None = None) -> list[dict]:
    """Return candidate lookalike domains with the technique that produced each."""
    label, tld = _label_tld(domain)
    base_reg = registrable(domain)
    tlds = tlds or _ALT_TLDS
    variants: dict[str, str] = {}

    def add(d: str, tech: str) -> None:
        d = d.lower().strip(".")
        if d and d != base_reg and d not in variants:
            variants[d] = tech

    for t in _typos(label):
        add(f"{t}.{tld}", "typo")
    for t in tlds:
        if t != tld:
            add(f"{label}.{t}", "tld-swap")
    if combos:
        for kw in _COMBO:
            add(f"{label}-{kw}.{tld}", "combo-squat")
            add(f"{label}{kw}.{tld}", "combo-squat")
            add(f"{kw}-{label}.{tld}", "combo-squat")
        for y in ("2024", "2025", "2026"):
            add(f"{label}{y}.{tld}", "combo-squat")
            add(f"{label}-{y}.{tld}", "combo-squat")
    return [{"domain": d, "technique": t} for d, t in variants.items()]


def find(domain: str, resolver: Callable[[str], list] | None = None,
         limit: int = 300, combos: bool = True, workers: int = 24) -> dict:
    """Generate variants and return the ones that are registered (resolve)."""
    if resolver is None:
        from . import infra
        resolver = infra.resolve
    candidates = generate(domain, combos=combos)[:limit]

    def _check(c: dict) -> dict:
        ips = []
        try:
            ips = resolver(c["domain"]) or []
        except Exception:  # noqa: BLE001
            ips = []
        return {**c, "ips": ips}

    with ThreadPoolExecutor(max_workers=workers) as ex:
        checked = list(ex.map(_check, candidates))

    registered = []
    for c in checked:
        if c["ips"]:
            ts = _ts_analyze(c["domain"])
            registered.append({
                "domain": c["domain"],
                "technique": c["technique"],
                "ips": c["ips"][:5],
                "mimics_brand": ts.get("nearest_brand"),
            })
    registered.sort(key=lambda r: (r["technique"], r["domain"]))
    return {
        "base": registrable(domain),
        "generated": len(candidates),
        "registered_count": len(registered),
        "registered": registered,
    }
