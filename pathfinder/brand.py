"""Page-content signals: login forms and brand impersonation.

Impersonation is only counted when a brand name appears *with phishing context*
— a credential form, the brand in the page title, a "sign in / verify your
<brand>" call to action, or a brand logo — and the host is not one of that
brand's own domains. A bare mention ("we accept PayPal") is not impersonation.
"""
from __future__ import annotations
import re

from .typosquat import BRANDS, registrable

_PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*['\"]?password", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# Verbs that signal an account-action page (the heart of credential phishing).
_ACTION = (r"sign\s*-?\s*in|log\s*-?\s*in|login|signin|sign\s*up|verify|confirm|"
           r"validate|update|unlock|reactivate|restore|re-?activate|secure|"
           r"suspend|authenticate")
# Nouns that mark a brand portal ("<brand> account", "<brand> login", ...).
_PORTAL = r"account|login|sign\s*-?\s*in|credentials|password|wallet|id"


def _img_alt_src_tokens(html: str) -> str:
    """Concatenated alt/src text of <img> tags, for logo detection."""
    out = []
    for m in re.finditer(r"<img\b[^>]*>", html, re.IGNORECASE):
        tag = m.group(0)
        for am in re.finditer(r"(?:alt|src)\s*=\s*['\"]([^'\"]*)['\"]", tag, re.IGNORECASE):
            out.append(am.group(1).lower())
    return " ".join(out)


def analyze_page(html: str, host: str | None) -> dict:
    """Detect a credential form and context-gated brand impersonation."""
    html = html or ""
    reg = registrable(host)
    title_m = _TITLE_RE.search(html)
    title = re.sub(r"\s+", " ", (title_m.group(1) if title_m else "")).strip()[:200]
    title_l = title.lower()

    login_form = bool(_PASSWORD_RE.search(html))

    text = re.sub(r"<[^>]+>", " ", html).lower()
    hay = (title_l + " " + text)[:50_000]
    img_tokens = _img_alt_src_tokens(html)
    # A brand can appear only in an <img> alt/src (a logo), never in visible
    # text, so candidate detection must look there too.
    cand_hay = (hay + " " + img_tokens)[:60_000]

    impersonates: list[str] = []
    evidence: dict[str, str] = {}
    for brand, domains in BRANDS.items():
        if reg in domains:
            continue  # legitimately on the brand's own domain
        names = {brand} | {d.split(".")[0] for d in domains}
        present = [n for n in names if re.search(rf"\b{re.escape(n)}\b", cand_hay)]
        if not present:
            continue
        # --- context gates: a mention alone is not enough ---
        reasons: list[str] = []
        if any(re.search(rf"\b{re.escape(n)}\b", title_l) for n in names):
            reasons.append("brand in page title")
        if login_form:
            reasons.append("credential form on a page naming the brand")
        for n in present:
            nb = re.escape(n)
            if re.search(rf"(?:{_ACTION})\b[^.<>]{{0,40}}?\b{nb}\b", hay) or \
               re.search(rf"\b{nb}\b[^.<>]{{0,25}}?\b(?:{_PORTAL})\b", hay):
                reasons.append("account-action phrasing near the brand")
                break
        if any(re.search(rf"\b{re.escape(n)}\b", img_tokens) for n in names):
            reasons.append("brand logo/image reference")
        if reasons:
            impersonates.append(brand)
            evidence[brand] = reasons[0]

    return {
        "title": title,
        "login_form": login_form,
        "impersonates": impersonates[:5],
        "impersonation_evidence": evidence,
    }
