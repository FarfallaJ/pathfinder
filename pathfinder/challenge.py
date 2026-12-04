"""Detect bot-protection / anti-bot challenge pages (Cloudflare, etc.).

When a WAF or bot manager serves an interstitial ("Just a moment...") instead
of the real page, the HTML we analyze is the vendor's challenge, not the site.
Page signals from it (brand mentions, forms, JS redirects) are meaningless, so
the analysis must say the content was blocked rather than score it.
"""
from __future__ import annotations
import re

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

# vendor -> (body/URL markers, title markers, header markers)
_VENDORS: dict[str, dict[str, tuple[str, ...]]] = {
    "cloudflare": {
        "body": ("/cdn-cgi/challenge-platform", "challenges.cloudflare.com",
                 "cf-chl-", "cf_chl_opt", "__cf_chl_", "cf-browser-verification",
                 "cf-turnstile", "cdn-cgi/styles/challenges.css"),
        "title": ("just a moment", "attention required! | cloudflare",
                  "checking your browser"),
        "header": ("cf-mitigated",),
    },
    "datadome": {
        "body": ("captcha-delivery.com", "geo.captcha-delivery.com", "datadome"),
        "title": (),
        "header": ("x-datadome", "x-dd-b"),
    },
    "perimeterx": {
        "body": ("px-captcha", "_pxhd", "perimeterx", "/_px/"),
        "title": ("access to this page has been denied",),
        "header": (),
    },
    "imperva": {
        "body": ("_incapsula_resource", "incapsula incident id"),
        "title": (),
        "header": ("x-iinfo",),
    },
    "akamai": {
        "body": ("errors.edgesuite.net", "_abck", "akamai bot manager"),
        "title": (),
        "header": ("akamai-grn",),
    },
    "aws-waf": {
        "body": ("awswaf", "aws-waf-token", "captcha.awswaf.com"),
        "title": (),
        "header": ("x-amzn-waf-action",),
    },
}

_BLOCK_STATUSES = {403, 429, 503}


def _title(html: str) -> str:
    m = _TITLE_RE.search(html or "")
    return re.sub(r"\s+", " ", m.group(1) if m else "").strip()


def detect(status: int | None = None, headers: dict | None = None,
           body: str | None = None, title: str | None = None,
           url: str | None = None) -> dict | None:
    """Return {"vendor", "evidence", "status"} if this response is a bot
    challenge / block page, else None. Never raises."""
    try:
        h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
        b = (body or "")[:200_000].lower()
        t = (title or _title(body or "")).lower()
        u = (url or "").lower()
        server = h.get("server", "")

        for vendor, m in _VENDORS.items():
            ev: list[str] = []
            for hk in m["header"]:
                if hk in h:
                    ev.append(f"header {hk}: {h[hk]}")
            for tk in m["title"]:
                if tk in t:
                    ev.append(f'page title "{title or _title(body or "")}"')
                    break
            for bk in m["body"]:
                if bk in b or bk in u:
                    ev.append(f"marker '{bk}'")
            if not ev:
                continue
            title_hit = any(e.startswith("page title") for e in ev)
            header_hit = any(e.startswith("header") for e in ev)
            if vendor == "cloudflare":
                header_hit = h.get("cf-mitigated") == "challenge"
            # A block status, a vendor challenge header, or a challenge title is
            # required: many normal 200 pages merely *load* these vendors' JS
            # (e.g. a Turnstile widget on a login form).
            if title_hit or header_hit or status in _BLOCK_STATUSES:
                if "cloudflare" in server and vendor == "cloudflare":
                    ev.append("server: cloudflare")
                if status:
                    ev.append(f"HTTP {status}")
                return {"vendor": vendor, "evidence": ev, "status": status}
        # No vendor markers, but a Cloudflare edge refused the request with a
        # block status (403/429/503): that is Cloudflare's WAF/bot management.
        if status in _BLOCK_STATUSES and ("cloudflare" in server or "cf-ray" in h):
            ev = [f"HTTP {status} from a Cloudflare edge"]
            if "cf-ray" in h:
                ev.append(f"cf-ray: {h['cf-ray']}")
            return {"vendor": "cloudflare", "evidence": ev, "status": status}
    except Exception:  # noqa: BLE001
        return None
    return None


def label(vendor: str | None) -> str:
    return {"cloudflare": "Cloudflare", "datadome": "DataDome",
            "perimeterx": "PerimeterX (HUMAN)", "imperva": "Imperva",
            "akamai": "Akamai", "aws-waf": "AWS WAF"}.get(vendor or "",
                                                         vendor or "bot protection")
