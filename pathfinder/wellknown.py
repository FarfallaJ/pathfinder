"""Well-known-domain allowlist, used to dampen heuristic false positives on
large, long-established sites.

Sources, in order:
  1. a curated built-in set (below) + every legitimate brand domain,
  2. an optional Tranco-style CSV at $PATHFINDER_WELLKNOWN_FILE (rank,domain),
     loaded once and capped, so you can drop in the real Tranco top-100k.

Matching is on the registrable domain (eTLD+1). This never *raises* a score;
it only says "this is a mature, widely-known domain," which the scorer uses to
discount soft heuristics (not authoritative blocklist hits).
"""
from __future__ import annotations
import os
from functools import lru_cache

from .typosquat import BRANDS

# Curated, deliberately conservative. Big, long-lived, frequently-impersonated
# or just extremely common domains. Not exhaustive — the Tranco file extends it.
_CURATED = {
    # core tech / platforms
    "google.com", "youtube.com", "gmail.com", "googlemail.com", "microsoft.com",
    "office.com", "office365.com", "live.com", "outlook.com", "microsoftonline.com",
    "windows.com", "bing.com", "apple.com", "icloud.com", "amazon.com", "aws.amazon.com",
    "amazonaws.com", "facebook.com", "fb.com", "instagram.com", "whatsapp.com",
    "messenger.com", "threads.net", "x.com", "twitter.com", "linkedin.com",
    "reddit.com", "pinterest.com", "tiktok.com", "snapchat.com", "tumblr.com",
    "netflix.com", "spotify.com", "twitch.tv", "hulu.com", "disneyplus.com",
    "yahoo.com", "aol.com", "protonmail.com", "proton.me", "zoom.us", "slack.com",
    "discord.com", "telegram.org", "github.com", "gitlab.com", "bitbucket.org",
    "stackoverflow.com", "atlassian.com", "notion.so", "figma.com", "canva.com",
    "adobe.com", "cloudflare.com", "akamai.com", "fastly.com", "wordpress.com",
    "wordpress.org", "wikipedia.org", "wikimedia.org", "mozilla.org", "oracle.com",
    "ibm.com", "intel.com", "nvidia.com", "amd.com", "dell.com", "hp.com",
    "samsung.com", "salesforce.com", "sap.com", "vmware.com", "cisco.com",
    "dropbox.com", "box.com", "docusign.com", "docusign.net", "zendesk.com",
    "shopify.com", "squarespace.com", "wix.com", "godaddy.com", "namecheap.com",
    "digitalocean.com", "heroku.com", "netlify.com", "vercel.com",
    # finance / payments
    "paypal.com", "stripe.com", "squareup.com", "wise.com", "venmo.com",
    "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "citibank.com",
    "capitalone.com", "usbank.com", "pnc.com", "tdbank.com", "americanexpress.com",
    "discover.com", "visa.com", "mastercard.com", "fidelity.com", "schwab.com",
    "vanguard.com", "coinbase.com", "kraken.com", "binance.com", "robinhood.com",
    "sofi.com", "intuit.com", "turbotax.com", "quickbooks.com", "hsbc.com",
    "barclays.co.uk", "lloydsbank.com", "santander.com", "revolut.com", "monzo.com",
    # retail / commerce
    "ebay.com", "etsy.com", "walmart.com", "target.com", "bestbuy.com",
    "costco.com", "homedepot.com", "lowes.com", "ikea.com", "wayfair.com",
    "backmarket.com", "aliexpress.com", "alibaba.com", "temu.com", "shein.com",
    "wish.com", "newegg.com", "overstock.com", "chewy.com", "instacart.com",
    "doordash.com", "ubereats.com", "uber.com", "lyft.com", "airbnb.com",
    "booking.com", "expedia.com", "tripadvisor.com", "hotels.com", "kayak.com",
    # shipping / gov / telecom
    "dhl.com", "fedex.com", "ups.com", "usps.com", "royalmail.com",
    "irs.gov", "usa.gov", "ssa.gov", "gov.uk", "verizon.com", "att.com",
    "t-mobile.com", "comcast.com", "xfinity.com", "vodafone.com",
    # media / misc high-traffic
    "cnn.com", "bbc.com", "bbc.co.uk", "nytimes.com", "theguardian.com",
    "forbes.com", "bloomberg.com", "reuters.com", "espn.com", "imdb.com",
    "medium.com", "quora.com", "yelp.com", "indeed.com", "glassdoor.com",
    "coursera.org", "udemy.com", "khanacademy.org", "duolingo.com",
}

_MAX_FILE_ENTRIES = 200_000


def _curated() -> set[str]:
    s = set(_CURATED)
    for domains in BRANDS.values():
        s.update(domains)
    return s


@lru_cache(maxsize=1)
def _domains() -> frozenset[str]:
    s = _curated()
    path = os.environ.get("PATHFINDER_WELLKNOWN_FILE")
    if path:
        try:
            with open(os.path.expanduser(path), encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh):
                    if i >= _MAX_FILE_ENTRIES:
                        break
                    row = line.strip()
                    if not row:
                        continue
                    # Accept "rank,domain" (Tranco) or a bare "domain" per line.
                    dom = row.split(",")[-1].strip().lower().strip(".")
                    if dom and "." in dom:
                        s.add(dom)
        except Exception:  # noqa: BLE001 — allowlist is best-effort
            pass
    return frozenset(s)


def is_well_known(registrable_domain: str | None) -> bool:
    if not registrable_domain:
        return False
    return registrable_domain.lower().strip(".") in _domains()
