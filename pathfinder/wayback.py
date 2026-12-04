"""Keyless fallback: pull a page's most recent snapshot from the Wayback Machine.

When bot protection hides the live page, an archived copy often still shows what
the site served to crawlers (phishing kits get archived too). This is OSINT on a
public archive — it never touches the live challenge and never tries to solve a
"verify you are human" step. Findings from here are historical and lower
confidence, and are labeled as such.
"""
from __future__ import annotations

import requests

_AVAILABLE = "https://archive.org/wayback/available"
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")


def latest_snapshot(url: str, timeout: int = 12,
                    http=None) -> dict | None:
    """Return {"snapshot_url", "timestamp"} for the closest archived capture,
    or None if the URL has never been archived. Never raises."""
    get = http or (lambda u, **k: requests.get(u, **k))
    try:
        r = get(_AVAILABLE, params={"url": url}, timeout=timeout,
                headers={"User-Agent": _UA})
        data = r.json()
    except Exception:  # noqa: BLE001
        return None
    closest = ((data or {}).get("archived_snapshots") or {}).get("closest") or {}
    if not closest.get("available") or not closest.get("url"):
        return None
    return {"snapshot_url": closest["url"], "timestamp": closest.get("timestamp")}


def fetch(url: str, timeout: int = 15, http=None) -> dict | None:
    """Fetch the latest archived HTML for `url`. Returns
    {"snapshot_url", "timestamp", "status", "html"} or None. Never raises."""
    snap = latest_snapshot(url, timeout=timeout, http=http)
    if not snap:
        return None
    get = http or (lambda u, **k: requests.get(u, **k))
    try:
        r = get(snap["snapshot_url"], timeout=timeout,
                headers={"User-Agent": _UA})
        html = r.text[:200_000] if getattr(r, "text", None) else ""
        status = getattr(r, "status_code", None)
    except Exception:  # noqa: BLE001
        return {**snap, "status": None, "html": "", "error": "archive fetch failed"}
    return {**snap, "status": status, "html": html}
