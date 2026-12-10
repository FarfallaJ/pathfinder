"""Key loading for Pathfinder — from the environment or a .env file.

Looks in: real env vars, then a project-local .env (walking up from the cwd),
then $PATHFINDER_ENV. Falls back to Station's loader for shared keys (urlscan),
so one .env can serve both tools.
"""
from __future__ import annotations
import os
from pathlib import Path

_LOADED = False

_ENV_VARS = {
    "gsb": "GSB_API_KEY",
    "phishtank": "PHISHTANK_API_KEY",
    "urlscan": "URLSCAN_API_KEY",
}


def _load_dotenv() -> None:
    global _LOADED
    if _LOADED:
        return
    _LOADED = True
    try:
        from dotenv import load_dotenv, find_dotenv
    except Exception:  # noqa: BLE001 — dotenv optional
        return
    candidates = []
    explicit = os.environ.get("PATHFINDER_ENV")
    if explicit:
        candidates.append(Path(explicit).expanduser())
    try:
        found = find_dotenv(usecwd=True)
    except Exception:  # noqa: BLE001
        found = ""
    if found:
        candidates.append(Path(found))
    # The project's own .env, so keys/settings load even when the server is
    # launched from an unrelated cwd (e.g. C:\\WINDOWS\\System32 under Claude).
    candidates.append(Path(__file__).resolve().parent.parent / ".env")
    for p in candidates:
        try:
            if p and p.is_file():
                load_dotenv(p, override=False)
        except Exception:  # noqa: BLE001
            pass


def get_key(name: str) -> str | None:
    """Return the API key for a source ('gsb' | 'phishtank' | 'urlscan')."""
    _load_dotenv()
    var = _ENV_VARS.get(name, name)
    val = os.environ.get(var)
    if val:
        return val
    # Shared keys (urlscan) may live in Station's .env — reuse its loader.
    try:
        from ioc_enrich.config import get_key as station_key
        return station_key(name)
    except Exception:  # noqa: BLE001
        return None


def screenshot_dir() -> str:
    """Where browser screenshots are saved: $PATHFINDER_SCREENSHOT_DIR, else
    ~/Pictures/pathfinder. Never the cwd, which may not be writable."""
    _load_dotenv()
    val = os.environ.get("PATHFINDER_SCREENSHOT_DIR")
    if val:
        return os.path.expandvars(os.path.expanduser(val))
    return str(Path.home() / "Pictures" / "pathfinder")


def setting(name: str) -> str | None:
    """A non-secret setting (env var or .env), e.g. PATHFINDER_REQUIRE_VPN."""
    _load_dotenv()
    val = os.environ.get(name)
    return val if val not in (None, "") else None


def require_vpn() -> bool:
    """PATHFINDER_REQUIRE_VPN=1: refuse to touch a target unless the egress guard
    passes (VPN tunnel up, egress ASN not a home ASN). Off by default."""
    return (setting("PATHFINDER_REQUIRE_VPN") or "").strip().lower() in ("1", "true", "yes", "on")
