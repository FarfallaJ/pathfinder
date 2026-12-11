"""Pathfinder MCP server — expose phishing/URL analysis as MCP tools.

Tools:
    analyze_url        full analysis of a suspicious URL
    analyze_email      analysis of a raw .eml (passed as text)
    check_reputation   fast Safe Browsing + PhishTank lookup only

With enrich=True, results include Station's enrichment of the indicators
Pathfinder discovers — so the two tools compose into one investigation.

Run:  pip install "pathfinder-phish[mcp]"  then  pathfinder-mcp
"""
from __future__ import annotations
from typing import Optional

from .analyze import analyze_url as _au, analyze_email as _ae
from . import safebrowsing, phishtank

SERVER_NAME = "Pathfinder"


# --------------------------------------------------------------------------- #
# Pure logic — no MCP dependency, unit-testable.
# --------------------------------------------------------------------------- #
def _trim(analysis: dict) -> dict:
    """Drop the heavy rendered-HTML blob before returning over MCP."""
    br = analysis.get("browser")
    if isinstance(br, dict) and "html" in br:
        analysis = {**analysis, "browser": {k: v for k, v in br.items() if k != "html"}}
    la = analysis.get("link_analysis")
    if isinstance(la, dict):
        analysis = {**analysis, "link_analysis": _trim(la)}
    return analysis


def _analyze_url(url: str, render: bool = False, browser: bool = False,
                 enrich: bool = False, screenshot_dir: Optional[str] = None,
                 passive_only: bool = False) -> dict:
    return _trim(_au(url, do_render=render, do_browser=browser, do_enrich=enrich,
                     screenshot_dir=screenshot_dir, passive_only=passive_only))


def _analyze_email(eml_text: str, render: bool = False, browser: bool = False,
                   enrich: bool = False, passive_only: bool = False) -> dict:
    raw = eml_text.encode("utf-8", "replace") if isinstance(eml_text, str) else eml_text
    return _trim(_ae(raw, do_render=render, do_browser=browser, do_enrich=enrich,
                     passive_only=passive_only))


def _check_reputation(url: str) -> dict:
    return {"url": url,
            "safe_browsing": safebrowsing.check(url),
            "phishtank": phishtank.check(url)}


# --------------------------------------------------------------------------- #
# MCP wiring — supports mcp 2.x (MCPServer) and legacy 1.x (FastMCP).
# --------------------------------------------------------------------------- #
try:  # mcp >= 2.0
    from mcp.server.mcpserver import MCPServer as _Server
except Exception:  # noqa: BLE001
    try:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as _Server
    except Exception:  # noqa: BLE001
        _Server = None


def build_server():
    if _Server is None:
        raise RuntimeError(
            "The 'mcp' package is required to run the Pathfinder server. "
            "Install it with:  pip install \"pathfinder-phish[mcp]\"")
    mcp = _Server(SERVER_NAME)

    @mcp.tool()
    def analyze_url(url: str, render: bool = False, browser: bool = False,
                    enrich: bool = False, passive_only: bool = False) -> dict:
        """Analyze a suspicious URL (defanged input OK): unwrap protective
        redirectors, follow the redirect chain, check typosquat/lookalike and
        page/credential-form signals, look it up in Google Safe Browsing and
        PhishTank, and return a 0-100 phishing score, verdict, and the signals
        that fired, plus the indicators discovered. render=True adds a urlscan
        screenshot; browser=True renders in headless Chromium (JS final URL,
        dynamic forms, cloaking detection); enrich=True also runs Station on the
        discovered indicators for reputation and attribution. Every result
        includes a one-line `summary` (verdict, score, top reason) and, when a
        render/browser was run, a `screenshot` (local path or urlscan URL). If a
        bot challenge blocks the live page, a keyless Wayback-archive fallback is
        tried (never solves the challenge). passive_only=True never contacts the
        target from this machine (no static fetch, TLS read or browser); page
        signals are then missing and the verdict is inconclusive, never benign.
        With PATHFINDER_REQUIRE_VPN=1 set, a run whose egress check fails drops
        to passive automatically; `target_contact` says what happened.
        `url.reachability` says why a page wasn't analyzed: could-not-resolve
        (DNS NXDOMAIN / SERVFAIL / timeout / no address, plus RDAP hold status),
        unreachable (connection error), or not-contacted. When the verdict is
        inconclusive because the page wasn't analyzed, `score` is null (not 0)
        and `score_note` gives the reason."""
        return _analyze_url(url, render, browser, enrich, passive_only=passive_only)

    @mcp.tool()
    def analyze_email(eml_text: str, render: bool = False, browser: bool = False,
                      enrich: bool = False, passive_only: bool = False) -> dict:
        """Analyze a raw email given as text (the .eml contents): From / Reply-To
        / Return-Path, SPF/DKIM/DMARC results, display-name spoofing, body URLs
        and attachment hashes, plus full analysis of the first link. Same
        render/browser/enrich/passive_only options as analyze_url."""
        return _analyze_email(eml_text, render, browser, enrich, passive_only=passive_only)

    @mcp.tool()
    def find_lookalikes(domain: str, limit: int = 200) -> dict:
        """Generate dnstwist-style lookalike domains of `domain` (typo, homoglyph,
        TLD-swap, combo-squat) and return which ones are actually registered (they
        resolve), each tagged with the technique that produced it and the known
        brand it mimics. Proactive brand-abuse / typosquat monitoring."""
        from .lookalike import find
        return find(domain, limit=limit)

    @mcp.tool()
    def dns_records(domain: str) -> dict:
        """WHOIS/DNS/mail OSINT for a domain: registrar, registration/expiry/
        last-changed dates and EPP status flags (RDAP: clientHold, serverHold,
        redemptionPeriod, pendingDelete, transfer locks...), nameservers, the
        current A/AAAA records with the DNS response code (NXDOMAIN, SERVFAIL...),
        MX, SPF and DMARC, a mail-auth posture (enforced / partial / none), and
        `findings` such as "registered but on hold / not resolving" (domain
        likely suspended or taken down)."""
        from .records import records
        return records(domain)

    @mcp.tool()
    def exposed_hostnames(domain: str) -> dict:
        """Enumerate a domain's subdomains from Certificate Transparency and flag the
        sensitive ones (non-prod, admin panels, databases, remote access, CI/DevOps,
        monitoring, mail, auth, secrets) as attack surface."""
        from .certhosts import find
        return find(domain)

    @mcp.tool()
    def check_reputation(url: str) -> dict:
        """Fast reputation-only check of a URL against Google Safe Browsing and
        PhishTank, without the full structural analysis."""
        return _check_reputation(url)

    return mcp


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
