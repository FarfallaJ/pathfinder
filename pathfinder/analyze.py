"""Orchestrate a full analysis of a URL or an email, then score it."""
from __future__ import annotations
from urllib.parse import urlparse

from . import (urltools, redirect, infra, brand, typosquat, render, emailmsg,
               iocs, score, station, safebrowsing, phishtank, browser, challenge,
               wayback, config, egress, records)


def _contact_gate(passive_only: bool, guard) -> dict:
    """Decide whether this run may touch the target from this machine.

    passive_only=True never touches it. With PATHFINDER_REQUIRE_VPN=1 (or an
    explicit guard), the egress guard must pass or the run drops to passive and
    says why. A passive run is inconclusive about the page, never benign."""
    if passive_only:
        return {"allowed": False, "mode": "passive_only",
                "reason": "passive_only requested; target not contacted"}
    if guard is None and config.require_vpn():
        guard = egress.from_config(config.setting)
    if guard is None:
        return {"allowed": True, "mode": "direct", "egress_checked": False}
    try:
        eg = guard.check()
    except Exception as exc:  # noqa: BLE001 - fail closed
        eg = {"ok": False, "reason": f"egress check failed: {type(exc).__name__}"}
    if not eg.get("ok"):
        return {"allowed": False, "mode": "egress_refused",
                "reason": eg.get("reason"), "egress": eg}
    return {"allowed": True, "mode": "vpn", "egress_checked": True,
            "egress": {k: eg.get(k) for k in ("ip", "asn", "org", "tunnel")}}


def _reachability(contact: dict, reachable: bool, host: str | None,
                  domain: str | None, fetch_error: str | None) -> dict:
    """Why the page was or wasn't analyzed, in words, so an unreachable target
    never reads as a clean one. Only looked up when a fetch was tried and failed:
    DNS (through the same egress) and RDAP status, both passive."""
    if not contact.get("allowed"):
        return {"status": "not-contacted", "reason": contact.get("reason")}
    if reachable:
        return {"status": "reachable", "reason": None}
    res = records.resolution(host)
    reg = records.registration(domain) if domain else {}
    why = records.resolution_reason(res)
    out = {"dns": {k: res.get(k) for k in ("rcode", "a", "aaaa", "resolves")},
           "registration": {k: reg.get(k) for k in
                            ("rdap_found", "status", "last_changed", "registrar")} if reg else None,
           "findings": records.findings(reg, res) if reg else []}
    if why:
        hold = [x for x in (reg.get("status") or []) if x in ("clientHold", "serverHold")]
        extra = f"; registry status {', '.join(hold)} (domain on hold, likely suspended)" if hold else ""
        return {"status": "could-not-resolve", "reason": f"DNS {why}{extra}", **out}
    err = (fetch_error or "no response").strip()
    return {"status": "unreachable", "reason": err[:200], **out}


def _apply_reachability(analysis: dict) -> None:
    """No page, no page score: an inconclusive verdict on an unanalyzed page
    gets score None (not a clean-looking 0/100) and the reason instead."""
    url = analysis.get("url") or {}
    ra = url.get("reachability") or {}
    if url.get("reachable", True) or analysis.get("verdict") != "inconclusive":
        analysis.pop("score_note", None)
        return
    analysis["score"] = None
    label = {"could-not-resolve": "could not resolve",
             "unreachable": "unreachable",
             "not-contacted": "not contacted"}.get(ra.get("status"), "page not analyzed")
    analysis["score_note"] = (f"No score: {label}"
                              + (f" ({ra['reason']})" if ra.get("reason") else "")
                              + ". The page was not analyzed; this is not a clean result.")


def _no_fetch(url: str, why: str) -> dict:
    """Stand-in for redirect.follow when the target must not be contacted."""
    return {"final_url": url, "redirect_chain": [], "hops": 0,
            "shortener_in_chain": False, "error": why, "final_status": None,
            "final_headers": {}, "final_body": ""}


def analyze_url(url: str, do_render: bool = False, do_enrich: bool = False,
                do_browser: bool = False, screenshot_dir: str | None = None,
                passive_only: bool = False, guard=None) -> dict:
    unwrapped = urltools.unwrap(url)
    contact = _contact_gate(passive_only, guard)
    if contact["allowed"]:
        red = redirect.follow(unwrapped)
    else:
        red = _no_fetch(unwrapped, f"not fetched ({contact['mode']}): {contact['reason']}")
        do_browser = False  # the headless browser would touch the target too
    final = red["final_url"]
    host = urlparse(final).hostname

    typo = typosquat.analyze(host)
    rnd = render.scan(final) if do_render else None

    # Was the static fetch answered by a bot-protection challenge (Cloudflare
    # "Just a moment...", etc.) instead of the real page?
    static_ch = challenge.detect(status=red.get("final_status"),
                                 headers=red.get("final_headers"),
                                 body=red.get("final_body"), url=final)
    st = red.get("final_status")
    # Only a successful response is the site's real content; a 4xx/5xx body is
    # an error/block page even when no vendor is recognized.
    static_ok = bool(st and 200 <= st < 300) and not static_ch
    page = (brand.analyze_page(red.get("final_body", ""), host) if static_ok
            else _blocked_page(red.get("final_body", "")))
    content_analyzed = static_ok

    br = None
    browser_ch = None
    if do_browser:
        br = browser.render(final, screenshot_dir=screenshot_dir)
        if br.get("available") and not br.get("error"):
            b_host = urlparse(br.get("final_url") or final).hostname
            browser_ch = challenge.detect(status=br.get("status"),
                                          body=br.get("html"),
                                          title=br.get("title"),
                                          url=br.get("final_url"))
            if browser_ch:
                # The browser only saw the challenge: its DOM, title and the
                # redirect to the challenge URL say nothing about the site.
                br["cloaking"] = False
                br["js_redirect"] = False
                br["challenge_url"] = br.get("final_url")
            else:
                # Re-run page analysis on the JS-rendered DOM (catches dynamic forms).
                if br.get("html"):
                    page = brand.analyze_page(br["html"], b_host)
                    content_analyzed = True
                # Cloaking: the browser landed on a different registrable than the
                # static fetch — a common evasion (benign content shown to scanners).
                s_reg, b_reg = typosquat.registrable(host), typosquat.registrable(b_host)
                br["cloaking"] = bool(b_reg and s_reg and b_reg != s_reg)
                br["js_redirect"] = bool(br.get("final_url") and br["final_url"] != final)
    page["analyzed"] = content_analyzed

    blocker = browser_ch or static_ch
    bot_protection = None
    if static_ch or browser_ch:
        vendor = challenge.label(blocker["vendor"])
        bot_protection = {
            "detected": True,
            "vendor": blocker["vendor"],
            "vendor_name": vendor,
            "blocked_static_fetch": bool(static_ch),
            "blocked_browser": bool(browser_ch),
            "content_analyzed": content_analyzed,
            "evidence": {"static": static_ch, "browser": browser_ch},
            "note": _bp_note(vendor, static_ch, browser_ch, content_analyzed, st),
        }

    # Bot-block fallback: if the live page was hidden by a challenge, try an
    # archived copy (keyless, read-only — never solves the challenge). Archived
    # findings are historical and lower-confidence, and are labeled as such.
    fallback = None
    if bot_protection and not content_analyzed and (do_browser or do_render):
        arch = wayback.fetch(final)
        if arch and arch.get("html"):
            apage = brand.analyze_page(arch["html"], host)
            fallback = {
                "source": "wayback-archive",
                "snapshot_url": arch.get("snapshot_url"),
                "timestamp": arch.get("timestamp"),
                "title": apage.get("title"),
                "login_form": apage.get("login_form"),
                "impersonates": apage.get("impersonates"),
                "note": "Findings from an archived snapshot; live page was blocked.",
            }
            # Fold archived signals in so scoring can use them — marked as archive.
            if apage.get("login_form") or apage.get("impersonates"):
                page = {**apage, "analyzed": False, "source": "wayback-archive"}
        else:
            fallback = {"source": "wayback-archive", "found": False,
                        "note": "No archived snapshot available for this URL."}

    ips = infra.resolve(host)
    reachable = bool(red.get("final_status")) or bool(br and br.get("status"))
    analysis = {
        "input": {"type": "url", "value": url},
        "unwrapped": unwrapped,
        "url": {
            "final_url": final,
            "redirect_chain": red["redirect_chain"],
            "hops": red["hops"],
            "host": host,
            "scheme": urlparse(final).scheme,
            "shortener_in_chain": red["shortener_in_chain"],
            "cross_site_redirect": score.cross_site(red["redirect_chain"]),
            "fetch_error": red["error"],
            # True only if the page actually loaded (static fetch or browser).
            "reachable": reachable,
            "reachability": _reachability(contact, reachable, host,
                                          typo["registrable"], red["error"]),
        },
        "infra": {
            "domain": typo["registrable"],
            "domain_age_days": infra.domain_age(typo["registrable"]),
            "tls": infra.tls_cert(host) if contact["allowed"] else None,
            "ips": ips,
        },
        "brand": page,
        "typosquat": typo,
        "render": rnd,
        "browser": br,
        "bot_protection": bot_protection,
        "fallback": fallback,
        "reputation": {
            "safe_browsing": safebrowsing.check(final),
            "phishtank": phishtank.check(final),
        },
        "email": None,
        "target_contact": contact,
    }
    analysis["iocs"] = iocs.extract(analysis)
    s, v, sigs = score.compute(analysis)
    analysis.update(score=s, verdict=v, signals=sigs)
    if do_enrich:
        analysis["enrichment"] = station.enrich_iocs(analysis["iocs"])
        s, v, sigs = score.compute(analysis)
        analysis.update(score=s, verdict=v, signals=sigs)
    _apply_reachability(analysis)
    analysis["screenshot"] = _screenshot(analysis)
    analysis["summary"] = _summary(analysis)
    return analysis


def _screenshot(analysis: dict) -> str | None:
    """Best available screenshot: headless browser capture, else urlscan URL."""
    br = analysis.get("browser") or {}
    if br.get("screenshot_path"):
        return br["screenshot_path"]
    rnd = analysis.get("render") or {}
    if rnd and rnd.get("screenshot_url"):
        return rnd["screenshot_url"]
    return None


def _summary(analysis: dict) -> str:
    """One-line human summary: verdict, score, and the top contributing reason."""
    v = (analysis.get("verdict") or "unknown").upper()
    sc = analysis.get("score")
    pos = [x for x in (analysis.get("signals") or []) if x.get("weight", 0) > 0]
    top = max(pos, key=lambda x: x["weight"], default=None)
    reason = top["detail"] if top else "no strong phishing signals fired"
    host = (analysis.get("url") or {}).get("host")
    where = f" [{host}]" if host else ""
    if sc is None:
        ra = (analysis.get("url") or {}).get("reachability") or {}
        what = {"could-not-resolve": "COULD NOT RESOLVE",
                "unreachable": "UNREACHABLE",
                "not-contacted": "NOT CONTACTED"}.get(ra.get("status"), "NOT ANALYZED")
        tail = f" — {ra['reason']}" if ra.get("reason") else ""
        if top:
            tail += f"; other signal: {reason}"
        return f"{v} (no score: {what}){where}{tail}"
    return f"{v} ({sc}/100){where} — {reason}"


def _bp_note(vendor, static_ch, browser_ch, analyzed, static_status) -> str:
    if not analyzed:
        where = ("both the static fetch and the headless browser"
                 if browser_ch and (static_ch or static_status)
                 else "the headless browser" if browser_ch else "the static fetch")
        extra = (f" (static fetch got HTTP {static_status})"
                 if browser_ch and not static_ch and static_status else "")
        return (f"{vendor} blocked {where} with a bot challenge{extra}; "
                "page content was NOT analyzed.")
    if browser_ch:
        return (f"{vendor} challenged the headless browser; page signals come "
                "from the static fetch only (JS-rendered content not checked).")
    return (f"{vendor} challenged the static fetch, but the headless browser "
            "got through; page signals come from the browser.")


def _blocked_page(html: str) -> dict:
    """Page result for a challenge page: keep its title for the record, but
    report no brand/form findings, since the real content was never seen."""
    return {"title": challenge._title(html or "")[:200], "login_form": False,
            "impersonates": [], "analyzed": False}


def analyze_email(raw: bytes, do_render: bool = False, do_enrich: bool = False,
                  do_browser: bool = False, screenshot_dir: str | None = None,
                  passive_only: bool = False, guard=None) -> dict:
    em = emailmsg.parse(raw)
    analysis = {
        "input": {"type": "email", "value": em.get("subject")},
        "email": em,
        "url": {}, "infra": {}, "brand": {}, "typosquat": {},
        "render": None, "browser": None,
    }
    # If the email carries URLs, analyze the first http(s) link as the payload URL.
    if em.get("urls"):
        link = analyze_url(em["urls"][0], do_render=do_render, do_enrich=False,
                           do_browser=do_browser, screenshot_dir=screenshot_dir,
                           passive_only=passive_only, guard=guard)
        analysis["link_analysis"] = link
        # Lift the link's analysis up for scoring context.
        for k in ("url", "infra", "brand", "typosquat", "render", "browser",
                  "bot_protection", "reputation"):
            analysis[k] = link.get(k) or analysis.get(k)
    analysis["iocs"] = iocs.extract(analysis)
    if analysis.get("link_analysis"):
        for extra in analysis["link_analysis"].get("iocs", []):
            if extra not in analysis["iocs"]:
                analysis["iocs"].append(extra)
    s, v, sigs = score.compute(analysis)
    analysis.update(score=s, verdict=v, signals=sigs)
    if do_enrich:
        analysis["enrichment"] = station.enrich_iocs(analysis["iocs"])
    analysis["screenshot"] = _screenshot(analysis)
    analysis["summary"] = _summary(analysis)
    return analysis
