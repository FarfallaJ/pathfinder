# Pathfinder: phishing & URL analysis

Phishing & URL analysis for CTI and SOC triage. Pathfinder takes a suspicious
**URL** or **email (.eml)**, scouts the route it takes without clicking it in a
real browser, marks the hazards, and extracts the indicators it discovers — then
hands them to [Station](https://github.com/FarfallaJ/cti-ioc-enrichment) for
reputation and attribution. It is built for analysts working a reported-phish
queue who need a fast, explainable "what is this link actually doing?" answer.

[![tests](https://github.com/FarfallaJ/pathfinder/actions/workflows/tests.yml/badge.svg)](https://github.com/FarfallaJ/pathfinder/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Part of the CTI toolkit:**
[Station](https://github.com/FarfallaJ/cti-ioc-enrichment) (IOC enrichment) ·
**Pathfinder** (URL / phishing analysis) ·
[Gray Fox](https://github.com/FarfallaJ/Gray-Fox) (infrastructure hunting) ·
[Oxcart](https://github.com/FarfallaJ/Oxcart) (all-source fusion — start here)

> **Station vs. Pathfinder** — Station answers *"is this indicator known bad?"*
> (reputation across threat-intel feeds). Pathfinder answers *"what is this URL
> or email actually doing?"* (behavioral/structural analysis). Pathfinder doesn't
> re-implement reputation — it discovers IOCs and delegates that to Station.

---

## Quick start

```bash
pip install -e .

# Analyze a URL
pathfinder "hxxps://paypal-secure-login[.]tk/signin"

# Keyless headless render: screenshot, JS redirects, dynamic forms, cloaking
pathfinder https://suspicious.example/login --browser

# Or a urlscan screenshot + verdict (needs URLSCAN_API_KEY)
pathfinder https://suspicious.example/login --render

# Analyze an email
pathfinder --eml reported_message.eml

# Enrich the discovered indicators through Station, and emit JSON
pathfinder https://suspicious.example/login --enrich --json
```

---

## Example

`pathfinder --eml reported_message.eml` on a spoofed "Example Bank" email:

```text
🔴 VERDICT: PHISHING  ·  phishing score 62/100
From:   security@examplebank-verify.example  (domain examplebank-verify.example)
Subject: Unusual sign-in activity on your account
Auth:   SPF=fail DKIM=fail DMARC=fail

Signals:
  [  high] Password/login form present on the landing page
  [  high] DMARC failed
  [medium] SPF failed
  [medium] Reply-To domain differs from the From domain

Indicators for enrichment:
     url  http://login-portal.example/signin?id=90a21   — final landing URL
  domain  login-portal.example   — landing-page host
  domain  examplebank-verify.example   — email sender domain
    ipv4  192.0.2.45   — email relay IP
```

The `--browser` render of the landing page:

![Headless render of a fake Example Bank sign-in page](docs/render-example.png)

*Illustrative sample, generated offline: a fake page served from 127.0.0.1 with
every other connection blocked and no API keys loaded, using
documentation-reserved values (`.example`, RFC 5737 IPs).* The full output for
the URL and the email is in [`examples/sample_output.md`](examples/sample_output.md);
regenerate it with `python examples/generate_sample.py --browser`.

---

## What it checks

| Check | What it looks at | Key needed | Signal |
|---|---|---|---|
| **Unwrap & decode** | Microsoft Safe Links, Proofpoint URL Defense, generic `?url=` redirectors; defanged input | none | the real destination |
| **Redirect chain** | every hop to the final landing page | none | long chains, cross-site hops, URL shorteners |
| **Typosquat / lookalike** | exact-brand-wrong-domain, combo-squats, brand-in-subdomain, homoglyphs, punycode / IDN homographs | none | brand impersonation in the domain |
| **Page signals** | credential (password) forms; brand names *with phishing context* in title / content | none | login form, impersonated brand |
| **Safe Browsing** | the final URL against Google's phishing / malware lists | `GSB_API_KEY` | authoritative blocklist hit |
| **PhishTank** | the final URL against PhishTank | optional `PHISHTANK_API_KEY` (raises rate limit) | community-verified phish |
| **Infrastructure** | domain age (RDAP), TLS issuer / SAN, resolved IPs | none | newly registered domain, certificate anomalies |
| **Email (.eml)** | From / Reply-To / Return-Path, SPF / DKIM / DMARC, display-name spoofing, body URLs, attachment hashes | none | auth failures, sender mismatch |
| **Bot protection** | Cloudflare-style challenge pages; Wayback Machine fallback for the hidden page | none | marks the result inconclusive instead of benign |
| **Headless render** (`--browser`) | page in headless Chromium: screenshot, JS-executed final URL, dynamic login forms | none (needs Playwright) | cloaking, JS redirects |
| **urlscan render** (`--render`) | submits the URL to urlscan.io | `URLSCAN_API_KEY` | urlscan screenshot + verdict |
| **Lookalike finder** (MCP) | dnstwist-style variants of a domain that actually resolve | none | registered typosquats |
| **DNS / mail records** (MCP) | registrar + dates, NS, MX, SPF, DMARC | none | mail-auth posture |
| **Exposed hostnames** (MCP) | subdomains from certificate transparency | none | sensitive attack surface (admin, non-prod, VPN…) |
| **Weighted verdict** | all of the above | — | 0–100 phishing score + the signals that fired |

## The Station handoff

Pathfinder *finds* indicators; Station *enriches* them. With `--enrich` (or the
`station` module), every IOC Pathfinder extracts — the final domain, hosting IPs,
redirector domains, email sender domain, attachment hashes — is passed to
Station's engine for a verdict and attribution:

```
Suspicious URL / .eml
   │  decode, follow redirects, screenshot, detect impersonation, parse email
   ▼
Pathfinder ──emits IOCs──▶ Station (enrich + score + attribute)
   │                                     │
   ▼                                     ▼
 phishing verdict                 known-bad? tied to an actor/campaign?
```

Install Station alongside Pathfinder so the handoff works:

```bash
pip install -e ../cti-ioc-enrichment    # or wherever Station lives
```

If Station isn't installed, Pathfinder still runs — it just reports the IOCs for
you to enrich elsewhere. [Oxcart](https://github.com/FarfallaJ/Oxcart) goes one
step further and escalates a bad result into a Gray Fox infrastructure hunt.

## Architecture

```
pathfinder/
├── urltools.py      # defang / refang, unwrap Safe Links / Proofpoint / ?url=
├── redirect.py      # follow the redirect chain with a plain HTTP client
├── typosquat.py     # lookalike / homoglyph / punycode analysis vs. known brands
├── brand.py         # page content: login forms, brand impersonation in context
├── challenge.py     # bot-protection / challenge-page detection
├── wayback.py       # archived-snapshot fallback when the live page is hidden
├── infra.py         # domain age (RDAP), TLS certificate, resolved IPs
├── safebrowsing.py  # Google Safe Browsing v4
├── phishtank.py     # PhishTank
├── browser.py       # optional headless Chromium render (Playwright)
├── render.py        # optional urlscan.io render
├── emailmsg.py      # .eml parsing: auth results, spoofing, URLs, attachments
├── lookalike.py     # dnstwist-style lookalike finder
├── records.py       # WHOIS / DNS / mail-auth records
├── certhosts.py     # exposed hostnames from certificate transparency
├── wellknown.py     # allowlist to dampen false positives on large sites
├── score.py         # weighted 0-100 score + verdict
├── iocs.py          # extract indicators for Station
├── station.py       # bridge to Station's enrichment engine
├── analyze.py       # orchestrates a URL or email analysis
├── cli.py           # `pathfinder` command
└── mcp_server.py    # `pathfinder-mcp` MCP server
```

## Configuration

All keys are optional — Pathfinder degrades cleanly without them. Copy
`.env.example` to `.env` and fill what you have:

- **`GSB_API_KEY`** — Google Safe Browsing v4 (free, non-commercial). In the
  Google Cloud Console: create a project, enable the **Safe Browsing API**, and
  create an API key. This unlocks the strongest signal.
- **`PHISHTANK_API_KEY`** — optional; PhishTank works anonymously (rate-limited)
  and a key raises the limit.
- **`URLSCAN_API_KEY`** — only for the `--render` screenshot.

Pathfinder reuses Station's key loader too, so one `.env` can serve both tools.
See [SECURITY.md](SECURITY.md).

## Target contact and VPN check

A normal analysis fetches the URL, reads its TLS certificate and (with
`--browser`) renders it, so the target sees your egress IP. Two controls:

- `passive_only=True` / `--passive-only`: never contact the target from this
  machine. Page signals are missing, so the verdict is inconclusive, never benign.
- `PATHFINDER_REQUIRE_VPN=1`: before contacting the target, check that a VPN
  tunnel adapter is up and the IPv4 egress ASN is not `PATHFINDER_HOME_ASN`
  (falls back to `GRAYFOX_HOME_ASN`). If the check fails, the run drops to
  passive. Needs `pip install -e ".[vpn]"`. Every result carries
  `target_contact` (mode, reason, egress).

**Which VPNs work.** Any system-wide VPN (WireGuard, OpenVPN, or a commercial
client). The check is vendor-neutral: the egress ASN must differ from your home
ASN, and a tunnel adapter must be up. Adapter names are matched against a default
list; if yours isn't detected, set `PATHFINDER_TUNNEL_IFACES` to a fragment of its name
(`Get-NetAdapter` on Windows, `ip link` on Linux, `ifconfig` on macOS).
Proxy-only setups (SOCKS/HTTP proxy, Tor) are **not** supported: some probes open
direct connections a proxy would not carry, so the check refuses rather than leak.

## Headless render (optional)

The `--browser` render is keyless but needs Playwright and a Chromium binary:

```bash
pip install -e ".[browser]"
playwright install chromium
```

Then `--browser` gives a screenshot, the JS-executed final URL, dynamic-form
detection, and cloaking. It executes page JavaScript in sandboxed headless
Chromium — still, analyze genuinely hostile URLs from an isolated environment.

## MCP server / plugin

Pathfinder ships an MCP server so an assistant (Claude Desktop, IDEs, agents)
can drive it as native tools — and, with `enrich=True`, chain straight into
Station in one call.

```bash
pip install -e ".[mcp]"
pathfinder-mcp            # stdio transport
```

| Tool | What it does |
|---|---|
| `analyze_url` | Full URL analysis; `render` / `browser` / `enrich` / `passive_only` flags |
| `analyze_email` | Full .eml analysis plus the first link; same flags |
| `check_reputation` | Safe Browsing + PhishTank only, no structural analysis |
| `find_lookalikes` | Registered dnstwist-style lookalikes of a domain |
| `dns_records` | Registrar / dates, NS, MX, SPF, DMARC and mail-auth posture |
| `exposed_hostnames` | Sensitive subdomains from certificate transparency |

A client can say "analyze this URL in a real browser and enrich what you find"
and get Pathfinder's analysis and Station's reputation/attribution in a single
response.

## Testing

```bash
pip install -e ".[dev]"
python -m pytest        # 88 tests, network mocked (no keys or network needed)
```

CI runs the suite on every push.

## Roadmap

- [x] URL unwrap, redirect chain, typosquat and page-content signals
- [x] Google Safe Browsing + PhishTank reputation
- [x] Email (.eml) analysis with SPF / DKIM / DMARC
- [x] Headless Chromium render with cloaking detection; urlscan render
- [x] Bot-protection detection with an archived-snapshot fallback
- [x] Station handoff + MCP server
- [x] Lookalike finder, DNS / mail records, exposed hostnames
- [ ] Attachment analysis beyond hashing (macro / HTML-smuggling flags)
- [ ] Batch mode for a folder of reported .eml files

## Disclaimer

For defensive and authorized use. Verdicts are a first-pass triage aid — confirm
before blocking or alerting. Pathfinder follows redirects and reads pages with a
plain HTTP client; analyze hostile URLs from an environment you're willing to
expose, and prefer the urlscan render for anything you don't want to touch directly.

## License

MIT — see [LICENSE](LICENSE).
