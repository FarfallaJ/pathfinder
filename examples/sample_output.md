# Pathfinder — sample output

> **Illustrative sample, generated offline.** Produced by
> [`generate_sample.py`](generate_sample.py): a fake "Example Bank" page served
> from 127.0.0.1, every other connection blocked, and no API keys loaded. Domain
> age, TLS and the reputation lookups therefore had nothing to return: Safe
> Browsing shows as unconfigured, and PhishTank's blocked lookup is printed as
> "not listed" — offline, that means *not checked*, not clean. All values are
> documentation-reserved (`.example`, 192.0.2.0/24, 127.0.0.1); nothing here is
> real infrastructure or attributed to any actor.

## URL analysis

`pathfinder http://login-portal.example/signin --browser`

```text
🟢 VERDICT: LIKELY-BENIGN  ·  phishing score 22/100
Input:  http://login-portal.example/signin
Final:  http://login-portal.example/signin  (0 hop(s))
Hosting IPs: 127.0.0.1
Page title: Example Bank - Sign in

Reputation:
  Safe Browsing: (no GSB_API_KEY set)
  PhishTank: not listed

Headless render (Playwright):
  Browser final URL: http://login-portal.example/signin
  Screenshot: docs/render-example.png

Signals:
  [  high] Password/login form present on the landing page

Indicators for enrichment:
     url  http://login-portal.example/signin   — final landing URL
  domain  login-portal.example   — landing-page host
    ipv4  127.0.0.1   — resolved hosting IP
```

## Email analysis

`pathfinder --eml reported_message.eml`

```text
🔴 VERDICT: PHISHING  ·  phishing score 62/100
From:   security@examplebank-verify.example  (domain examplebank-verify.example)
Subject: Unusual sign-in activity on your account
Auth:   SPF=fail DKIM=fail DMARC=fail

Reputation:
  Safe Browsing: (no GSB_API_KEY set)
  PhishTank: not listed

Signals:
  [  high] Password/login form present on the landing page
  [  high] DMARC failed
  [medium] SPF failed
  [medium] Reply-To domain differs from the From domain

Indicators for enrichment:
     url  http://login-portal.example/signin?id=90a21   — final landing URL
  domain  login-portal.example   — landing-page host
    ipv4  127.0.0.1   — resolved hosting IP
  domain  examplebank-verify.example   — email sender domain
    ipv4  192.0.2.45   — email relay IP
```
