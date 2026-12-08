"""Regenerate examples/sample_output.md (and, optionally, docs/render-example.png)
— an ILLUSTRATIVE Pathfinder run that never touches the internet.

* A fake "Example Bank" sign-in page is served from 127.0.0.1 by a throwaway
  in-process HTTP server; the documentation-reserved name ``login-portal.example``
  is pointed at it.
* Every other connection is refused at the socket level, so RDAP, TLS, Safe
  Browsing, PhishTank and DNS lookups fail closed and are reported as such.
* API keys are never loaded (``config.get_key`` is stubbed to return nothing).
* The email sample is built in memory from documentation-reserved values.
* With ``--browser`` the page is also rendered by Pathfinder's own headless
  Chromium render (needs ``pip install -e ".[browser]"`` and
  ``playwright install chromium``); Chromium is restricted to the same local host.

All values are documentation-reserved (RFC 2606 ``.example``, RFC 5737
192.0.2.0/24, 127.0.0.1). Nothing here is real infrastructure or attributed to
any actor.

    python examples/generate_sample.py [--browser]
"""
from __future__ import annotations

import http.server
import shutil
import socket
import sys
import tempfile
import threading
from pathlib import Path

HOST = "login-portal.example"
ROOT = Path(__file__).resolve().parent.parent

PAGE = b"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Example Bank - Sign in</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;background:#eef2f7;margin:0}
 .bar{background:#1f3b63;color:#fff;padding:14px 28px;font-size:20px;font-weight:600}
 .card{width:360px;margin:70px auto;background:#fff;padding:32px;border-radius:8px;
       box-shadow:0 2px 10px rgba(0,0,0,.12)}
 h1{font-size:20px;margin:0 0 6px} p{color:#555;font-size:13px}
 label{display:block;font-size:13px;margin-top:14px;color:#333}
 input{width:100%;box-sizing:border-box;padding:9px;margin-top:4px;border:1px solid #bbb;
       border-radius:4px}
 button{margin-top:20px;width:100%;padding:10px;background:#1f3b63;color:#fff;border:0;
        border-radius:4px;font-size:15px}
 .warn{background:#fff4e5;border:1px solid #f0b46a;padding:8px;font-size:12px;color:#7a4a00}
</style></head>
<body><div class="bar">Example Bank</div>
<div class="card">
 <div class="warn">Unusual sign-in detected. Verify your account within 24 hours to avoid
 suspension.</div>
 <h1>Sign in to online banking</h1>
 <p>Illustrative test page served from 127.0.0.1 - not a real site.</p>
 <form action="https://collector.example/post.php" method="post">
  <label>Email or customer ID<input type="text" name="user"></label>
  <label>Password<input type="password" name="pass"></label>
  <button type="submit">Sign in</button>
 </form>
</div></body></html>
"""

EML = b"""From: "Example Bank Security" <security@examplebank-verify.example>
Reply-To: collect@harvest-mail.example
Return-Path: <bounce@examplebank-verify.example>
To: analyst@example.com
Subject: Unusual sign-in activity on your account
Date: Mon, 07 Dec 2026 09:14:00 +0000
Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=examplebank-verify.example; dkim=fail header.d=examplebank-verify.example; dmarc=fail
Received: from harvest-mail.example (harvest-mail.example [192.0.2.45]) by mx.example.com with ESMTPS
Content-Type: text/plain; charset="utf-8"

We detected an unusual sign-in to your Example Bank account.

Verify your identity now to avoid suspension:
http://login-portal.example/signin?id=90a21

Example Bank Security
"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *a):  # keep stdout clean
        pass


def _serve() -> int:
    for port in (80, 0):  # port 80 keeps the sample URL clean; fall back to any
        try:
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        except OSError:
            continue
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv.server_address[1]
    raise SystemExit("could not bind a local port")


def _isolate_network() -> None:
    """Resolve HOST to 127.0.0.1; refuse every other name and every non-local
    connection, so nothing leaves the machine."""
    real_gai = socket.getaddrinfo
    real_connect = socket.socket.connect

    def gai(host, *a, **k):
        if host in (HOST, "127.0.0.1", "localhost"):
            return real_gai("127.0.0.1", *a, **k)
        raise socket.gaierror(f"offline sample: lookup of {host} blocked")

    def connect(self, addr):
        if isinstance(addr, tuple) and addr[0] in ("127.0.0.1", "::1"):
            return real_connect(self, addr)
        raise OSError("offline sample: outbound connection blocked")

    def blocked(*a, **k):
        raise OSError("offline sample: outbound connection blocked")

    socket.getaddrinfo = gai
    socket.socket.connect = connect
    socket.socket.sendto = blocked


def _restrict_chromium() -> None:
    """Point Chromium's resolver at the local server only."""
    from playwright.sync_api._generated import BrowserType

    real_launch = BrowserType.launch

    def launch(self, *a, **k):
        k["args"] = list(k.get("args") or []) + [
            f"--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP * ~NOTFOUND",
            "--no-proxy-server",
        ]
        return real_launch(self, *a, **k)

    BrowserType.launch = launch


def _fence(text: str) -> str:
    return "```text\n" + text.strip() + "\n```"


def main(browser: bool = False) -> None:
    from pathfinder import config
    config.get_key = lambda name: None  # never load or send a key

    port = _serve()
    _isolate_network()
    if browser:
        _restrict_chromium()

    from pathfinder.analyze import analyze_email, analyze_url
    from pathfinder.cli import _render_text

    url = f"http://{HOST}/signin" if port == 80 else f"http://{HOST}:{port}/signin"
    shot_dir = tempfile.mkdtemp()
    a_url = analyze_url(url, do_browser=browser, screenshot_dir=shot_dir)
    a_eml = analyze_email(EML)

    if browser:
        shot = (a_url.get("browser") or {}).get("screenshot_path")
        if shot:
            (ROOT / "docs").mkdir(exist_ok=True)
            shutil.copyfile(shot, ROOT / "docs" / "render-example.png")
            # Show a repo-relative path rather than a temp-dir path.
            a_url["browser"]["screenshot_path"] = "docs/render-example.png"
    shutil.rmtree(shot_dir, ignore_errors=True)

    md = f"""# Pathfinder — sample output

> **Illustrative sample, generated offline.** Produced by
> [`generate_sample.py`](generate_sample.py): a fake "Example Bank" page served
> from 127.0.0.1, every other connection blocked, and no API keys loaded. Domain
> age, TLS and the reputation lookups therefore had nothing to return: Safe
> Browsing shows as unconfigured, and PhishTank's blocked lookup is printed as
> "not listed" — offline, that means *not checked*, not clean. All values are
> documentation-reserved (`.example`, 192.0.2.0/24, 127.0.0.1); nothing here is
> real infrastructure or attributed to any actor.

## URL analysis

`pathfinder {url}{" --browser" if browser else ""}`

{_fence(_render_text(a_url))}

## Email analysis

`pathfinder --eml reported_message.eml`

{_fence(_render_text(a_eml))}
"""
    (ROOT / "examples" / "sample_output.md").write_text(md, encoding="utf-8")
    print(ROOT / "examples" / "sample_output.md")


if __name__ == "__main__":
    main(browser="--browser" in sys.argv)
