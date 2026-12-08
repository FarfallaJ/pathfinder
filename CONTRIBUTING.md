# Contributing

Thanks for your interest. Pathfinder is an open, bring-your-own-keys phishing
and URL analysis tool.

## Setup

```bash
pip install -e ".[dev]"
python -m pytest        # network is mocked — no keys or network required
```

For the optional headless render: `pip install -e ".[browser]"` then
`playwright install chromium`.

## Adding a new check

Checks are small modules in `pathfinder/` that add a field to the analysis
dict; `score.py` turns fields into weighted signals.

1. Put the check in its own module (or extend the closest one: `brand.py` for
   page content, `typosquat.py` for domain shape, `infra.py` for hosting,
   `emailmsg.py` for email headers). Keep network calls injectable or easy to
   mock, and return an empty/neutral result on failure — never raise.
2. Call it from `analyze.py` and store the result in the analysis dict.
3. If it should move the verdict, add a weighted signal in `score.py` with a
   clear `detail` string. Prefer calm weights: a single weak signal should not
   flip a page to phishing.
4. If it surfaces new indicators, extract them in `iocs.py` so they reach
   Station.
5. Add a mocked test under `tests/`.

## Rules

- **Never commit API keys** or captures of live targets. See
  [SECURITY.md](SECURITY.md).
- **Don't re-implement reputation.** Pathfinder discovers indicators and hands
  them to Station; feed lookups belong there.
- **Inconclusive is not benign.** If a page couldn't be fetched or was hidden
  by bot protection, say so rather than scoring it clean.
- Use documentation-reserved values (`.example`, 192.0.2.0/24) in tests and
  examples, never real phishing infrastructure.
- Run `python -m pytest` before opening a PR.
