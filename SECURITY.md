# Security

## API keys

Pathfinder never stores API keys in source, and every key is optional
(bring your own). Keys are read from:

1. real environment variables;
2. a project-local `.env` (found by walking up from the working directory);
3. `$PATHFINDER_ENV`;
4. for shared keys such as `URLSCAN_API_KEY`, [Station](https://github.com/FarfallaJ/cti-ioc-enrichment)'s
   own key loader, so one `.env` can serve both tools.

`.env` is listed in `.gitignore` and must never be committed;
[`.env.example`](.env.example) is the safe template.

## Analysing hostile URLs

Pathfinder fetches the URL you give it with a plain HTTP client and, with
`--browser`, renders it in headless Chromium (which executes page JavaScript).
That traffic reaches the target. Analyse genuinely hostile URLs from an isolated
environment you are willing to expose, or use `--render` to have urlscan.io
fetch the page instead. Pathfinder never attempts to solve a CAPTCHA or
bot-protection challenge; a blocked page is reported as inconclusive, not benign.

Screenshots are written outside the repo (`~/Pictures/pathfinder` or
`$PATHFINDER_SCREENSHOT_DIR`), and `pathfinder_*.png` is gitignored, so captures
of live targets don't get committed by accident.

## GitHub Actions

The CI workflow runs the test suite, which mocks all network access and needs
**no keys**. If you add a job that performs live analysis, store each key as a
GitHub Actions **secret** (repo Settings → Secrets and variables → Actions) and
expose it through the job's `env:` — never paste a key into a workflow file.

## Rotating keys

If a key is ever exposed (committed, shared, or stored in a synced document),
treat it as compromised and regenerate it on the provider's site.

## Reporting a vulnerability

This is a personal portfolio project. For a non-sensitive bug, open a GitHub
issue — never include live keys, real phishing URLs or real email samples. For
anything that should stay private, use the **Report a vulnerability** button
under the repository's **Security** tab (a private GitHub security advisory)
instead of a public issue.
