# Contributing to Ops Command Center

Thank you for contributing! All changes to `main` go through pull requests and automated CI checks.

## Local Setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest -q tests
node --test tests/test_ui_client_js.mjs
python3 scripts/check_static_leaks.py
```

## Pull Request Checklist

- Keep changes focused, minimal, and free of personal paths, tokens, or real hostnames/IPs.
- Run `pytest -q tests`, `node --test tests/test_ui_client_js.mjs`, and `python3 scripts/check_static_leaks.py` locally.
- Add or update tests for new routes, parsers, security checks, or CLI helpers.
- Do not weaken CSP headers, proxy isolation, SSRF/XXE defenses, or lockfile hash pinning.
