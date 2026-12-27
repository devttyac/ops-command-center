## Summary

Describe what changed and why.

## Checklist

- [ ] No secrets, personal paths, or real hostnames/IPs added
- [ ] `pytest -q tests` passes
- [ ] `node --test tests/test_ui_client_js.mjs` passes
- [ ] `python3 scripts/check_static_leaks.py` passes
- [ ] Security boundaries (CSP, CSRF, proxy isolation, SSRF/XXE defenses) preserved
