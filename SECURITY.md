# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Ops Command Center**, please report it privately through GitHub Security Advisories on this repository instead of opening a public issue.

Please include:
- A clear description of the issue and affected component (`ops-hub`, `occ-keyproxy`, `occ-host-keygate`, `collector`, `rss`, or `setup.sh`)
- Steps to reproduce or a minimal proof of concept
- Any suggested remediation

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Supported Versions

Only the latest release on `main` (and latest tagged `v*` container image) receives security updates.

## Security Design Summary

- Loopback-only credential proxies (`occ-keyproxy`, `occ-host-keygate`) isolate third-party bot tokens and host API keys from the web application.
- Strict Content-Security-Policy, CSRF protection, scrypt password hashing (`N=32768`), TOTP MFA with replay protection, and immutable SHA-256 hash-chained audit logging.
- SSRF-safe pinned-IP HTTPS fetching (no 3xx redirects, no private/loopback IPs) and XXE-safe XML parsing for RSS/Atom feeds.
