"""Container entrypoint launching uvicorn with validated env configuration (no shell)."""

from __future__ import annotations

import ipaddress
import os
import re

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")


def _validate_bind_host(raw: str) -> str:
    host = raw.strip() or "0.0.0.0"
    if host.startswith("-") or any(ch.isspace() or ord(ch) < 0x20 for ch in host):
        raise SystemExit("Invalid OCC_LISTEN_HOST")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(host):
        raise SystemExit("Invalid OCC_LISTEN_HOST")
    return host


def _validate_port(raw: str) -> str:
    port = raw.strip() or "8440"
    if not port.isascii() or not port.isdigit():
        raise SystemExit("Invalid OCC_LISTEN_PORT")
    num = int(port)
    if num < 1 or num > 65535:
        raise SystemExit("Invalid OCC_LISTEN_PORT")
    return str(num)


def _validate_forwarded_allow_ips(raw: str) -> str:
    value = raw.strip() or "127.0.0.1"
    if "*" in value:
        raise SystemExit("OCC_FORWARDED_ALLOW_IPS must not contain wildcard '*'")
    validated: list[str] = []
    for part in value.split(","):
        token = part.strip()
        if not token or token.startswith("-") or any(ch.isspace() for ch in token):
            raise SystemExit("Invalid OCC_FORWARDED_ALLOW_IPS entry")
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise SystemExit("Invalid OCC_FORWARDED_ALLOW_IPS entry") from exc
        if net.prefixlen == 0:
            raise SystemExit("OCC_FORWARDED_ALLOW_IPS must not trust /0 networks")
        validated.append(token)
    if not validated:
        raise SystemExit("Invalid OCC_FORWARDED_ALLOW_IPS")
    return ",".join(validated)


def build_uvicorn_argv(env: dict[str, str] | None = None) -> list[str]:
    source = os.environ if env is None else env
    bind_host = _validate_bind_host(source.get("OCC_LISTEN_HOST", "0.0.0.0"))
    port = _validate_port(source.get("OCC_LISTEN_PORT", "8440"))
    forwarded = _validate_forwarded_allow_ips(source.get("OCC_FORWARDED_ALLOW_IPS", "127.0.0.1"))
    uvicorn_bin = "/opt/venv/bin/uvicorn"
    return [
        uvicorn_bin,
        "hub.app:create_app",
        "--factory",
        "--host",
        bind_host,
        "--port",
        port,
        "--proxy-headers",
        f"--forwarded-allow-ips={forwarded}",
    ]


def main() -> None:
    argv = build_uvicorn_argv()
    os.execv(argv[0], argv)


if __name__ == "__main__":
    main()
