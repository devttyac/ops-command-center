#!/usr/bin/env python3
"""occ-keyproxy — hardened OS-user localhost HTTP secret proxy for Ops Command Center.

Runs as a dedicated unprivileged OS user on 127.0.0.1:4197 with zero third-party
packages, fixed allowlisted routes, strict Host/Origin/Sec-Fetch-Site rejection,
ambient proxy stripping, no 3xx redirect following, O_NOFOLLOW key reads, HTTP
smuggling rejection, per-connection socket timeouts, and byte-level redaction.
"""

from __future__ import annotations

import base64
import http.client
import http.server
import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

MAX_REQ_BYTES = 64 * 1024  # 64 KiB
MAX_RESP_BYTES = 256 * 1024  # 256 KiB

ROUTES = {
    "/v1/slack/post": "slack__bot.key",
    "/v1/telegram/send": "telegram__bot.key",
    "/v1/alerts/webhook": "alerts__webhook.url",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on all HTTP 3xx redirects (prevents secret/body forwarding)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _reject_non_finite_json(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def secret_variants(secret: str) -> list[bytes]:
    """Generate byte variants for redaction (raw, JSON-escaped, URL-encoded, base64)."""
    if not secret:
        return []
    raw = secret.encode("utf-8")
    quoted = urllib.parse.quote(secret, safe="")
    quoted_lower_hex = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quoted)
    variants = {
        raw,
        json.dumps(secret)[1:-1].encode("utf-8"),
        quoted.encode("utf-8"),
        quoted_lower_hex.encode("utf-8"),
        base64.b64encode(raw),
        base64.urlsafe_b64encode(raw).rstrip(b"="),
    }
    return sorted((v for v in variants if len(v) >= 6), key=len, reverse=True)


def redact_bytes(data: bytes, secret: str) -> bytes:
    out = data
    for variant in secret_variants(secret):
        out = out.replace(variant, b"[REDACTED]")
    return out


def _read_key_file(key_dir: Path, filename: str, *, require_strict_perms: bool = True) -> str | None:
    """Read key file safely via O_NOFOLLOW + fstat(S_ISREG) (no TOCTOU)."""
    path = key_dir / filename
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if require_strict_perms and (st.st_mode & 0o027) != 0:
            return None
        if st.st_size > 16384:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            val = fh.read(16384).decode("utf-8", errors="strict").strip()
            if not val or any(not (0x21 <= ord(c) <= 0x7E) for c in val):
                return None
            if filename == "telegram__bot.key" and any(c in val for c in "/?#@%\\"):
                return None
            return val
    except UnicodeDecodeError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _resolve_and_validate_https_url(raw_url: str, *, allow_private_global_check: bool = True) -> tuple[str, str]:
    if "\\" in raw_url:
        raise ValueError("Alerts webhook URL must not contain backslashes")
    parsed = urllib.parse.urlparse(raw_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Configured alerts webhook URL must be HTTPS")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Alerts webhook URL must not contain embedded credentials")
    if "%" in parsed.hostname:
        raise ValueError("IPv6 zone IDs are forbidden")
    host = parsed.hostname.lower().rstrip(".")
    if "%" in host:
        raise ValueError("IPv6 zone IDs are forbidden")
    if host in ("localhost", "ip6-localhost") or host.endswith(".localhost"):
        raise ValueError("Alerts webhook must not target loopback")

    def _check_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_private
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
            or (allow_private_global_check and not ip_obj.is_global)
        ):
            raise ValueError("Alerts webhook IP is disallowed")
        return str(ip_obj)

    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid webhook port") from exc
    if raw_port is not None and not (1 <= raw_port <= 65535):
        raise ValueError("Invalid webhook port")
    port = 443 if raw_port is None else raw_port

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return raw_url, _check_ip(literal)

    try:
        if socket.inet_ntoa(socket.inet_aton(host)) != host:
            raise ValueError("Non-canonical IPv4 host rejected")
    except OSError:
        pass

    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("Alerts webhook host could not be resolved")
    pinned_ip = ""
    for info in infos:
        checked = _check_ip(ipaddress.ip_address(info[4][0]))
        if not pinned_ip:
            pinned_ip = checked
    return raw_url, pinned_ip


def _validate_webhook_url(raw_url: str) -> str:
    url, _ = _resolve_and_validate_https_url(raw_url)
    return url


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect directly to a pre-validated IP while preserving TLS SNI and cert hostname verification."""

    def __init__(self, orig_host: str, pinned_ip: str, port: int = 443, timeout: float = 10.0) -> None:
        super().__init__(orig_host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._orig_host = orig_host
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._orig_host)


def _build_upstream_request(route: str, secret: str) -> tuple[str, dict[str, str]]:
    if route == "/v1/slack/post":
        return (
            "https://slack.com/api/chat.postMessage",
            {
                "Authorization": f"Bearer {secret}",
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
            },
        )
    if route == "/v1/telegram/send":
        return (
            f"https://api.telegram.org/bot{secret}/sendMessage",
            {
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
            },
        )
    if route == "/v1/alerts/webhook":
        return (
            _validate_webhook_url(secret),
            {
                "Content-Type": "application/json; charset=utf-8",
                "Accept": "application/json",
            },
        )
    raise ValueError(f"Unknown route: {route}")


def _safe_content_type(raw: str | None) -> str:
    val = (raw or "application/json").replace("\r", "").replace("\n", "").strip()
    return val if val else "application/json"


def _default_forwarder(
    url: str,
    headers: dict[str, str],
    body: bytes,
    *,
    pinned_ip: str | None = None,
) -> tuple[int, bytes, str]:
    """Forward POST directly to a validated IP, ignoring ambient proxies and refusing all 3xx redirects."""
    parsed = urllib.parse.urlparse(url)
    orig_host = parsed.hostname or ""
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if parsed.scheme == "http":
        if orig_host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("Refusing non-loopback HTTP upstream")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("Loopback HTTP upstream must not contain embedded credentials")
        port = parsed.port or 80
        host_hdr = f"[{orig_host}]" if ":" in orig_host else orig_host
        if port != 80:
            host_hdr = f"{host_hdr}:{port}"
        req_headers = {k: v for k, v in headers.items() if k.lower() != "host"}
        req_headers["Host"] = host_hdr
        conn: http.client.HTTPConnection = http.client.HTTPConnection(orig_host, port=port, timeout=10.0)
    else:
        port = parsed.port or 443
        resolved_ip = pinned_ip
        if not resolved_ip:
            _, resolved_ip = _resolve_and_validate_https_url(url)
        host_hdr = f"[{orig_host}]" if ":" in orig_host else orig_host
        if port != 443:
            host_hdr = f"{host_hdr}:{port}"
        req_headers = {k: v for k, v in headers.items() if k.lower() != "host"}
        req_headers["Host"] = host_hdr
        conn = _PinnedHTTPSConnection(orig_host, resolved_ip, port=port, timeout=10.0)
    try:
        conn.request("POST", path, body=body, headers=req_headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            return 502, b'{"error":"Upstream redirect refused"}', "application/json"
        return resp.status, resp.read(MAX_RESP_BYTES), _safe_content_type(resp.getheader("Content-Type"))
    finally:
        conn.close()


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def make_server(
    host: str = "127.0.0.1",
    port: int = 4197,
    key_dir: Path | None = None,
    forwarder: Callable[[str, dict[str, str], bytes], tuple[int, bytes] | tuple[int, bytes, str]] | None = None,
    *,
    strict_key_perms: bool = True,
) -> _ThreadedHTTPServer:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("Refusing non-loopback bind address for occ-keyproxy")
    resolved_key_dir = Path(key_dir or os.environ.get("OCC_KEYPROXY_KEY_DIR", "/etc/occ-keyproxy"))
    send_fn = forwarder or _default_forwarder
    allowed_hosts = frozenset(
        {
            "127.0.0.1",
            "localhost",
            f"127.0.0.1:{port}",
            f"localhost:{port}",
        }
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        timeout = 10  # Mitigates slowloris thread exhaustion

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_origin_and_host(self) -> bool:
            if self.headers.get_all("Origin"):
                self._send_json(403, {"error": "Origin header forbidden"})
                return False
            sfs_headers = self.headers.get_all("Sec-Fetch-Site") or []
            if len(sfs_headers) > 1:
                self._send_json(403, {"error": "Duplicate Sec-Fetch-Site rejected"})
                return False
            sfs = sfs_headers[0].strip().lower() if sfs_headers else ""
            if sfs and sfs not in ("none", "same-origin"):
                self._send_json(403, {"error": "Cross-site fetch rejected"})
                return False
            host_headers = self.headers.get_all("Host") or []
            if len(host_headers) != 1:
                self._send_json(403, {"error": "Exactly one Host header required"})
                return False
            host_hdr = host_headers[0].strip().lower()
            bound_port = self.server.server_address[1]
            valid_hosts = allowed_hosts | {f"127.0.0.1:{bound_port}", f"localhost:{bound_port}"}
            if host_hdr not in valid_hosts:
                self._send_json(403, {"error": "Foreign Host header rejected"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._check_origin_and_host():
                return
            if self.path != "/health":
                self._send_json(404, {"error": "Not found"})
                return
            routes_status = {
                route: (
                    "present"
                    if _read_key_file(resolved_key_dir, fname, require_strict_perms=strict_key_perms)
                    else "absent"
                )
                for route, fname in ROUTES.items()
            }
            self._send_json(200, {"status": "ok", "routes": routes_status})

        def do_POST(self) -> None:  # noqa: N802
            if not self._check_origin_and_host():
                return
            if self.path not in ROUTES:
                self._send_json(404, {"error": "Route not registered"})
                return
            if self.headers.get_all("Transfer-Encoding"):
                self._send_json(400, {"error": "Transfer-Encoding rejected"})
                return
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) != 1:
                self._send_json(400, {"error": "Exactly one Content-Length header required"})
                return
            cl_raw = cl_headers[0].strip()
            if not cl_raw.isascii() or not cl_raw.isdigit():
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            content_len = int(cl_raw)
            if content_len <= 0 or content_len > MAX_REQ_BYTES:
                self._send_json(413 if content_len > MAX_REQ_BYTES else 400, {"error": "Invalid payload size"})
                return
            body = self.rfile.read(content_len)
            if len(body) != content_len:
                self._send_json(400, {"error": "Incomplete request body"})
                return
            try:
                parsed_body = json.loads(body.decode("utf-8"), parse_constant=_reject_non_finite_json)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                self._send_json(400, {"error": "Body must be valid JSON"})
                return
            if not isinstance(parsed_body, dict):
                self._send_json(400, {"error": "Body must be a JSON object"})
                return

            secret = _read_key_file(resolved_key_dir, ROUTES[self.path], require_strict_perms=strict_key_perms)
            if not secret:
                self._send_json(503, {"error": f"Key unavailable for {self.path}"})
                return
            try:
                upstream_url, upstream_headers = _build_upstream_request(self.path, secret)
                if send_fn is _default_forwarder:
                    _, pinned_ip = _resolve_and_validate_https_url(upstream_url)
                    res = _default_forwarder(upstream_url, upstream_headers, body, pinned_ip=pinned_ip)
                else:
                    res = send_fn(upstream_url, upstream_headers, body)
                if len(res) == 3:
                    status, resp_bytes, resp_ct = res
                else:
                    status, resp_bytes = res
                    resp_ct = "application/json"
            except Exception as exc:
                if self.path == "/v1/alerts/webhook":
                    self._send_json(502, {"error": "Upstream webhook request failed"})
                else:
                    safe_msg = redact_bytes(type(exc).__name__.encode("utf-8"), secret).decode("utf-8", errors="replace")
                    self._send_json(502, {"error": f"Upstream error: {safe_msg}"})
                return

            clean_resp = redact_bytes(resp_bytes, secret)
            self.send_response(status)
            self.send_header("Content-Type", _safe_content_type(resp_ct))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(clean_resp)))
            self.end_headers()
            self.wfile.write(clean_resp)

    return _ThreadedHTTPServer((host, port), Handler)


def main() -> int:
    host = os.environ.get("OCC_KEYPROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("OCC_KEYPROXY_PORT", "4197"))
    if host not in ("127.0.0.1", "localhost"):
        raise SystemExit("Refusing non-loopback bind address for occ-keyproxy")
    server = make_server(host=host, port=port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
