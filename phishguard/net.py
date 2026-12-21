"""SSRF-safe networking helpers.

The API fetches pages on behalf of arbitrary callers, so every request must be
restricted to public internet addresses, with a size cap and a redirect limit.
(Limitation: DNS is resolved before connecting, so a DNS-rebinding attacker with a
very short TTL could still race the check; run the service in a network that
cannot reach internal hosts for defence in depth.)
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

USER_AGENT = "PhishGuard/2.0 (+https://github.com/umangjzx/PhishGuardAI-Link-Analyzer)"
MAX_BYTES = 500_000
MAX_REDIRECTS = 3


class UnsafeTarget(ValueError):
    """Raised when a URL points somewhere the service must not connect to."""


def is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
                or addr.is_reserved or addr.is_unspecified)


def assert_public_url(url: str) -> str:
    """Validate scheme/host and make sure every resolved address is public. Returns the hostname."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeTarget("only http and https URLs are allowed")
    host = parsed.hostname
    if not host:
        raise UnsafeTarget("URL has no host")
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"host does not resolve: {host}") from exc
    for info in infos:
        if not is_public_ip(info[4][0]):
            raise UnsafeTarget("host resolves to a non-public address")
    return host


def safe_get(url: str, timeout: float = 6.0, max_bytes: int = MAX_BYTES) -> tuple[str, str]:
    """GET a page without ever touching non-public hosts. Returns (final_url, text)."""
    current = url
    with requests.Session() as session:
        session.headers["User-Agent"] = USER_AGENT
        for _ in range(MAX_REDIRECTS + 1):
            assert_public_url(current)
            resp = session.get(current, timeout=timeout, stream=True, allow_redirects=False)
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    break
                current = urljoin(current, location)
                continue
            chunks, size = [], 0
            for chunk in resp.iter_content(chunk_size=16_384):
                chunks.append(chunk)
                size += len(chunk)
                if size >= max_bytes:
                    break
            resp.close()
            encoding = resp.encoding or "utf-8"
            return current, b"".join(chunks).decode(encoding, errors="replace")
    raise UnsafeTarget("too many redirects")
