"""Zero-trust SSRF-hardened HTTPS client for allowlisted BCB endpoints (SPEC-02 TOOL-PRIN-006 / MCP-004)."""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.parse
from collections.abc import Callable, Sequence
from typing import Any

import httpx

ALLOWED_EXTERNAL_HOSTS: frozenset[str] = frozenset({"www.bcb.gov.br"})
DEFAULT_CONNECT_TIMEOUT_S: float = 2.0
DEFAULT_TOTAL_TIMEOUT_S: float = 5.0
MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024  # 2 MiB
DEFAULT_USER_AGENT: str = "bacen-helper-agent/1.0 (+https://github.com/bacen-helper-agent)"

BLOCKED_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local / Cloud Metadata
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF Protocol Assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved
)

BLOCKED_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),  # Unspecified
    ipaddress.IPv6Network("::1/128"),  # Loopback
    ipaddress.IPv6Network("fc00::/7"),  # ULA
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("ff00::/8"),  # Multicast
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation
)

DnsResolver = Callable[[str, int, int, int], Sequence[tuple[Any, ...]]]


class SsrfBlockedError(Exception):
    """Raised when an outbound URL or resolved IP violates SSRF egress invariants."""

    def __init__(self, reason: str, *, target: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.target = target


class PayloadTooLargeError(Exception):
    """Raised when a remote HTTP response exceeds the configured byte cap."""

    def __init__(self, max_bytes: int, *, target: str = "") -> None:
        super().__init__(f"Response exceeded maximum allowed size of {max_bytes} bytes.")
        self.max_bytes = max_bytes
        self.target = target


def _is_ip_literal(hostname: str) -> bool:
    """Return True if hostname parses directly as an IPv4 or IPv6 literal."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    return True


def validate_ip_address(
    ip_str: str,
    *,
    target: str = "",
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that a resolved IP is strictly globally routable and non-internal."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise SsrfBlockedError(f"Invalid resolved IP address: {ip_str}", target=target) from exc

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        validate_ip_address(str(addr.ipv4_mapped), target=target)

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        raise SsrfBlockedError(
            f"Resolved IP {addr} is in a blocked non-global range.",
            target=target,
        )

    if isinstance(addr, ipaddress.IPv4Address):
        for net_v4 in BLOCKED_IPV4_NETWORKS:
            if addr in net_v4:
                raise SsrfBlockedError(
                    f"Resolved IPv4 {addr} matched blocked CIDR {net_v4}.",
                    target=target,
                )
    else:
        for net_v6 in BLOCKED_IPV6_NETWORKS:
            if addr in net_v6:
                raise SsrfBlockedError(
                    f"Resolved IPv6 {addr} matched blocked CIDR {net_v6}.",
                    target=target,
                )

    return addr


class SafeHttpClient:
    """SSRF-hardened HTTPS client strictly pinned to allowlisted external hosts."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str] = ALLOWED_EXTERNAL_HOSTS,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
        total_timeout_s: float = DEFAULT_TOTAL_TIMEOUT_S,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        https_proxy: str | None = None,
        dns_resolver: DnsResolver | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        self._connect_timeout_s = connect_timeout_s
        self._total_timeout_s = total_timeout_s
        self._max_response_bytes = max_response_bytes
        self._https_proxy = https_proxy.strip() if https_proxy else None
        self._dns_resolver: DnsResolver = dns_resolver or socket.getaddrinfo
        self._custom_dns_resolver = dns_resolver is not None
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            timeout = httpx.Timeout(
                timeout=self._total_timeout_s,
                connect=self._connect_timeout_s,
            )
            client_kwargs: dict[str, Any] = {
                "timeout": timeout,
                "follow_redirects": False,
                "verify": True,
                "trust_env": False,
            }
            if self._https_proxy is not None:
                client_kwargs["proxy"] = self._https_proxy
            if self._transport is not None:
                client_kwargs["transport"] = self._transport
            self._client = httpx.AsyncClient(**client_kwargs)
        return self._client

    def validate_url(self, url: str) -> urllib.parse.SplitResult:
        """Enforce HTTPS-only, exact hostname allowlist, no IP literals, and port 443."""
        if not url or any(ch.isspace() for ch in url):
            raise SsrfBlockedError("URL must be non-empty without whitespace.", target=url)

        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() != "https":
            raise SsrfBlockedError(
                f"Disallowed URL scheme '{parsed.scheme}'; only 'https' is permitted.",
                target=url,
            )
        if parsed.username is not None or parsed.password is not None:
            raise SsrfBlockedError("Embedded URL credentials are prohibited.", target=url)

        try:
            port = parsed.port
        except ValueError as exc:
            raise SsrfBlockedError("Malformed port in URL.", target=url) from exc

        if port not in (None, 443):
            raise SsrfBlockedError(
                f"Disallowed port '{port}'; only HTTPS port 443 is permitted.",
                target=url,
            )

        raw_hostname = parsed.hostname
        if not raw_hostname:
            raise SsrfBlockedError("Missing hostname in URL.", target=url)

        if "*" in parsed.netloc or raw_hostname.endswith("."):
            raise SsrfBlockedError(
                "Wildcard or trailing-dot hostnames are prohibited.",
                target=url,
            )

        if _is_ip_literal(raw_hostname):
            raise SsrfBlockedError(
                f"Direct IP literal host '{raw_hostname}' is prohibited.",
                target=url,
            )

        hostname = raw_hostname.lower()
        if hostname not in self._allowed_hosts:
            raise SsrfBlockedError(
                f"Host '{hostname}' is not in exact allowlist {sorted(self._allowed_hosts)}.",
                target=url,
            )

        return parsed

    def resolve_and_validate_host(self, hostname: str, port: int = 443) -> list[str]:
        """Resolve DNS records and verify every returned IP is globally routable."""
        try:
            records = self._dns_resolver(hostname, port, 0, socket.SOCK_STREAM)
        except OSError as exc:
            raise SsrfBlockedError(
                f"DNS resolution failed for '{hostname}': {exc}",
                target=hostname,
            ) from exc

        if not records:
            raise SsrfBlockedError(
                f"DNS resolution returned zero addresses for '{hostname}'.",
                target=hostname,
            )

        validated_ips: list[str] = []
        for entry in records:
            sockaddr = entry[4]
            ip_str = str(sockaddr[0])
            validate_ip_address(ip_str, target=hostname)
            if ip_str not in validated_ips:
                validated_ips.append(ip_str)
        return validated_ips

    async def get_bytes(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        """Perform SSRF-validated HTTPS GET with redirect blocking and 2 MiB size cap."""
        parsed = self.validate_url(url)
        hostname = parsed.hostname or ""

        if self._https_proxy is None or self._custom_dns_resolver:
            self.resolve_and_validate_host(hostname, 443)

        merged_headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": DEFAULT_USER_AGENT,
        }
        if headers:
            merged_headers.update(headers)

        client = self._get_client()
        async with client.stream("GET", url, params=params, headers=merged_headers) as response:
            if 300 <= response.status_code < 400:
                raise SsrfBlockedError(
                    f"HTTP redirect ({response.status_code}) blocked by SafeHttpClient.",
                    target=url,
                )

            content_length_raw = response.headers.get("content-length")
            if (
                content_length_raw is not None
                and content_length_raw.strip().isdigit()
                and int(content_length_raw.strip()) > self._max_response_bytes
            ):
                raise PayloadTooLargeError(self._max_response_bytes, target=url)

            buffer = bytearray()
            async for chunk in response.aiter_bytes():
                buffer.extend(chunk)
                if len(buffer) > self._max_response_bytes:
                    raise PayloadTooLargeError(self._max_response_bytes, target=url)

            return response.status_code, dict(response.headers), bytes(buffer)

    async def get_json(
        self,
        url: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Perform SSRF-validated HTTPS GET and strictly parse a JSON object payload."""
        status_code, _headers, body = await self.get_bytes(url, params=params, headers=headers)
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Upstream response is not valid UTF-8 JSON.") from exc
        if not isinstance(decoded, dict):
            raise ValueError("Upstream JSON payload must be a JSON object.")
        return status_code, decoded

    async def close(self) -> None:
        """Close the underlying httpx.AsyncClient transport cleanly."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
            self._client = None
