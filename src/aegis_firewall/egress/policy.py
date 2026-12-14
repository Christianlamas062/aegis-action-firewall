"""Fail-closed URL, DNS, SSRF, and host-allowlist policy for outbound egress."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import socket
from typing import Callable
from urllib.parse import urlsplit

IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
DnsResolver = Callable[[str, int], list[str]]

_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve `hostname` to unique IP strings via `socket.getaddrinfo`."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    resolved: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        if raw_ip not in seen:
            seen.add(raw_ip)
            resolved.append(raw_ip)
    return resolved


@dataclass(frozen=True, slots=True)
class EgressPolicy:
    """Immutable pre-socket egress policy enforced before any network dispatch."""

    allowed_hosts: frozenset[str] = field(default_factory=frozenset)
    privileged_hosts: frozenset[str] = field(default_factory=frozenset)
    allow_http_loopback: bool = False
    allow_private_ips: bool = False
    require_lease: bool = True
    timeout_seconds: float = 10.0
    lease_seconds: float = 30.0
    max_response_excerpt_chars: int = 2048

    def __post_init__(self) -> None:
        normalized_allowed = frozenset(
            h.strip().rstrip(".").lower() for h in self.allowed_hosts if h.strip()
        )
        normalized_priv = frozenset(
            h.strip().rstrip(".").lower() for h in self.privileged_hosts if h.strip()
        )
        object.__setattr__(self, "allowed_hosts", normalized_allowed)
        object.__setattr__(self, "privileged_hosts", normalized_priv)
        if float(self.timeout_seconds) <= 0.0:
            raise ValueError("timeout_seconds must be > 0")
        if float(self.lease_seconds) <= 0.0:
            raise ValueError("lease_seconds must be > 0")
        if int(self.max_response_excerpt_chars) < 0:
            raise ValueError("max_response_excerpt_chars must be >= 0")


@dataclass(frozen=True, slots=True)
class ValidatedEgressTarget:
    """Normalized destination validated against scheme, host allowlist, and DNS/SSRF rules."""

    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]


class EgressPolicyViolation(Exception):
    """Fail-closed static-code violation raised by pre-socket target validation."""

    def __init__(self, error_code: str) -> None:
        super().__init__(error_code)
        self.error_code = error_code


def _parse_ip_or_none(value: str) -> IpAddress | None:
    stripped = value.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        stripped = stripped[1:-1]
    stripped = stripped.split("%", 1)[0]
    try:
        return ipaddress.ip_address(stripped)
    except ValueError:
        return None


def _validate_resolved_ip(
    ip: IpAddress,
    *,
    policy: EgressPolicy,
    loopback_override: bool,
) -> None:
    if ip in _METADATA_IPS:
        raise EgressPolicyViolation("DENY_METADATA_IP_BLOCKED")
    if ip.is_loopback:
        if loopback_override or policy.allow_private_ips:
            return
        raise EgressPolicyViolation("DENY_LOOPBACK_IP_BLOCKED")
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        if policy.allow_private_ips:
            return
        raise EgressPolicyViolation("DENY_SSRF_BLOCKED")
    if ip.is_private or not ip.is_global:
        if policy.allow_private_ips:
            return
        raise EgressPolicyViolation("DENY_PRIVATE_IP_BLOCKED")


def validate_egress_target(
    url: str,
    policy: EgressPolicy,
    *,
    dns_resolver: DnsResolver | None = None,
) -> ValidatedEgressTarget:
    """Validate URL syntax, TLS scheme, allowlisted hostname, and DNS/IP SSRF boundaries."""
    if not isinstance(url, str) or not url.strip():
        raise EgressPolicyViolation("DENY_INVALID_URL")

    try:
        parsed = urlsplit(url.strip())
    except ValueError as exc:
        raise EgressPolicyViolation("DENY_INVALID_URL") from exc

    if parsed.username is not None or parsed.password is not None:
        raise EgressPolicyViolation("DENY_URL_USERINFO_BLOCKED")

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise EgressPolicyViolation("DENY_INVALID_URL")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise EgressPolicyViolation("DENY_INVALID_URL") from exc

    is_loopback_host = hostname in _LOOPBACK_HOSTNAMES
    if scheme == "https":
        port = explicit_port if explicit_port is not None else 443
    elif scheme == "http":
        if not (policy.allow_http_loopback and is_loopback_host):
            raise EgressPolicyViolation("DENY_INSECURE_SCHEME")
        port = explicit_port if explicit_port is not None else 80
    else:
        raise EgressPolicyViolation("DENY_INSECURE_SCHEME")

    if not policy.allowed_hosts or hostname not in policy.allowed_hosts:
        raise EgressPolicyViolation("DENY_HOST_NOT_ALLOWED")

    loopback_override = policy.allow_http_loopback and is_loopback_host
    literal_ip = _parse_ip_or_none(hostname)
    if literal_ip is not None:
        _validate_resolved_ip(
            literal_ip,
            policy=policy,
            loopback_override=loopback_override,
        )
        resolved_ips = (str(literal_ip),)
    else:
        resolver = dns_resolver if dns_resolver is not None else default_dns_resolver
        try:
            raw_ips = resolver(hostname, port)
        except Exception as exc:
            raise EgressPolicyViolation("DENY_DNS_RESOLUTION_FAILED") from exc
        if not raw_ips:
            raise EgressPolicyViolation("DENY_DNS_RESOLUTION_FAILED")

        validated_list: list[str] = []
        for raw_ip in raw_ips:
            ip_obj = _parse_ip_or_none(str(raw_ip))
            if ip_obj is None:
                raise EgressPolicyViolation("DENY_DNS_RESOLUTION_FAILED")
            _validate_resolved_ip(
                ip_obj,
                policy=policy,
                loopback_override=loopback_override,
            )
            validated_list.append(str(ip_obj))
        resolved_ips = tuple(validated_list)

    return ValidatedEgressTarget(
        url=url.strip(),
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
    )
