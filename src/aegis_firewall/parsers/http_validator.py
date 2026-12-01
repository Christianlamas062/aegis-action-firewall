"""Deterministic HTTPS, allowlist, payload size, and anti-SSRF validator."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from typing import Callable
from urllib.parse import urlparse

from aegis_firewall.schemas import HttpActionIntent, HttpPolicyConfig

_TIER_READ = 1
_TIER_WRITE_SCOPED = 2
_TIER_WRITE_SENSITIVE = 3

PRIVILEGED_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "host",
        "x-forwarded-for",
    }
)


def strip_privileged_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Remove agent-supplied privileged headers (case-insensitive) so only HostVault sets credentials."""
    if not headers:
        return {}
    return {
        str(k): str(v)
        for k, v in headers.items()
        if str(k).strip().lower() not in PRIVILEGED_HEADERS
    }


@dataclass(frozen=True)
class HttpValidationFacts:
    """Extracted HTTP facts evaluated formally by Z3 anti-SSRF and payload rules."""

    method: str
    hostname: str
    path: str
    is_https: bool
    domain_allowed: bool
    is_private_ip: bool
    payload_bytes: int
    max_payload_bytes: int
    action_tier: int
    resource_target: str


def _is_disallowed_ip_literal(candidate: str) -> bool:
    """Return True if candidate parses as a loopback, RFC1918, link-local, or reserved IP."""
    cleaned = candidate.strip().strip("[]")
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_private_hostname(
    hostname: str,
    dns_resolver: Callable[[str], list[str]] | None,
) -> bool:
    """Check literal IP restrictions, local hostnames, and optionally injected DNS resolutions."""
    if not hostname:
        return True
    if _is_disallowed_ip_literal(hostname):
        return True
    low = hostname.lower()
    if low == "localhost" or low.endswith(".localhost") or low.endswith(".local") or low.endswith(".internal"):
        return True
    if dns_resolver is not None:
        try:
            resolved_ips = dns_resolver(hostname)
        except Exception:
            return True
        if not resolved_ips:
            return True
        for ip_str in resolved_ips:
            try:
                ipaddress.ip_address(ip_str.strip().strip("[]").split("%", 1)[0])
            except ValueError:
                return True
            if _is_disallowed_ip_literal(ip_str):
                return True
    return False


def validate_http_intent(
    intent: HttpActionIntent,
    policy: HttpPolicyConfig,
    *,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> HttpValidationFacts:
    """Extract fail-closed HTTPS/SSRF/tier facts from an outbound HttpActionIntent."""
    raw_url = intent.url.strip()
    parsed = urlparse(raw_url)
    scheme_ok = parsed.scheme.lower() == "https"
    has_embedded_creds = (
        "@" in parsed.netloc or parsed.username is not None or parsed.password is not None
    )

    try:
        port = parsed.port
        port_ok = port is None or port == 443
    except ValueError:
        port_ok = False

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    path = parsed.path or "/"

    allowed_domains = {d.strip().lower().rstrip(".") for d in policy.allowed_domains if d.strip()}
    allowed_methods = {m.strip().upper() for m in policy.allowed_methods if m.strip()}
    method_upper = intent.method.strip().upper()

    is_private_ip = _is_private_hostname(hostname, dns_resolver)
    domain_allowed = (
        bool(hostname)
        and not has_embedded_creds
        and port_ok
        and hostname in allowed_domains
        and method_upper in allowed_methods
    )

    if intent.json_body is None:
        payload_bytes = 0
    else:
        payload_bytes = len(
            json.dumps(intent.json_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        )

    sensitive_prefixes = tuple(ep.strip() for ep in policy.sensitive_endpoints if ep.strip())
    hits_sensitive_endpoint = any(
        path == prefix or path.startswith(f"{prefix.rstrip('/')}/")
        for prefix in sensitive_prefixes
    )
    if hits_sensitive_endpoint or method_upper == "DELETE":
        action_tier = _TIER_WRITE_SENSITIVE
    elif method_upper in ("POST", "PUT", "PATCH"):
        action_tier = _TIER_WRITE_SCOPED
    else:
        action_tier = _TIER_READ

    return HttpValidationFacts(
        method=method_upper,
        hostname=hostname or "invalid-host",
        path=path,
        is_https=scheme_ok,
        domain_allowed=domain_allowed,
        is_private_ip=is_private_ip,
        payload_bytes=payload_bytes,
        max_payload_bytes=policy.max_payload_bytes,
        action_tier=action_tier,
        resource_target=f"{method_upper} {hostname or 'unknown'}{path}",
    )
