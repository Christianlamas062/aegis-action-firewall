"""Pre-socket outbound egress enforcement proxy module."""

from .policy import (
    DnsResolver,
    EgressPolicy,
    EgressPolicyViolation,
    ValidatedEgressTarget,
    default_dns_resolver,
    validate_egress_target,
)
from .proxy import EgressEnforcementProxy, EgressResult, SecretProvider

__all__ = [
    "DnsResolver",
    "EgressEnforcementProxy",
    "EgressPolicy",
    "EgressPolicyViolation",
    "EgressResult",
    "SecretProvider",
    "ValidatedEgressTarget",
    "default_dns_resolver",
    "validate_egress_target",
]
