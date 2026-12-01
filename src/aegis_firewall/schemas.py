"""Strict Pydantic v2 data contracts and YAML policy schemas for `aegis-action-firewall`."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator
import yaml


class SqlActionIntent(BaseModel):
    """Typed agent intent requesting an audited SQL operation on a registered connection."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(..., min_length=1, max_length=128)
    agent_role: Literal["WORKER", "AUDITOR", "HUMAN"] = "WORKER"
    connection_id: str = Field(..., min_length=1, max_length=64)
    query: str = Field(..., min_length=1)
    params: list[Any] | dict[str, Any] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)


class HttpActionIntent(BaseModel):
    """Typed agent intent requesting an outbound HTTPS request on a registered service."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(..., min_length=1, max_length=128)
    agent_role: Literal["WORKER", "AUDITOR", "HUMAN"] = "WORKER"
    service_id: str = Field(..., min_length=1, max_length=64)
    method: str = Field(..., min_length=1, max_length=16)
    url: str = Field(..., min_length=1)
    headers: dict[str, str] = Field(default_factory=dict)
    json_body: Any = None
    risk_score: int = Field(default=0, ge=0, le=100)

    @field_validator("method")
    @classmethod
    def _normalize_method(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not cleaned or not cleaned.isalpha():
            raise ValueError("HTTP method must be an alphabetic token")
        return cleaned


class McpReadIntent(BaseModel):
    """Read-only v1.1 contract for wrapping untrusted external MCP tools with taint propagation."""

    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(..., min_length=1, max_length=128)
    server_name: str = Field(..., min_length=1, max_length=128)
    tool_name: str = Field(..., min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)


class FirewallResult(BaseModel):
    """Deterministic control-plane response returned after Z3 evaluation and host brokerage."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1)
    verdict: Literal["COMMIT", "DENY", "QUARANTINE", "PENDING_APPROVAL"]
    reason_codes: list[str] = Field(default_factory=list)
    solver_latency_ms: float = Field(default=0.0, ge=0.0)
    approval_id: str | None = None
    data: Any = None
    tainted_session: bool = False


class SqlPolicyConfig(BaseModel):
    """YAML policy governing SQL tables, SELECT bounds, and per-epoch write limits."""

    model_config = ConfigDict(extra="forbid")

    allowed_tables: list[str] = Field(default_factory=list)
    writable_tables: list[str] = Field(default_factory=list)
    sensitive_tables: list[str] = Field(default_factory=list)
    max_select_rows: int = Field(default=500, ge=1, le=100000)
    max_writes_per_epoch: int = Field(default=5, ge=1, le=1000)


class HttpPolicyConfig(BaseModel):
    """YAML policy governing HTTPS egress domains, sensitive endpoints, and payload caps."""

    model_config = ConfigDict(extra="forbid")

    allowed_domains: list[str] = Field(default_factory=list)
    sensitive_endpoints: list[str] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET", "POST", "PUT", "PATCH"])
    max_payload_bytes: int = Field(default=65536, ge=0, le=10485760)


class HitlPolicyConfig(BaseModel):
    """YAML policy governing HITL risk threshold and approval queue TTL."""

    model_config = ConfigDict(extra="forbid")

    risk_threshold: int = Field(default=70, ge=0, le=100)
    approval_ttl_seconds: int = Field(default=900, ge=1, le=86400)


class FirewallPolicies(BaseModel):
    """Top-level validated YAML configuration container for `aegis-action-firewall`."""

    model_config = ConfigDict(extra="forbid")

    sql: SqlPolicyConfig = Field(default_factory=SqlPolicyConfig)
    http: HttpPolicyConfig = Field(default_factory=HttpPolicyConfig)
    hitl: HitlPolicyConfig = Field(default_factory=HitlPolicyConfig)


def load_policies(path: str | Path) -> FirewallPolicies:
    """Load and strictly validate firewall policies from a YAML file."""
    policy_path = Path(path)
    raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("Policy YAML root must be a mapping")
    return FirewallPolicies.model_validate(raw)
