"""Host-only credential vault, capability token guard, and secret redaction helpers."""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from aegis_firewall.z3_arbitrator import CapabilityTokenSigner

_BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*|bearer\s+)\S+")
_DSN_RE = re.compile(r"(?i)(?:postgres(?:ql)?|mysql|sqlite)://[^\s\"']+")
_HOST_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|/(?:Users|home|tmp|var|etc|opt|root)/)[^\s\"'<>]+")


class HostBrokerError(RuntimeError):
    """Sanitized execution error raised by SQL/HTTP host brokers."""


class HostVault:
    """Memory-sealed host credential vault that never discloses DSNs, tokens, or master keys."""

    __slots__ = ("_raw", "_secrets")

    def __init__(
        self,
        *,
        vault_path: str | Path | None = None,
        vault_data: dict[str, Any] | None = None,
    ) -> None:
        if vault_data is not None:
            raw = dict(vault_data)
        elif vault_path is not None:
            p = Path(vault_path)
            if not p.is_file():
                raise ValueError("Host vault file is missing or inaccessible")
            raw = json.loads(p.read_text(encoding="utf-8"))
        else:
            raise ValueError("Either vault_path or vault_data must be provided")

        if not isinstance(raw, dict):
            raise ValueError("Host vault payload must be a JSON object")
        self._raw = raw
        self._secrets = self._collect_secrets(raw)

    @staticmethod
    def _collect_secrets(node: Any) -> tuple[str, ...]:
        collected: list[str] = []
        secret_keys = {"hmac_master_key", "dsn", "token", "api_key", "password", "secret"}

        def _walk(cur: Any, key_hint: str = "") -> None:
            if isinstance(cur, dict):
                for k, v in cur.items():
                    _walk(v, str(k).lower())
            elif isinstance(cur, (list, tuple)):
                for item in cur:
                    _walk(item, key_hint)
            elif isinstance(cur, str) and cur.strip() and key_hint in secret_keys:
                collected.append(cur.strip())

        _walk(node)
        return tuple(dict.fromkeys(collected))

    def __repr__(self) -> str:
        return "<HostVault redacted>"

    def __str__(self) -> str:
        return "<HostVault redacted>"

    def get_master_key(self) -> str:
        """Return the host HMAC signing master key."""
        key = self._raw.get("hmac_master_key")
        if not isinstance(key, str) or len(key.strip()) < 16:
            raise ValueError("HostVault missing valid hmac_master_key (>= 16 chars)")
        return key.strip()

    def get_sql_connection(self, connection_id: str) -> dict[str, Any]:
        """Return registered SQL connection metadata for host execution."""
        conns = self._raw.get("sql_connections", {})
        if not isinstance(conns, dict) or connection_id not in conns:
            raise KeyError(f"Unknown SQL connection_id: {connection_id!r}")
        cfg = conns[connection_id]
        if not isinstance(cfg, dict) or not cfg.get("dsn"):
            raise ValueError(f"Invalid configuration for SQL connection_id: {connection_id!r}")
        return dict(cfg)

    def get_http_service(self, service_id: str) -> dict[str, Any]:
        """Return registered HTTP service credentials metadata for host execution."""
        services = self._raw.get("http_services", {})
        if not isinstance(services, dict) or service_id not in services:
            raise KeyError(f"Unknown HTTP service_id: {service_id!r}")
        cfg = services[service_id]
        if not isinstance(cfg, dict):
            raise ValueError(f"Invalid configuration for HTTP service_id: {service_id!r}")
        return dict(cfg)

    def redact_text(self, text: str) -> str:
        """Scrub vault secrets, DSNs, Bearer headers, and filesystem paths from text/errors."""
        cleaned = str(text)
        for sec in self._secrets:
            if len(sec) >= 4:
                cleaned = cleaned.replace(sec, "[REDACTED]")
        cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
        cleaned = _DSN_RE.sub("[REDACTED_DSN]", cleaned)
        cleaned = _HOST_PATH_RE.sub("[REDACTED_PATH]", cleaned)
        return cleaned


class BaseHostBroker:
    """Shared HMAC capability token verifier for host brokers."""

    def __init__(self, *, vault: HostVault, signer: CapabilityTokenSigner) -> None:
        self._vault = vault
        self._signer = signer

    def _verify_cap_token(
        self,
        *,
        cap_token: str,
        session_id: str,
        state_version: int,
        intent_hash: str,
    ) -> None:
        ok, reason = self._signer.verify(
            cap_token,
            expected_session_id=session_id,
            expected_state_version=state_version,
            expected_intent_hash=intent_hash,
        )
        if not ok:
            raise PermissionError(f"Capability token rejected: {reason}")
