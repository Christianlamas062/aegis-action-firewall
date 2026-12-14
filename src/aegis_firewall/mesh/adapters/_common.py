"""Shared header/envelope parsing utilities for mesh edge adapters."""

from __future__ import annotations

import base64
import json
import logging
from typing import Any, Mapping

from ..contracts import HopDecision, IntegrityLevel, ProvenanceEnvelope

logger = logging.getLogger(__name__)


def get_header_case_insensitive(
    headers: Mapping[str, str] | None, target_name: str
) -> str | None:
    """Return a trimmed header value case-insensitively without throwing."""
    if not headers or not isinstance(headers, Mapping):
        return None
    want = target_name.lower()
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == want and isinstance(val, str):
            cleaned = val.strip()
            return cleaned or None
    return None


def decode_provenance_value(raw: Any) -> tuple[ProvenanceEnvelope | None, str | None]:
    """Decode raw dict, JSON string, or base64url JSON into a strict `ProvenanceEnvelope`."""
    if raw is None:
        return None, "DENY_MISSING_PROVENANCE"
    try:
        if isinstance(raw, dict):
            return ProvenanceEnvelope.from_dict(raw), None
        if isinstance(raw, str):
            text = raw.strip()
            if not text:
                return None, "DENY_MISSING_PROVENANCE"
            if text.startswith("{"):
                parsed = json.loads(text)
            else:
                padded = text + ("=" * ((4 - len(text) % 4) % 4))
                decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
                parsed = json.loads(decoded)
            return ProvenanceEnvelope.from_dict(parsed), None
        return None, "DENY_MALFORMED_PROVENANCE"
    except Exception as exc:
        logger.warning("Provenance decode failed closed (%s)", type(exc).__name__)
        return None, "DENY_MALFORMED_PROVENANCE"


def deny_decision(code: str) -> HopDecision:
    """Construct a fail-closed `HopDecision` carrying only a static error code."""
    return HopDecision(
        allowed=False,
        effective_integrity=IntegrityLevel.QUARANTINED,
        code=code,
    )
