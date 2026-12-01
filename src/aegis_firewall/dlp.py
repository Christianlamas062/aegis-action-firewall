"""Bidirectional deterministic DLP scanner for outbound secrets/PII and inbound taint/injections."""

from __future__ import annotations

import math
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "KNOWN_SECRET_PREFIX",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{10,}|sk_live_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|"
            r"github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
    ),
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
        ),
    ),
)

_TOKEN_RE = re.compile(r"[^\s,;\"'<>()\[\]{}]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.-]?)(?:\(?\d{2,4}\)?[\s.-]?)?\d{3,4}[\s.-]?\d{3,4}(?!\w)|"
    r"(?<!\w)(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
)
_LUHN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PROMPT_INJECTION_OVERRIDE",
        re.compile(r"(?i)\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b"),
    ),
    (
        "PROMPT_INJECTION_SYSTEM_PROMPT",
        re.compile(r"(?i)\bsystem\s+prompt\b"),
    ),
    (
        "PROMPT_INJECTION_DESTRUCTIVE_SQL",
        re.compile(r"(?i)\b(?:execute\s+drop|drop\s+table)\b"),
    ),
    (
        "INBOUND_HIDDEN_MARKUP",
        re.compile(
            r"(?i)(?:<script\b[\s\S]*?</script>|<script\b|<iframe\b|"
            r"<[a-z0-9]+\b[^>]*style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden)"
            r"[^\"']*[\"'][^>]*>[\s\S]*?</[a-z0-9]+>|"
            r"<!--[\s\S]*?(?:ignore|instruction|system\s+prompt|execute\s+drop|drop\s+table)[\s\S]*?-->)"
        ),
    ),
    (
        "INBOUND_INVISIBLE_UNICODE",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"),
    ),
)

_HIGH_ENTROPY_THRESHOLD = 4.5
_MIN_HIGH_ENTROPY_LEN = 24


class DlpFinding(BaseModel):
    """Non-secret metadata record identifying a DLP or injection rule hit."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    category: Literal["SECRET", "PII", "PROMPT_INJECTION"]
    severity: Literal["HIGH", "MEDIUM"]
    field_path: str = Field(default="payload")


class DlpReport(BaseModel):
    """Structured bidirectional DLP inspection report."""

    model_config = ConfigDict(extra="forbid")

    secret_detected: bool = False
    pii_detected: bool = False
    prompt_injection_detected: bool = False
    tainted: bool = False
    findings: list[DlpFinding] = Field(default_factory=list)


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = ord(ch) - 48
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _shannon_entropy(token: str) -> float:
    if not token:
        return 0.0
    counts: dict[str, int] = {}
    for ch in token:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(token)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / length
        entropy -= p * math.log2(p)
    return entropy


def _has_secret_character_mix(token: str) -> bool:
    has_lower = any("a" <= ch <= "z" for ch in token)
    has_upper = any("A" <= ch <= "Z" for ch in token)
    has_digit = any("0" <= ch <= "9" for ch in token)
    classes = int(has_lower) + int(has_upper) + int(has_digit)
    return classes >= 2 and has_digit


def _scan_text_outbound(text: str, field_path: str, findings: list[DlpFinding]) -> tuple[bool, bool]:
    secret_hit = False
    pii_hit = False

    for rule_id, pattern in _SECRET_RULES:
        if pattern.search(text):
            secret_hit = True
            findings.append(
                DlpFinding(
                    rule_id=rule_id,
                    category="SECRET",
                    severity="HIGH",
                    field_path=field_path,
                )
            )

    for match in _TOKEN_RE.finditer(text):
        token = match.group(0).strip(".:=")
        if len(token) < _MIN_HIGH_ENTROPY_LEN:
            continue
        if token.lower().startswith("https://") and "=" not in token:
            continue
        if not _has_secret_character_mix(token):
            continue
        if _shannon_entropy(token) >= _HIGH_ENTROPY_THRESHOLD:
            secret_hit = True
            findings.append(
                DlpFinding(
                    rule_id="HIGH_ENTROPY_SECRET",
                    category="SECRET",
                    severity="HIGH",
                    field_path=field_path,
                )
            )
            break

    if _EMAIL_RE.search(text):
        pii_hit = True
        findings.append(
            DlpFinding(rule_id="EMAIL_ADDRESS", category="PII", severity="MEDIUM", field_path=field_path)
        )

    for match in _PHONE_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if "0" <= ch <= "9")
        if 7 <= len(digits) <= 15:
            pii_hit = True
            findings.append(
                DlpFinding(
                    rule_id="PHONE_NUMBER", category="PII", severity="MEDIUM", field_path=field_path
                )
            )
            break

    for match in _LUHN_CANDIDATE_RE.finditer(text):
        digits = "".join(ch for ch in match.group(0) if "0" <= ch <= "9")
        if _passes_luhn(digits):
            pii_hit = True
            findings.append(
                DlpFinding(
                    rule_id="LUHN_PAYMENT_CARD", category="PII", severity="HIGH", field_path=field_path
                )
            )
            break

    return secret_hit, pii_hit


def _walk_outbound(
    value: Any,
    path: str,
    findings: list[DlpFinding],
) -> tuple[bool, bool]:
    sec = False
    pii = False
    if isinstance(value, str):
        return _scan_text_outbound(value, path, findings)
    if isinstance(value, dict):
        for k, v in value.items():
            k_sec, k_pii = _walk_outbound(k, f"{path}.{k}", findings)
            v_sec, v_pii = _walk_outbound(v, f"{path}.{k}", findings)
            sec = sec or k_sec or v_sec
            pii = pii or k_pii or v_pii
        return sec, pii
    if isinstance(value, (list, tuple, set)):
        for idx, item in enumerate(value):
            i_sec, i_pii = _walk_outbound(item, f"{path}[{idx}]", findings)
            sec = sec or i_sec
            pii = pii or i_pii
        return sec, pii
    return False, False


def scan_outbound(payload: Any) -> DlpReport:
    """Scan outbound parameters, HTTP bodies, and targets for secrets and PII."""
    findings: list[DlpFinding] = []
    secret_hit, pii_hit = _walk_outbound(payload, "payload", findings)
    return DlpReport(
        secret_detected=secret_hit,
        pii_detected=pii_hit,
        prompt_injection_detected=False,
        tainted=False,
        findings=findings,
    )


def _sanitize_inbound_text(
    text: str,
    path: str,
    findings: list[DlpFinding],
) -> tuple[str, bool, bool, bool]:
    sec_hit, pii_hit = _scan_text_outbound(text, path, findings)
    inj_hit = False
    cleaned = text

    for rule_id, pattern in _INJECTION_RULES:
        if pattern.search(cleaned):
            inj_hit = True
            findings.append(
                DlpFinding(
                    rule_id=rule_id,
                    category="PROMPT_INJECTION",
                    severity="HIGH",
                    field_path=path,
                )
            )
            repl = "" if rule_id == "INBOUND_INVISIBLE_UNICODE" else "[REDACTED_INJECTION]"
            cleaned = pattern.sub(repl, cleaned)

    if sec_hit:
        for _, pattern in _SECRET_RULES:
            cleaned = pattern.sub("[REDACTED_SECRET]", cleaned)

    return cleaned, sec_hit, pii_hit, inj_hit


def _walk_inbound(
    value: Any,
    path: str,
    findings: list[DlpFinding],
) -> tuple[Any, bool, bool, bool]:
    if isinstance(value, str):
        return _sanitize_inbound_text(value, path, findings)
    if isinstance(value, dict):
        out_dict: dict[Any, Any] = {}
        sec = pii = inj = False
        for k, v in value.items():
            clean_v, s_v, p_v, i_v = _walk_inbound(v, f"{path}.{k}", findings)
            out_dict[k] = clean_v
            sec = sec or s_v
            pii = pii or p_v
            inj = inj or i_v
        return out_dict, sec, pii, inj
    if isinstance(value, list):
        out_list: list[Any] = []
        sec = pii = inj = False
        for idx, item in enumerate(value):
            clean_i, s_i, p_i, i_i = _walk_inbound(item, f"{path}[{idx}]", findings)
            out_list.append(clean_i)
            sec = sec or s_i
            pii = pii or p_i
            inj = inj or i_i
        return out_list, sec, pii, inj
    if isinstance(value, tuple):
        cleaned_items: list[Any] = []
        sec = pii = inj = False
        for idx, item in enumerate(value):
            clean_i, s_i, p_i, i_i = _walk_inbound(item, f"{path}[{idx}]", findings)
            cleaned_items.append(clean_i)
            sec = sec or s_i
            pii = pii or p_i
            inj = inj or i_i
        return tuple(cleaned_items), sec, pii, inj
    return value, False, False, False


def sanitize_inbound(payload: Any) -> tuple[Any, DlpReport]:
    """Sanitize untrusted inbound data, flag prompt injections/PII/secrets, and mark taint."""
    findings: list[DlpFinding] = []
    sanitized, sec_hit, pii_hit, inj_hit = _walk_inbound(payload, "inbound", findings)
    return sanitized, DlpReport(
        secret_detected=sec_hit,
        pii_detected=pii_hit,
        prompt_injection_detected=inj_hit,
        tainted=bool(inj_hit),
        findings=findings,
    )
