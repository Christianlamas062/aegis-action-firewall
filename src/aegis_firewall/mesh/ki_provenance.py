"""Fail-closed Biba provenance mapper for Knowledge Index `_meta["ki/provenance"]`."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import re
from typing import AbstractSet, Any, Mapping

from .contracts import IntegrityLevel

logger = logging.getLogger(__name__)

# Note: `_meta` field names and git signature status strings below are draft defaults
# pending confirmation against the raw Knowledge Index 0.20.1 JSON schema.
KI_PROVENANCE_META_KEY = "ki/provenance"
DEFAULT_ACCEPTED_SIGNATURES: frozenset[str] = frozenset({"good", "valid", "verified", "g"})
UNSIGNED_SIGNATURE_STATES: frozenset[str] = frozenset(
    {"unsigned", "none", "no_signature", "n"}
)

_COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_FILE_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")


def _normalize_remote(remote: str) -> str:
    return remote.strip().rstrip("/")


def _normalize_path_prefix(prefix: str) -> str:
    return prefix.replace("\\", "/").strip()


@dataclass(frozen=True, slots=True)
class KiTrustPolicy:
    """Explicit fail-closed trust policy for Knowledge Index `_meta["ki/provenance"]`."""

    allowed_projects: frozenset[str] = field(default_factory=frozenset)
    allowed_remotes_by_project: Mapping[str, frozenset[str] | str] = field(
        default_factory=dict
    )
    allowed_branches: frozenset[str] = field(default_factory=lambda: frozenset({"main"}))
    allowed_channels: frozenset[str] = field(default_factory=lambda: frozenset({"git"}))
    accepted_signature_states: frozenset[str] = DEFAULT_ACCEPTED_SIGNATURES
    denied_path_prefixes: tuple[str, ...] = ()
    require_sources_present: bool = True
    require_file_sha256: bool = True
    allow_protected_branch_attestation: bool = False


@dataclass(frozen=True, slots=True)
class KiProvenanceVerdict:
    """Structured provenance verdict returned by `evaluate_ki_provenance`."""

    integrity_level: IntegrityLevel
    assurance_tier: str
    reason_code: str
    evaluated_projects: tuple[str, ...] = ()
    evaluated_sources: int = 0

    def to_audit_dict(self) -> dict[str, Any]:
        """Return a JSON-safe summary dictionary for forensic/telemetry logging."""
        return {
            "integrity_level": self.integrity_level.name,
            "assurance_tier": self.assurance_tier,
            "reason_code": self.reason_code,
            "evaluated_projects": list(self.evaluated_projects),
            "evaluated_sources": self.evaluated_sources,
        }


def _fail_low(
    reason_code: str,
    *,
    projects: tuple[str, ...] = (),
    sources_count: int = 0,
) -> KiProvenanceVerdict:
    return KiProvenanceVerdict(
        integrity_level=IntegrityLevel.LOW,
        assurance_tier="UNTRUSTED",
        reason_code=reason_code,
        evaluated_projects=projects,
        evaluated_sources=sources_count,
    )


def _is_valid_commit_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_COMMIT_SHA_RE.fullmatch(value.strip()))


def _is_valid_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_FILE_SHA256_RE.fullmatch(value.strip()))


def _extract_signature_state(entry: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Extract `(parse_ok, normalized_state)` from `signature_status` then `signature`.

    Explicitly ignores `author` and `merged_by` fields for trust decisions.
    """
    if "signature_status" in entry:
        raw = entry["signature_status"]
    elif "signature" in entry:
        raw = entry["signature"]
    else:
        return True, None

    if raw is None:
        return True, None
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        return True, (cleaned if cleaned else None)
    if isinstance(raw, Mapping):
        nested = raw.get("state") if "state" in raw else raw.get("status")
        if nested is None:
            return True, None
        if isinstance(nested, str):
            cleaned = nested.strip().lower()
            return True, (cleaned if cleaned else None)
    return False, None


def _classify_signature(
    *,
    project_name: str,
    commit_sha: str,
    entry: Mapping[str, Any],
    accepted_states: frozenset[str],
    allow_attestation: bool,
    normalized_merges: frozenset[tuple[str, str]],
) -> tuple[bool, str, str]:
    """Return `(ok, tier_or_reason, reason_code)` where `tier_or_reason` is assurance tier if `ok`."""
    parse_ok, state = _extract_signature_state(entry)
    if not parse_ok:
        return False, "UNTRUSTED", "LOW_INVALID_SIGNATURE"

    if state is not None and state in accepted_states:
        return True, "SIGNED_GIT", "OK"

    if state is None or state in UNSIGNED_SIGNATURE_STATES:
        if allow_attestation and (project_name, commit_sha.lower()) in normalized_merges:
            return True, "ATTESTED_MERGE", "OK"
        return False, "UNTRUSTED", "LOW_UNSIGNED_COMMIT"

    # Explicit invalid states ("bad", "b", "revoked", "expired", "unknown", etc.)
    # are NEVER overridable by `verified_protected_merges`.
    return False, "UNTRUSTED", "LOW_INVALID_SIGNATURE"


def _normalize_and_check_path(
    raw_path: Any,
    denied_prefixes: tuple[str, ...],
) -> tuple[bool, str]:
    """Validate path against traversal primitives and denied prefixes."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False, "LOW_INVALID_SCHEMA"
    if "\x00" in raw_path:
        return False, "LOW_PATH_TRAVERSAL"

    normalized = raw_path.replace("\\", "/").strip()
    if normalized.startswith("/") or _DRIVE_LETTER_RE.match(normalized):
        return False, "LOW_PATH_TRAVERSAL"

    segments = [seg for seg in normalized.split("/") if seg != ""]
    if not segments or ".." in segments:
        return False, "LOW_PATH_TRAVERSAL"

    canonical_rel = "/".join(segments)
    for raw_prefix in denied_prefixes:
        prefix = _normalize_path_prefix(raw_prefix).lstrip("./")
        if not prefix:
            continue
        bare_prefix = prefix.rstrip("/")
        if canonical_rel == bare_prefix or canonical_rel.startswith(f"{bare_prefix}/"):
            return False, "LOW_DENIED_PATH"

    return True, canonical_rel


def _allowed_remotes_for_project(
    policy: KiTrustPolicy,
    project_name: str,
) -> frozenset[str] | None:
    if project_name not in policy.allowed_remotes_by_project:
        return None
    raw = policy.allowed_remotes_by_project[project_name]
    if isinstance(raw, str):
        norm = _normalize_remote(raw)
        return frozenset({norm}) if norm else frozenset()
    return frozenset(_normalize_remote(str(r)) for r in raw if str(r).strip())


def _evaluate_inner(
    meta: Mapping[str, Any] | None,
    policy: KiTrustPolicy,
    verified_protected_merges: AbstractSet[tuple[str, str]],
) -> KiProvenanceVerdict:
    if meta is None or not isinstance(meta, Mapping):
        return _fail_low("LOW_MISSING_PROVENANCE")

    prov = meta.get(KI_PROVENANCE_META_KEY)
    if prov is None:
        return _fail_low("LOW_MISSING_PROVENANCE")
    if not isinstance(prov, Mapping):
        return _fail_low("LOW_INVALID_SCHEMA")

    raw_projects = prov.get("projects")
    raw_sources = prov.get("sources")
    if not isinstance(raw_projects, list) or not isinstance(raw_sources, list):
        return _fail_low("LOW_INVALID_SCHEMA")

    projects_by_name: dict[str, Mapping[str, Any]] = {}
    project_names_ordered: list[str] = []
    for item in raw_projects:
        if not isinstance(item, Mapping):
            return _fail_low("LOW_INVALID_SCHEMA", sources_count=len(raw_sources))
        proj_id = item.get("project")
        if not isinstance(proj_id, str) or not proj_id.strip():
            return _fail_low("LOW_INVALID_SCHEMA", sources_count=len(raw_sources))
        proj_name = proj_id.strip()
        if proj_name in projects_by_name:
            return _fail_low(
                "LOW_INVALID_SCHEMA",
                projects=tuple(project_names_ordered),
                sources_count=len(raw_sources),
            )
        projects_by_name[proj_name] = item
        project_names_ordered.append(proj_name)

    evaluated_projects = tuple(project_names_ordered)
    sources_count = len(raw_sources)

    for src in raw_sources:
        if not isinstance(src, Mapping):
            return _fail_low(
                "LOW_INVALID_SCHEMA",
                projects=evaluated_projects,
                sources_count=sources_count,
            )
        src_proj = src.get("project")
        if (
            not isinstance(src_proj, str)
            or not src_proj.strip()
            or src_proj.strip() not in projects_by_name
        ):
            return _fail_low(
                "LOW_INVALID_SCHEMA",
                projects=evaluated_projects,
                sources_count=sources_count,
            )
        if "blame" in src and src["blame"] is not None:
            if not isinstance(src["blame"], list) or any(
                not isinstance(b, Mapping) for b in src["blame"]
            ):
                return _fail_low(
                    "LOW_INVALID_SCHEMA",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )

    coverage = prov.get("coverage")
    if coverage != "complete":
        return _fail_low(
            "LOW_PARTIAL_COVERAGE",
            projects=evaluated_projects,
            sources_count=sources_count,
        )

    if policy.require_sources_present and sources_count == 0:
        return _fail_low(
            "LOW_EMPTY_SOURCES",
            projects=evaluated_projects,
            sources_count=0,
        )

    allowed_channels = frozenset(str(c).strip().lower() for c in policy.allowed_channels)
    for proj_name in project_names_ordered:
        proj_channel = projects_by_name[proj_name].get("channel")
        if (
            not isinstance(proj_channel, str)
            or proj_channel.strip().lower() not in allowed_channels
        ):
            return _fail_low(
                "LOW_DISALLOWED_CHANNEL",
                projects=evaluated_projects,
                sources_count=sources_count,
            )

    for src in raw_sources:
        if "channel" in src and src["channel"] is not None:
            src_channel = src["channel"]
            if (
                not isinstance(src_channel, str)
                or src_channel.strip().lower() not in allowed_channels
            ):
                return _fail_low(
                    "LOW_DISALLOWED_CHANNEL",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )

    for proj_name in project_names_ordered:
        if proj_name not in policy.allowed_projects:
            return _fail_low(
                "LOW_PROJECT_NOT_ALLOWLISTED",
                projects=evaluated_projects,
                sources_count=sources_count,
            )

    for proj_name in project_names_ordered:
        allowed_remotes = _allowed_remotes_for_project(policy, proj_name)
        if allowed_remotes is not None:
            raw_remote = projects_by_name[proj_name].get("remote")
            if (
                not isinstance(raw_remote, str)
                or not raw_remote.strip()
                or _normalize_remote(raw_remote) not in allowed_remotes
            ):
                return _fail_low(
                    "LOW_DISALLOWED_REMOTE",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )

    for proj_name in project_names_ordered:
        proj_branch = projects_by_name[proj_name].get("branch")
        if not isinstance(proj_branch, str) or proj_branch.strip() not in policy.allowed_branches:
            return _fail_low(
                "LOW_DISALLOWED_BRANCH",
                projects=evaluated_projects,
                sources_count=sources_count,
            )

    for src in raw_sources:
        if "branch" in src and src["branch"] is not None:
            src_branch = src["branch"]
            if (
                not isinstance(src_branch, str)
                or src_branch.strip() not in policy.allowed_branches
            ):
                return _fail_low(
                    "LOW_DISALLOWED_BRANCH",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )

    for src in raw_sources:
        path_ok, path_code = _normalize_and_check_path(
            src.get("path"), policy.denied_path_prefixes
        )
        if not path_ok:
            return _fail_low(
                path_code,
                projects=evaluated_projects,
                sources_count=sources_count,
            )

    for proj_name in project_names_ordered:
        if not _is_valid_commit_sha(projects_by_name[proj_name].get("commit")):
            return _fail_low(
                "LOW_MISSING_COMMIT_OR_HASH",
                projects=evaluated_projects,
                sources_count=sources_count,
            )

    for src in raw_sources:
        if not _is_valid_commit_sha(src.get("last_commit")):
            return _fail_low(
                "LOW_MISSING_COMMIT_OR_HASH",
                projects=evaluated_projects,
                sources_count=sources_count,
            )
        if policy.require_file_sha256 and not _is_valid_sha256(src.get("sha256")):
            return _fail_low(
                "LOW_MISSING_COMMIT_OR_HASH",
                projects=evaluated_projects,
                sources_count=sources_count,
            )
        for blame_item in src.get("blame") or ():
            if not _is_valid_commit_sha(blame_item.get("commit")):
                return _fail_low(
                    "LOW_MISSING_COMMIT_OR_HASH",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )

    accepted_states = frozenset(
        str(s).strip().lower() for s in policy.accepted_signature_states
    )
    normalized_merges = frozenset(
        (str(p).strip(), str(c).strip().lower())
        for p, c in verified_protected_merges
    )
    used_attestation = False

    for proj_name in project_names_ordered:
        proj_entry = projects_by_name[proj_name]
        if "signature_status" in proj_entry or "signature" in proj_entry:
            proj_commit = str(proj_entry["commit"]).strip()
            sig_ok, tier, sig_code = _classify_signature(
                project_name=proj_name,
                commit_sha=proj_commit,
                entry=proj_entry,
                accepted_states=accepted_states,
                allow_attestation=policy.allow_protected_branch_attestation,
                normalized_merges=normalized_merges,
            )
            if not sig_ok:
                return _fail_low(
                    sig_code,
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )
            if tier == "ATTESTED_MERGE":
                used_attestation = True

    for src in raw_sources:
        src_proj = str(src["project"]).strip()
        src_commit = str(src["last_commit"]).strip()
        sig_ok, tier, sig_code = _classify_signature(
            project_name=src_proj,
            commit_sha=src_commit,
            entry=src,
            accepted_states=accepted_states,
            allow_attestation=policy.allow_protected_branch_attestation,
            normalized_merges=normalized_merges,
        )
        if not sig_ok:
            return _fail_low(
                sig_code,
                projects=evaluated_projects,
                sources_count=sources_count,
            )
        if tier == "ATTESTED_MERGE":
            used_attestation = True

        for blame_item in src.get("blame") or ():
            blame_commit = str(blame_item["commit"]).strip()
            b_ok, b_tier, b_code = _classify_signature(
                project_name=src_proj,
                commit_sha=blame_commit,
                entry=blame_item,
                accepted_states=accepted_states,
                allow_attestation=policy.allow_protected_branch_attestation,
                normalized_merges=normalized_merges,
            )
            if not b_ok:
                return _fail_low(
                    b_code,
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )
            if b_tier == "ATTESTED_MERGE":
                used_attestation = True

    if used_attestation:
        return KiProvenanceVerdict(
            integrity_level=IntegrityLevel.HIGH,
            assurance_tier="ATTESTED_MERGE",
            reason_code="HIGH_ATTESTED_PROTECTED_MERGE",
            evaluated_projects=evaluated_projects,
            evaluated_sources=sources_count,
        )

    return KiProvenanceVerdict(
        integrity_level=IntegrityLevel.HIGH,
        assurance_tier="SIGNED_GIT",
        reason_code="HIGH_VERIFIED_SIGNED_GIT",
        evaluated_projects=evaluated_projects,
        evaluated_sources=sources_count,
    )


def evaluate_ki_provenance(
    meta: Mapping[str, Any] | None,
    policy: KiTrustPolicy,
    *,
    verified_protected_merges: AbstractSet[tuple[str, str]] = frozenset(),
) -> KiProvenanceVerdict:
    """Evaluate Knowledge Index `_meta['ki/provenance']` fail-closed into `HIGH` or `LOW`."""
    try:
        return _evaluate_inner(meta, policy, verified_protected_merges)
    except Exception as exc:
        logger.warning("ki_provenance_fail_closed exc_type=%s", type(exc).__name__)
        return _fail_low("LOW_INTERNAL_ERROR")


def ratchet_with_ki_provenance(
    current_level: IntegrityLevel,
    verdict: KiProvenanceVerdict,
) -> IntegrityLevel:
    """Monotonically combine `current_level` with `verdict.integrity_level` (`HIGH < LOW < QUARANTINED`)."""
    return IntegrityLevel(max(int(current_level), int(verdict.integrity_level)))
