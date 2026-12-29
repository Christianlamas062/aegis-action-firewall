"""Fail-closed Biba provenance mapper for Knowledge Index 0.21.0 `_meta["ki/provenance"]`."""

from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import logging
import re
from typing import AbstractSet, Any, Mapping

from .contracts import IntegrityLevel

logger = logging.getLogger(__name__)

# Aligned with Knowledge Index 0.21.0 `_meta["ki/provenance"]` (`version: 1`).
KI_PROVENANCE_META_KEY = "ki/provenance"
SUPPORTED_PROVENANCE_VERSION = 1
DEFAULT_ACCEPTED_SIGNATURES: frozenset[str] = frozenset({"good"})
UNSIGNED_SIGNATURE_STATES: frozenset[str] = frozenset({"none"})
# Default write/meta-tool names to gate when proxying postgres-knowledge-index (KI):
# inbox_put (contrib/inbox), batch (tool-multicall), run_code (code-mode).
KI_DEFAULT_GATED_WRITE_TOOLS: frozenset[str] = frozenset(
    {"inbox_put", "batch", "run_code"}
)

_COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_FILE_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SSH_FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{16,64}={0,2}$")
_GPG_HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F :]+$")
_GPG_HEX_NORM_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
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
    allowed_signers_by_project: Mapping[str, frozenset[str]] = field(default_factory=dict)
    allowed_signer_fingerprints_by_project: Mapping[str, frozenset[str]] = field(
        default_factory=dict
    )
    denied_path_prefixes: tuple[str, ...] = ()
    require_sources_present: bool = True
    require_file_sha256: bool = True
    require_blame: bool = True
    allow_protected_branch_attestation: bool = False
    allow_untrusted_key_if_fingerprint_pinned: bool = False


@dataclass(frozen=True, slots=True)
class KiProvenanceVerdict:
    """Structured provenance verdict returned by `evaluate_ki_provenance`."""

    integrity_level: IntegrityLevel
    assurance_tier: str
    reason_code: str
    evaluated_projects: tuple[str, ...] = ()
    evaluated_sources: int = 0
    untrusted_file_sha256s: tuple[str, ...] = ()

    def to_audit_dict(self) -> dict[str, Any]:
        """Return a JSON-safe summary dictionary for forensic/telemetry logging."""
        return {
            "integrity_level": self.integrity_level.name,
            "assurance_tier": self.assurance_tier,
            "reason_code": self.reason_code,
            "evaluated_projects": list(self.evaluated_projects),
            "evaluated_sources": self.evaluated_sources,
            "untrusted_file_sha256s": list(self.untrusted_file_sha256s),
        }


def _fail_low(
    reason_code: str,
    *,
    projects: tuple[str, ...] = (),
    sources_count: int = 0,
    untrusted_hashes: tuple[str, ...] = (),
) -> KiProvenanceVerdict:
    return KiProvenanceVerdict(
        integrity_level=IntegrityLevel.LOW,
        assurance_tier="UNTRUSTED",
        reason_code=reason_code,
        evaluated_projects=projects,
        evaluated_sources=sources_count,
        untrusted_file_sha256s=untrusted_hashes,
    )


def _is_valid_commit_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_COMMIT_SHA_RE.fullmatch(value.strip()))


def _normalize_valid_sha256(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if _FILE_SHA256_RE.fullmatch(cleaned):
        return cleaned.lower()
    return None


def _normalize_signer_fingerprint(raw: Any) -> str | None:
    """Normalize a GPG hex or SSH `SHA256:` signer fingerprint, failing closed on invalid input.

    - `SHA256:...` SSH key digests preserve exact base64 casing.
    - Hex GPG fingerprints strip optional internal spaces/colons and return uppercase hex.
    """
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if cleaned.startswith("SHA256:"):
        return cleaned if _SSH_FINGERPRINT_RE.fullmatch(cleaned) else None
    if _GPG_HEX_CHARS_RE.fullmatch(cleaned):
        hex_only = cleaned.replace(" ", "").replace(":", "")
        if _GPG_HEX_NORM_RE.fullmatch(hex_only):
            return hex_only.upper()
    return None


def _extract_signature_state(entry: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Extract `(parse_ok, normalized_state)` from `entry["signature"]` (KI 0.21.0).

    Explicitly ignores `author`, `author_email`, and `merged_by` for trust decisions.
    """
    if "signature" not in entry or entry["signature"] is None:
        return True, None
    raw = entry["signature"]
    if isinstance(raw, str):
        cleaned = raw.strip().lower()
        return True, (cleaned if cleaned else None)
    return False, None


def _allowed_signers_for_project(
    policy: KiTrustPolicy,
    project_name: str,
) -> frozenset[str] | None:
    if project_name not in policy.allowed_signers_by_project:
        return None
    raw = policy.allowed_signers_by_project[project_name]
    if isinstance(raw, str):
        cleaned = raw.strip()
        return frozenset({cleaned}) if cleaned else frozenset()
    return frozenset(str(s).strip() for s in raw if str(s).strip())


def _allowed_fingerprints_for_project(
    policy: KiTrustPolicy,
    project_name: str,
) -> frozenset[str] | None:
    if project_name not in policy.allowed_signer_fingerprints_by_project:
        return None
    raw = policy.allowed_signer_fingerprints_by_project[project_name]
    if isinstance(raw, str):
        norm = _normalize_signer_fingerprint(raw)
        return frozenset({norm}) if norm is not None else frozenset()
    normalized: set[str] = set()
    for item in raw:
        norm = _normalize_signer_fingerprint(item)
        if norm is not None:
            normalized.add(norm)
    return frozenset(normalized)


def _fingerprint_matches(candidate: str, allowed_fingerprints: frozenset[str]) -> bool:
    matched = False
    for pinned in allowed_fingerprints:
        if hmac.compare_digest(candidate, pinned):
            matched = True
    return matched


def _check_signer_pins(
    block: Mapping[str, Any],
    allowed_signers: frozenset[str] | None,
    allowed_fingerprints: frozenset[str] | None,
) -> bool:
    if allowed_signers is not None:
        raw_signer = block.get("signer")
        if (
            not isinstance(raw_signer, str)
            or not raw_signer.strip()
            or raw_signer.strip() not in allowed_signers
        ):
            return False
    if allowed_fingerprints is not None:
        norm_fp = _normalize_signer_fingerprint(block.get("signer_fingerprint"))
        if norm_fp is None or not _fingerprint_matches(norm_fp, allowed_fingerprints):
            return False
    return True


def _classify_git_block(
    *,
    project_name: str,
    block: Mapping[str, Any],
    accepted_states: frozenset[str],
    allowed_signers: frozenset[str] | None,
    allowed_fingerprints: frozenset[str] | None,
    allow_attestation: bool,
    allow_untrusted_key_if_fingerprint_pinned: bool,
    normalized_merges: frozenset[tuple[str, str]],
    is_blame: bool = False,
) -> tuple[bool, str, str]:
    """Validate a KI 0.21.0 `git` or `blame` object and return `(ok, tier, reason_code)`."""
    if not is_blame:
        if "state" in block:
            # Any present `git.state` ("modified", "untracked", unknown, "", None)
            # means the file on disk is not guaranteed to match the signed commit.
            return False, "UNTRUSTED", "LOW_DIRTY_WORKING_TREE"
    else:
        if "committed" in block:
            committed_val = block["committed"]
            if type(committed_val) is not bool:
                return False, "UNTRUSTED", "LOW_INVALID_SCHEMA"
            if committed_val is False:
                return False, "UNTRUSTED", "LOW_UNCOMMITTED_BLAME"

    raw_commit = block.get("commit")
    if not _is_valid_commit_sha(raw_commit):
        return False, "UNTRUSTED", "LOW_MISSING_COMMIT_OR_HASH"
    commit_sha = str(raw_commit).strip().lower()

    parse_ok, state = _extract_signature_state(block)
    if not parse_ok:
        return False, "UNTRUSTED", "LOW_INVALID_SIGNATURE"

    if state is not None and state in accepted_states:
        if not _check_signer_pins(block, allowed_signers, allowed_fingerprints):
            return False, "UNTRUSTED", "LOW_UNTRUSTED_SIGNER"
        return True, "SIGNED_GIT", "OK"

    if state is None or state in UNSIGNED_SIGNATURE_STATES:
        if allow_attestation and (project_name, commit_sha) in normalized_merges:
            return True, "ATTESTED_MERGE", "OK"
        return False, "UNTRUSTED", "LOW_UNSIGNED_COMMIT"

    # Explicit non-good states are NEVER overridable by `verified_protected_merges`.
    if state == "cannot-check":
        return False, "UNTRUSTED", "LOW_SIGNATURE_CANNOT_CHECK"
    if state == "good-untrusted":
        if (
            allow_untrusted_key_if_fingerprint_pinned
            and allowed_fingerprints is not None
            and len(allowed_fingerprints) > 0
        ):
            if not _check_signer_pins(block, allowed_signers, allowed_fingerprints):
                return False, "UNTRUSTED", "LOW_UNTRUSTED_SIGNER"
            return True, "SIGNED_GIT", "OK"
        return False, "UNTRUSTED", "LOW_SIGNATURE_UNTRUSTED_KEY"
    return False, "UNTRUSTED", "LOW_INVALID_SIGNATURE"


def _normalize_and_check_path(
    raw_path: Any,
    project_name: str,
    denied_prefixes: tuple[str, ...],
) -> tuple[bool, str]:
    """Validate path against traversal primitives and denied prefixes.

    Checks `denied_prefixes` against both the full normalized path
    (e.g. `vendor-master/attachments/x.eml`) and the project-stripped path
    (e.g. `attachments/x.eml`).
    """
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

    canonical_full = "/".join(segments)
    project_prefix = f"{project_name}/"
    candidates = [canonical_full]
    if canonical_full.startswith(project_prefix):
        stripped = canonical_full[len(project_prefix) :]
        if stripped:
            candidates.append(stripped)

    for raw_prefix in denied_prefixes:
        prefix = _normalize_path_prefix(raw_prefix).lstrip("./")
        if not prefix:
            continue
        bare_prefix = prefix.rstrip("/")
        for candidate in candidates:
            if candidate == bare_prefix or candidate.startswith(f"{bare_prefix}/"):
                return False, "LOW_DENIED_PATH"

    return True, canonical_full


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


def _record_untrusted_hash(
    untrusted_list: list[str],
    untrusted_seen: set[str],
    file_sha256: str | None,
) -> None:
    if file_sha256 is not None and file_sha256 not in untrusted_seen:
        untrusted_seen.add(file_sha256)
        untrusted_list.append(file_sha256)


def _evaluate_project_entry(
    proj_name: str,
    proj_entry: Mapping[str, Any],
    policy: KiTrustPolicy,
    allowed_channels: frozenset[str],
) -> str | None:
    """Return first project-level failure code, or `None` if valid."""
    proj_channel = proj_entry.get("channel")
    if (
        not isinstance(proj_channel, str)
        or proj_channel.strip().lower() not in allowed_channels
    ):
        return "LOW_DISALLOWED_CHANNEL"

    if proj_name not in policy.allowed_projects:
        return "LOW_PROJECT_NOT_ALLOWLISTED"

    allowed_remotes = _allowed_remotes_for_project(policy, proj_name)
    if allowed_remotes is not None:
        raw_remote = proj_entry.get("remote")
        if (
            not isinstance(raw_remote, str)
            or not raw_remote.strip()
            or _normalize_remote(raw_remote) not in allowed_remotes
        ):
            return "LOW_DISALLOWED_REMOTE"

    proj_branch = proj_entry.get("branch")
    if not isinstance(proj_branch, str) or proj_branch.strip() not in policy.allowed_branches:
        return "LOW_DISALLOWED_BRANCH"

    if not _is_valid_commit_sha(proj_entry.get("commit")):
        return "LOW_MISSING_COMMIT_OR_HASH"

    return None


def _evaluate_inner(
    meta: Mapping[str, Any] | None,
    policy: KiTrustPolicy,
    verified_protected_merges: AbstractSet[tuple[str, str]],
    tainted_file_sha256s: AbstractSet[str],
) -> KiProvenanceVerdict:
    if meta is None or not isinstance(meta, Mapping):
        return _fail_low("LOW_MISSING_PROVENANCE")

    prov = meta.get(KI_PROVENANCE_META_KEY)
    if prov is None:
        return _fail_low("LOW_MISSING_PROVENANCE")
    if not isinstance(prov, Mapping):
        return _fail_low("LOW_INVALID_SCHEMA")

    version = prov.get("version")
    if type(version) is not int or version != SUPPORTED_PROVENANCE_VERSION:
        return _fail_low("LOW_UNSUPPORTED_VERSION")

    if "index" in prov and prov["index"] is not None and not isinstance(prov["index"], Mapping):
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

    coverage = prov.get("coverage")
    if coverage != "complete":
        return _fail_low(
            "LOW_PARTIAL_COVERAGE",
            projects=evaluated_projects,
            sources_count=sources_count,
        )

    for cut_key in ("sources_cut", "files_cut"):
        if cut_key in prov:
            cut_val = prov[cut_key]
            if type(cut_val) is not bool:
                return _fail_low(
                    "LOW_INVALID_SCHEMA",
                    projects=evaluated_projects,
                    sources_count=sources_count,
                )
            if cut_val is True:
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

    if not raw_projects and sources_count > 0:
        return _fail_low(
            "LOW_INVALID_SCHEMA",
            projects=evaluated_projects,
            sources_count=sources_count,
        )

    allowed_channels = frozenset(str(c).strip().lower() for c in policy.allowed_channels)
    accepted_states = frozenset(
        str(s).strip().lower() for s in policy.accepted_signature_states
    )
    normalized_merges = frozenset(
        (str(p).strip(), str(c).strip().lower())
        for p, c in verified_protected_merges
    )
    normalized_tainted = frozenset(
        str(h).strip().lower() for h in tainted_file_sha256s if str(h).strip()
    )

    project_errors: dict[str, str] = {}
    first_failure_reason: str | None = None
    for proj_name in project_names_ordered:
        err = _evaluate_project_entry(
            proj_name,
            projects_by_name[proj_name],
            policy,
            allowed_channels,
        )
        if err is not None:
            project_errors[proj_name] = err
            if first_failure_reason is None:
                first_failure_reason = err

    untrusted_list: list[str] = []
    untrusted_seen: set[str] = set()
    used_attestation = False

    for src in raw_sources:
        src_proj = str(src["project"]).strip()
        file_obj = src.get("file")
        file_sha256 = (
            _normalize_valid_sha256(file_obj.get("sha256"))
            if isinstance(file_obj, Mapping)
            else None
        )

        src_error: str | None = project_errors.get(src_proj)

        if src_error is None and "channel" in src and src["channel"] is not None:
            src_channel = src["channel"]
            if (
                not isinstance(src_channel, str)
                or src_channel.strip().lower() not in allowed_channels
            ):
                src_error = "LOW_DISALLOWED_CHANNEL"

        if src_error is None and "branch" in src and src["branch"] is not None:
            src_branch = src["branch"]
            if (
                not isinstance(src_branch, str)
                or src_branch.strip() not in policy.allowed_branches
            ):
                src_error = "LOW_DISALLOWED_BRANCH"

        if src_error is None:
            path_ok, path_code = _normalize_and_check_path(
                src.get("path"),
                src_proj,
                policy.denied_path_prefixes,
            )
            if not path_ok:
                src_error = path_code

        if src_error is None:
            if not isinstance(file_obj, Mapping):
                src_error = "LOW_MISSING_COMMIT_OR_HASH"
            elif policy.require_file_sha256 and file_sha256 is None:
                src_error = "LOW_MISSING_COMMIT_OR_HASH"

        if src_error is None and file_sha256 is not None and file_sha256 in normalized_tainted:
            src_error = "LOW_TAINTED_CONTENT_HASH"

        allowed_signers = _allowed_signers_for_project(policy, src_proj)
        allowed_fingerprints = _allowed_fingerprints_for_project(policy, src_proj)

        if src_error is None:
            git_obj = src.get("git")
            if git_obj is None:
                src_error = "LOW_MISSING_GIT_OR_BLAME"
            elif not isinstance(git_obj, Mapping):
                src_error = "LOW_INVALID_SCHEMA"
            else:
                g_ok, g_tier, g_code = _classify_git_block(
                    project_name=src_proj,
                    block=git_obj,
                    accepted_states=accepted_states,
                    allowed_signers=allowed_signers,
                    allowed_fingerprints=allowed_fingerprints,
                    allow_attestation=policy.allow_protected_branch_attestation,
                    allow_untrusted_key_if_fingerprint_pinned=(
                        policy.allow_untrusted_key_if_fingerprint_pinned
                    ),
                    normalized_merges=normalized_merges,
                    is_blame=False,
                )
                if not g_ok:
                    src_error = g_code
                elif g_tier == "ATTESTED_MERGE":
                    used_attestation = True

        if src_error is None:
            if "blame" in src and src["blame"] is not None:
                blame_obj = src["blame"]
                if not isinstance(blame_obj, Mapping):
                    src_error = "LOW_INVALID_SCHEMA"
                else:
                    b_ok, b_tier, b_code = _classify_git_block(
                        project_name=src_proj,
                        block=blame_obj,
                        accepted_states=accepted_states,
                        allowed_signers=allowed_signers,
                        allowed_fingerprints=allowed_fingerprints,
                        allow_attestation=policy.allow_protected_branch_attestation,
                        allow_untrusted_key_if_fingerprint_pinned=(
                            policy.allow_untrusted_key_if_fingerprint_pinned
                        ),
                        normalized_merges=normalized_merges,
                        is_blame=True,
                    )
                    if not b_ok:
                        src_error = b_code
                    elif b_tier == "ATTESTED_MERGE":
                        used_attestation = True
            elif policy.require_blame:
                src_error = "LOW_MISSING_GIT_OR_BLAME"

        if src_error is not None:
            _record_untrusted_hash(untrusted_list, untrusted_seen, file_sha256)
            if first_failure_reason is None:
                first_failure_reason = src_error

    if first_failure_reason is not None:
        return _fail_low(
            first_failure_reason,
            projects=evaluated_projects,
            sources_count=sources_count,
            untrusted_hashes=tuple(untrusted_list),
        )

    if used_attestation:
        return KiProvenanceVerdict(
            integrity_level=IntegrityLevel.HIGH,
            assurance_tier="ATTESTED_MERGE",
            reason_code="HIGH_ATTESTED_PROTECTED_MERGE",
            evaluated_projects=evaluated_projects,
            evaluated_sources=sources_count,
            untrusted_file_sha256s=(),
        )

    return KiProvenanceVerdict(
        integrity_level=IntegrityLevel.HIGH,
        assurance_tier="SIGNED_GIT",
        reason_code="HIGH_VERIFIED_SIGNED_GIT",
        evaluated_projects=evaluated_projects,
        evaluated_sources=sources_count,
        untrusted_file_sha256s=(),
    )


def evaluate_ki_provenance(
    meta: Mapping[str, Any] | None,
    policy: KiTrustPolicy,
    *,
    verified_protected_merges: AbstractSet[tuple[str, str]] = frozenset(),
    tainted_file_sha256s: AbstractSet[str] = frozenset(),
) -> KiProvenanceVerdict:
    """Evaluate Knowledge Index `_meta['ki/provenance']` fail-closed into `HIGH` or `LOW`."""
    try:
        return _evaluate_inner(
            meta,
            policy,
            verified_protected_merges,
            tainted_file_sha256s,
        )
    except Exception as exc:
        logger.warning("ki_provenance_fail_closed exc_type=%s", type(exc).__name__)
        return _fail_low("LOW_INTERNAL_ERROR")


def ratchet_with_ki_provenance(
    current_level: IntegrityLevel,
    verdict: KiProvenanceVerdict,
) -> IntegrityLevel:
    """Monotonically combine `current_level` with `verdict.integrity_level` (`HIGH < LOW < QUARANTINED`)."""
    return IntegrityLevel(max(int(current_level), int(verdict.integrity_level)))
