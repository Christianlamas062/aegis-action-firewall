"""Deterministic offline tests for `aegis_firewall.mesh.ki_provenance`."""

from __future__ import annotations

import copy

import pytest

from aegis_firewall.mesh.contracts import IntegrityLevel
from aegis_firewall.mesh.ki_provenance import (
    KI_PROVENANCE_META_KEY,
    KiTrustPolicy,
    evaluate_ki_provenance,
    ratchet_with_ki_provenance,
)

SHA1_MAIN = "a" * 40
SHA1_BLAME = "b" * 40
SHA1_MAIL = "c" * 40
SHA256_FILE = "d" * 64


def _base_policy() -> KiTrustPolicy:
    return KiTrustPolicy(
        allowed_projects=frozenset({"core-docs"}),
        allowed_remotes_by_project={
            "core-docs": frozenset({"https://github.com/acme/core-docs.git"}),
        },
        allowed_branches=frozenset({"main"}),
        allowed_channels=frozenset({"git"}),
        denied_path_prefixes=("inbound_mail/", "emails/"),
    )


def _valid_meta() -> dict:
    return {
        KI_PROVENANCE_META_KEY: {
            "coverage": "complete",
            "projects": [
                {
                    "project": "core-docs",
                    "channel": "git",
                    "remote": "https://github.com/acme/core-docs.git",
                    "branch": "main",
                    "commit": SHA1_MAIN,
                    "signature_status": "good",
                }
            ],
            "sources": [
                {
                    "project": "core-docs",
                    "path": "docs/runbook.md",
                    "last_commit": SHA1_MAIN,
                    "sha256": SHA256_FILE,
                    "signature_status": "good",
                    "author": "alice@acme.example",
                    "merged_by": "ci-bot",
                    "blame": [
                        {
                            "line": 12,
                            "commit": SHA1_BLAME,
                            "signature_status": "valid",
                        }
                    ],
                }
            ],
        }
    }


def test_complete_signed_allowlisted_yields_high_signed_git() -> None:
    verdict = evaluate_ki_provenance(_valid_meta(), _base_policy())
    assert verdict.integrity_level == IntegrityLevel.HIGH
    assert verdict.assurance_tier == "SIGNED_GIT"
    assert verdict.reason_code == "HIGH_VERIFIED_SIGNED_GIT"
    assert verdict.evaluated_projects == ("core-docs",)
    assert verdict.evaluated_sources == 1
    assert verdict.to_audit_dict() == {
        "integrity_level": "HIGH",
        "assurance_tier": "SIGNED_GIT",
        "reason_code": "HIGH_VERIFIED_SIGNED_GIT",
        "evaluated_projects": ["core-docs"],
        "evaluated_sources": 1,
    }


def test_partial_coverage_fails_low() -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["coverage"] = "partial"
    verdict = evaluate_ki_provenance(meta, _base_policy())
    assert verdict.integrity_level == IntegrityLevel.LOW
    assert verdict.assurance_tier == "UNTRUSTED"
    assert verdict.reason_code == "LOW_PARTIAL_COVERAGE"


def test_missing_none_malformed_meta_and_empty_sources() -> None:
    policy = _base_policy()

    for bad_meta in (None, {}, {KI_PROVENANCE_META_KEY: None}):
        v = evaluate_ki_provenance(bad_meta, policy)
        assert v.integrity_level == IntegrityLevel.LOW
        assert v.reason_code == "LOW_MISSING_PROVENANCE"

    for bad_prov in ("not-a-dict", [], {"projects": "bad", "sources": []}):
        v = evaluate_ki_provenance({KI_PROVENANCE_META_KEY: bad_prov}, policy)
        assert v.integrity_level == IntegrityLevel.LOW
        assert v.reason_code == "LOW_INVALID_SCHEMA"

    empty_src = _valid_meta()
    empty_src[KI_PROVENANCE_META_KEY]["sources"] = []
    v_empty = evaluate_ki_provenance(empty_src, policy)
    assert v_empty.integrity_level == IntegrityLevel.LOW
    assert v_empty.reason_code == "LOW_EMPTY_SOURCES"


def test_local_channel_on_project_and_source_override_blocked() -> None:
    policy = _base_policy()

    proj_local = _valid_meta()
    proj_local[KI_PROVENANCE_META_KEY]["projects"][0]["channel"] = "local"
    v_proj = evaluate_ki_provenance(proj_local, policy)
    assert v_proj.integrity_level == IntegrityLevel.LOW
    assert v_proj.reason_code == "LOW_DISALLOWED_CHANNEL"

    src_local = _valid_meta()
    src_local[KI_PROVENANCE_META_KEY]["sources"][0]["channel"] = "local"
    v_src = evaluate_ki_provenance(src_local, policy)
    assert v_src.integrity_level == IntegrityLevel.LOW
    assert v_src.reason_code == "LOW_DISALLOWED_CHANNEL"


def test_inbound_mail_project_alone_mixed_and_unreferenced_denied() -> None:
    policy = _base_policy()
    mail_proj = {
        "project": "inbound-mail",
        "channel": "git",
        "remote": "https://github.com/acme/inbound-mail.git",
        "branch": "main",
        "commit": SHA1_MAIL,
        "signature_status": "good",
    }
    mail_src = {
        "project": "inbound-mail",
        "path": "msg/402.md",
        "last_commit": SHA1_MAIL,
        "sha256": SHA256_FILE,
        "signature_status": "good",
    }

    alone = {
        KI_PROVENANCE_META_KEY: {
            "coverage": "complete",
            "projects": [copy.deepcopy(mail_proj)],
            "sources": [copy.deepcopy(mail_src)],
        }
    }
    assert evaluate_ki_provenance(alone, policy).reason_code == "LOW_PROJECT_NOT_ALLOWLISTED"

    mixed = _valid_meta()
    mixed[KI_PROVENANCE_META_KEY]["projects"].append(copy.deepcopy(mail_proj))
    mixed[KI_PROVENANCE_META_KEY]["sources"].append(copy.deepcopy(mail_src))
    assert evaluate_ki_provenance(mixed, policy).reason_code == "LOW_PROJECT_NOT_ALLOWLISTED"

    unreferenced = _valid_meta()
    unreferenced[KI_PROVENANCE_META_KEY]["projects"].append(copy.deepcopy(mail_proj))
    assert evaluate_ki_provenance(unreferenced, policy).reason_code == "LOW_PROJECT_NOT_ALLOWLISTED"


def test_orphan_source_project_and_duplicate_project_header() -> None:
    policy = _base_policy()

    orphan = _valid_meta()
    orphan[KI_PROVENANCE_META_KEY]["sources"][0]["project"] = "ghost-project"
    assert evaluate_ki_provenance(orphan, policy).reason_code == "LOW_INVALID_SCHEMA"

    dup = _valid_meta()
    dup[KI_PROVENANCE_META_KEY]["projects"].append(
        copy.deepcopy(dup[KI_PROVENANCE_META_KEY]["projects"][0])
    )
    assert evaluate_ki_provenance(dup, policy).reason_code == "LOW_INVALID_SCHEMA"


def test_disallowed_remote_and_branch() -> None:
    policy = _base_policy()

    trailing_ok = _valid_meta()
    trailing_ok[KI_PROVENANCE_META_KEY]["projects"][0]["remote"] = (
        "https://github.com/acme/core-docs.git/"
    )
    assert evaluate_ki_provenance(trailing_ok, policy).integrity_level == IntegrityLevel.HIGH

    bad_remote = _valid_meta()
    bad_remote[KI_PROVENANCE_META_KEY]["projects"][0]["remote"] = (
        "https://evil.example/fork/core-docs.git"
    )
    assert evaluate_ki_provenance(bad_remote, policy).reason_code == "LOW_DISALLOWED_REMOTE"

    bad_branch = _valid_meta()
    bad_branch[KI_PROVENANCE_META_KEY]["projects"][0]["branch"] = "feature/unreviewed"
    assert evaluate_ki_provenance(bad_branch, policy).reason_code == "LOW_DISALLOWED_BRANCH"

    bad_src_branch = _valid_meta()
    bad_src_branch[KI_PROVENANCE_META_KEY]["sources"][0]["branch"] = "dev"
    assert evaluate_ki_provenance(bad_src_branch, policy).reason_code == "LOW_DISALLOWED_BRANCH"


@pytest.mark.parametrize(
    ("bad_path", "expected_code"),
    [
        ("inbound_mail/msg-1.md", "LOW_DENIED_PATH"),
        ("emails/vendor_wire.txt", "LOW_DENIED_PATH"),
        ("../secrets/key.txt", "LOW_PATH_TRAVERSAL"),
        ("docs\\..\\..\\etc\\shadow", "LOW_PATH_TRAVERSAL"),
        ("/etc/passwd", "LOW_PATH_TRAVERSAL"),
        ("C:\\Windows\\win.ini", "LOW_PATH_TRAVERSAL"),
        ("docs/clean\x00.md", "LOW_PATH_TRAVERSAL"),
    ],
)
def test_denied_path_prefixes_and_traversal(bad_path: str, expected_code: str) -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["path"] = bad_path
    v = evaluate_ki_provenance(meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == expected_code


@pytest.mark.parametrize("sig_state", [None, "unsigned", "none", "N"])
def test_unsigned_states_fail_closed(sig_state: str | None) -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["signature_status"] = sig_state
    v = evaluate_ki_provenance(meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == "LOW_UNSIGNED_COMMIT"


@pytest.mark.parametrize("sig_state", ["bad", "B", "revoked", "expired", "unknown"])
def test_invalid_signature_states_fail_closed(sig_state: str) -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["signature_status"] = sig_state
    v = evaluate_ki_provenance(meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == "LOW_INVALID_SIGNATURE"


def test_signed_file_with_unsigned_blame_line_rejected() -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["blame"][0]["signature_status"] = "unsigned"
    v = evaluate_ki_provenance(meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == "LOW_UNSIGNED_COMMIT"


def test_spoofed_author_and_merged_by_on_unsigned_commit_ignored() -> None:
    meta = _valid_meta()
    meta[KI_PROVENANCE_META_KEY]["projects"][0]["signature_status"] = "unsigned"
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["signature_status"] = "unsigned"
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["author"] = "ceo@acme.example"
    meta[KI_PROVENANCE_META_KEY]["sources"][0]["merged_by"] = "trusted-maintainer"
    v = evaluate_ki_provenance(meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == "LOW_UNSIGNED_COMMIT"


def test_protected_branch_attestation_opt_in_and_never_overrides_bad_signature() -> None:
    merges = frozenset({("core-docs", SHA1_MAIN), ("core-docs", SHA1_BLAME)})

    unsigned_meta = _valid_meta()
    unsigned_meta[KI_PROVENANCE_META_KEY]["sources"][0]["signature_status"] = "unsigned"
    unsigned_meta[KI_PROVENANCE_META_KEY]["sources"][0]["blame"][0]["signature_status"] = "N"

    # Default policy denies unsigned commit even when present in verified_protected_merges
    default_v = evaluate_ki_provenance(
        unsigned_meta,
        _base_policy(),
        verified_protected_merges=merges,
    )
    assert default_v.integrity_level == IntegrityLevel.LOW
    assert default_v.reason_code == "LOW_UNSIGNED_COMMIT"

    # Explicit opt-in policy accepts matching commit as ATTESTED_MERGE
    opt_in_policy = KiTrustPolicy(
        allowed_projects=_base_policy().allowed_projects,
        allowed_remotes_by_project=_base_policy().allowed_remotes_by_project,
        denied_path_prefixes=_base_policy().denied_path_prefixes,
        allow_protected_branch_attestation=True,
    )
    attested_v = evaluate_ki_provenance(
        unsigned_meta,
        opt_in_policy,
        verified_protected_merges=merges,
    )
    assert attested_v.integrity_level == IntegrityLevel.HIGH
    assert attested_v.assurance_tier == "ATTESTED_MERGE"
    assert attested_v.reason_code == "HIGH_ATTESTED_PROTECTED_MERGE"

    # Opt-in NEVER overrides a bad signature
    bad_meta = _valid_meta()
    bad_meta[KI_PROVENANCE_META_KEY]["sources"][0]["signature_status"] = "bad"
    bad_v = evaluate_ki_provenance(
        bad_meta,
        opt_in_policy,
        verified_protected_merges=merges,
    )
    assert bad_v.integrity_level == IntegrityLevel.LOW
    assert bad_v.reason_code == "LOW_INVALID_SIGNATURE"


def test_short_commit_sha_and_invalid_file_sha256_rejected() -> None:
    policy = _base_policy()

    short_sha = _valid_meta()
    short_sha[KI_PROVENANCE_META_KEY]["sources"][0]["last_commit"] = "abc1234"
    assert evaluate_ki_provenance(short_sha, policy).reason_code == "LOW_MISSING_COMMIT_OR_HASH"

    bad_hash = _valid_meta()
    bad_hash[KI_PROVENANCE_META_KEY]["sources"][0]["sha256"] = "not-64-hex"
    assert evaluate_ki_provenance(bad_hash, policy).reason_code == "LOW_MISSING_COMMIT_OR_HASH"


def test_ratchet_with_ki_provenance_is_strictly_monotonic() -> None:
    high_verdict = evaluate_ki_provenance(_valid_meta(), _base_policy())
    low_verdict = evaluate_ki_provenance(None, _base_policy())

    assert ratchet_with_ki_provenance(IntegrityLevel.HIGH, high_verdict) == IntegrityLevel.HIGH
    assert ratchet_with_ki_provenance(IntegrityLevel.HIGH, low_verdict) == IntegrityLevel.LOW
    assert ratchet_with_ki_provenance(IntegrityLevel.LOW, high_verdict) == IntegrityLevel.LOW
    assert (
        ratchet_with_ki_provenance(IntegrityLevel.QUARANTINED, high_verdict)
        == IntegrityLevel.QUARANTINED
    )
