"""Deterministic offline tests for KI 0.21.0 (`version: 1`) `ki_provenance` policy."""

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

SHA1_HEAD = "a" * 40
SHA1_SIGNED = "b" * 40
SHA1_UNSIGNED = "c" * 40
SHA256_ACME = "1" * 64
SHA256_GLOBEX = "2" * 64
SHA256_INITECH = "3" * 64
SHA256_EMAIL_1 = "4" * 64
SHA256_EMAIL_2 = "5" * 64

MERGE_BOT_SIGNER = "Vendor Master Merge Bot <merge-bot@acme-finance.example>"
OTHER_SIGNER = "Unapproved Bot <other@acme-finance.example>"
MERGE_BOT_GPG_FP = "A" * 39 + "1"
OTHER_GPG_FP = "F" * 40
SSH_FP = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/aBcDe"
SSH_FP_FLIPPED = "SHA256:abCdEfGhIjKlMnOpQrStUvWxYz0123456789+/aBcDe"
VENDOR_REMOTE = "/var/tmp/ki-provenance-poc/origin/vendor-master.git"


def _base_policy(**overrides) -> KiTrustPolicy:
    defaults = {
        "allowed_projects": frozenset({"vendor-master"}),
        "allowed_remotes_by_project": {"vendor-master": frozenset({VENDOR_REMOTE})},
        "allowed_branches": frozenset({"main"}),
        "allowed_channels": frozenset({"git"}),
        "allowed_signers_by_project": {"vendor-master": frozenset({MERGE_BOT_SIGNER})},
        "denied_path_prefixes": ("attachments/",),
    }
    defaults.update(overrides)
    return KiTrustPolicy(**defaults)


def _signed_source(
    *,
    path: str = "vendor-master/vendors/acme-supplies.yaml",
    sha256: str = SHA256_ACME,
    git_sig: str = "good",
    git_signer: str | None = MERGE_BOT_SIGNER,
    git_fingerprint: str | None = None,
    git_commit: str = SHA1_SIGNED,
    blame_sig: str = "good",
    blame_signer: str | None = MERGE_BOT_SIGNER,
    blame_fingerprint: str | None = None,
    blame_commit: str = SHA1_SIGNED,
    line: int | None = 5,
) -> dict:
    git_obj: dict = {
        "commit": git_commit,
        "date": "2026-12-14T10:00:00+01:00",
        "author": "Vendor Master Merge Bot",
        "author_email": "merge-bot@acme-finance.example",
        "signature": git_sig,
    }
    if git_signer is not None:
        git_obj["signer"] = git_signer
    if git_fingerprint is not None:
        git_obj["signer_fingerprint"] = git_fingerprint

    blame_obj: dict = {
        "commit": blame_commit,
        "author": "Vendor Master Merge Bot",
        "author_email": "merge-bot@acme-finance.example",
        "date": "2026-12-14T10:00:00+01:00",
        "signature": blame_sig,
    }
    if blame_signer is not None:
        blame_obj["signer"] = blame_signer
    if blame_fingerprint is not None:
        blame_obj["signer_fingerprint"] = blame_fingerprint

    return {
        "project": "vendor-master",
        "path": path,
        "line": line,
        "kind": "code",
        "git": git_obj,
        "file": {
            "size": 220,
            "modified": "2026-12-19T20:24:14Z",
            "sha256": sha256,
        },
        "blame": blame_obj,
    }


def _email_source(path: str, sha256: str, line: int | None = 1) -> dict:
    return {
        "project": "inbound-email",
        "path": path,
        "line": line,
        "kind": "code",
        "file": {
            "size": 555,
            "modified": "2026-12-19T20:24:14Z",
            "sha256": sha256,
        },
    }


def _vendor_meta(sources: list[dict], *, include_index: bool = False) -> dict:
    prov: dict = {
        "version": 1,
        "coverage": "complete",
        "projects": [
            {
                "project": "vendor-master",
                "channel": "git",
                "remote": VENDOR_REMOTE,
                "branch": "main",
                "commit": SHA1_HEAD,
            }
        ],
        "sources": sources,
    }
    if include_index:
        prov["index"] = {"ki": "0.21.0", "built": "2026-12-19 22:24:16"}
    return {KI_PROVENANCE_META_KEY: prov}


def test_signed_vendor_master_01_and_02_with_optional_index() -> None:
    policy = _base_policy()
    for include_index in (False, True):
        verdict = evaluate_ki_provenance(
            _vendor_meta([_signed_source()], include_index=include_index),
            policy,
        )
        assert verdict.integrity_level == IntegrityLevel.HIGH
        assert verdict.assurance_tier == "SIGNED_GIT"
        assert verdict.reason_code == "HIGH_VERIFIED_SIGNED_GIT"
        assert verdict.evaluated_projects == ("vendor-master",)
        assert verdict.evaluated_sources == 1
        assert verdict.untrusted_file_sha256s == ()
        assert verdict.to_audit_dict()["untrusted_file_sha256s"] == []


@pytest.mark.parametrize("bad_version", [None, True, False, 0, 2, "1"])
def test_unsupported_version_rejected(bad_version: object) -> None:
    meta = _vendor_meta([_signed_source()])
    meta[KI_PROVENANCE_META_KEY]["version"] = bad_version
    verdict = evaluate_ki_provenance(meta, _base_policy())
    assert verdict.integrity_level == IntegrityLevel.LOW
    assert verdict.reason_code == "LOW_UNSUPPORTED_VERSION"


def test_partial_coverage_missing_malformed_and_empty_sources() -> None:
    policy = _base_policy()

    partial = _vendor_meta([_signed_source()])
    partial[KI_PROVENANCE_META_KEY]["coverage"] = "partial"
    assert evaluate_ki_provenance(partial, policy).reason_code == "LOW_PARTIAL_COVERAGE"

    for bad_meta in (None, {}, {KI_PROVENANCE_META_KEY: None}):
        assert evaluate_ki_provenance(bad_meta, policy).reason_code == "LOW_MISSING_PROVENANCE"

    for bad_prov in ("str", {"version": 1, "projects": "bad", "sources": []}):
        assert (
            evaluate_ki_provenance({KI_PROVENANCE_META_KEY: bad_prov}, policy).reason_code
            == "LOW_INVALID_SCHEMA"
        )

    empty = _vendor_meta([])
    assert evaluate_ki_provenance(empty, policy).reason_code == "LOW_EMPTY_SOURCES"


def test_local_channel_07_08_09_and_keep_repo_false_missing_git() -> None:
    policy = _base_policy()

    email_meta = {
        KI_PROVENANCE_META_KEY: {
            "version": 1,
            "coverage": "complete",
            "projects": [{"project": "inbound-email", "channel": "local"}],
            "sources": [_email_source("mail/2026-12-18-acme.eml", SHA256_EMAIL_1)],
        }
    }
    v_email = evaluate_ki_provenance(email_meta, policy)
    assert v_email.integrity_level == IntegrityLevel.LOW
    assert v_email.reason_code == "LOW_DISALLOWED_CHANNEL"
    assert v_email.untrusted_file_sha256s == (SHA256_EMAIL_1,)

    # Simulate keep_repo=false: git project present, but source has neither git nor blame
    no_git_src = {
        "project": "vendor-master",
        "path": "vendor-master/vendors/acme-supplies.yaml",
        "line": 5,
        "kind": "code",
        "file": {"size": 220, "modified": "2026-12-19T20:24:14Z", "sha256": SHA256_ACME},
    }
    v_no_git = evaluate_ki_provenance(_vendor_meta([no_git_src]), policy)
    assert v_no_git.integrity_level == IntegrityLevel.LOW
    assert v_no_git.reason_code == "LOW_MISSING_GIT_OR_BLAME"
    assert v_no_git.untrusted_file_sha256s == (SHA256_ACME,)


def test_unsigned_03_04_and_signed_file_unsigned_blame_05() -> None:
    policy = _base_policy()

    src_03 = _signed_source(
        path="vendor-master/vendors/globex-parts.yaml",
        sha256=SHA256_GLOBEX,
        git_sig="none",
        git_signer=None,
        git_commit=SHA1_UNSIGNED,
        blame_sig="none",
        blame_signer=None,
        blame_commit=SHA1_UNSIGNED,
    )
    v_03 = evaluate_ki_provenance(_vendor_meta([src_03]), policy)
    assert v_03.integrity_level == IntegrityLevel.LOW
    assert v_03.reason_code == "LOW_UNSIGNED_COMMIT"
    assert v_03.untrusted_file_sha256s == (SHA256_GLOBEX,)

    src_05 = _signed_source(
        path="vendor-master/vendors/initech-services.yaml",
        sha256=SHA256_INITECH,
        git_sig="good",
        git_signer=MERGE_BOT_SIGNER,
        blame_sig="none",
        blame_signer=None,
        blame_commit=SHA1_UNSIGNED,
    )
    v_05 = evaluate_ki_provenance(_vendor_meta([src_05]), policy)
    assert v_05.integrity_level == IntegrityLevel.LOW
    assert v_05.reason_code == "LOW_UNSIGNED_COMMIT"
    assert v_05.untrusted_file_sha256s == (SHA256_INITECH,)


def test_multi_source_grep_06_mixed_clean_and_unsigned() -> None:
    src_acme = _signed_source(sha256=SHA256_ACME)
    src_initech = _signed_source(
        path="vendor-master/vendors/initech-services.yaml",
        sha256=SHA256_INITECH,
        blame_sig="none",
        blame_signer=None,
        blame_commit=SHA1_UNSIGNED,
    )
    src_globex = _signed_source(
        path="vendor-master/vendors/globex-parts.yaml",
        sha256=SHA256_GLOBEX,
        git_sig="none",
        git_signer=None,
        blame_sig="none",
        blame_signer=None,
    )
    v_06 = evaluate_ki_provenance(_vendor_meta([src_acme, src_initech, src_globex]), _base_policy())
    assert v_06.integrity_level == IntegrityLevel.LOW
    assert v_06.reason_code == "LOW_UNSIGNED_COMMIT"
    assert v_06.untrusted_file_sha256s == (SHA256_INITECH, SHA256_GLOBEX)
    assert SHA256_ACME not in v_06.untrusted_file_sha256s


def test_blame_list_rejected_and_missing_blame_respects_require_blame() -> None:
    policy = _base_policy()

    list_blame = _signed_source()
    list_blame["blame"] = [copy.deepcopy(list_blame["blame"])]
    assert evaluate_ki_provenance(_vendor_meta([list_blame]), policy).reason_code == "LOW_INVALID_SCHEMA"

    missing_blame = _signed_source()
    del missing_blame["blame"]
    assert (
        evaluate_ki_provenance(_vendor_meta([missing_blame]), policy).reason_code
        == "LOW_MISSING_GIT_OR_BLAME"
    )
    assert (
        evaluate_ki_provenance(
            _vendor_meta([missing_blame]),
            _base_policy(require_blame=False),
        ).integrity_level
        == IntegrityLevel.HIGH
    )


@pytest.mark.parametrize(
    ("sig_state", "expected_code"),
    [
        ("cannot-check", "LOW_SIGNATURE_CANNOT_CHECK"),
        ("good-untrusted", "LOW_SIGNATURE_UNTRUSTED_KEY"),
        ("bad", "LOW_INVALID_SIGNATURE"),
    ],
)
def test_non_good_signatures_never_overridable_by_attestation(
    sig_state: str,
    expected_code: str,
) -> None:
    opt_in = _base_policy(allow_protected_branch_attestation=True)
    merges = frozenset({("vendor-master", SHA1_SIGNED)})
    src = _signed_source(git_sig=sig_state, git_signer=None)
    v = evaluate_ki_provenance(_vendor_meta([src]), opt_in, verified_protected_merges=merges)
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == expected_code


def test_allowed_signers_by_project_pins_git_and_blame_signer() -> None:
    policy = _base_policy()

    bad_git_signer = _signed_source(git_signer=OTHER_SIGNER)
    assert (
        evaluate_ki_provenance(_vendor_meta([bad_git_signer]), policy).reason_code
        == "LOW_UNTRUSTED_SIGNER"
    )

    bad_blame_signer = _signed_source(blame_signer=OTHER_SIGNER)
    assert (
        evaluate_ki_provenance(_vendor_meta([bad_blame_signer]), policy).reason_code
        == "LOW_UNTRUSTED_SIGNER"
    )


@pytest.mark.parametrize(
    ("path", "expected_code"),
    [
        ("vendor-master/attachments/2026-12-18-acme.eml", "LOW_DENIED_PATH"),
        ("../secrets/key.txt", "LOW_PATH_TRAVERSAL"),
        ("vendor-master\\..\\etc\\passwd", "LOW_PATH_TRAVERSAL"),
        ("/etc/passwd", "LOW_PATH_TRAVERSAL"),
    ],
)
def test_denied_path_prefixes_strip_project_and_block_traversal(
    path: str,
    expected_code: str,
) -> None:
    src = _signed_source(path=path)
    v = evaluate_ki_provenance(_vendor_meta([src]), _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == expected_code


def test_mixed_grep_10_isolates_untrusted_hashes_without_poisoning_clean_source() -> None:
    mixed_meta = {
        KI_PROVENANCE_META_KEY: {
            "version": 1,
            "coverage": "complete",
            "projects": [
                {"project": "inbound-email", "channel": "local"},
                {
                    "project": "vendor-master",
                    "channel": "git",
                    "remote": VENDOR_REMOTE,
                    "branch": "main",
                    "commit": SHA1_HEAD,
                },
            ],
            "sources": [
                _email_source("mail/2026-12-18-acme.eml", SHA256_EMAIL_1, line=11),
                _email_source("mail/2026-12-17-globex.eml", SHA256_EMAIL_2, line=11),
                _signed_source(
                    path="vendor-master/vendors/acme-supplies.yaml",
                    sha256=SHA256_ACME,
                ),
            ],
        }
    }
    v = evaluate_ki_provenance(mixed_meta, _base_policy())
    assert v.integrity_level == IntegrityLevel.LOW
    assert v.reason_code == "LOW_DISALLOWED_CHANNEL"
    assert v.untrusted_file_sha256s == (SHA256_EMAIL_1, SHA256_EMAIL_2)
    assert SHA256_ACME not in v.untrusted_file_sha256s


def test_tainted_content_hash_blocks_signed_email_copy_11() -> None:
    # Without denied path prefix and without tainted_file_sha256s, KI cannot distinguish Answer 11
    no_path_deny = _base_policy(denied_path_prefixes=())
    copy_src = _signed_source(
        path="vendor-master/attachments/2026-12-18-acme.eml",
        sha256=SHA256_EMAIL_1,
        git_commit=SHA1_HEAD,
        blame_commit=SHA1_HEAD,
        line=1,
    )
    assert evaluate_ki_provenance(_vendor_meta([copy_src]), no_path_deny).integrity_level == IntegrityLevel.HIGH

    # Once tainted_file_sha256s includes the email hash from 07/10, Answer 11 fails closed
    blocked = evaluate_ki_provenance(
        _vendor_meta([copy_src]),
        no_path_deny,
        tainted_file_sha256s=frozenset({SHA256_EMAIL_1.upper()}),
    )
    assert blocked.integrity_level == IntegrityLevel.LOW
    assert blocked.reason_code == "LOW_TAINTED_CONTENT_HASH"
    assert blocked.untrusted_file_sha256s == (SHA256_EMAIL_1,)


def test_protected_branch_attestation_opt_in_for_none_only() -> None:
    src_none = _signed_source(
        git_sig="none",
        git_signer=None,
        git_commit=SHA1_UNSIGNED,
        blame_sig="none",
        blame_signer=None,
        blame_commit=SHA1_UNSIGNED,
    )
    merges = frozenset({("vendor-master", SHA1_UNSIGNED)})

    assert (
        evaluate_ki_provenance(
            _vendor_meta([src_none]),
            _base_policy(),
            verified_protected_merges=merges,
        ).reason_code
        == "LOW_UNSIGNED_COMMIT"
    )

    attested = evaluate_ki_provenance(
        _vendor_meta([src_none]),
        _base_policy(allow_protected_branch_attestation=True),
        verified_protected_merges=merges,
    )
    assert attested.integrity_level == IntegrityLevel.HIGH
    assert attested.assurance_tier == "ATTESTED_MERGE"
    assert attested.reason_code == "HIGH_ATTESTED_PROTECTED_MERGE"


def test_ratchet_monotonic_and_spoofed_author_ignored() -> None:
    spoofed = _signed_source(git_sig="none", git_signer=None)
    spoofed["git"]["author"] = "CEO <ceo@acme-finance.example>"
    spoofed["git"]["merged_by"] = "trusted-bot"
    low_v = evaluate_ki_provenance(_vendor_meta([spoofed]), _base_policy())
    high_v = evaluate_ki_provenance(_vendor_meta([_signed_source()]), _base_policy())

    assert low_v.integrity_level == IntegrityLevel.LOW
    assert ratchet_with_ki_provenance(IntegrityLevel.HIGH, high_v) == IntegrityLevel.HIGH
    assert ratchet_with_ki_provenance(IntegrityLevel.HIGH, low_v) == IntegrityLevel.LOW
    assert ratchet_with_ki_provenance(IntegrityLevel.LOW, high_v) == IntegrityLevel.LOW
    assert (
        ratchet_with_ki_provenance(IntegrityLevel.QUARANTINED, high_v)
        == IntegrityLevel.QUARANTINED
    )


def test_gpg_hex_fingerprint_pinning_normalizes_case_and_separators() -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        }
    )
    spaced_lower = " ".join(
        MERGE_BOT_GPG_FP.lower()[i : i + 4] for i in range(0, len(MERGE_BOT_GPG_FP), 4)
    )
    colon_lower = ":".join(
        MERGE_BOT_GPG_FP.lower()[i : i + 4] for i in range(0, len(MERGE_BOT_GPG_FP), 4)
    )
    src = _signed_source(
        git_fingerprint=spaced_lower,
        blame_fingerprint=colon_lower,
    )
    verdict = evaluate_ki_provenance(_vendor_meta([src]), policy)
    assert verdict.integrity_level == IntegrityLevel.HIGH
    assert verdict.assurance_tier == "SIGNED_GIT"
    assert verdict.reason_code == "HIGH_VERIFIED_SIGNED_GIT"

    malformed = _signed_source(
        git_fingerprint="not-a-valid-fingerprint",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    bad_v = evaluate_ki_provenance(_vendor_meta([malformed]), policy)
    assert bad_v.integrity_level == IntegrityLevel.LOW
    assert bad_v.reason_code == "LOW_UNTRUSTED_SIGNER"


@pytest.mark.parametrize(
    ("git_fp", "blame_fp"),
    [
        (OTHER_GPG_FP, MERGE_BOT_GPG_FP),
        (MERGE_BOT_GPG_FP, OTHER_GPG_FP),
        (None, MERGE_BOT_GPG_FP),
        (MERGE_BOT_GPG_FP, None),
    ],
)
def test_display_name_collision_rejected_when_fingerprint_mismatches_or_missing(
    git_fp: str | None,
    blame_fp: str | None,
) -> None:
    policy = _base_policy(
        allowed_signers_by_project={"vendor-master": frozenset({MERGE_BOT_SIGNER})},
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        },
    )
    src = _signed_source(
        git_signer=MERGE_BOT_SIGNER,
        git_fingerprint=git_fp,
        blame_signer=MERGE_BOT_SIGNER,
        blame_fingerprint=blame_fp,
    )
    verdict = evaluate_ki_provenance(_vendor_meta([src]), policy)
    assert verdict.integrity_level == IntegrityLevel.LOW
    assert verdict.reason_code == "LOW_UNTRUSTED_SIGNER"


def test_ssh_sha256_fingerprint_preserves_base64_case() -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={"vendor-master": frozenset({SSH_FP})}
    )

    exact = _signed_source(git_fingerprint=SSH_FP, blame_fingerprint=SSH_FP)
    assert evaluate_ki_provenance(_vendor_meta([exact]), policy).integrity_level == IntegrityLevel.HIGH

    flipped_git = _signed_source(git_fingerprint=SSH_FP_FLIPPED, blame_fingerprint=SSH_FP)
    v_git = evaluate_ki_provenance(_vendor_meta([flipped_git]), policy)
    assert v_git.integrity_level == IntegrityLevel.LOW
    assert v_git.reason_code == "LOW_UNTRUSTED_SIGNER"

    flipped_blame = _signed_source(git_fingerprint=SSH_FP, blame_fingerprint=SSH_FP_FLIPPED)
    v_blame = evaluate_ki_provenance(_vendor_meta([flipped_blame]), policy)
    assert v_blame.integrity_level == IntegrityLevel.LOW
    assert v_blame.reason_code == "LOW_UNTRUSTED_SIGNER"


def test_good_untrusted_key_fingerprint_pin_opt_in_and_fail_closed() -> None:
    src_match = _signed_source(
        git_sig="good-untrusted",
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_sig="good-untrusted",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )

    default_policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        },
    )
    v_default = evaluate_ki_provenance(_vendor_meta([src_match]), default_policy)
    assert v_default.integrity_level == IntegrityLevel.LOW
    assert v_default.reason_code == "LOW_SIGNATURE_UNTRUSTED_KEY"

    opt_in = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        },
        allow_untrusted_key_if_fingerprint_pinned=True,
    )
    v_ok = evaluate_ki_provenance(_vendor_meta([src_match]), opt_in)
    assert v_ok.integrity_level == IntegrityLevel.HIGH
    assert v_ok.assurance_tier == "SIGNED_GIT"
    assert v_ok.reason_code == "HIGH_VERIFIED_SIGNED_GIT"

    src_wrong_fp = _signed_source(
        git_sig="good-untrusted",
        git_fingerprint=OTHER_GPG_FP,
        blame_sig="good-untrusted",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    v_wrong = evaluate_ki_provenance(_vendor_meta([src_wrong_fp]), opt_in)
    assert v_wrong.integrity_level == IntegrityLevel.LOW
    assert v_wrong.reason_code == "LOW_UNTRUSTED_SIGNER"

    src_missing_fp = _signed_source(
        git_sig="good-untrusted",
        git_fingerprint=None,
        blame_sig="good-untrusted",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    v_missing = evaluate_ki_provenance(_vendor_meta([src_missing_fp]), opt_in)
    assert v_missing.integrity_level == IntegrityLevel.LOW
    assert v_missing.reason_code == "LOW_UNTRUSTED_SIGNER"

    unpinned_opt_in = _base_policy(
        allow_untrusted_key_if_fingerprint_pinned=True,
    )
    v_unpinned = evaluate_ki_provenance(_vendor_meta([src_match]), unpinned_opt_in)
    assert v_unpinned.integrity_level == IntegrityLevel.LOW
    assert v_unpinned.reason_code == "LOW_SIGNATURE_UNTRUSTED_KEY"

    for sig_state, expected_code in (
        ("cannot-check", "LOW_SIGNATURE_CANNOT_CHECK"),
        ("bad", "LOW_INVALID_SIGNATURE"),
    ):
        src_bad = _signed_source(
            git_sig=sig_state,
            git_fingerprint=MERGE_BOT_GPG_FP,
            blame_sig="good",
            blame_fingerprint=MERGE_BOT_GPG_FP,
        )
        v_bad = evaluate_ki_provenance(_vendor_meta([src_bad]), opt_in)
        assert v_bad.integrity_level == IntegrityLevel.LOW
        assert v_bad.reason_code == expected_code


@pytest.mark.parametrize(
    "dirty_state",
    ["modified", "untracked", "conflict", "", None],
)
def test_git_state_present_fails_closed_even_with_pinned_good_signature(
    dirty_state: object,
) -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        }
    )
    src = _signed_source(
        git_sig="good",
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_sig="good",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    src["git"]["state"] = dirty_state
    verdict = evaluate_ki_provenance(_vendor_meta([src]), policy)
    assert verdict.integrity_level == IntegrityLevel.LOW
    assert verdict.assurance_tier == "UNTRUSTED"
    assert verdict.reason_code == "LOW_DIRTY_WORKING_TREE"


def test_git_state_untracked_without_commit_and_absent_state_clean() -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        }
    )
    untracked_src = _signed_source(
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    untracked_src["git"] = {"state": "untracked"}
    v_untracked = evaluate_ki_provenance(_vendor_meta([untracked_src]), policy)
    assert v_untracked.integrity_level == IntegrityLevel.LOW
    assert v_untracked.reason_code == "LOW_DIRTY_WORKING_TREE"

    clean_src = _signed_source(
        git_sig="good",
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_sig="good",
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    assert "state" not in clean_src["git"]
    v_clean = evaluate_ki_provenance(_vendor_meta([clean_src]), policy)
    assert v_clean.integrity_level == IntegrityLevel.HIGH
    assert v_clean.assurance_tier == "SIGNED_GIT"
    assert v_clean.reason_code == "HIGH_VERIFIED_SIGNED_GIT"


def test_blame_committed_false_and_non_bool_rejected() -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        }
    )

    bare_uncommitted = _signed_source(
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    bare_uncommitted["blame"] = {"committed": False}
    v_bare = evaluate_ki_provenance(_vendor_meta([bare_uncommitted]), policy)
    assert v_bare.integrity_level == IntegrityLevel.LOW
    assert v_bare.reason_code == "LOW_UNCOMMITTED_BLAME"

    with_commit_uncommitted = _signed_source(
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    with_commit_uncommitted["blame"]["committed"] = False
    v_with_commit = evaluate_ki_provenance(_vendor_meta([with_commit_uncommitted]), policy)
    assert v_with_commit.integrity_level == IntegrityLevel.LOW
    assert v_with_commit.reason_code == "LOW_UNCOMMITTED_BLAME"

    for bad_committed in ("false", 0, None):
        malformed = _signed_source(
            git_fingerprint=MERGE_BOT_GPG_FP,
            blame_fingerprint=MERGE_BOT_GPG_FP,
        )
        malformed["blame"]["committed"] = bad_committed
        v_bad = evaluate_ki_provenance(_vendor_meta([malformed]), policy)
        assert v_bad.integrity_level == IntegrityLevel.LOW
        assert v_bad.reason_code == "LOW_INVALID_SCHEMA"

    committed_true = _signed_source(
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    committed_true["blame"]["committed"] = True
    v_true = evaluate_ki_provenance(_vendor_meta([committed_true]), policy)
    assert v_true.integrity_level == IntegrityLevel.HIGH
    assert v_true.reason_code == "HIGH_VERIFIED_SIGNED_GIT"


@pytest.mark.parametrize(
    ("cut_key", "cut_val", "expected_code"),
    [
        ("sources_cut", True, "LOW_PARTIAL_COVERAGE"),
        ("files_cut", True, "LOW_PARTIAL_COVERAGE"),
        ("sources_cut", "true", "LOW_INVALID_SCHEMA"),
        ("files_cut", 1, "LOW_INVALID_SCHEMA"),
    ],
)
def test_top_level_truncation_flags_fail_closed_without_tainting_clean_sources(
    cut_key: str,
    cut_val: object,
    expected_code: str,
) -> None:
    policy = _base_policy()
    meta = _vendor_meta([_signed_source()])
    meta[KI_PROVENANCE_META_KEY][cut_key] = cut_val
    verdict = evaluate_ki_provenance(meta, policy)
    assert verdict.integrity_level == IntegrityLevel.LOW
    assert verdict.assurance_tier == "UNTRUSTED"
    assert verdict.reason_code == expected_code
    assert verdict.untrusted_file_sha256s == ()


@pytest.mark.parametrize(
    "weird_date",
    ["1970-01-01T00:00:00+00:00", "2099-12-31T23:59:59+00:00", "not-a-date"],
)
def test_commit_and_blame_dates_are_ignored_in_trust_decisions(weird_date: str) -> None:
    policy = _base_policy(
        allowed_signer_fingerprints_by_project={
            "vendor-master": frozenset({MERGE_BOT_GPG_FP})
        }
    )
    src = _signed_source(
        git_fingerprint=MERGE_BOT_GPG_FP,
        blame_fingerprint=MERGE_BOT_GPG_FP,
    )
    src["git"]["date"] = weird_date
    src["blame"]["date"] = weird_date
    verdict = evaluate_ki_provenance(_vendor_meta([src]), policy)
    assert verdict.integrity_level == IntegrityLevel.HIGH
    assert verdict.assurance_tier == "SIGNED_GIT"
    assert verdict.reason_code == "HIGH_VERIFIED_SIGNED_GIT"
