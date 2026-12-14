"""Offline unit and security boundary tests for `OsFirewallLeaseRevoker`."""

from __future__ import annotations

from typing import Sequence

import pytest

from aegis_firewall.mesh import CommandResult, LeaseRevoker, OsFirewallLeaseRevoker


def test_windows_netsh_dry_run_records_exact_argv_without_invoking_runner() -> None:
    invoked: list[Sequence[str]] = []

    def spy_runner(argv: Sequence[str]) -> CommandResult:
        invoked.append(argv)
        return CommandResult(returncode=0)

    revoker = OsFirewallLeaseRevoker(
        {"tenant-a:worker-1": ["10.20.30.40/32", "192.168.50.0/24"]},
        backend="windows_netsh",
        dry_run=True,
        command_runner=spy_runner,
    )
    assert isinstance(revoker, LeaseRevoker)

    revoker.revoke_node_leases("tenant-a", "worker-1", 2, reason="biba_breach")
    assert invoked == []
    assert len(revoker.audit_events) == 1
    ev = revoker.audit_events[0]
    assert ev.action == "REVOKE_NODE_LEASES"
    assert ev.status == "DRY_RUN_PLANNED"
    assert ev.dry_run is True
    assert ev.commands[0] == (
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        "name=AEGIS_QUARANTINE_worker-1_0",
        "dir=out",
        "action=block",
        "remoteip=10.20.30.40/32",
    )
    assert ev.commands[1][-1] == "remoteip=192.168.50.0/24"

    revoker.restore_node_access("tenant-a", "worker-1", "apr_hitl_001")
    assert invoked == []
    assert len(revoker.audit_events) == 2
    restore_ev = revoker.audit_events[1]
    assert restore_ev.action == "RESTORE_NODE_ACCESS"
    assert restore_ev.commands[0] == (
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        "name=AEGIS_QUARANTINE_worker-1_0",
    )


def test_linux_nftables_executes_argv_list_when_dry_run_false() -> None:
    invoked: list[tuple[str, ...]] = []

    def spy_runner(argv: Sequence[str]) -> CommandResult:
        invoked.append(tuple(argv))
        return CommandResult(returncode=0)

    revoker = OsFirewallLeaseRevoker(
        {"worker-linux": ["203.0.113.10"]},
        backend="linux_nftables",
        dry_run=False,
        command_runner=spy_runner,
    )
    revoker.revoke_node_leases("worker-linux", 4, "quarantine")
    revoker.restore_node_access("worker-linux", "apr_linux_01")

    assert invoked == [
        (
            "nft",
            "add",
            "rule",
            "inet",
            "aegis_quarantine",
            "output",
            "ip",
            "daddr",
            "203.0.113.10/32",
            "drop",
            "comment",
            "AEGIS_QUARANTINE_worker-linux_0",
        ),
        (
            "nft",
            "delete",
            "rule",
            "inet",
            "aegis_quarantine",
            "output",
            "comment",
            "AEGIS_QUARANTINE_worker-linux_0",
        ),
    ]


@pytest.mark.parametrize(
    "bad_node_id",
    [
        "; calc.exe",
        "node && rm -rf /",
        "node|whoami",
        "node$(id)",
        "node with spaces",
        "",
        "a" * 65,
    ],
)
def test_command_injection_payloads_in_node_id_fail_closed_before_runner(bad_node_id: str) -> None:
    invoked: list[Sequence[str]] = []

    def spy_runner(argv: Sequence[str]) -> CommandResult:
        invoked.append(argv)
        return CommandResult(returncode=0)

    with pytest.raises(ValueError, match="REVOKER_INVALID_IDENTIFIER"):
        OsFirewallLeaseRevoker({bad_node_id: ["198.51.100.1"]}, command_runner=spy_runner)

    valid_revoker = OsFirewallLeaseRevoker(
        {"safe-node": ["198.51.100.1"]},
        dry_run=False,
        command_runner=spy_runner,
    )
    with pytest.raises(ValueError, match="REVOKER_INVALID_IDENTIFIER"):
        valid_revoker.revoke_node_leases("tenant-a", bad_node_id, 2)
    assert invoked == []


@pytest.mark.parametrize("bad_cidr", ["999.999.1.1", "10.0.0.1;whoami", "not-an-ip", ""])
def test_invalid_ip_or_cidr_fails_closed(bad_cidr: str) -> None:
    with pytest.raises(ValueError, match="REVOKER_INVALID_IP_CIDR"):
        OsFirewallLeaseRevoker({"worker-1": [bad_cidr]})


def test_nonzero_runner_exit_fails_closed_without_leaking_stderr() -> None:
    def failing_runner(_argv: Sequence[str]) -> CommandResult:
        return CommandResult(returncode=1, stderr="SENSITIVE_HOST_DETAIL_DO_NOT_LEAK")

    revoker = OsFirewallLeaseRevoker(
        {"worker-1": ["198.51.100.5"]},
        dry_run=False,
        command_runner=failing_runner,
    )
    with pytest.raises(RuntimeError, match="REVOKER_COMMAND_NONZERO_EXIT") as exc_info:
        revoker.revoke_node_leases("default", "worker-1", 2)

    assert "SENSITIVE_HOST_DETAIL_DO_NOT_LEAK" not in str(exc_info.value)
    assert revoker.audit_events[-1].status == "FAILED"


def test_default_command_runner_enforces_shell_false(monkeypatch: pytest.MonkeyPatch) -> None:
    observed: list[dict[str, object]] = []

    class FakeCompleted:
        returncode = 0

    def fake_run(cmd, **kwargs):
        observed.append({"cmd": cmd, "shell": kwargs.get("shell")})
        return FakeCompleted()

    monkeypatch.setattr("aegis_firewall.mesh.os_revoker.subprocess.run", fake_run)
    revoker = OsFirewallLeaseRevoker({"worker-1": ["198.51.100.8"]}, dry_run=False)
    revoker.revoke_node_leases("default", "worker-1", 1)

    assert len(observed) == 1
    assert isinstance(observed[0]["cmd"], list)
    assert observed[0]["shell"] is False
