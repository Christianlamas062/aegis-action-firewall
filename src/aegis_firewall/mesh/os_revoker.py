"""Fail-closed OS firewall `LeaseRevoker` for Windows (`netsh`) and Linux (`nftables`)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import ipaddress
import re
import subprocess
from typing import Callable, Literal, Mapping, Sequence

BackendType = Literal["windows_netsh", "linux_nftables"]

_VALID_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_VALID_BACKENDS = frozenset({"windows_netsh", "linux_nftables"})


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Normalized subprocess exit outcome from `command_runner`."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


CommandRunner = Callable[[Sequence[str]], CommandResult]


@dataclass(frozen=True, slots=True)
class RevokerAuditEvent:
    """Immutable audit record of planned or executed OS firewall quarantine actions."""

    action: str
    tenant_id: str
    node_id: str
    epoch: int | None
    approval_id: str | None
    reason: str
    dry_run: bool
    commands: tuple[tuple[str, ...], ...]
    status: str


def _validate_identifier(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _VALID_ID_RE.fullmatch(value):
        raise ValueError(f"REVOKER_INVALID_IDENTIFIER:{field_name}")
    return value


def _validate_cidrs(addrs: Sequence[str]) -> tuple[str, ...]:
    if not addrs:
        raise ValueError("REVOKER_EMPTY_ENDPOINT_LIST")
    validated: list[str] = []
    for raw in addrs:
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError("REVOKER_INVALID_IP_CIDR")
        try:
            net = ipaddress.ip_network(raw.strip(), strict=False)
        except ValueError as exc:
            raise ValueError("REVOKER_INVALID_IP_CIDR") from exc
        validated.append(str(net))
    return tuple(validated)


def _default_command_runner(argv: Sequence[str]) -> CommandResult:
    proc = subprocess.run(
        list(argv),
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        timeout=10.0,
    )
    return CommandResult(
        returncode=int(proc.returncode),
        stdout="",
        stderr="",
    )


def _build_rule_name(node_id: str, index: int) -> str:
    base = f"AEGIS_QUARANTINE_{node_id}_{index}"
    if len(base) <= 64 and _VALID_ID_RE.fullmatch(base):
        return base
    digest_suffix = hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:12]
    compact = f"AEGIS_QUARANTINE_{node_id[:28]}_{digest_suffix}_{index}"
    if not _VALID_ID_RE.fullmatch(compact):
        raise ValueError("REVOKER_INVALID_IDENTIFIER:rule_name")
    return compact


class OsFirewallLeaseRevoker:
    """Strict argv-only `LeaseRevoker` blocking or restoring quarantined node endpoints."""

    def __init__(
        self,
        node_endpoints: Mapping[str, Sequence[str]],
        *,
        backend: BackendType = "windows_netsh",
        dry_run: bool = True,
        command_runner: CommandRunner | None = None,
    ) -> None:
        if backend not in _VALID_BACKENDS:
            raise ValueError("REVOKER_UNSUPPORTED_BACKEND")

        validated_map: dict[str, tuple[str, ...]] = {}
        for key, addrs in node_endpoints.items():
            if not isinstance(key, str) or not key:
                raise ValueError("REVOKER_INVALID_IDENTIFIER:endpoint_key")
            if ":" in key:
                tenant_part, node_part = key.split(":", 1)
                _validate_identifier(tenant_part, "tenant_id")
                _validate_identifier(node_part, "node_id")
            else:
                _validate_identifier(key, "node_id")
            validated_map[key] = _validate_cidrs(addrs)

        self.backend: BackendType = backend
        self.dry_run: bool = bool(dry_run)
        self._node_endpoints = validated_map
        self._command_runner = (
            command_runner if command_runner is not None else _default_command_runner
        )
        self._audit_events: list[RevokerAuditEvent] = []

    @property
    def audit_events(self) -> tuple[RevokerAuditEvent, ...]:
        """Return immutable snapshot of recorded quarantine/restore command audits."""
        return tuple(self._audit_events)

    def _resolve_endpoints(self, tenant_id: str, node_id: str) -> tuple[str, ...]:
        composite_key = f"{tenant_id}:{node_id}"
        if composite_key in self._node_endpoints:
            return self._node_endpoints[composite_key]
        if node_id in self._node_endpoints:
            return self._node_endpoints[node_id]
        raise KeyError(f"REVOKER_UNKNOWN_NODE:{node_id}")

    def _build_block_commands(
        self,
        node_id: str,
        cidrs: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        commands: list[tuple[str, ...]] = []
        for idx, raw_cidr in enumerate(cidrs):
            net = ipaddress.ip_network(raw_cidr, strict=False)
            cidr = str(net)
            rule_name = _build_rule_name(node_id, idx)
            if self.backend == "windows_netsh":
                commands.append(
                    (
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        f"name={rule_name}",
                        "dir=out",
                        "action=block",
                        f"remoteip={cidr}",
                    )
                )
            else:
                family = "ip6" if net.version == 6 else "ip"
                commands.append(
                    (
                        "nft",
                        "add",
                        "rule",
                        "inet",
                        "aegis_quarantine",
                        "output",
                        family,
                        "daddr",
                        cidr,
                        "drop",
                        "comment",
                        rule_name,
                    )
                )
        return tuple(commands)

    def _build_restore_commands(
        self,
        node_id: str,
        cidrs: tuple[str, ...],
    ) -> tuple[tuple[str, ...], ...]:
        commands: list[tuple[str, ...]] = []
        for idx, raw_cidr in enumerate(cidrs):
            ipaddress.ip_network(raw_cidr, strict=False)
            rule_name = _build_rule_name(node_id, idx)
            if self.backend == "windows_netsh":
                commands.append(
                    (
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "delete",
                        "rule",
                        f"name={rule_name}",
                    )
                )
            else:
                commands.append(
                    (
                        "nft",
                        "delete",
                        "rule",
                        "inet",
                        "aegis_quarantine",
                        "output",
                        "comment",
                        rule_name,
                    )
                )
        return tuple(commands)

    def _execute_commands(self, commands: tuple[tuple[str, ...], ...]) -> str:
        if self.dry_run:
            return "DRY_RUN_PLANNED"
        for argv in commands:
            try:
                result = self._command_runner(argv)
            except Exception as exc:
                raise RuntimeError("REVOKER_COMMAND_EXECUTION_ERROR") from exc
            if int(result.returncode) != 0:
                raise RuntimeError("REVOKER_COMMAND_NONZERO_EXIT")
        return "EXECUTED"

    def revoke_node_leases(
        self,
        tenant_id: str,
        node_id: str | int,
        epoch: int | str = 1,
        reason: str = "",
    ) -> None:
        """Apply egress firewall block rules for a quarantined node (`LeaseRevoker` protocol).

        Supports both `(tenant_id, node_id, epoch[, reason])` from `LeaseRevoker` and
        the shorthand `(node_id, epoch[, reason])`.
        """
        if isinstance(node_id, int) and not isinstance(node_id, bool):
            actual_tenant = "default"
            actual_node = _validate_identifier(str(tenant_id), "node_id")
            actual_epoch = int(node_id)
            actual_reason = str(epoch) if reason == "" and isinstance(epoch, str) else reason
        else:
            actual_tenant = _validate_identifier(str(tenant_id), "tenant_id")
            actual_node = _validate_identifier(str(node_id), "node_id")
            actual_epoch = int(epoch)
            actual_reason = str(reason)

        cidrs = self._resolve_endpoints(actual_tenant, actual_node)
        commands = self._build_block_commands(actual_node, cidrs)
        try:
            status = self._execute_commands(commands)
        except RuntimeError:
            self._audit_events.append(
                RevokerAuditEvent(
                    action="REVOKE_NODE_LEASES",
                    tenant_id=actual_tenant,
                    node_id=actual_node,
                    epoch=actual_epoch,
                    approval_id=None,
                    reason=actual_reason,
                    dry_run=self.dry_run,
                    commands=commands,
                    status="FAILED",
                )
            )
            raise

        self._audit_events.append(
            RevokerAuditEvent(
                action="REVOKE_NODE_LEASES",
                tenant_id=actual_tenant,
                node_id=actual_node,
                epoch=actual_epoch,
                approval_id=None,
                reason=actual_reason,
                dry_run=self.dry_run,
                commands=commands,
                status=status,
            )
        )

    def restore_node_access(
        self,
        tenant_id: str,
        node_id: str,
        approval_id: str | None = None,
    ) -> None:
        """Remove quarantine block rules after HITL `release_quarantine`.

        Supports both `(tenant_id, node_id, approval_id)` and `(node_id, approval_id)`.
        """
        if approval_id is None:
            actual_tenant = "default"
            actual_node = _validate_identifier(str(tenant_id), "node_id")
            actual_approval = _validate_identifier(str(node_id), "approval_id")
        else:
            actual_tenant = _validate_identifier(str(tenant_id), "tenant_id")
            actual_node = _validate_identifier(str(node_id), "node_id")
            actual_approval = _validate_identifier(str(approval_id), "approval_id")

        cidrs = self._resolve_endpoints(actual_tenant, actual_node)
        commands = self._build_restore_commands(actual_node, cidrs)
        try:
            status = self._execute_commands(commands)
        except RuntimeError:
            self._audit_events.append(
                RevokerAuditEvent(
                    action="RESTORE_NODE_ACCESS",
                    tenant_id=actual_tenant,
                    node_id=actual_node,
                    epoch=None,
                    approval_id=actual_approval,
                    reason="HITL_RELEASE",
                    dry_run=self.dry_run,
                    commands=commands,
                    status="FAILED",
                )
            )
            raise

        self._audit_events.append(
            RevokerAuditEvent(
                action="RESTORE_NODE_ACCESS",
                tenant_id=actual_tenant,
                node_id=actual_node,
                epoch=None,
                approval_id=actual_approval,
                reason="HITL_RELEASE",
                dry_run=self.dry_run,
                commands=commands,
                status=status,
            )
        )
