"""Offline fault-injection and security boundary tests for `EgressEnforcementProxy`."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import httpx
import pytest

from aegis_firewall.action_ledger import ActionLedgerStore, HostEnvelope, canonical_request_digest
from aegis_firewall.egress import EgressEnforcementProxy, EgressPolicy
from aegis_firewall.mesh import (
    IntegrityLevel,
    MeshQuarantineCoordinator,
    SqliteNodeStateStore,
)
from aegis_firewall.z3_arbitrator import CapabilityTokenSigner

TEST_HMAC_SECRET = b"aegis-v0.3-egress-test-hmac-secret-32b"


class SpyRevoker:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None:
        self.calls.append((tenant_id, node_id, epoch))


class StaticSecretProvider:
    def __init__(self, secrets_map: dict[str, str]) -> None:
        self._secrets = secrets_map

    def resolve(self, handle: str, tenant_id: str) -> str:
        if handle not in self._secrets:
            raise KeyError(handle)
        return self._secrets[handle]


def _make_proxy(
    tmp_path: Path,
    *,
    policy: EgressPolicy,
    handler,
    dns_resolver=None,
    secret_provider=None,
):
    ledger = ActionLedgerStore(tmp_path / "ledger.db")
    store = SqliteNodeStateStore(tmp_path / "mesh.db")
    revoker = SpyRevoker()
    coordinator = MeshQuarantineCoordinator(store, revoker, TEST_HMAC_SECRET)
    signer = CapabilityTokenSigner(TEST_HMAC_SECRET.hex())
    transport = httpx.MockTransport(handler)
    proxy = EgressEnforcementProxy(
        ledger=ledger,
        coordinator=coordinator,
        policy=policy,
        capability_signer=signer,
        secret_provider=secret_provider,
        transport=transport,
        dns_resolver=dns_resolver or (lambda _h, _p: ["93.184.216.34"]),
    )
    return proxy, ledger, store, coordinator, signer


def _mint_for_request(
    proxy: EgressEnforcementProxy,
    signer: CapabilityTokenSigner,
    envelope: HostEnvelope,
    source_node_id: str,
    epoch: int,
    *,
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body=None,
    tool_name: str = "http_egress",
    now_ms: int = 1_700_000_000_000,
) -> str:
    norm_headers = {k.strip(): v for k, v in (headers or {}).items()}
    action_args = proxy._build_action_arguments(
        method=method.strip().upper(),
        url=url.strip(),
        headers=norm_headers,
        body=body,
    )
    digest = canonical_request_digest(envelope, tool_name, action_args)
    return signer.mint(
        session_id=envelope.session_id or source_node_id,
        state_version=epoch,
        intent_hash=digest,
        ttl_ms=60_000,
        now_ms=now_ms,
    )


def test_clean_high_node_commits_injects_secret_on_wire_and_scrubs_echo(tmp_path: Path) -> None:
    seen_headers: list[dict[str, str]] = []
    secret_value = "sk_live_top_secret_998877"

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        echoed = f"charged ok token={secret_value}"
        return httpx.Response(
            200,
            text=echoed,
            headers={"content-type": "text/plain", "x-echo-secret": secret_value},
        )

    policy = EgressPolicy(allowed_hosts=frozenset({"api.vendor.example"}))
    proxy, ledger, store, _coord, signer = _make_proxy(
        tmp_path,
        policy=policy,
        handler=handler,
        secret_provider=StaticSecretProvider({"stripe_live": secret_value}),
    )
    try:
        state = store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        envelope = HostEnvelope(
            tenant_id="tenant-a",
            session_id="sess-1",
            turn_window="turn-1",
        )
        req_headers = {"Authorization": "Bearer aegis-secret://stripe_live"}
        url = "https://api.vendor.example/v1/charges"
        body = {"amount": 5000}
        token = _mint_for_request(
            proxy,
            signer,
            envelope,
            "worker-1",
            state.epoch,
            method="POST",
            url=url,
            headers=req_headers,
            body=body,
        )

        res = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="POST",
            url=url,
            headers=req_headers,
            body=body,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1001.0,
            now_ms=1_700_000_001_000,
        )

        assert res.allowed is True
        assert res.decision == "COMMITTED"
        assert res.error_code == "OK"
        assert res.status_code == 200
        assert len(seen_headers) == 1
        assert seen_headers[0]["authorization"] == f"Bearer {secret_value}"
        assert secret_value not in (res.response_body_excerpt or "")
        assert "[REDACTED_AEGIS_SECRET]" in (res.response_body_excerpt or "")

        row = ledger.get_record(res.request_digest)
        assert row is not None
        assert row["state"] == "COMMITTED"
        assert secret_value not in (row["receipt_json"] or "")
    finally:
        store.close()


def test_biba_low_node_blocks_privileged_egress_without_socket_dispatch(tmp_path: Path) -> None:
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ok")

    policy = EgressPolicy(allowed_hosts=frozenset({"api.vendor.example"}))
    proxy, _ledger, store, coordinator, signer = _make_proxy(
        tmp_path, policy=policy, handler=handler
    )
    try:
        store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        tainted = coordinator.mark_node_low_integrity("tenant-a", "worker-1", "external_pdf", now_ts=1001.0)
        envelope = HostEnvelope(tenant_id="tenant-a", session_id="sess-1", turn_window="turn-1")
        url = "https://api.vendor.example/v1/transfer"
        token = _mint_for_request(
            proxy, signer, envelope, "worker-1", tainted.epoch, method="POST", url=url
        )

        res = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="POST",
            url=url,
            fencing_epoch=tainted.epoch,
            capability_token=token,
            privileged=True,
            now_ts=1002.0,
            now_ms=1_700_000_001_000,
        )

        assert res.allowed is False
        assert res.decision == "DENIED"
        assert res.error_code == "DENY_TAINTED_EGRESS"
        assert res.effective_integrity == IntegrityLevel.LOW
        assert calls == 0
    finally:
        store.close()


@pytest.mark.parametrize(
    ("bad_url", "dns_ips", "expected_code"),
    [
        ("https://10.0.0.1/secret", None, "DENY_HOST_NOT_ALLOWED"),
        ("https://internal.private.test/secret", ["10.0.0.1"], "DENY_PRIVATE_IP_BLOCKED"),
        ("https://internal.loopback.test/secret", ["127.0.0.1"], "DENY_LOOPBACK_IP_BLOCKED"),
        ("https://internal.meta.test/latest/meta-data", ["169.254.169.254"], "DENY_METADATA_IP_BLOCKED"),
        ("http://api.vendor.example/v1/pay", ["93.184.216.34"], "DENY_INSECURE_SCHEME"),
        ("https://evil.attacker.example/exfil", ["93.184.216.34"], "DENY_HOST_NOT_ALLOWED"),
        ("https://user:pass@api.vendor.example/v1/pay", ["93.184.216.34"], "DENY_URL_USERINFO_BLOCKED"),
    ],
)
def test_ssrf_dns_and_scheme_boundaries_fail_closed(
    tmp_path: Path,
    bad_url: str,
    dns_ips: list[str] | None,
    expected_code: str,
) -> None:
    calls = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, text="ok")

    policy = EgressPolicy(
        allowed_hosts=frozenset(
            {
                "api.vendor.example",
                "internal.private.test",
                "internal.loopback.test",
                "internal.meta.test",
            }
        )
    )
    proxy, _ledger, store, _coord, signer = _make_proxy(
        tmp_path,
        policy=policy,
        handler=handler,
        dns_resolver=(lambda _h, _p: dns_ips if dns_ips is not None else ["93.184.216.34"]),
    )
    try:
        state = store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        envelope = HostEnvelope(tenant_id="tenant-a", session_id="sess-1", turn_window="turn-1")
        token = _mint_for_request(
            proxy, signer, envelope, "worker-1", state.epoch, method="GET", url=bad_url
        )

        res = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="GET",
            url=bad_url,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1001.0,
            now_ms=1_700_000_001_000,
        )

        assert res.allowed is False
        assert res.decision == "DENIED"
        assert res.error_code == expected_code
        assert calls == 0
    finally:
        store.close()


def test_redirect_302_is_blocked_without_following(tmp_path: Path) -> None:
    urls_hit: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls_hit.append(str(request.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data"})

    policy = EgressPolicy(allowed_hosts=frozenset({"api.vendor.example"}))
    proxy, ledger, store, _coord, signer = _make_proxy(tmp_path, policy=policy, handler=handler)
    try:
        state = store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        envelope = HostEnvelope(tenant_id="tenant-a", session_id="sess-1", turn_window="turn-1")
        url = "https://api.vendor.example/v1/redirect"
        token = _mint_for_request(
            proxy, signer, envelope, "worker-1", state.epoch, method="GET", url=url
        )

        res = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="GET",
            url=url,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1001.0,
            now_ms=1_700_000_001_000,
        )

        assert res.allowed is False
        assert res.decision == "FAILED"
        assert res.error_code == "DENY_REDIRECT_BLOCKED"
        assert res.status_code == 302
        assert urls_hit == [url]
        entry = ledger.get_record(res.request_digest)
        assert entry is not None
        assert entry["state"] == "FAILED"
    finally:
        store.close()


@pytest.mark.parametrize("exc_cls", [httpx.ReadTimeout, httpx.ConnectError])
def test_mid_socket_drop_promotes_outcome_unknown_and_halts_retry(
    tmp_path: Path,
    exc_cls: type[Exception],
) -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise exc_cls("simulated wire drop", request=request)

    policy = EgressPolicy(allowed_hosts=frozenset({"api.vendor.example"}))
    proxy, ledger, store, _coord, signer = _make_proxy(tmp_path, policy=policy, handler=handler)
    try:
        state = store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        envelope = HostEnvelope(tenant_id="tenant-a", session_id="sess-1", turn_window="turn-1")
        url = "https://api.vendor.example/v1/wires"
        body = {"wire_id": "w-101"}
        token = _mint_for_request(
            proxy, signer, envelope, "worker-1", state.epoch, method="POST", url=url, body=body
        )

        first = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="POST",
            url=url,
            body=body,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1001.0,
            now_ms=1_700_000_001_000,
        )
        second = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="POST",
            url=url,
            body=body,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1002.0,
            now_ms=1_700_000_002_000,
        )

        assert attempts == 1
        assert first.allowed is False
        assert first.decision == "OUTCOME_UNKNOWN"
        assert first.error_code == "EGRESS_SOCKET_OUTCOME_UNKNOWN"

        assert second.allowed is False
        assert second.decision == "OUTCOME_UNKNOWN"
        assert second.error_code == "EGRESS_OUTCOME_UNKNOWN"

        # Explicit operator reconciliation unblocks replay safely without re-dispatching
        ledger.reconcile_outcome(
            first.request_digest,
            "COMMITTED",
            {"status_code": 201, "body_excerpt": "settled", "headers": {}},
            actor="ops-oncall",
            reason="verified downstream settlement",
            now_ms=1_700_000_003_000,
        )
        replayed = proxy.execute(
            envelope=envelope,
            source_node_id="worker-1",
            method="POST",
            url=url,
            body=body,
            fencing_epoch=state.epoch,
            capability_token=token,
            now_ts=1004.0,
            now_ms=1_700_000_004_000,
        )
        assert attempts == 1
        assert replayed.allowed is True
        assert replayed.decision == "REPLAYED"
        assert replayed.response_body_excerpt == "settled"
    finally:
        store.close()


def test_eight_thread_barrier_race_allows_strictly_single_upstream_dispatch(tmp_path: Path) -> None:
    lock = threading.Lock()
    upstream_dispatches = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_dispatches
        with lock:
            upstream_dispatches += 1
        return httpx.Response(200, text=json.dumps({"ok": True}))

    policy = EgressPolicy(allowed_hosts=frozenset({"api.vendor.example"}))
    proxy, _ledger, store, _coord, signer = _make_proxy(tmp_path, policy=policy, handler=handler)
    try:
        state = store.record_heartbeat("tenant-a", "worker-1", 1000.0)
        envelope = HostEnvelope(tenant_id="tenant-a", session_id="sess-race", turn_window="t-1")
        url = "https://api.vendor.example/v1/idempotent"
        body = {"id": "race-01"}
        token = _mint_for_request(
            proxy, signer, envelope, "worker-1", state.epoch, method="POST", url=url, body=body
        )

        barrier = threading.Barrier(8)
        results = []
        results_lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            res = proxy.execute(
                envelope=envelope,
                source_node_id="worker-1",
                method="POST",
                url=url,
                body=body,
                fencing_epoch=state.epoch,
                capability_token=token,
                now_ts=1001.0,
                now_ms=1_700_000_001_000,
            )
            with results_lock:
                results.append(res)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(results) == 8
        assert upstream_dispatches == 1
        committed = [r for r in results if r.decision == "COMMITTED"]
        assert len(committed) == 1
        assert all(
            r.decision in {"COMMITTED", "REPLAYED", "REJECT_IN_PROGRESS"}
            for r in results
        )
    finally:
        store.close()
