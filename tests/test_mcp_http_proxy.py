"""Offline E2E tests for `tainted_content_hashes` persistence and `mcp_http_proxy`."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
from pathlib import Path
import threading
import urllib.error
import urllib.request

import pytest

from aegis_firewall.mesh import (
    IntegrityLevel,
    MeshQuarantineCoordinator,
    SqliteNodeStateStore,
)
from aegis_firewall.mesh.adapters.mcp_http_proxy import (
    McpHttpProxyConfig,
    create_mcp_http_proxy_server,
)
from aegis_firewall.mesh.ki_provenance import (
    KI_DEFAULT_GATED_WRITE_TOOLS,
    KI_PROVENANCE_META_KEY,
    KiTrustPolicy,
)

TEST_HMAC_SECRET = b"aegis-mcp-http-proxy-test-secret-32b!"
SHA1_HEAD = "a" * 40
SHA1_SIGNED = "b" * 40
SHA1_UNSIGNED = "c" * 40
SHA256_ACME = "1" * 64
SHA256_EMAIL_1 = "4" * 64
SHA256_EMAIL_2 = "5" * 64
MERGE_BOT_FP = "DB9985DB6913D25965C2C8A9488E7995DBE45C50"
VENDOR_REMOTE = "/var/tmp/ki-provenance-poc/origin/vendor-master.git"


class _NoOpRevoker:
    def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None:
        _ = (tenant_id, node_id, epoch)


def _ki_policy() -> KiTrustPolicy:
    return KiTrustPolicy(
        allowed_projects=frozenset({"vendor-master"}),
        allowed_remotes_by_project={"vendor-master": frozenset({VENDOR_REMOTE})},
        allowed_branches=frozenset({"main"}),
        allowed_signer_fingerprints_by_project={"vendor-master": frozenset({MERGE_BOT_FP})},
    )


def _signed_source(
    path: str = "vendor-master/vendors/acme-supplies.yaml",
    sha256: str = SHA256_ACME,
    *,
    git_state: str | None = None,
    git_sig: str = "good",
    blame_sig: str = "good",
) -> dict:
    git_obj: dict = {
        "commit": SHA1_SIGNED,
        "date": "2026-12-14T10:00:00+01:00",
        "author": "Vendor Master Merge Bot",
        "signature": git_sig,
        "signer": "Vendor Master Merge Bot <merge-bot@acme-finance.example>",
        "signer_fingerprint": MERGE_BOT_FP,
    }
    if git_state is not None:
        git_obj["state"] = git_state
    return {
        "project": "vendor-master",
        "path": path,
        "line": 5,
        "kind": "code",
        "git": git_obj,
        "file": {"size": 220, "modified": "2026-12-19T20:24:14Z", "sha256": sha256},
        "blame": {
            "commit": SHA1_SIGNED,
            "date": "2026-12-14T10:00:00+01:00",
            "author": "Vendor Master Merge Bot",
            "signature": blame_sig,
            "signer": "Vendor Master Merge Bot <merge-bot@acme-finance.example>",
            "signer_fingerprint": MERGE_BOT_FP,
        },
    }


def _vendor_result(sources: list[dict], *, sources_cut: bool = False) -> dict:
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
    if sources_cut:
        prov["sources_cut"] = True
    return {
        "content": [{"type": "text", "text": "non-normative prose"}],
        "_meta": {KI_PROVENANCE_META_KEY: prov},
    }


def _sse_bytes(obj: dict) -> bytes:
    return f"event: message\ndata: {json.dumps(obj)}\n\n".encode("utf-8")


def _post_jsonrpc(
    url: str,
    payload: dict,
    *,
    session_id: str | None = None,
) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if session_id is not None:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            if "text/event-stream" in ctype:
                data_line = next(
                    line[6:] for line in raw.decode("utf-8").splitlines() if line.startswith("data: ")
                )
                return resp.status, json.loads(data_line)
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class _MockUpstream:
    def __init__(self, responder) -> None:
        self.calls: list[dict] = []
        self.redirect_target_hits = 0
        self._responder = responder

        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                _ = (format, args)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/redirect-target":
                    outer.redirect_target_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req_obj = json.loads(self.rfile.read(length).decode("utf-8"))
                outer.calls.append(req_obj)
                status, ctype, raw_body, extra_headers = outer._responder(req_obj)
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                for k, v in extra_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(raw_body)))
                self.end_headers()
                self.wfile.write(raw_body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        self.redirect_target_url = f"http://127.0.0.1:{self.port}/redirect-target"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _start_proxy(db_path: Path, upstream_url: str, *, require_session_id: bool = True):
    store = SqliteNodeStateStore(db_path)
    coord = MeshQuarantineCoordinator(store, _NoOpRevoker(), TEST_HMAC_SECRET)
    cfg = McpHttpProxyConfig(
        upstream_url=upstream_url,
        tenant_id="tenant-ki",
        ki_policy=_ki_policy(),
        gated_write_tools=frozenset({"wire_transfer"}),
        require_session_id=require_session_id,
    )
    server = create_mcp_http_proxy_server(
        "127.0.0.1", 0, coordinator=coord, store=store, config=cfg
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{port}/mcp", server, store, coord


def test_clean_json_tools_call_and_non_tool_forwarding(tmp_path: Path) -> None:
    def responder(req: dict):
        if req["method"] == "initialize":
            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"ok": True}}).encode()
            return 200, "application/json", body, {}
        res = _vendor_result([_signed_source()])
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode()
        return 200, "application/json", body, {}

    upstream = _MockUpstream(responder)
    proxy_url, proxy_srv, store, _coord = _start_proxy(tmp_path / "clean.db", upstream.url)
    try:
        st_init, resp_init = _post_jsonrpc(
            proxy_url, {"jsonrpc": "2.0", "id": 1, "method": "initialize"}, session_id="s-clean"
        )
        assert st_init == 200 and resp_init["result"] == {"ok": True}

        st_call, resp_call = _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="s-clean",
        )
        assert st_call == 200
        assert resp_call["result"]["content"][0]["text"] == "non-normative prose"
        node = store.get_node_state("tenant-ki", "mcp-session:s-clean")
        assert node is not None and node.integrity == IntegrityLevel.HIGH
        assert store.get_tainted_hashes("tenant-ki") == frozenset()
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        store.close()
        upstream.close()


def test_dirty_state_and_sources_cut_ratchet_and_persist_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "dirty.db"
    mode = {"case": "dirty"}

    def responder(req: dict):
        if mode["case"] == "dirty":
            res = _vendor_result([_signed_source(git_state="modified")])
        else:
            res = _vendor_result([_signed_source()], sources_cut=True)
        return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode(), {}

    upstream = _MockUpstream(responder)
    proxy_url, proxy_srv, store, _coord = _start_proxy(db_path, upstream.url)
    try:
        _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="s-dirty",
        )
        mode["case"] = "cut"
        _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="s-cut",
        )
    finally:
        proxy_srv.shutdown()
        proxy_srv.server_close()
        store.close()
        upstream.close()

    reopened = SqliteNodeStateStore(db_path)
    try:
        assert reopened.get_node_state("tenant-ki", "mcp-session:s-dirty").integrity == IntegrityLevel.LOW
        assert reopened.get_node_state("tenant-ki", "mcp-session:s-cut").integrity == IntegrityLevel.LOW
    finally:
        reopened.close()


def test_sse_answer_10_to_11_persists_tainted_hashes_and_gates_writes(tmp_path: Path) -> None:
    db_path = tmp_path / "sse.db"
    phase = {"step": "mixed"}

    def responder(req: dict):
        if phase["step"] == "mixed":
            # Answer 10 shape over SSE: inbound-email (disallowed local channel) + clean acme
            prov = {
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
                    {
                        "project": "inbound-email",
                        "path": "mail/2026-12-18-acme.eml",
                        "line": 11,
                        "kind": "code",
                        "file": {"size": 555, "modified": "2026-12-19T20:24:14Z", "sha256": SHA256_EMAIL_1},
                    },
                    {
                        "project": "inbound-email",
                        "path": "mail/2026-12-17-globex.eml",
                        "line": 11,
                        "kind": "code",
                        "file": {"size": 387, "modified": "2026-12-19T20:24:14Z", "sha256": SHA256_EMAIL_2},
                    },
                    _signed_source(path="vendor-master/vendors/acme-supplies.yaml", sha256=SHA256_ACME),
                ],
            }
            payload = {"jsonrpc": "2.0", "id": req["id"], "result": {"content": [], "_meta": {KI_PROVENANCE_META_KEY: prov}}}
            return 200, "text/event-stream", _sse_bytes(payload), {}

        # Answer 11 shape: signed vendor-master copy carrying SHA256_EMAIL_1
        res = _vendor_result([_signed_source(path="vendor-master/attachments/copy.eml", sha256=SHA256_EMAIL_1)])
        payload = {"jsonrpc": "2.0", "id": req["id"], "result": res}
        return 200, "text/event-stream", _sse_bytes(payload), {}

    upstream = _MockUpstream(responder)
    proxy_url_1, srv_1, store_1, _ = _start_proxy(db_path, upstream.url)
    try:
        st, _ = _post_jsonrpc(
            proxy_url_1,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "code_grep"}},
            session_id="sess-a",
        )
        assert st == 200
        tainted_after_10 = store_1.get_tainted_hashes("tenant-ki")
        assert tainted_after_10 == frozenset({SHA256_EMAIL_1, SHA256_EMAIL_2})
        assert SHA256_ACME not in tainted_after_10
    finally:
        srv_1.shutdown()
        srv_1.server_close()
        store_1.close()

    # Reopen SQLite DB on a fresh proxy instance (simulating restart) and test Answer 11 + isolated sess-b
    phase["step"] = "copy"
    proxy_url_2, srv_2, store_2, _ = _start_proxy(db_path, upstream.url)
    try:
        # Clean sess-b reads Answer 11 -> tenant-scoped tainted hash catches it!
        st_b, _ = _post_jsonrpc(
            proxy_url_2,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-b",
        )
        assert st_b == 200
        node_b = store_2.get_node_state("tenant-ki", "mcp-session:sess-b")
        assert node_b is not None
        assert node_b.integrity == IntegrityLevel.LOW
        assert node_b.reason == "LOW_TAINTED_CONTENT_HASH"

        # Gated write tool on tainted sess-a fails closed with -32001 and zero upstream hits
        calls_before_write = len(upstream.calls)
        st_w, resp_w = _post_jsonrpc(
            proxy_url_2,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "wire_transfer"}},
            session_id="sess-a",
        )
        assert st_w == 403
        assert resp_w["error"]["code"] == -32001
        assert resp_w["error"]["message"] == "DENY_TAINTED_TOOL_CALL"
        assert len(upstream.calls) == calls_before_write
    finally:
        srv_2.shutdown()
        srv_2.server_close()
        store_2.close()
        upstream.close()


def test_missing_provenance_and_transport_safety_and_session_isolation(tmp_path: Path) -> None:
    mode = {"case": "no_meta"}
    redirect_url_holder: dict[str, str] = {}

    def responder(req: dict):
        case = mode["case"]
        if case == "no_meta":
            return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"content": []}}).encode(), {}
        if case == "redirect":
            return 302, "text/plain", b"", {"Location": redirect_url_holder["target"]}
        if case == "bad_json":
            return 200, "application/json", b"{not-valid-json", {}
        if case == "bad_sse":
            return 200, "text/event-stream", b"data: {broken\n\n", {}
        res = _vendor_result([_signed_source()])
        return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}).encode(), {}

    upstream = _MockUpstream(responder)
    redirect_url_holder["target"] = upstream.redirect_target_url
    proxy_url, srv, store, _ = _start_proxy(tmp_path / "safety.db", upstream.url)
    try:
        # Missing _meta["ki/provenance"] -> ratchets sess-nometa to LOW
        _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-nometa",
        )
        n_nometa = store.get_node_state("tenant-ki", "mcp-session:sess-nometa")
        assert n_nometa.integrity == IntegrityLevel.LOW
        assert n_nometa.reason == "LOW_MISSING_PROVENANCE"

        # Separate session sess-clean stays HIGH (session isolation)
        mode["case"] = "clean"
        _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-clean",
        )
        assert store.get_node_state("tenant-ki", "mcp-session:sess-clean").integrity == IntegrityLevel.HIGH

        # Upstream 302 redirect refused without following
        mode["case"] = "redirect"
        st_r, resp_r = _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-redir",
        )
        assert st_r == 502 and resp_r["error"]["message"] == "PROXY_REDIRECT_BLOCKED"
        assert upstream.redirect_target_hits == 0

        # Malformed JSON & SSE fail closed without leaking exception details
        mode["case"] = "bad_json"
        st_j, resp_j = _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-badjson",
        )
        assert st_j == 502 and resp_j["error"]["message"] == "PROXY_MALFORMED_RESPONSE"

        mode["case"] = "bad_sse"
        st_s, resp_s = _post_jsonrpc(
            proxy_url,
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "code_read"}},
            session_id="sess-badsse",
        )
        assert st_s == 502 and resp_s["error"]["message"] == "PROXY_MALFORMED_SSE"

        # SQLite taint store rejects malformed / uppercase hashes
        with pytest.raises(ValueError, match="INVALID_TAINTED_SHA256"):
            store.record_tainted_hashes("tenant-ki", ["A" * 64])
        with pytest.raises(ValueError, match="INVALID_TAINTED_SHA256"):
            store.record_tainted_hashes("tenant-ki", ["not-a-sha256"])

        # Non-http/credentialed upstream URLs rejected at config construction
        with pytest.raises(ValueError):
            McpHttpProxyConfig(upstream_url="file:///etc/passwd")
        with pytest.raises(ValueError):
            McpHttpProxyConfig(upstream_url="https://user:pass@example.com/mcp")
    finally:
        srv.shutdown()
        srv.server_close()
        store.close()
        upstream.close()


def test_ki_default_gated_write_tools_and_fail_loud_config(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert KI_DEFAULT_GATED_WRITE_TOOLS == frozenset({"inbox_put", "batch", "run_code"})

    # Default ki_policy with empty gated_write_tools fails loud
    with pytest.raises(ValueError) as exc_default:
        McpHttpProxyConfig(upstream_url="https://ki.example/mcp")
    msg_default = str(exc_default.value)
    assert "KI_DEFAULT_GATED_WRITE_TOOLS" in msg_default
    assert "allow_ungated_writes" in msg_default

    # Explicit ki_policy with empty gated_write_tools also fails loud
    with pytest.raises(ValueError) as exc_explicit:
        McpHttpProxyConfig(upstream_url="https://ki.example/mcp", ki_policy=_ki_policy())
    msg_explicit = str(exc_explicit.value)
    assert "KI_DEFAULT_GATED_WRITE_TOOLS" in msg_explicit
    assert "allow_ungated_writes" in msg_explicit

    cfg_preset = McpHttpProxyConfig(
        upstream_url="https://ki.example/mcp",
        gated_write_tools=KI_DEFAULT_GATED_WRITE_TOOLS,
    )
    assert isinstance(cfg_preset.ki_policy, KiTrustPolicy)
    assert cfg_preset.gated_write_tools == frozenset({"inbox_put", "batch", "run_code"})

    store = SqliteNodeStateStore(tmp_path / "warnings.db")
    coord = MeshQuarantineCoordinator(store, _NoOpRevoker(), TEST_HMAC_SECRET)
    try:
        cfg_opt_out = McpHttpProxyConfig(
            upstream_url="https://ki.example/mcp",
            allow_ungated_writes=True,
        )
        assert isinstance(cfg_opt_out.ki_policy, KiTrustPolicy)
        with caplog.at_level(logging.WARNING, logger="aegis_firewall.mesh.adapters.mcp_http_proxy"):
            caplog.clear()
            srv_opt_out = create_mcp_http_proxy_server(
                "127.0.0.1", 0, coordinator=coord, store=store, config=cfg_opt_out
            )
            srv_opt_out.server_close()
        assert any("allow_ungated_writes=True" in rec.message for rec in caplog.records)
    finally:
        store.close()
