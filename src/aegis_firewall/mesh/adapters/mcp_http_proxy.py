"""Pure-stdlib Streamable HTTP MCP-to-MCP proxy enforcing `ki/provenance` on the wire."""

from __future__ import annotations

from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import time
from typing import Any, Mapping
import urllib.error
import urllib.parse
import urllib.request

from ..contracts import IntegrityLevel
from ..coordinator import MeshQuarantineCoordinator
from ..ki_provenance import (
    KI_DEFAULT_GATED_WRITE_TOOLS,
    KiTrustPolicy,
    evaluate_ki_provenance,
)
from ..sqlite_store import SqliteNodeStateStore
from ._common import get_header_case_insensitive

logger = logging.getLogger(__name__)

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
    }
)
_PROXY_ERROR_CODE = -32001


class _RedirectBlockedError(Exception):
    """Raised when an upstream attempts any HTTP 3xx redirect."""


class _BodyTooLargeError(Exception):
    """Raised when request or upstream response exceeds `max_body_bytes`."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler refusing every 3xx response."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        _ = (req, fp, code, msg, headers, newurl)
        raise _RedirectBlockedError("PROXY_REDIRECT_BLOCKED")


def _validate_upstream_url(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("upstream_url must be a non-empty string")
    cleaned = url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError("upstream_url scheme must be http or https")
    if not parsed.hostname:
        raise ValueError("upstream_url must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("upstream_url must not contain credentials")
    return cleaned


@dataclass(frozen=True, slots=True)
class McpHttpProxyConfig:
    """Configuration for the fixed-upstream Streamable HTTP MCP provenance proxy."""

    upstream_url: str
    tenant_id: str = "default"
    ki_policy: KiTrustPolicy = field(default_factory=KiTrustPolicy)
    gated_write_tools: frozenset[str] = field(default_factory=frozenset)
    require_session_id: bool = False
    session_header: str = "Mcp-Session-Id"
    node_id_prefix: str = "mcp-session:"
    default_node_id: str = "mcp-default"
    max_body_bytes: int = 4 * 1024 * 1024
    timeout_s: float = 15.0
    taint_on_tool_error: bool = True
    verified_protected_merges: frozenset[tuple[str, str]] = field(default_factory=frozenset)
    allow_ungated_writes: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "upstream_url", _validate_upstream_url(self.upstream_url))
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        if int(self.max_body_bytes) <= 0:
            raise ValueError("max_body_bytes must be > 0")
        if float(self.timeout_s) <= 0.0:
            raise ValueError("timeout_s must be > 0")
        if not isinstance(self.allow_ungated_writes, bool):
            raise ValueError("allow_ungated_writes must be a bool")
        if not self.gated_write_tools and not self.allow_ungated_writes:
            default_tools = ", ".join(sorted(KI_DEFAULT_GATED_WRITE_TOOLS))
            raise ValueError(
                "McpHttpProxyConfig requires non-empty gated_write_tools "
                f"(e.g. KI_DEFAULT_GATED_WRITE_TOOLS: {default_tools}), "
                "or pass allow_ungated_writes=True to opt out intentionally."
            )


def _jsonrpc_error_bytes(req_id: Any, code: int, message: str) -> bytes:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": int(code), "message": message},
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_sse_json_events(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse SSE `data:` frames into strict JSON-RPC object dicts."""
    text = raw_bytes.decode("utf-8")
    events: list[dict[str, Any]] = []
    data_lines: list[str] = []

    def _flush() -> None:
        if not data_lines:
            return
        joined = "\n".join(data_lines)
        data_lines.clear()
        parsed = json.loads(joined)
        if not isinstance(parsed, dict):
            raise ValueError("SSE event is not a JSON object")
        events.append(parsed)

    for raw_line in text.splitlines():
        if raw_line == "":
            _flush()
            continue
        if raw_line.startswith(":"):
            continue
        if raw_line.startswith("data:"):
            val = raw_line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
    _flush()

    if not events:
        raise ValueError("Empty SSE stream")
    return events


def _read_bounded(stream: Any, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise _BodyTooLargeError("PROXY_BODY_TOO_LARGE")
        chunks.append(chunk)
    return b"".join(chunks)


def _filter_forward_headers(headers: Mapping[str, str], *, extra_drop: frozenset[str] = frozenset()) -> dict[str, str]:
    drop = _HOP_BY_HOP_HEADERS | extra_drop
    # Also drop headers listed in Connection header
    conn_val = get_header_case_insensitive(headers, "Connection")
    if conn_val:
        drop = drop | frozenset(tok.strip().lower() for tok in conn_val.split(",") if tok.strip())
    out: dict[str, str] = {}
    for key, val in headers.items():
        if key.lower() not in drop:
            out[key] = val
    return out


def _forward_upstream(
    *,
    config: McpHttpProxyConfig,
    method: str,
    body: bytes | None,
    req_headers: dict[str, str],
) -> tuple[int, dict[str, str], bytes]:
    forward_headers = _filter_forward_headers(req_headers)
    req = urllib.request.Request(
        config.upstream_url,
        data=body,
        headers=forward_headers,
        method=method,
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=config.timeout_s) as resp:
            status = int(resp.getcode())
            if 300 <= status < 400:
                raise _RedirectBlockedError("PROXY_REDIRECT_BLOCKED")
            resp_headers = _filter_forward_headers(dict(resp.headers.items()))
            raw_resp = _read_bounded(resp, config.max_body_bytes)
            return status, resp_headers, raw_resp
    except urllib.error.HTTPError as err:
        status = int(err.code)
        if 300 <= status < 400:
            raise _RedirectBlockedError("PROXY_REDIRECT_BLOCKED") from None
        resp_headers = _filter_forward_headers(dict(err.headers.items())) if err.headers else {}
        raw_resp = _read_bounded(err, config.max_body_bytes)
        return status, resp_headers, raw_resp


def _parse_response_events(content_type: str, raw_resp: bytes) -> tuple[list[dict[str, Any]] | None, str | None]:
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "application/json":
        try:
            parsed = json.loads(raw_resp.decode("utf-8"))
        except Exception:
            return None, "PROXY_MALFORMED_RESPONSE"
        if not isinstance(parsed, dict):
            return None, "PROXY_MALFORMED_RESPONSE"
        return [parsed], None
    if media_type == "text/event-stream":
        try:
            return _parse_sse_json_events(raw_resp), None
        except Exception:
            return None, "PROXY_MALFORMED_SSE"
    return None, "PROXY_UNSUPPORTED_CONTENT_TYPE"


def create_mcp_http_proxy_server(
    host: str,
    port: int,
    *,
    coordinator: MeshQuarantineCoordinator,
    store: SqliteNodeStateStore,
    config: McpHttpProxyConfig,
) -> ThreadingHTTPServer:
    """Create a threaded pure-stdlib Streamable HTTP MCP proxy server."""
    if not config.gated_write_tools and config.allow_ungated_writes:
        logger.warning(
            "mcp_http_proxy started with KI write gating explicitly disabled "
            "via allow_ungated_writes=True."
        )

    class _ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            logger.debug("mcp_http_proxy: " + format, *args)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            headers: dict[str, str] | None = None,
        ) -> None:
            self.send_response(status)
            out_headers = dict(headers or {})
            out_headers["Content-Length"] = str(len(body))
            out_headers.setdefault("Connection", "close")
            for k, v in out_headers.items():
                if k.lower() != "content-length":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _send_rpc_error(
            self,
            status: int,
            req_id: Any,
            message: str,
            *,
            session_id: str | None = None,
        ) -> None:
            headers = {"Content-Type": "application/json"}
            if session_id:
                headers[config.session_header] = session_id
            self._send_bytes(
                status,
                _jsonrpc_error_bytes(req_id, _PROXY_ERROR_CODE, message),
                headers,
            )

        def _resolve_node_id(self, headers: Mapping[str, str]) -> tuple[str | None, str | None]:
            session_id = get_header_case_insensitive(headers, config.session_header)
            if session_id is None:
                if config.require_session_id:
                    return None, None
                return config.default_node_id, None
            return f"{config.node_id_prefix}{session_id}", session_id

        def _inspect_and_commit(
            self,
            node_id: str,
            events: list[dict[str, Any]],
        ) -> str | None:
            """Evaluate every response event, persist tainted hashes, and ratchet node integrity."""
            now_ts = time.time()
            saw_low = False
            for event in events:
                if "error" in event:
                    if config.taint_on_tool_error:
                        coordinator.mark_node_low_integrity(
                            config.tenant_id,
                            node_id,
                            "LOW_TOOL_ERROR",
                            now_ts=now_ts,
                        )
                        saw_low = True
                    continue

                result = event.get("result")
                if not isinstance(result, Mapping):
                    coordinator.mark_node_low_integrity(
                        config.tenant_id,
                        node_id,
                        "PROXY_MALFORMED_RESPONSE",
                        now_ts=now_ts,
                    )
                    return "PROXY_MALFORMED_RESPONSE"

                if result.get("isError") is True:
                    if config.taint_on_tool_error:
                        coordinator.mark_node_low_integrity(
                            config.tenant_id,
                            node_id,
                            "LOW_TOOL_ERROR",
                            now_ts=now_ts,
                        )
                        saw_low = True
                    continue

                tainted_known = store.get_tainted_hashes(config.tenant_id)
                verdict = evaluate_ki_provenance(
                    result.get("_meta"),
                    config.ki_policy,
                    verified_protected_merges=config.verified_protected_merges,
                    tainted_file_sha256s=tainted_known,
                )
                if verdict.untrusted_file_sha256s:
                    store.record_tainted_hashes(
                        config.tenant_id,
                        verdict.untrusted_file_sha256s,
                        reason_code=verdict.reason_code,
                        source_ref=node_id,
                        now_ts=now_ts,
                    )
                if verdict.integrity_level >= IntegrityLevel.LOW:
                    coordinator.mark_node_low_integrity(
                        config.tenant_id,
                        node_id,
                        verdict.reason_code,
                        now_ts=now_ts,
                    )
                    saw_low = True

            if not saw_low:
                store.record_heartbeat(config.tenant_id, node_id, now_ts)
            return None

        def _handle_post(self) -> None:
            req_id: Any = None
            req_headers = dict(self.headers.items())
            session_id = get_header_case_insensitive(req_headers, config.session_header)

            raw_cl = get_header_case_insensitive(req_headers, "Content-Length")
            if raw_cl is None:
                self._send_rpc_error(411, req_id, "PROXY_LENGTH_REQUIRED", session_id=session_id)
                return
            try:
                content_length = int(raw_cl)
            except ValueError:
                self._send_rpc_error(400, req_id, "PROXY_INVALID_CONTENT_LENGTH", session_id=session_id)
                return
            if content_length < 0 or content_length > config.max_body_bytes:
                self._send_rpc_error(413, req_id, "PROXY_BODY_TOO_LARGE", session_id=session_id)
                return

            raw_req_body = self.rfile.read(content_length)
            if len(raw_req_body) > config.max_body_bytes:
                self._send_rpc_error(413, req_id, "PROXY_BODY_TOO_LARGE", session_id=session_id)
                return

            try:
                rpc_obj = json.loads(raw_req_body.decode("utf-8"))
            except Exception:
                self._send_rpc_error(400, req_id, "PROXY_MALFORMED_REQUEST", session_id=session_id)
                return
            if not isinstance(rpc_obj, dict):
                self._send_rpc_error(400, req_id, "PROXY_MALFORMED_REQUEST", session_id=session_id)
                return

            req_id = rpc_obj.get("id")
            rpc_method = rpc_obj.get("method")
            is_tools_call = rpc_method == "tools/call"

            if not is_tools_call:
                try:
                    status, resp_headers, raw_resp = _forward_upstream(
                        config=config,
                        method="POST",
                        body=raw_req_body,
                        req_headers=req_headers,
                    )
                except _RedirectBlockedError:
                    self._send_rpc_error(502, req_id, "PROXY_REDIRECT_BLOCKED", session_id=session_id)
                    return
                except _BodyTooLargeError:
                    self._send_rpc_error(502, req_id, "PROXY_BODY_TOO_LARGE", session_id=session_id)
                    return
                except Exception as exc:
                    logger.warning("mcp_http_proxy upstream error (%s)", type(exc).__name__)
                    self._send_rpc_error(502, req_id, "PROXY_UPSTREAM_ERROR", session_id=session_id)
                    return
                self._send_bytes(status, raw_resp, resp_headers)
                return

            node_id, resolved_session = self._resolve_node_id(req_headers)
            if node_id is None:
                self._send_rpc_error(400, req_id, "PROXY_SESSION_REQUIRED")
                return

            params = rpc_obj.get("params")
            tool_name = (
                params.get("name").strip()
                if isinstance(params, Mapping) and isinstance(params.get("name"), str)
                else ""
            )
            if tool_name and tool_name in config.gated_write_tools:
                node_state = store.get_node_state(config.tenant_id, node_id)
                if node_state is not None:
                    if node_state.integrity == IntegrityLevel.QUARANTINED:
                        self._send_rpc_error(
                            403, req_id, "DENY_NODE_QUARANTINED", session_id=resolved_session
                        )
                        return
                    if node_state.integrity == IntegrityLevel.LOW:
                        self._send_rpc_error(
                            403, req_id, "DENY_TAINTED_TOOL_CALL", session_id=resolved_session
                        )
                        return

            try:
                status, resp_headers, raw_resp = _forward_upstream(
                    config=config,
                    method="POST",
                    body=raw_req_body,
                    req_headers=req_headers,
                )
            except _RedirectBlockedError:
                coordinator.mark_node_low_integrity(
                    config.tenant_id, node_id, "PROXY_REDIRECT_BLOCKED"
                )
                self._send_rpc_error(
                    502, req_id, "PROXY_REDIRECT_BLOCKED", session_id=resolved_session
                )
                return
            except _BodyTooLargeError:
                coordinator.mark_node_low_integrity(
                    config.tenant_id, node_id, "PROXY_BODY_TOO_LARGE"
                )
                self._send_rpc_error(
                    502, req_id, "PROXY_BODY_TOO_LARGE", session_id=resolved_session
                )
                return
            except Exception as exc:
                logger.warning("mcp_http_proxy upstream error (%s)", type(exc).__name__)
                coordinator.mark_node_low_integrity(
                    config.tenant_id, node_id, "PROXY_UPSTREAM_ERROR"
                )
                self._send_rpc_error(
                    502, req_id, "PROXY_UPSTREAM_ERROR", session_id=resolved_session
                )
                return

            content_type = get_header_case_insensitive(resp_headers, "Content-Type") or ""
            events, parse_err = _parse_response_events(content_type, raw_resp)
            if parse_err is not None or events is None:
                err_code = parse_err or "PROXY_MALFORMED_RESPONSE"
                coordinator.mark_node_low_integrity(config.tenant_id, node_id, err_code)
                self._send_rpc_error(502, req_id, err_code, session_id=resolved_session)
                return

            inspect_err = self._inspect_and_commit(node_id, events)
            if inspect_err is not None:
                self._send_rpc_error(502, req_id, inspect_err, session_id=resolved_session)
                return

            self._send_bytes(status, raw_resp, resp_headers)

        def do_POST(self) -> None:  # noqa: N802
            try:
                self._handle_post()
            except Exception as exc:
                logger.warning("mcp_http_proxy handler fail-closed (%s)", type(exc).__name__)
                self._send_rpc_error(500, None, "PROXY_INTERNAL_ERROR")

    server = ThreadingHTTPServer((host, port), _ProxyHandler)
    server.daemon_threads = True
    server.allow_reuse_address = True
    return server
