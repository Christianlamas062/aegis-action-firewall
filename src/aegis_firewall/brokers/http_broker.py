"""Host-only REST/HTTPS broker with sealed Authorization injection and redirect blocking."""

from __future__ import annotations

from typing import Any

import httpx

from aegis_firewall.brokers.base import BaseHostBroker, HostBrokerError, HostVault
from aegis_firewall.parsers.http_validator import strip_privileged_headers
from aegis_firewall.z3_arbitrator import CapabilityTokenSigner


class HttpHostBroker(BaseHostBroker):
    """Executes verified HTTPS requests injecting host credentials from `HostVault`."""

    def __init__(
        self,
        *,
        vault: HostVault,
        signer: CapabilityTokenSigner,
        transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        super().__init__(vault=vault, signer=signer)
        self._transport = transport
        self._timeout_seconds = float(timeout_seconds)

    def execute(
        self,
        *,
        cap_token: str,
        session_id: str,
        state_version: int,
        intent_hash: str,
        service_id: str,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
    ) -> dict[str, Any]:
        """Verify HMAC token, inject host auth header, and execute non-redirecting HTTPS call."""
        self._verify_cap_token(
            cap_token=cap_token,
            session_id=session_id,
            state_version=state_version,
            intent_hash=intent_hash,
        )

        svc = self._vault.get_http_service(service_id)
        req_headers = strip_privileged_headers(headers)

        token = str(svc.get("token", "")).strip()
        auth_header = str(svc.get("auth_header", "Authorization")).strip() or "Authorization"
        auth_scheme = str(svc.get("auth_scheme", "Bearer")).strip()
        if token:
            req_headers[auth_header] = f"{auth_scheme} {token}".strip()

        try:
            with httpx.Client(
                follow_redirects=False,
                timeout=self._timeout_seconds,
                transport=self._transport,
            ) as client:
                resp = client.request(
                    method=method.upper(),
                    url=url,
                    headers=req_headers,
                    json=json_body,
                )
        except httpx.HTTPError as exc:
            raise HostBrokerError(
                f"HTTP request failed: {self._vault.redact_text(str(exc))}"
            ) from None

        if 300 <= resp.status_code < 400:
            raise HostBrokerError(
                f"HTTP redirect blocked by strict egress policy (status {resp.status_code})"
            )

        content_type = resp.headers.get("content-type", "").lower()
        body: Any
        if "json" in content_type or resp.text.lstrip().startswith(("{", "[")):
            try:
                body = resp.json()
            except Exception:
                body = resp.text
        else:
            body = resp.text

        return {
            "status_code": int(resp.status_code),
            "body": body,
        }
