"""Asynchronous AXIS registry client.

Mirrors `AxisClient` exactly; only the methods are `async def` and the
underlying httpx client is `httpx.AsyncClient`.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlencode

import httpx

from ._http import (
    build_headers,
    build_url,
    interpret_response,
    slug_from_agent_id,
)
from .crypto import (
    Keypair,
    generate_keypair,
    sign_ait,
    sign_canonical,
)
from .errors import ERR, AxisError


class AsyncAgentSession:
    """Returned by `AsyncAxisClient.create_agent()`. Carries keys + async sign()."""

    def __init__(
        self,
        *,
        axis_id: str,
        did: str,
        record: dict[str, Any],
        keypair: Keypair,
    ) -> None:
        self.axis_id = axis_id
        self.did = did
        self.record = record
        self.keypair = keypair

    @property
    def agent_id(self) -> str:
        return self.axis_id or self.did

    def sign(self, *, ttl: int = 300, claims: dict[str, Any] | None = None) -> str:
        """Signing is CPU-only; kept sync. Awaiting is not required."""
        return sign_ait(
            self.keypair.private_key,
            agent_id=self.agent_id,
            ttl=ttl,
            claims=claims,
        )


class AsyncAxisClient:
    """Async AXIS registry client. Same surface as `AxisClient` with `await`."""

    def __init__(
        self,
        *,
        registry_url: str,
        api_key: str | None = None,
        user_agent: str | None = None,
        timeout: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not registry_url:
            raise AxisError(ERR.INVALID_INPUT, "registry_url is required")
        self.registry_url = registry_url.rstrip("/")
        self.api_key = api_key
        self.user_agent = user_agent
        if transport is not None:
            self._http = httpx.AsyncClient(timeout=timeout, transport=transport)
        else:
            self._http = httpx.AsyncClient(timeout=timeout)

    async def __aenter__(self) -> AsyncAxisClient:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._http.aclose()

    # ── Internal ────────────────────────────────────────────────────────────

    async def _request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: Any = None,
        require_auth: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        url = build_url(self.registry_url, path)
        headers = build_headers(
            api_key=self.api_key,
            require_auth=require_auth,
            user_agent=self.user_agent,
            has_body=body is not None,
            extra=extra_headers,
        )
        try:
            resp = await self._http.request(
                method,
                url,
                headers=headers,
                json=body if body is not None else None,
            )
        except httpx.RequestError as e:
            raise AxisError(
                ERR.REGISTRY_UNREACHABLE,
                f"Registry unreachable at {url}: {e}",
                cause=e,
            ) from e
        return interpret_response(resp)

    # ═══════════════════════════════════════════════════════════════════════
    # PUBLIC ENDPOINTS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_access_policy(self) -> dict[str, Any]:
        return await self._request("/.well-known/axis-access")

    async def resolve_agent(self, agent_id: str) -> dict[str, Any]:
        slug = slug_from_agent_id(agent_id)
        return await self._request(f"/agents/{quote(slug, safe='')}")

    async def resolve_did(self, did: str) -> dict[str, Any]:
        if not did:
            raise AxisError(ERR.INVALID_INPUT, "did is required")
        return await self._request(f"/resolve/{quote(did, safe='')}")

    async def get_operator(self, operator_id: str) -> dict[str, Any]:
        if not operator_id:
            raise AxisError(ERR.INVALID_INPUT, "operator_id is required")
        return await self._request(f"/operators/{quote(operator_id, safe='')}")

    async def verify_ait(self, token: str) -> dict[str, Any]:
        if not token:
            return {"valid": False, "error": "No token provided"}
        url = build_url(self.registry_url, f"/verify?token={quote(token, safe='')}")
        try:
            resp = await self._http.get(url)
        except httpx.RequestError as e:
            raise AxisError(ERR.REGISTRY_UNREACHABLE, f"Registry unreachable: {e}", cause=e) from e
        try:
            data = resp.json()
        except Exception:
            data = None
        if not resp.is_success or not data or data.get("valid") is not True:
            err_msg = None
            if isinstance(data, dict):
                err = data.get("error")
                if isinstance(err, dict):
                    err_msg = err.get("message")
                elif isinstance(err, str):
                    err_msg = err
            return {"valid": False, "error": err_msg or f"HTTP {resp.status_code}"}
        return {
            "valid": True,
            "agent_id": data.get("agent_id"),
            "operator_id": data.get("operator_id"),
            "status": data.get("status"),
            "expires_at": data.get("expires_at"),
        }

    async def verify_did(self, did: str) -> dict[str, Any]:
        if not did:
            raise AxisError(ERR.INVALID_INPUT, "did is required")
        return await self._request(f"/verify/{quote(did, safe='')}")

    async def verify_signature(
        self,
        *,
        message: str,
        signature: str,
        agent_id: str | None = None,
        public_key: str | None = None,
    ) -> dict[str, Any]:
        if not message or not signature:
            raise AxisError(ERR.INVALID_INPUT, "message and signature are required")
        body: dict[str, Any] = {"message": message, "signature": signature}
        if agent_id:
            body["agent_id"] = agent_id
        if public_key:
            body["public_key"] = public_key
        return await self._request("/verify/signature", method="POST", body=body)

    async def check_revocation(self, agent_id: str) -> dict[str, Any]:
        slug = slug_from_agent_id(agent_id)
        return await self._request(f"/revocation/{quote(slug, safe='')}")

    async def get_delegation(self, delegation_id: str) -> dict[str, Any]:
        if not delegation_id:
            raise AxisError(ERR.INVALID_INPUT, "delegation_id is required")
        return await self._request(f"/delegations/{quote(delegation_id, safe='')}")

    async def verify_delegation_chain(self, delegation_id: str) -> dict[str, Any]:
        if not delegation_id:
            raise AxisError(ERR.INVALID_INPUT, "delegation_id is required")
        return await self._request(f"/delegations/{quote(delegation_id, safe='')}/chain")

    # ═══════════════════════════════════════════════════════════════════════
    # REGISTRAR ENDPOINTS
    # ═══════════════════════════════════════════════════════════════════════

    async def register_agent(
        self,
        *,
        operator: dict[str, str],
        public_key: str,
        metadata: dict[str, Any] | None = None,
        service: dict[str, Any] | None = None,
        proof: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not operator or (not operator.get("email") and not operator.get("domain")):
            raise AxisError(ERR.INVALID_INPUT, "operator.email or operator.domain is required")
        if not public_key:
            raise AxisError(ERR.INVALID_INPUT, "public_key is required")
        body: dict[str, Any] = {"operator": operator, "publicKey": public_key}
        if metadata:
            body["metadata"] = metadata
        if service:
            body["service"] = service
        if proof:
            body["proof"] = proof
        return await self._request("/register", method="POST", body=body, require_auth=True)

    async def deactivate_agent(self, agent_id: str, *, reason: str | None = None) -> dict[str, Any]:
        slug = slug_from_agent_id(agent_id)
        body = {"reason": reason} if reason else None
        return await self._request(
            f"/agents/{quote(slug, safe='')}",
            method="DELETE",
            body=body,
            require_auth=True,
        )

    async def list_agents(self, *, operator_id: str) -> dict[str, Any]:
        if not operator_id:
            raise AxisError(ERR.INVALID_INPUT, "operator_id is required")
        qs = urlencode({"operator_id": operator_id})
        return await self._request(f"/agents?{qs}", require_auth=True)

    async def create_delegation(
        self,
        *,
        issued_by: str,
        issued_to: str,
        scope: list[str],
        expires_at: str,
        constraints: dict[str, Any] | None = None,
        parent_credential_id: str | None = None,
        signature: str | None = None,
    ) -> dict[str, Any]:
        if not issued_by:
            raise AxisError(ERR.INVALID_INPUT, "issued_by is required")
        if not issued_to:
            raise AxisError(ERR.INVALID_INPUT, "issued_to is required")
        if not scope:
            raise AxisError(ERR.INVALID_INPUT, "scope must be a non-empty list")
        if not expires_at:
            raise AxisError(ERR.INVALID_INPUT, "expires_at is required")
        body: dict[str, Any] = {
            "issued_by": issued_by,
            "issued_to": issued_to,
            "scope": scope,
            "expires_at": expires_at,
        }
        if constraints:
            body["constraints"] = constraints
        if parent_credential_id:
            body["parent_credential_id"] = parent_credential_id
        if signature:
            body["signature"] = signature
        return await self._request("/delegations", method="POST", body=body, require_auth=True)

    async def revoke_delegation(self, delegation_id: str, *, reason: str | None = None) -> dict[str, Any]:
        if not delegation_id:
            raise AxisError(ERR.INVALID_INPUT, "delegation_id is required")
        body = {"reason": reason} if reason else None
        return await self._request(
            f"/delegations/{quote(delegation_id, safe='')}",
            method="DELETE",
            body=body,
            require_auth=True,
        )

    async def verify_domain(
        self,
        *,
        email: str,
        domain: str | None = None,
        method: str = "dns_txt",
    ) -> dict[str, Any]:
        if not email:
            raise AxisError(ERR.INVALID_INPUT, "email is required")
        return await self._request(
            "/operators/verify-domain",
            method="POST",
            body={"email": email, "domain": domain, "method": method},
            require_auth=True,
        )

    async def check_domain(self, *, domain: str, token: str) -> dict[str, Any]:
        if not domain:
            raise AxisError(ERR.INVALID_INPUT, "domain is required")
        if not token:
            raise AxisError(ERR.INVALID_INPUT, "token is required")
        return await self._request(
            "/operators/verify-domain/check",
            method="POST",
            body={"domain": domain, "token": token},
            require_auth=True,
        )

    # ═══════════════════════════════════════════════════════════════════════
    # ADMIN / SUPER_ADMIN
    # ═══════════════════════════════════════════════════════════════════════

    async def admin_list_operators(self, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        qs = urlencode({"limit": limit, "offset": offset})
        return await self._request(f"/admin/operators?{qs}", require_auth=True)

    async def admin_get_agent(self, agent_id: str) -> dict[str, Any]:
        slug = slug_from_agent_id(agent_id)
        return await self._request(f"/admin/agents/{quote(slug, safe='')}", require_auth=True)

    async def admin_list_agents(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if status:
            params["status"] = status
        qs = urlencode(params)
        return await self._request(f"/admin/agents?{qs}", require_auth=True)

    async def admin_audit(self, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        qs = urlencode({"limit": limit, "offset": offset})
        return await self._request(f"/admin/audit?{qs}", require_auth=True)

    async def admin_stats(self) -> dict[str, Any]:
        return await self._request("/admin/stats", require_auth=True)

    async def force_deactivate_agent(self, agent_id: str, *, reason: str) -> dict[str, Any]:
        slug = slug_from_agent_id(agent_id)
        if not reason or not reason.strip():
            raise AxisError(ERR.INVALID_INPUT, "reason is required for break-glass calls")
        return await self._request(
            f"/admin/force-deactivate-agent/{quote(slug, safe='')}",
            method="POST",
            body={"reason": reason},
            require_auth=True,
        )

    async def force_revoke_delegation(self, delegation_id: str, *, reason: str) -> dict[str, Any]:
        if not delegation_id:
            raise AxisError(ERR.INVALID_INPUT, "delegation_id is required")
        if not reason or not reason.strip():
            raise AxisError(ERR.INVALID_INPUT, "reason is required for break-glass calls")
        return await self._request(
            f"/admin/force-revoke-delegation/{quote(delegation_id, safe='')}",
            method="POST",
            body={"reason": reason},
            require_auth=True,
        )

    # ═══════════════════════════════════════════════════════════════════════
    # HIGH-LEVEL CONVENIENCE
    # ═══════════════════════════════════════════════════════════════════════

    async def create_agent(
        self,
        *,
        operator: dict[str, str],
        metadata: dict[str, Any] | None = None,
        service: dict[str, Any] | None = None,
    ) -> AsyncAgentSession:
        if not operator or (not operator.get("email") and not operator.get("domain")):
            raise AxisError(ERR.INVALID_INPUT, "operator.email or operator.domain is required")
        kp = generate_keypair()
        proof_body: dict[str, Any] = {"operator": operator, "publicKey": kp.public_key_b64}
        if metadata:
            proof_body["metadata"] = metadata
        if service:
            proof_body["service"] = service
        proof_value = sign_canonical(kp.private_key, proof_body)
        record = await self.register_agent(
            operator=operator,
            public_key=kp.public_key_b64,
            metadata=metadata,
            service=service,
            proof={"proofValue": proof_value},
        )
        return AsyncAgentSession(
            axis_id=record.get("axis_id") or record.get("did"),
            did=record.get("did"),
            record=record,
            keypair=kp,
        )
