"""Shared HTTP request building + response handling for sync and async clients.

Neither class here owns an httpx client — they build requests and interpret
responses. The sync / async clients in `client.py` / `aclient.py` own the
lifecycle.
"""

from __future__ import annotations

from typing import Any

import httpx

from .errors import ERR, AxisError


def build_url(registry_url: str, path: str) -> str:
    return f"{registry_url.rstrip('/')}{path}"


def build_headers(
    *,
    api_key: str | None,
    require_auth: bool,
    user_agent: str | None,
    has_body: bool,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    if extra:
        headers.update(extra)
    if has_body:
        headers["Content-Type"] = "application/json"
    if user_agent:
        headers["User-Agent"] = user_agent
    if require_auth or api_key:
        if not api_key:
            raise AxisError(ERR.API_KEY_REQUIRED, "Registrar API key required for this call")
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def interpret_response(resp: httpx.Response) -> Any:
    """Turn an httpx response into either parsed JSON or a raised AxisError."""
    try:
        data = resp.json()
    except Exception:
        data = None

    if resp.is_success:
        return data

    server_code = None
    server_msg = None
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            server_code = err.get("code")
            server_msg = err.get("message")
        elif isinstance(err, str):
            server_msg = err

    raise AxisError(
        map_server_code(resp.status_code, server_code),
        server_msg or f"Registry returned HTTP {resp.status_code}",
        status=resp.status_code,
        body=data,
        server_code=server_code,
    )


def map_server_code(status: int, code: str | None) -> str:
    if status == 401:
        return ERR.UNAUTHORIZED
    if status == 403 and code == "not_your_resource":
        return ERR.NOT_YOUR_RESOURCE
    if status == 403 and code == "forbidden":
        return ERR.INSUFFICIENT_ROLE
    if status == 403:
        return ERR.FORBIDDEN
    if status == 404:
        return ERR.NOT_FOUND
    if status == 409:
        return ERR.CONFLICT
    return ERR.REGISTRY_HTTP


def slug_from_agent_id(agent_id: str | None) -> str | None:
    """Accept axis:op:slug, did:axis:prime:slug, or bare slug. Return slug."""
    if not agent_id:
        return agent_id
    if agent_id.startswith("did:") or ":" in agent_id:
        return agent_id.rsplit(":", 1)[-1]
    return agent_id
