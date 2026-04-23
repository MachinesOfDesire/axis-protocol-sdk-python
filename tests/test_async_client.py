"""Unit tests for AsyncAxisClient. Mirrors the sync test file with async/await."""

from __future__ import annotations

import httpx
import pytest
import respx

from axis_protocol_sdk import ERR, AsyncAxisClient, AxisError

BASE = "https://r.example.com"
pytestmark = pytest.mark.asyncio


@pytest.fixture
async def client():
    async with AsyncAxisClient(registry_url=BASE) as c:
        yield c


@pytest.fixture
async def registrar_client():
    async with AsyncAxisClient(registry_url=BASE, api_key="key_abc") as c:
        yield c


async def test_constructor_requires_registry_url():
    with pytest.raises(AxisError) as exc:
        AsyncAxisClient(registry_url="")
    assert exc.value.code == ERR.INVALID_INPUT


@respx.mock
async def test_resolve_agent_strips_axis_prefix(client):
    route = respx.get(f"{BASE}/agents/bot").mock(return_value=httpx.Response(200, json={"agent_id": "bot"}))
    data = await client.resolve_agent("axis:example:bot")
    assert route.called
    assert data["agent_id"] == "bot"


@respx.mock
async def test_verify_ait_success(client):
    respx.get(f"{BASE}/verify").mock(
        return_value=httpx.Response(
            200, json={"valid": True, "agent_id": "axis:x:bot", "operator_id": "x"}
        )
    )
    r = await client.verify_ait("tok")
    assert r["valid"] is True


@respx.mock
async def test_verify_ait_invalid_token_returns_dict(client):
    respx.get(f"{BASE}/verify").mock(
        return_value=httpx.Response(200, json={"valid": False, "error": "expired"})
    )
    r = await client.verify_ait("tok")
    assert r == {"valid": False, "error": "expired"}


@respx.mock
async def test_register_agent_requires_api_key(client):
    with pytest.raises(AxisError) as exc:
        await client.register_agent(operator={"email": "a@b"}, public_key="p")
    assert exc.value.code == ERR.API_KEY_REQUIRED


@respx.mock
async def test_register_agent_sends_bearer(registrar_client):
    route = respx.post(f"{BASE}/register").mock(
        return_value=httpx.Response(201, json={"did": "did:axis:prime:x", "axis_id": "axis:op:x"})
    )
    await registrar_client.register_agent(operator={"email": "a@b.com"}, public_key="PUB")
    assert route.called
    assert route.calls[0].request.headers["authorization"] == "Bearer key_abc"


@respx.mock
async def test_deactivate_agent(registrar_client):
    route = respx.delete(f"{BASE}/agents/bot").mock(return_value=httpx.Response(200, json={"ok": True}))
    await registrar_client.deactivate_agent("axis:x:bot", reason="rotation")
    assert route.called


async def test_force_deactivate_requires_reason(registrar_client):
    with pytest.raises(AxisError) as exc:
        await registrar_client.force_deactivate_agent("axis:x:bot", reason="")
    assert exc.value.code == ERR.INVALID_INPUT


@respx.mock
async def test_403_not_your_resource_maps(registrar_client):
    respx.delete(f"{BASE}/agents/bot").mock(
        return_value=httpx.Response(403, json={"error": {"code": "not_your_resource", "message": "nope"}})
    )
    with pytest.raises(AxisError) as exc:
        await registrar_client.deactivate_agent("axis:x:bot", reason="r")
    assert exc.value.code == ERR.NOT_YOUR_RESOURCE


@respx.mock
async def test_transport_failure_maps(client):
    respx.get(f"{BASE}/agents/bot").mock(side_effect=httpx.ConnectError("ECONNRESET"))
    with pytest.raises(AxisError) as exc:
        await client.resolve_agent("axis:x:bot")
    assert exc.value.code == ERR.REGISTRY_UNREACHABLE
