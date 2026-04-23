"""Unit tests for AxisClient (sync) with mocked httpx transport via respx."""

from __future__ import annotations

import httpx
import pytest
import respx

from axis_protocol_sdk import ERR, AxisClient, AxisError

BASE = "https://r.example.com"


@pytest.fixture
def client():
    return AxisClient(registry_url=BASE)


@pytest.fixture
def registrar_client():
    return AxisClient(registry_url=BASE, api_key="key_abc")


# ── Construction ───────────────────────────────────────────────────────────


def test_constructor_requires_registry_url():
    with pytest.raises(AxisError) as exc:
        AxisClient(registry_url="")
    assert exc.value.code == ERR.INVALID_INPUT


def test_constructor_trims_trailing_slash():
    c = AxisClient(registry_url="https://r.example.com/")
    assert c.registry_url == "https://r.example.com"


# ── Public endpoints ───────────────────────────────────────────────────────


@respx.mock
def test_resolve_agent_strips_axis_prefix_and_hits_expected_path(client):
    route = respx.get(f"{BASE}/agents/bot").mock(return_value=httpx.Response(200, json={"agent_id": "bot"}))
    data = client.resolve_agent("axis:example:bot")
    assert route.called
    assert data["agent_id"] == "bot"


@respx.mock
def test_resolve_did_url_encodes(client):
    route = respx.get(f"{BASE}/resolve/did%3Aaxis%3Aprime%3Abot").mock(
        return_value=httpx.Response(200, json={})
    )
    client.resolve_did("did:axis:prime:bot")
    assert route.called


def test_get_operator_requires_operator_id(client):
    with pytest.raises(AxisError) as exc:
        client.get_operator("")
    assert exc.value.code == ERR.INVALID_INPUT


@respx.mock
def test_verify_ait_returns_dict_on_invalid_without_raising(client):
    respx.get(f"{BASE}/verify").mock(
        return_value=httpx.Response(200, json={"valid": False, "error": "expired"})
    )
    r = client.verify_ait("some-token")
    assert r == {"valid": False, "error": "expired"}


@respx.mock
def test_verify_ait_returns_valid_payload_on_success(client):
    respx.get(f"{BASE}/verify").mock(
        return_value=httpx.Response(
            200,
            json={
                "valid": True,
                "agent_id": "axis:x:bot",
                "operator_id": "x",
                "status": "active",
                "expires_at": "2099-01-01T00:00:00Z",
            },
        )
    )
    r = client.verify_ait("tok")
    assert r["valid"] is True
    assert r["agent_id"] == "axis:x:bot"


@respx.mock
def test_verify_ait_raises_on_transport_failure(client):
    respx.get(f"{BASE}/verify").mock(side_effect=httpx.ConnectError("ECONNRESET"))
    with pytest.raises(AxisError) as exc:
        client.verify_ait("tok")
    assert exc.value.code == ERR.REGISTRY_UNREACHABLE


@respx.mock
def test_check_revocation_uses_slug(client):
    route = respx.get(f"{BASE}/revocation/bot").mock(return_value=httpx.Response(200, json={}))
    client.check_revocation("axis:x:bot")
    assert route.called


@respx.mock
def test_verify_delegation_chain(client):
    route = respx.get(f"{BASE}/delegations/deleg_123/chain").mock(
        return_value=httpx.Response(200, json={"valid": True})
    )
    client.verify_delegation_chain("deleg_123")
    assert route.called


# ── Auth requirement ───────────────────────────────────────────────────────


def test_register_agent_without_api_key_raises(client):
    with pytest.raises(AxisError) as exc:
        client.register_agent(operator={"email": "a@b"}, public_key="p")
    assert exc.value.code == ERR.API_KEY_REQUIRED


@respx.mock
def test_register_agent_sends_bearer(registrar_client):
    route = respx.post(f"{BASE}/register").mock(
        return_value=httpx.Response(201, json={"did": "did:axis:prime:x", "axis_id": "axis:op:x"})
    )
    registrar_client.register_agent(operator={"email": "a@b.com"}, public_key="PUB")
    assert route.called
    call = route.calls[0].request
    assert call.headers.get("authorization") == "Bearer key_abc"


def test_register_agent_validates_operator_requires_email_or_domain(registrar_client):
    with pytest.raises(AxisError) as exc:
        registrar_client.register_agent(operator={}, public_key="p")
    assert exc.value.code == ERR.INVALID_INPUT


@respx.mock
def test_deactivate_agent_sends_reason(registrar_client):
    route = respx.delete(f"{BASE}/agents/bot").mock(return_value=httpx.Response(200, json={"ok": True}))
    registrar_client.deactivate_agent("axis:x:bot", reason="rotation")
    assert route.called
    body = route.calls[0].request.content.decode()
    assert "rotation" in body


def test_list_agents_requires_operator_id(registrar_client):
    with pytest.raises(AxisError):
        registrar_client.list_agents(operator_id="")


def test_create_delegation_validates(registrar_client):
    with pytest.raises(AxisError):
        registrar_client.create_delegation(
            issued_by="a", issued_to="b", scope=[], expires_at="2099"
        )


# ── Break-glass ────────────────────────────────────────────────────────────


def test_force_deactivate_requires_non_empty_reason(registrar_client):
    with pytest.raises(AxisError) as exc:
        registrar_client.force_deactivate_agent("axis:x:bot", reason="")
    assert exc.value.code == ERR.INVALID_INPUT
    with pytest.raises(AxisError):
        registrar_client.force_deactivate_agent("axis:x:bot", reason="   ")


@respx.mock
def test_force_revoke_delegation_posts_with_reason(registrar_client):
    route = respx.post(f"{BASE}/admin/force-revoke-delegation/deleg_1").mock(
        return_value=httpx.Response(200, json={"revoked": True})
    )
    registrar_client.force_revoke_delegation("deleg_1", reason="abuse report")
    assert route.called
    assert b"abuse report" in route.calls[0].request.content


# ── Error code mapping ─────────────────────────────────────────────────────


@respx.mock
def test_401_maps_to_unauthorized(registrar_client):
    respx.post(f"{BASE}/register").mock(
        return_value=httpx.Response(401, json={"error": {"code": "unauthorized", "message": "bad key"}})
    )
    with pytest.raises(AxisError) as exc:
        registrar_client.register_agent(operator={"email": "a@b"}, public_key="p")
    assert exc.value.code == ERR.UNAUTHORIZED
    assert exc.value.status == 401


@respx.mock
def test_403_not_your_resource_maps(registrar_client):
    respx.delete(f"{BASE}/agents/bot").mock(
        return_value=httpx.Response(403, json={"error": {"code": "not_your_resource", "message": "nope"}})
    )
    with pytest.raises(AxisError) as exc:
        registrar_client.deactivate_agent("axis:x:bot", reason="r")
    assert exc.value.code == ERR.NOT_YOUR_RESOURCE


@respx.mock
def test_403_forbidden_role_maps(registrar_client):
    respx.get(f"{BASE}/admin/stats").mock(
        return_value=httpx.Response(403, json={"error": {"code": "forbidden", "message": "admin required"}})
    )
    with pytest.raises(AxisError) as exc:
        registrar_client.admin_stats()
    assert exc.value.code == ERR.INSUFFICIENT_ROLE


@respx.mock
def test_404_maps_to_not_found(client):
    respx.get(f"{BASE}/agents/ghost").mock(
        return_value=httpx.Response(404, json={"error": {"code": "not_found", "message": "gone"}})
    )
    with pytest.raises(AxisError) as exc:
        client.resolve_agent("ghost")
    assert exc.value.code == ERR.NOT_FOUND


@respx.mock
def test_409_maps_to_conflict(registrar_client):
    respx.post(f"{BASE}/register").mock(
        return_value=httpx.Response(409, json={"error": {"code": "agent_already_exists", "message": "collision"}})
    )
    with pytest.raises(AxisError) as exc:
        registrar_client.register_agent(operator={"email": "a@b"}, public_key="p")
    assert exc.value.code == ERR.CONFLICT


# ── verify_domain default method ──────────────────────────────────────────


@respx.mock
def test_verify_domain_default_method(registrar_client):
    route = respx.post(f"{BASE}/operators/verify-domain").mock(
        return_value=httpx.Response(200, json={})
    )
    registrar_client.verify_domain(email="a@b.com", domain="b.com")
    assert b'"method": "dns_txt"' in route.calls[0].request.content or b'"method":"dns_txt"' in route.calls[0].request.content
