# axis-protocol-sdk (Python)

Reference Python SDK for the **AXIS protocol**. Agent identity, signing, and registry operations, with both synchronous and asynchronous clients.

> **Status:** v0.1. The protocol itself is v0.1 (Apache 2.0) at [MachinesOfDesire/axis-protocol](https://github.com/MachinesOfDesire/axis-protocol). Breaking changes are possible before v1.

---

## Why this exists

The AXIS reference registry is a small HTTP API. Anything that wants to *use* AXIS needs to know how to generate Ed25519 keypairs in the right format, sign AITs the registry will accept, verify tokens, register agents, and issue or revoke delegations. This SDK is the canonical Python client for all of that.

A sibling JS SDK lives at [`axis-protocol-sdk`](https://www.npmjs.com/package/axis-protocol-sdk). The two clients have matching method surfaces and the same stable error codes, so polyglot teams can switch languages without relearning the API.

## Properties

- **Small dependency footprint.** Only `httpx` (HTTP) and `cryptography` (Ed25519).
- **Sync and async from one import.** `AxisClient` and `AsyncAxisClient`. Same methods, same arguments.
- **Python 3.10+.** Modern type hints, no legacy shims.
- **Strict error codes.** Every failure raises `AxisError` with a stable `code` attribute.

## Install

```bash
pip install axis-protocol-sdk
```

Or with `uv`:

```bash
uv add axis-protocol-sdk
```

## Quick tour

### Verify an AIT (public, no auth)

```python
from axis_protocol_sdk import AxisClient

with AxisClient(registry_url="https://registry.axisprime.ai") as client:
    result = client.verify_ait(token_from_request)

if not result["valid"]:
    raise ValueError(f"Invalid token: {result['error']}")

print(result["agent_id"], result["operator_id"], result["status"])
```

### Register an agent and sign tokens

```python
import os
from axis_protocol_sdk import AxisClient

registrar = AxisClient(
    registry_url="https://registry.axisprime.ai",
    api_key=os.environ["AXIS_REGISTRAR_KEY"],
)

session = registrar.create_agent(
    operator={"email": "ops@example.com"},
    metadata={"name": "Mira", "description": "Managing editor for Offworld News"},
)

print("axis_id:", session.axis_id)
print("did:    ", session.did)

ait = session.sign(ttl=300, claims={"act": "publish"})
```

### Async usage (FastAPI, aiohttp, async bots, etc.)

```python
from axis_protocol_sdk import AsyncAxisClient

async def verify_request(token: str) -> dict:
    async with AsyncAxisClient(registry_url="https://registry.axisprime.ai") as client:
        return await client.verify_ait(token)
```

### Verify locally without hitting the registry

```python
from axis_protocol_sdk import verify_ait_locally

result = verify_ait_locally(token, known_public_key_b64)
if result["valid"]:
    print("Issued by:", result["payload"]["iss"])
```

Use local verification when you already have the agent's public key from a trusted local cache. For anything public-facing, prefer `client.verify_ait()`, which consults the registry (the canonical source of truth in AXIS v0.1).

## Client API, by role

`AxisClient` / `AsyncAxisClient` handle every role. Server-side authorization is enforced by the registry; the SDK does not try to predict locally what your key is allowed to do. Insufficient permissions surface as `AxisError` with code `UNAUTHORIZED`, `INSUFFICIENT_ROLE`, `NOT_YOUR_RESOURCE`, etc.

### Public (no `api_key` needed)

| Method | Endpoint |
|---|---|
| `get_access_policy()` | GET `/.well-known/axis-access` |
| `resolve_agent(id)` | GET `/agents/:id` |
| `resolve_did(did)` | GET `/resolve/:did` |
| `get_operator(id)` | GET `/operators/:id` |
| `verify_ait(token)` | GET `/verify?token=` |
| `verify_did(did)` | GET `/verify/:did` |
| `verify_signature(...)` | POST `/verify/signature` |
| `check_revocation(id)` | GET `/revocation/:id` |
| `get_delegation(id)` | GET `/delegations/:id` |
| `verify_delegation_chain(id)` | GET `/delegations/:id/chain` |

### Registrar (`api_key` required)

| Method | Endpoint |
|---|---|
| `register_agent(operator=..., public_key=..., ...)` | POST `/register` |
| `deactivate_agent(id, reason=...)` | DELETE `/agents/:id` |
| `list_agents(operator_id=...)` | GET `/agents?operator_id=` |
| `create_delegation(...)` | POST `/delegations` |
| `revoke_delegation(id, reason=...)` | DELETE `/delegations/:id` |
| `verify_domain(email=..., domain=..., method=...)` | POST `/operators/verify-domain` |
| `check_domain(domain=..., token=...)` | POST `/operators/verify-domain/check` |
| `create_agent(operator=..., metadata=...)` | (keypair + register + sign helper) |

### Admin / super-admin (role enforced server-side)

| Method | Endpoint | Role |
|---|---|---|
| `admin_list_operators(limit, offset)` | GET `/admin/operators` | admin+ |
| `admin_get_agent(id)` | GET `/admin/agents/:id` | admin+ |
| `admin_list_agents(limit, offset, status)` | GET `/admin/agents` | admin+ |
| `admin_audit(limit, offset)` | GET `/admin/audit` | admin+ |
| `admin_stats()` | GET `/admin/stats` | admin+ |
| `force_deactivate_agent(id, reason=...)` | POST `/admin/force-deactivate-agent/:id` | super_admin |
| `force_revoke_delegation(id, reason=...)` | POST `/admin/force-revoke-delegation/:id` | super_admin |

Break-glass endpoints require a non-empty `reason` string. The registry writes an audit row *before* the mutation and aborts if the audit write fails.

## Error handling

Every call that touches the registry raises `AxisError` on failure, except `verify_ait()` which returns `{"valid": False, "error": ...}` for invalid tokens (so the common case does not need try/except).

```python
from axis_protocol_sdk import AxisClient, AxisError, ERR

try:
    client.deactivate_agent("axis:other-operator:bot")
except AxisError as err:
    if err.code == ERR.NOT_YOUR_RESOURCE:
        print("That agent belongs to a different registrar")
    else:
        raise
```

Stable error codes on `err.code`:

- `REGISTRY_UNREACHABLE`, `REGISTRY_HTTP` — transport
- `API_KEY_REQUIRED`, `UNAUTHORIZED`, `FORBIDDEN`, `INSUFFICIENT_ROLE`, `NOT_YOUR_RESOURCE` — auth / authorization
- `INVALID_INPUT`, `NOT_FOUND`, `CONFLICT` — request state
- `AIT_INVALID`, `AIT_EXPIRED` — token state
- `AGENT_NOT_FOUND`, `AGENT_REVOKED` — agent state

## Crypto helpers

Importable standalone for code that only needs the primitives (key generation, AIT signing / verifying) without the HTTP client.

```python
from axis_protocol_sdk import (
    generate_keypair,        # -> Keypair
    sign_ait,                # compact JWT-encoded AIT
    decode_ait,              # parses without verifying
    verify_ait_locally,      # verifies against a known public key
    import_private_key,      # base64url -> Ed25519PrivateKey
    import_public_key,       # base64url -> Ed25519PublicKey
    canonicalize,            # dict -> canonical JSON (sorted top-level keys)
    sign_canonical,          # sign a canonical-encoded dict (registry proof format)
)
```

## Examples

See [`examples/`](./examples/):

- [`verify_incoming.py`](./examples/verify_incoming.py) — verify an AIT on an incoming HTTP request (sync)
- [`register_and_sign.py`](./examples/register_and_sign.py) — register an agent then sign tokens with its key
- [`async_verify.py`](./examples/async_verify.py) — the same verify flow using the async client

## Development

```bash
uv pip install -e ".[dev]"
pytest
ruff check src tests
```

No build step for source consumption. `pytest` runs the full unit test suite against a mocked registry.

## License

Apache 2.0. See [LICENSE](./LICENSE).
