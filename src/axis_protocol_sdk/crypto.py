"""AXIS crypto primitives. Pure, no network.

Uses `cryptography.hazmat.primitives.asymmetric.ed25519`. Ed25519 is the
only signing algorithm AXIS v0.1 supports.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from ._base64url import b64url_decode, b64url_decode_str, b64url_encode
from .errors import ERR, AxisError


@dataclass
class Keypair:
    """An Ed25519 keypair, held in memory plus serialized forms.

    Attributes:
        private_key: The in-memory Ed25519PrivateKey.
        public_key: The in-memory Ed25519PublicKey.
        public_key_b64: base64url-encoded raw 32-byte public key, the
            format the registry expects on registration.
        private_key_b64: base64url-encoded raw 32-byte private key.
            Use this to persist the key; re-hydrate with `import_private_key`.
    """

    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey
    public_key_b64: str
    private_key_b64: str


def generate_keypair() -> Keypair:
    """Generate a fresh Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return Keypair(
        private_key=priv,
        public_key=pub,
        public_key_b64=b64url_encode(pub_raw),
        private_key_b64=b64url_encode(priv_raw),
    )


def import_private_key(private_key_b64: str) -> Ed25519PrivateKey:
    """Rehydrate a private key from its base64url raw form."""
    raw = b64url_decode(private_key_b64)
    if len(raw) != 32:
        raise AxisError(ERR.INVALID_INPUT, "Ed25519 private keys must be exactly 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def import_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Rehydrate a public key from its base64url raw form."""
    raw = b64url_decode(public_key_b64)
    if len(raw) != 32:
        raise AxisError(ERR.INVALID_INPUT, "Ed25519 public keys must be exactly 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


# ── Canonical JSON (matches registry's proof format exactly) ─────────────────


def canonicalize(obj: dict[str, Any]) -> str:
    """Produce the canonical JSON the registry expects for proof bodies.

    The registry does:
        JSON.stringify(proofInput, Object.keys(proofInput).sort())

    Which means: sort top-level keys, compact separators, no trailing
    whitespace. `json.dumps(..., sort_keys=True, separators=(',', ':'))`
    would sort deeply, which differs from the JS behavior. We mirror
    the JS exactly: only top-level keys are sorted, inner object key
    order is preserved (insertion order in Python 3.7+).
    """
    if not isinstance(obj, dict):
        raise AxisError(ERR.INVALID_INPUT, "canonicalize: expected a dict")

    # Manually construct the JSON with top-level keys sorted and inner
    # objects serialized with default json.dumps (which preserves insertion).
    parts = []
    for key in sorted(obj):
        key_json = json.dumps(key, ensure_ascii=False)
        val_json = json.dumps(obj[key], ensure_ascii=False, separators=(",", ":"))
        parts.append(f"{key_json}:{val_json}")
    return "{" + ",".join(parts) + "}"


def sign_canonical(private_key: Ed25519PrivateKey | str, body: dict[str, Any]) -> str:
    """Sign a canonical-encoded body and return a base64url signature.

    Used for the `proof.proofValue` field on agent registration.
    """
    key = _as_private_key(private_key)
    canonical = canonicalize(body)
    sig = key.sign(canonical.encode("utf-8"))
    return b64url_encode(sig)


# ── AIT (AXIS Identity Token = Ed25519-signed JWT) ──────────────────────────


def sign_ait(
    private_key: Ed25519PrivateKey | str,
    *,
    agent_id: str,
    ttl: int = 300,
    claims: dict[str, Any] | None = None,
) -> str:
    """Produce a compact JWT-encoded AIT.

    Header: `{"alg": "EdDSA", "typ": "AIT", "kid": <agent_id>}`
    Payload: `{"iss": <agent_id>, "iat": <now>, "exp": <now+ttl>, ...claims}`
    """
    if not agent_id:
        raise AxisError(ERR.INVALID_INPUT, "sign_ait: agent_id is required")
    key = _as_private_key(private_key)

    header = {"alg": "EdDSA", "typ": "AIT", "kid": agent_id}
    now = int(time.time())
    payload: dict[str, Any] = {"iss": agent_id, "iat": now, "exp": now + ttl}
    if claims:
        payload.update(claims)

    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h}.{p}".encode("ascii")
    sig = key.sign(signing_input)
    return f"{h}.{p}.{b64url_encode(sig)}"


@dataclass
class DecodedAIT:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes
    raw: str


def decode_ait(token: str) -> DecodedAIT:
    """Parse an AIT into its three segments WITHOUT verifying. Raises on bad shape."""
    if not isinstance(token, str):
        raise AxisError(ERR.AIT_INVALID, "decode_ait: token must be a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise AxisError(ERR.AIT_INVALID, "decode_ait: token must have three segments")
    try:
        header = json.loads(b64url_decode_str(parts[0]))
        payload = json.loads(b64url_decode_str(parts[1]))
        signature = b64url_decode(parts[2])
    except Exception as e:
        raise AxisError(ERR.AIT_INVALID, f"decode_ait: malformed segments: {e}", cause=e) from e
    return DecodedAIT(header=header, payload=payload, signature=signature, raw=token)


def verify_ait_locally(token: str, public_key: Ed25519PublicKey | str) -> dict[str, Any]:
    """Verify an AIT against a known public key. Does NOT consult the registry.

    Returns `{"valid": bool, "header": ..., "payload": ...}`.
    Raises `AxisError` on malformed tokens or expired tokens.
    Use `AxisClient.verify_ait()` for anything public-facing since the
    registry is the canonical source of truth in AXIS v0.1.
    """
    decoded = decode_ait(token)
    if decoded.header.get("alg") != "EdDSA":
        raise AxisError(ERR.AIT_INVALID, f"Unsupported alg: {decoded.header.get('alg')}")
    if decoded.header.get("typ") != "AIT":
        raise AxisError(ERR.AIT_INVALID, f"Unexpected typ: {decoded.header.get('typ')}")

    now = int(time.time())
    exp = decoded.payload.get("exp")
    if exp is not None and exp < now:
        raise AxisError(ERR.AIT_EXPIRED, "AIT has expired")

    key = _as_public_key(public_key)
    parts = token.split(".")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    try:
        key.verify(decoded.signature, signing_input)
        valid = True
    except InvalidSignature:
        valid = False
    return {"valid": valid, "header": decoded.header, "payload": decoded.payload}


# ── Internals ────────────────────────────────────────────────────────────────


def _as_private_key(key: Ed25519PrivateKey | str) -> Ed25519PrivateKey:
    if isinstance(key, str):
        return import_private_key(key)
    return key


def _as_public_key(key: Ed25519PublicKey | str) -> Ed25519PublicKey:
    if isinstance(key, str):
        return import_public_key(key)
    return key
