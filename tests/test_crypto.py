"""Unit tests for crypto primitives."""

from __future__ import annotations

import pytest

from axis_protocol_sdk import (
    ERR,
    AxisError,
    canonicalize,
    decode_ait,
    generate_keypair,
    import_public_key,
    sign_ait,
    sign_canonical,
    verify_ait_locally,
)
from axis_protocol_sdk._base64url import b64url_decode


def test_generate_keypair_produces_32_byte_raw_public_key():
    kp = generate_keypair()
    raw = b64url_decode(kp.public_key_b64)
    assert len(raw) == 32
    assert len(b64url_decode(kp.private_key_b64)) == 32


def test_sign_and_decode_ait_has_three_segments_and_correct_claims():
    kp = generate_keypair()
    token = sign_ait(kp.private_key, agent_id="axis:example:bot", ttl=300, claims={"act": "publish"})
    parts = token.split(".")
    assert len(parts) == 3

    decoded = decode_ait(token)
    assert decoded.header["alg"] == "EdDSA"
    assert decoded.header["typ"] == "AIT"
    assert decoded.header["kid"] == "axis:example:bot"
    assert decoded.payload["iss"] == "axis:example:bot"
    assert decoded.payload["act"] == "publish"
    assert decoded.payload["exp"] - decoded.payload["iat"] == 300


def test_verify_ait_locally_matches_signing_key():
    kp = generate_keypair()
    token = sign_ait(kp.private_key, agent_id="axis:x:y")
    result = verify_ait_locally(token, kp.public_key_b64)
    assert result["valid"] is True
    assert result["payload"]["iss"] == "axis:x:y"


def test_verify_ait_locally_rejects_wrong_key():
    signer = generate_keypair()
    other = generate_keypair()
    token = sign_ait(signer.private_key, agent_id="axis:x:y")
    result = verify_ait_locally(token, other.public_key_b64)
    assert result["valid"] is False


def test_verify_ait_locally_rejects_expired():
    kp = generate_keypair()
    token = sign_ait(kp.private_key, agent_id="axis:x:y", ttl=-10)
    with pytest.raises(AxisError) as exc:
        verify_ait_locally(token, kp.public_key_b64)
    assert exc.value.code == ERR.AIT_EXPIRED


def test_decode_ait_rejects_malformed():
    for bad in ["not-a-jwt", "aa.bb", 123]:
        with pytest.raises(AxisError) as exc:
            decode_ait(bad)  # type: ignore[arg-type]
        assert exc.value.code == ERR.AIT_INVALID


def test_canonicalize_sorts_top_level_keys_deterministically():
    a = canonicalize({"b": 2, "a": 1, "c": 3})
    b = canonicalize({"c": 3, "a": 1, "b": 2})
    assert a == b == '{"a":1,"b":2,"c":3}'


def test_canonicalize_rejects_non_dict():
    with pytest.raises(AxisError) as exc:
        canonicalize("not a dict")  # type: ignore[arg-type]
    assert exc.value.code == ERR.INVALID_INPUT


def test_sign_canonical_roundtrip_matches_registry_proof_format():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    kp = generate_keypair()
    body = {
        "operator": {"email": "ops@example.com"},
        "publicKey": kp.public_key_b64,
        "metadata": {"name": "Mira"},
    }
    sig_b64 = sign_canonical(kp.private_key, body)

    # Reproduce the registry's verification: verify Ed25519(pub, canonical, sig)
    canonical = canonicalize(body).encode("utf-8")
    pub: Ed25519PublicKey = import_public_key(kp.public_key_b64)
    pub.verify(b64url_decode(sig_b64), canonical)  # raises InvalidSignature on failure


def test_import_public_key_rejects_wrong_length():
    short = "AAAAAAAAAAAAAAAAAAAAAA"  # 16 bytes decoded, not 32
    with pytest.raises(AxisError) as exc:
        import_public_key(short)
    assert exc.value.code == ERR.INVALID_INPUT
