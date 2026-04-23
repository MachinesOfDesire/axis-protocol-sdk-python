"""Base64url helpers matching RFC 4648 §5 (URL-safe alphabet, no padding).

The AXIS protocol uses unpadded base64url for every binary-over-JSON field:
public keys, signatures, AIT segments.
"""

from __future__ import annotations

import base64


def b64url_encode(data: bytes) -> str:
    """Encode bytes to an unpadded base64url ASCII string."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    """Decode an unpadded (or padded) base64url string to bytes."""
    # Re-add padding because Python's base64 module wants it.
    padding = 4 - (len(s) % 4)
    if padding != 4:
        s = s + "=" * padding
    return base64.urlsafe_b64decode(s.encode("ascii"))


def b64url_decode_str(s: str) -> str:
    """Decode an unpadded base64url string directly to a UTF-8 string."""
    return b64url_decode(s).decode("utf-8")
