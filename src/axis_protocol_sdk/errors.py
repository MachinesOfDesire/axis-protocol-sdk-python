"""AXIS SDK error class and stable error codes.

The `code` attribute is the stable identifier; branch on it rather than on
the message string.
"""

from __future__ import annotations

from typing import Any


class AxisError(Exception):
    """Raised by the SDK for any registry / protocol error.

    Attributes:
        code: Stable short identifier (one of the values in `ERR`).
        message: Human-readable description.
        status: Optional HTTP status code if the error came from the registry.
        body: Optional parsed response body.
        server_code: Optional server-side error code if the registry returned one.
    """

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int | None = None,
        body: Any = None,
        server_code: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.body = body
        self.server_code = server_code
        if cause is not None:
            self.__cause__ = cause

    def __repr__(self) -> str:
        parts = [f"code={self.code!r}", f"message={self.message!r}"]
        if self.status is not None:
            parts.append(f"status={self.status}")
        return f"AxisError({', '.join(parts)})"


class ERR:
    """Stable error codes. Strings chosen to match the JS SDK exactly."""

    # Transport / generic
    REGISTRY_UNREACHABLE = "REGISTRY_UNREACHABLE"
    REGISTRY_HTTP = "REGISTRY_HTTP"
    REGISTRY_BAD_RESPONSE = "REGISTRY_BAD_RESPONSE"

    # Auth
    API_KEY_REQUIRED = "API_KEY_REQUIRED"
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    INSUFFICIENT_ROLE = "INSUFFICIENT_ROLE"
    NOT_YOUR_RESOURCE = "NOT_YOUR_RESOURCE"

    # Input / state
    INVALID_INPUT = "INVALID_INPUT"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"

    # AIT / token
    AIT_INVALID = "AIT_INVALID"
    AIT_EXPIRED = "AIT_EXPIRED"

    # Agent state
    AGENT_NOT_FOUND = "AGENT_NOT_FOUND"
    AGENT_REVOKED = "AGENT_REVOKED"
