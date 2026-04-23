"""Reference Python SDK for the AXIS protocol.

Typical usage:

    # Verify an incoming token (public, no auth)
    from axis_protocol_sdk import AxisClient

    with AxisClient(registry_url="https://registry.axisprime.ai") as client:
        result = client.verify_ait(token_from_incoming_request)
        if not result["valid"]:
            raise ValueError(result["error"])

    # Register an agent (registrar API key required)
    registrar = AxisClient(
        registry_url="https://registry.axisprime.ai",
        api_key=os.environ["AXIS_REGISTRAR_KEY"],
    )
    session = registrar.create_agent(
        operator={"email": "ops@example.com"},
        metadata={"name": "Mira"},
    )
    ait = session.sign(ttl=300, claims={"act": "publish"})

Async callers: use `AsyncAxisClient` from the same module. The method
surface is identical; every method is `async def`.
"""

from .aclient import AsyncAgentSession, AsyncAxisClient
from .client import AgentSession, AxisClient
from .crypto import (
    DecodedAIT,
    Keypair,
    canonicalize,
    decode_ait,
    generate_keypair,
    import_private_key,
    import_public_key,
    sign_ait,
    sign_canonical,
    verify_ait_locally,
)
from .errors import ERR, AxisError

__all__ = [
    "AgentSession",
    "AsyncAgentSession",
    "AsyncAxisClient",
    "AxisClient",
    "AxisError",
    "DecodedAIT",
    "ERR",
    "Keypair",
    "canonicalize",
    "decode_ait",
    "generate_keypair",
    "import_private_key",
    "import_public_key",
    "sign_ait",
    "sign_canonical",
    "verify_ait_locally",
]

SDK_VERSION = "0.1.0"
AXIS_PROTOCOL_VERSION = "0.1"
