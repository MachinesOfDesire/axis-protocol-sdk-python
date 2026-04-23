"""Example: the same verify flow using the async client.

Useful shape for FastAPI, Starlette, aiohttp, or any asyncio-native bot.

Run:
    python examples/async_verify.py <AIT>
"""
from __future__ import annotations

import asyncio
import os
import sys

from axis_protocol_sdk import AsyncAxisClient

REGISTRY_URL = os.environ.get("AXIS_REGISTRY_URL", "https://registry.axisprime.ai")


async def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("Usage: python examples/async_verify.py <AIT>")
    token = sys.argv[1]

    async with AsyncAxisClient(registry_url=REGISTRY_URL) as client:
        result = await client.verify_ait(token)

    if not result["valid"]:
        sys.exit(f"Invalid token: {result['error']}")

    print("agent_id:       ", result["agent_id"])
    print("operator_id:    ", result["operator_id"])
    print("status:         ", result["status"])
    print("expires_at:     ", result["expires_at"])


if __name__ == "__main__":
    asyncio.run(main())
