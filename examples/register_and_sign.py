"""Example: register a fresh agent and sign an AIT with its key.

Environment:
    AXIS_REGISTRY_URL    (default https://registry.axisprime.ai)
    AXIS_REGISTRAR_KEY   your registrar API key (required)
    AXIS_OPERATOR_EMAIL  operator to register agents under (required)

Run:
    AXIS_REGISTRAR_KEY=... AXIS_OPERATOR_EMAIL=ops@example.com \
        python examples/register_and_sign.py
"""
from __future__ import annotations

import os
import sys

from axis_protocol_sdk import AxisClient, AxisError

REGISTRY_URL = os.environ.get("AXIS_REGISTRY_URL", "https://registry.axisprime.ai")
API_KEY = os.environ.get("AXIS_REGISTRAR_KEY")
EMAIL = os.environ.get("AXIS_OPERATOR_EMAIL")

if not API_KEY:
    sys.exit("AXIS_REGISTRAR_KEY is required")
if not EMAIL:
    sys.exit("AXIS_OPERATOR_EMAIL is required")


def main() -> None:
    with AxisClient(registry_url=REGISTRY_URL, api_key=API_KEY) as client:
        try:
            session = client.create_agent(
                operator={"email": EMAIL},
                metadata={
                    "name": f"example-{os.getpid()}",
                    "description": "Created by register_and_sign.py",
                },
            )
        except AxisError as err:
            print(f"AxisError [{err.code}] {err.message}", file=sys.stderr)
            if err.body:
                print("Server body:", err.body, file=sys.stderr)
            sys.exit(1)

        print("Registered agent:")
        print("  axis_id:", session.axis_id)
        print("  did:    ", session.did)

        ait = session.sign(ttl=60, claims={"purpose": "demo"})
        print("\nSigned AIT (first 80 chars):", ait[:80], "...")

        result = client.verify_ait(ait)
        print("\nVerification result:", result)


if __name__ == "__main__":
    main()
