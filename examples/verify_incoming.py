"""Example: verify an AIT from an incoming HTTP request (sync).

A tiny stdlib HTTP server that extracts a Bearer token from the
Authorization header and asks the registry whether it is valid.

Environment:
    AXIS_REGISTRY_URL  (default https://registry.axisprime.ai)
    PORT               (default 8787)

Run:
    python examples/verify_incoming.py
    curl -H "Authorization: Bearer <AIT>" http://localhost:8787/whoami
"""
from __future__ import annotations

import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from axis_protocol_sdk import AxisClient

REGISTRY_URL = os.environ.get("AXIS_REGISTRY_URL", "https://registry.axisprime.ai")
PORT = int(os.environ.get("PORT", "8787"))

client = AxisClient(registry_url=REGISTRY_URL)


class Handler(BaseHTTPRequestHandler):
    def _respond(self, status: int, body: dict) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802 (stdlib naming convention)
        auth = self.headers.get("authorization") or ""
        m = re.fullmatch(r"Bearer (.+)", auth)
        if not m:
            return self._respond(401, {"error": "Missing Bearer token"})

        result = client.verify_ait(m.group(1))
        if not result["valid"]:
            return self._respond(401, {"error": result["error"]})

        self._respond(
            200,
            {
                "authenticated_as": result["agent_id"],
                "operator": result["operator_id"],
                "status": result["status"],
                "token_expires_at": result["expires_at"],
            },
        )

    def log_message(self, format: str, *args) -> None:  # quieter logs
        pass


if __name__ == "__main__":
    print(f"Verifier listening on :{PORT}  (registry: {REGISTRY_URL})")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
