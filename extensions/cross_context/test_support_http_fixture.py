"""TEST-ONLY server: fake OAuth verifier, never connect it to an external tunnel.

This file intentionally exits unless CROSS_CONTEXT_TEST_FIXTURE=1 is set.
It is for local HTTP protocol integration tests, not for deployment.
"""
from __future__ import annotations

import os
from pathlib import Path
import sys

if __name__ == "__main__" and os.environ.get("CROSS_CONTEXT_TEST_FIXTURE") != "1":
    raise SystemExit("Fixture disabled outside explicit local test")

from mcp.server.auth.provider import AccessToken
from cross_context_http import ServerConfig, create_server, transport_policy


class FixtureVerifier:
    async def verify_token(self, token: str) -> AccessToken | None:
        allowed = {
            "test-parent": ("parent-client", "alice", ["cross_context.read", "cross_context.write"]),
            "test-child": ("child-client", "bob", ["cross_context.read", "cross_context.write"]),
            "test-untrusted": ("unknown-client", "third", ["cross_context.read", "cross_context.write"]),
            "test-readonly": ("parent-client", "alice", ["cross_context.read"]),
            "test-writeonly": ("parent-client", "alice", ["cross_context.write"]),
            "test-noscope": ("parent-client", "alice", []),
        }
        item = allowed.get(token)
        if item is None:
            return None
        client_id, subject, scopes = item
        return AccessToken(
            token=token,
            client_id=client_id,
            subject=subject,
            scopes=scopes,
            resource=os.environ["CROSS_CONTEXT_TEST_AUDIENCE"],
        )


def main():
    port = int(os.environ["CROSS_CONTEXT_TEST_PORT"])
    config = ServerConfig(
        issuer="https://issuer.fixture.invalid",
        audience=os.environ["CROSS_CONTEXT_TEST_AUDIENCE"],
        jwks_uri=os.environ.get("CROSS_CONTEXT_TEST_JWKS_URI", "https://issuer.fixture.invalid/jwks"),
        bindings={
            "parent-client|alice": "chat.parent",
            "child-client|bob": "chat.child",
        },
        allowed_targets={
            "chat.parent": frozenset({"chat.child"}),
            "chat.child": frozenset({"chat.parent"}),
        },
        db_path=Path(os.environ["CROSS_CONTEXT_TEST_DB"]),
        port=port,
    )
    # Explicit fixture-only switch: use real JWT verification against a local JWKS.
    verifier = None if os.environ.get("CROSS_CONTEXT_TEST_JWKS_URI") else FixtureVerifier()
    server = create_server(config, verifier=verifier)
    server.run(
        transport="streamable-http",
        host="127.0.0.1",
        port=port,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=131072,
        transport_security=transport_policy(config),
    )


if __name__ == "__main__":
    main()
