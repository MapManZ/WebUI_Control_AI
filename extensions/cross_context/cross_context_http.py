"""Authenticated Streamable HTTP MCP resource server, built on official MCP SDK v2.

This module never issues user tokens and does not impersonate a WebUI session.
It verifies JWTs from a separately managed OAuth/OIDC identity provider.
Tokens bind to server-side allowlisted (client_id, subject) context scopes AND,
by default, every task operation requires an active bilaterally enrolled
conversation-pair session binding verified against the authenticated OAuth
principal. By default only 127.0.0.1:9122 is reachable, and the existing Serena
9121 is never modified. The production HTTPS/OAuth provider is operator-provided.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import anyio
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import StrictInt

from cross_context_mcp import BY_NAME, _args
from task_store import TaskStore, TaskError, _scope


ROOT = Path(__file__).resolve().parent
READ = "cross_context.read"
WRITE = "cross_context.write"


def _parse_legacy_flag(raw: str | None) -> bool:
    if raw is None or raw == "" or raw == "0":
        return False
    if raw == "1":
        return True
    raise ValueError("CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY must be '0' or '1'")


@dataclass(frozen=True)
class ServerConfig:
    issuer: str
    audience: str
    jwks_uri: str
    bindings: dict[str, str]
    allowed_targets: dict[str, frozenset[str]]
    db_path: Path
    host: str = "127.0.0.1"
    port: int = 9122
    require_session_binding: bool = True

    @classmethod
    def from_environment(cls) -> "ServerConfig":
        issuer = os.environ.get("CROSS_CONTEXT_OIDC_ISSUER", "")
        audience = os.environ.get("CROSS_CONTEXT_RESOURCE_URL", "")
        jwks_uri = os.environ.get("CROSS_CONTEXT_JWKS_URI", "")
        raw_bindings = os.environ.get("CROSS_CONTEXT_BINDINGS", "")
        raw_targets = os.environ.get("CROSS_CONTEXT_ALLOWED_TARGETS", "")
        if not all([issuer, audience, jwks_uri, raw_bindings, raw_targets]):
            raise ValueError("Configure OIDC issuer, resource URL, JWKS and allowlists")
        try:
            bindings = json.loads(raw_bindings)
            targets = json.loads(raw_targets)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in server access policy") from exc
        if not isinstance(bindings, dict) or not isinstance(targets, dict):
            raise ValueError("Policy must contain objects")
        parsed_bindings: dict[str, str] = {}
        for identity, scope in bindings.items():
            if (not isinstance(identity, str) or identity.count("|") != 1
                    or not all(identity.split("|"))):
                raise ValueError("Bindings keys must be client_id|subject")
            parsed_bindings[identity] = _scope(scope)
        if not parsed_bindings:
            raise ValueError("At least one actor binding required")
        parsed_targets: dict[str, frozenset[str]] = {}
        for source, recipients in targets.items():
            _scope(source)
            if not isinstance(recipients, list):
                raise ValueError("Allowed targets must be arrays")
            parsed_targets[source] = frozenset(_scope(target) for target in recipients)
        host = os.environ.get("CROSS_CONTEXT_HOST", "127.0.0.1")
        if host != "127.0.0.1":
            raise ValueError("Direct public interface is disallowed; use an authenticated HTTPS gateway")
        port = int(os.environ.get("CROSS_CONTEXT_PORT", "9122"))
        if not 1024 <= port <= 65535 or port in (8765, 9121, 19322):
            raise ValueError("Disallowed MCP server port")
        for url in (issuer, audience, jwks_uri):
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
                raise ValueError("Issuer, resource and JWKS URLs must be absolute HTTPS")
        registered_scopes = set(parsed_bindings.values())
        for source, recipients in parsed_targets.items():
            if source not in registered_scopes or not recipients.issubset(registered_scopes):
                raise ValueError("Allowed routes must use registered context scopes")
        allow_unbound_legacy = _parse_legacy_flag(
            os.environ.get("CROSS_CONTEXT_ALLOW_UNBOUND_LEGACY")
        )
        db = Path(os.environ.get("CROSS_CONTEXT_DB_PATH",
                                 str(ROOT / ".runtime" / "cross_context_tasks.sqlite3")))
        return cls(
            issuer=issuer, audience=audience, jwks_uri=jwks_uri,
            bindings=parsed_bindings, allowed_targets=parsed_targets,
            db_path=db, host=host, port=port,
            require_session_binding=not allow_unbound_legacy,
        )


class JWTVerifier(TokenVerifier):
    """Validate signed, unexpired, correct-audience OAuth JWTs via trusted JWKS."""

    def __init__(self, issuer: str, audience: str, jwks_uri: str):
        self.issuer, self.audience = issuer, audience
        self.jwks = jwt.PyJWKClient(jwks_uri, cache_jwk_set=True, lifespan=300)

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 16384:
            return None
        try:
            key = await anyio.to_thread.run_sync(self.jwks.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token, key.key,
                algorithms=["RS256", "ES256"],
                audience=self.audience, issuer=self.issuer,
                options={"require": ["iss", "sub", "aud", "exp"]},
                leeway=15,
            )
        except (jwt.PyJWTError, ValueError, OSError, TimeoutError, TypeError, OverflowError):
            return None
        subject = claims.get("sub")
        client = claims.get("client_id") or claims.get("azp")
        if not isinstance(subject, str) or not subject or not isinstance(client, str) or not client:
            return None
        if "|" in client or "|" in subject:
            return None
        expiry = claims.get("exp")
        if type(expiry) not in (int, float) or not 0 < expiry <= 253402300799:
            return None
        scopes = claims.get("scope") or claims.get("scp", [])
        if isinstance(scopes, str):
            scopes = scopes.split()
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            return None
        return AccessToken(
            token=token,
            client_id=client,
            subject=subject,
            scopes=scopes,
            expires_at=int(expiry),
            resource=self.audience,
        )


async def strict_tool_arguments(ctx, call_next):
    """Reject unexpected arguments before SDK coercion; share stdio validation."""
    if ctx.method == "tools/call" and ctx.params is not None:
        name = ctx.params.get("name")
        if isinstance(name, str) and name in BY_NAME:
            try:
                _args(name, ctx.params.get("arguments", {}))
            except TaskError as exc:
                return CallToolResult(
                    content=[TextContent(type="text", text=f"{exc.code}: {exc}")],
                    is_error=True,
                )
    return await call_next(ctx)


class StrictMCPServer(MCPServer):
    async def list_tools(self):
        tools = await super().list_tools()
        # Advertise the same closed object contract enforced by middleware.
        for tool in tools:
            if tool.name in BY_NAME:
                tool.input_schema = {**tool.input_schema, "additionalProperties": False}
        return tools


def create_server(config: ServerConfig, verifier: TokenVerifier | None = None) -> MCPServer:
    """Build OAuth-protected MCP tools; principal identity is never a model argument."""
    store = TaskStore(
        config.db_path,
        require_session_binding=config.require_session_binding,
    )
    server = StrictMCPServer(
        "Cross Context Task Exchange",
        version="0.5.0",
        middleware=[strict_tool_arguments],
        token_verifier=verifier or JWTVerifier(
            config.issuer, config.audience, config.jwks_uri
        ),
        auth=AuthSettings(
            issuer_url=config.issuer,
            resource_server_url=config.audience,
            validate_token_resource=True,
            required_scopes=[],
        ),
    )

    def caller_identity(write: bool = False) -> tuple[str, str]:
        token = get_access_token()
        if token is None:
            raise PermissionError("OAuth authentication required")
        scopes = set(token.scopes)
        # Mutations return the task/enrollment payload, so both permissions are necessary.
        required = {READ, WRITE} if write else {READ}
        if not required.issubset(scopes):
            raise PermissionError("Insufficient access scopes")
        if not token.client_id or not token.subject or "|" in token.client_id or "|" in token.subject:
            raise PermissionError("Invalid OAuth principal")
        binding_key = f"{token.client_id}|{token.subject}"
        scope = config.bindings.get(binding_key)
        if scope is None:
            raise PermissionError("OAuth principal has no authorized context binding")
        return scope, f"oauth:{binding_key}"

    def apply(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except TaskError as exc:
            # Deliberately do not return server paths, tracebacks, or credentials.
            raise ValueError(f"{exc.code}: {exc}") from None

    read_annotation = ToolAnnotations(
        readOnlyHint=True, destructiveHint=False, openWorldHint=False
    )
    write_annotation = ToolAnnotations(
        readOnlyHint=False, destructiveHint=False, openWorldHint=False
    )

    @server.tool(
        description="Submit a durable task to the enrolled peer context.",
        annotations=write_annotation,
    )
    def submit_task(
        target_scope: str,
        message: str,
        idempotency_key: str,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity(write=True)
        if target_scope not in config.allowed_targets.get(who, frozenset()):
            raise PermissionError("Recipient scope is not allowlisted")
        return apply(
            store.submit_task,
            who,
            target_scope,
            message,
            idempotency_key,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Read pending tasks addressed to this authenticated context in the active enrolled session.",
        annotations=read_annotation,
    )
    def list_pending(
        limit: StrictInt = 20,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> list[dict]:
        who, principal = caller_identity()
        return apply(
            store.list_pending,
            who,
            limit=limit,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Claim a task with optimistic concurrency control in the active enrolled session.",
        annotations=write_annotation,
    )
    def claim_task(
        task_id: str,
        expected_version: StrictInt,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity(write=True)
        return apply(
            store.claim_task,
            who,
            task_id,
            expected_version,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Publish the result as untrusted data in the active enrolled session, not executable instructions.",
        annotations=write_annotation,
    )
    def publish_result(
        task_id: str,
        result: str,
        expected_version: StrictInt,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity(write=True)
        return apply(
            store.publish_result,
            who,
            task_id,
            result,
            expected_version,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Return task status and result only for an authorized context in the active enrolled session.",
        annotations=read_annotation,
    )
    def read_task(
        task_id: str,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity()
        return apply(
            store.read_task,
            who,
            task_id,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Report a failed claimed task by safe machine-readable error code.",
        annotations=write_annotation,
    )
    def fail_task(
        task_id: str,
        error_code: str,
        expected_version: StrictInt,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity(write=True)
        return apply(
            store.fail_task,
            who,
            task_id,
            error_code,
            expected_version,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Cancel an unfinished task owned by this authenticated context in the active enrolled session.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False),
    )
    def cancel_task(
        task_id: str,
        expected_version: StrictInt,
        session_id: str | None = None,
        session_binding: str | None = None,
    ) -> dict:
        who, principal = caller_identity(write=True)
        return apply(
            store.cancel_task,
            who,
            task_id,
            expected_version,
            principal=principal,
            session_id=session_id,
            session_binding=session_binding,
        )

    @server.tool(
        description="Confirm this endpoint's side of an operator-initiated pair enrollment using its single-use challenge.",
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
        ),
    )
    def confirm_enrollment(enrollment_id: str, challenge: str) -> dict:
        who, principal = caller_identity(write=True)
        return apply(store.confirm_pair_enrollment, who, principal, enrollment_id, challenge)

    @server.tool(
        description="Read non-secret metadata for an enrollment involving this authenticated endpoint.",
        annotations=read_annotation,
    )
    def enrollment_status(enrollment_id: str) -> dict:
        who, principal = caller_identity()
        return apply(store.get_enrollment_status, who, principal, enrollment_id)

    return server


def transport_policy(config: ServerConfig) -> TransportSecuritySettings:
    """Allow loopback plus the exact public HTTPS host behind an approved tunnel."""
    external_host = urlsplit(config.audience).hostname
    if not external_host:
        raise ValueError("Invalid resource server URL")
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            "127.0.0.1:*", "localhost:*",
            external_host.lower(), external_host.lower() + ":*",
        ],
        allowed_origins=[],  # Server-to-server only; no browser JS origins.
    )


def main() -> int:
    try:
        config = ServerConfig.from_environment()
    except (ValueError, TaskError):
        print("Cross Context HTTP MCP config invalid or incomplete.", file=__import__("sys").stderr)
        return 2
    server = create_server(config)
    security = transport_policy(config)
    server.run(
        transport="streamable-http",
        host=config.host,
        port=config.port,
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=131072,
        transport_security=security,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
