"""Operator-configured MCP OAuth resource server and OIDC readiness checks.

No authorization server, login UI, token issuance or automatic provisioning.
Only a trusted operator supplies private configuration and optional probe token.
The listener is loopback-only; external TLS and deployment controls are separate.
"""
import argparse
import asyncio
import json
import os
import re

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .context_store import ContextStore, _identifier
from .egress import EgressTransport
from .enterprise_sso import ConfigurationError, EnterpriseSettings, load_settings, validate_schema
from .identity_map import IdentityMap
from .remote_mcp import _allowlist, _https_url, create_remote_app
from .token_verifier import TokenVerifier


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate metadata field")
        result[key] = value
    return result


def validate_mcp_settings(settings, *, allowed_origins=()):
    """Validate the dedicated MCP profile without contacting the IdP or writing."""
    if not isinstance(settings, EnterpriseSettings):
        raise TypeError("explicit private enterprise settings required")
    try:
        origin = _https_url(settings.resource_origin, "resource_origin")
        config = settings.verifier_config
        if (origin.path or config.audience != settings.resource_origin + "/mcp"
                or config.required_scope != "mcp" or settings.enable_local_models
                or settings.deprovision_tenant is not None
                or settings.deprovision_credential is not None):
            raise ValueError("invalid dedicated MCP configuration")
        _https_url(config.issuer, "issuer")
        _https_url(config.endpoint, "introspection_endpoint")
        origins = _allowlist(allowed_origins, "allowed_origins", allow_empty=True)
        if len(origins) > 32 or len(set(origins)) != len(origins):
            raise ValueError("bounded distinct origins required")
        for value in origins:
            if _https_url(value, "allowed_origin").path:
                raise ValueError("origin must not contain a path")
    except (TypeError, ValueError):
        raise ConfigurationError("Invalid dedicated MCP profile or origin allowlist") from None
    return validate_schema(settings)


async def check_oidc_metadata(settings, *, transport=None):
    """Fetch only the operator-pinned issuer's OIDC discovery document.

    The introspection endpoint is already explicitly configured and must match
    exactly. Discovery cannot redirect credentials or select another issuer.
    This readiness profile requires authorization code + advertised S256.
    """
    if not isinstance(settings, EnterpriseSettings):
        raise TypeError("explicit private enterprise settings required")
    cfg = settings.verifier_config
    try:
        _https_url(cfg.issuer, "issuer")
        _https_url(cfg.endpoint, "introspection_endpoint")
        url = cfg.issuer.rstrip("/") + "/.well-known/openid-configuration"
        _https_url(url, "discovery_url")
        async with asyncio.timeout(cfg.timeout_seconds):
            async with httpx.AsyncClient(
                timeout=cfg.timeout_seconds, follow_redirects=False, trust_env=False,
                transport=transport if transport is not None else EgressTransport(
                    url, allowed_networks=cfg.allowed_networks),
            ) as client:
                async with client.stream("GET", url, headers={
                    "Accept": "application/json", "Accept-Encoding": "identity",
                }) as response:
                    if (response.status_code != 200
                            or response.headers.get("content-encoding", "identity").lower() != "identity"
                            or response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
                        raise ValueError("invalid metadata response")
                    body = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(body) + len(chunk) > 65536:
                            raise ValueError("metadata exceeds limit")
                        body.extend(chunk)
        metadata = json.loads(body, object_pairs_hook=_unique_fields)
        if (not isinstance(metadata, dict) or metadata.get("issuer") != cfg.issuer
                or metadata.get("introspection_endpoint") != cfg.endpoint):
            raise ValueError("issuer or introspection endpoint mismatch")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            _https_url(metadata.get(field), field)
        for field, required in (
            ("response_types_supported", "code"),
            ("code_challenge_methods_supported", "S256"),
            ("grant_types_supported", "authorization_code"),
            ("introspection_endpoint_auth_methods_supported", "client_secret_basic"),
        ):
            # The latter two fields have specification defaults; if explicitly
            # advertised, the supported deployment profile must be included.
            if field not in metadata and field in (
                "grant_types_supported", "introspection_endpoint_auth_methods_supported"
            ):
                continue
            values = metadata.get(field)
            if (not isinstance(values, list) or not all(isinstance(v, str) for v in values)
                    or required not in values):
                raise ValueError("required OAuth capability not advertised")
    except (httpx.HTTPError, ValueError, TypeError, UnicodeError, OverflowError, RecursionError, TimeoutError):
        raise ConfigurationError("OIDC metadata unavailable or incompatible with the configured MCP profile") from None


def build_remote_app(settings, *, allowed_origins=(), transport=None):
    database = validate_mcp_settings(settings, allowed_origins=allowed_origins)
    cfg = settings.verifier_config
    store = ContextStore(database)
    return create_remote_app(
        store, IdentityMap(store), TokenVerifier(cfg, transport=transport),
        allowed_hosts=[_https_url(settings.resource_origin, "resource_origin").netloc],
        allowed_origins=list(allowed_origins), resource_url=cfg.audience, issuer_url=cfg.issuer,
    )


def read_probe_token(reference, *, environ=None):
    if not isinstance(reference, str) or not re.fullmatch(r"UAIP_[A-Z][A-Z0-9_]{0,95}", reference):
        raise ConfigurationError("Explicit UAIP probe-token environment reference required")
    environment = os.environ if environ is None else environ
    token = environment.get(reference)
    if (not isinstance(token, str) or not 1 <= len(token) <= 4096
            or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token)):
        raise ConfigurationError("Configured probe access token unavailable or invalid")
    return token


async def probe_project(settings, token, project, role, *, allowed_origins=(), transport=None):
    """Read-only MCP tool probe through the actual resource-server factory.

    With no test transport, token introspection contacts the configured IdP.
    ASGI transport bypasses network/TLS for the resource itself, not the IdP.
    Audit metadata and normal store initialization may be written locally.
    """
    try:
        _identifier(project, "expected_project")
        if role not in ("viewer", "writer"):
            raise ValueError("expected role required")
        app = build_remote_app(settings, allowed_origins=allowed_origins, transport=transport)
        async with asyncio.timeout(60):
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    headers={"Authorization": "Bearer " + token},
                    trust_env=False,
                ) as client:
                    async with streamable_http_client(settings.verifier_config.audience, http_client=client) as (read, write, _):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            cursor = None
                            for _ in range(10):
                                args = {"limit": 100}
                                if cursor is not None:
                                    args["after"] = cursor
                                result = await session.call_tool("project_list", args)
                                if result.isError or not isinstance(result.structuredContent, dict):
                                    raise ValueError("project probe failed")
                                page = result.structuredContent
                                for item in page["items"]:
                                    if item["project_id"] == project:
                                        if item["role"] != role:
                                            raise ValueError("project role mismatch")
                                        return
                                cursor = page["next_cursor"]
                                if cursor is None:
                                    break
                            raise ValueError("expected project not found within bounded probe")
    except Exception:
        # Never print a token, remote exception, raw claims or project inventory.
        raise ConfigurationError("MCP access-token/project probe failed") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--allow-origin", action="append", default=[])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate private configuration/schema without network")
    mode.add_argument("--check-idp", action="store_true", help="Validate configuration and OIDC metadata without tokens")
    mode.add_argument("--probe-token-env", help="Read an existing access token from the named private UAIP environment variable")
    parser.add_argument("--expected-project")
    parser.add_argument("--expected-role", choices=("viewer", "writer"))
    args = parser.parse_args()
    if bool(args.probe_token_env) != bool(args.expected_project and args.expected_role) or (
            not args.probe_token_env and (args.expected_project or args.expected_role)):
        parser.error("--probe-token-env requires --expected-project and --expected-role together")
    try:
        settings = load_settings(args.config)
        validate_mcp_settings(settings, allowed_origins=args.allow_origin)
        if args.check:
            print("Private MCP configuration and schema validated; no network checks performed")
            return
        asyncio.run(check_oidc_metadata(settings))
        if args.check_idp:
            print("OIDC metadata and configured introspection endpoint validated; token flow not tested")
            return
        if args.probe_token_env:
            token = read_probe_token(args.probe_token_env)
            asyncio.run(probe_project(settings, token, args.expected_project, args.expected_role,
                                      allowed_origins=args.allow_origin))
            print("OIDC metadata and MCP access-token/project role probe passed; external TLS and login not tested")
            return
        app = build_remote_app(settings, allowed_origins=args.allow_origin)
    except ConfigurationError as error:
        parser.exit(2, str(error) + "\n")
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=settings.port, proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
