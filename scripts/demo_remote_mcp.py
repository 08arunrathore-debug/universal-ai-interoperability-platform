#!/usr/bin/env python3
"""Exercise the experimental MCP server locally, without credentials or a real IdP.

Run from the repository root: .venv/bin/python scripts/demo_remote_mcp.py
The listener is HTTP on 127.0.0.1 with an ephemeral port. The canonical example
HTTPS resource and Host header simulate a TLS-terminating proxy; no TLS proxy or
real OAuth server is present. Introspection is replaced by an in-process fake.
The database and fixed demonstration identities are temporary. This is a local
functional demonstration, not a production deployment or an OAuth security test.
"""

import asyncio
import json
import os
import secrets
from pathlib import Path
import socket
import sys
import tempfile
import time
from urllib.parse import parse_qs

# Direct execution places scripts/ on sys.path, not its parent.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import uvicorn

from platform_core.context_store import ContextStore
from platform_core.identity_map import IdentityMap
from platform_core.remote_mcp import create_remote_app
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


RESOURCE = "https://mcp.example/mcp"
ISSUER = "https://issuer.example"


class _Bytes(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def _fake_idp(request, token):
    # MockTransport intercepts all requests; it never opens a network connection.
    if str(request.url) != f"{ISSUER}/introspect":
        raise AssertionError("unexpected introspection target")
    supplied = parse_qs(request.content.decode("ascii")).get("token", [""])[0]
    claims = {"active": False}
    if secrets.compare_digest(supplied, token):
        claims = {"active": True, "iss": ISSUER, "sub": "demo-subject", "aud": RESOURCE,
                  "scope": "mcp context.read context.write", "token_type": "Bearer", "exp": time.time() + 60}
    return httpx.Response(200, stream=_Bytes(json.dumps(claims).encode("utf-8")))


async def main():
    token = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="uai-local-demo-") as directory:
        db_path = Path(directory) / "context.sqlite"
        fd = os.open(db_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        store = ContextStore(db_path)
        store.provision_project("demo-tenant", "demo-project")
        store.set_membership("demo-tenant", "demo-project", "demo-user", "writer")
        identities = IdentityMap(store)
        identities.provision(ISSUER, "demo-subject", "demo-tenant", "demo-user")
        config = IntrospectionConfig(endpoint=f"{ISSUER}/introspect", client_id="demo-client",
                                     client_secret="fake-demo-secret", issuer=ISSUER,
                                     audience=RESOURCE, required_scope="mcp")
        verifier = TokenVerifier(config, transport=httpx.MockTransport(lambda request: _fake_idp(request, token)))
        app = create_remote_app(store, identities, verifier, allowed_hosts=["mcp.example"],
                                allowed_origins=[], resource_url=RESOURCE, issuer_url=ISSUER)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind(("127.0.0.1", 0))
            listener.listen(128)
            listener.setblocking(False)
            port = listener.getsockname()[1]
            url = f"http://127.0.0.1:{port}/mcp"
            server = uvicorn.Server(uvicorn.Config(app, log_level="critical", lifespan="on", access_log=False))
            server_task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(10):
                    while not server.started:
                        if server_task.done():
                            await server_task
                            raise RuntimeError("demo server stopped during startup")
                        await asyncio.sleep(0.01)
                headers = {"Host": "mcp.example", "Authorization": f"Bearer {token}"}
                async with httpx.AsyncClient(headers=headers, trust_env=False, timeout=5) as client:
                    async with streamable_http_client(url, http_client=client) as (read, write, _):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            published = await session.call_tool("context_publish", {
                                "project_id": "demo-project", "summary": "Demo decision", "content": "Use shared context."})
                            if published.isError or not published.structuredContent:
                                raise RuntimeError("publish failed")
                            result = await session.call_tool("context_get", {"project_id": "demo-project",
                                "context_id": published.structuredContent["context_id"]})
                            if result.isError or result.structuredContent.get("content") != "Use shared context.":
                                raise RuntimeError("context retrieval failed")
                            print("Published and retrieved shared context through the MCP SDK.", flush=True)
                    identities.revoke(ISSUER, "demo-subject")
                    response = await client.post(url, json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
                                                 headers={"Accept": "application/json, text/event-stream"})
                    if response.status_code != 403:
                        raise RuntimeError("revoked identity was not rejected")
                    print("Revoked identity rejected with HTTP 403.", flush=True)
            finally:
                server.should_exit = True
                try:
                    await asyncio.wait_for(server_task, timeout=10)
                except asyncio.TimeoutError:
                    server_task.cancel()
                    await asyncio.gather(server_task, return_exceptions=True)
        finally:
            listener.close()
    print("Temporary database and loopback server cleaned up.", flush=True)


async def _bounded_main():
    async with asyncio.timeout(30):
        await main()


if __name__ == "__main__":
    asyncio.run(_bounded_main())
