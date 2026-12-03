"""Ephemeral loopback dashboard demo with a simulated identity provider.

Run: python -m platform_core.demo_hub. No external provider or API key is used.
This demo is not a production authentication service or a TLS deployment.
"""
import argparse
import json
import secrets
import socket
import tempfile
import time
from pathlib import Path

import httpx
import uvicorn
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .api import create_app
from .context_store import ContextStore
from .identity_map import IdentityMap
from .project_admin import ProjectAdministration
from .token_verifier import IntrospectionConfig, TokenVerifier


class _ResponseStream(httpx.AsyncByteStream):
    def __init__(self, value):
        self.body = json.dumps(value).encode()

    async def __aiter__(self):
        yield self.body


def create_demo(path):
    """Create a demo in a caller-owned private directory; return app and token."""
    path = Path(path)
    path.touch(mode=0o600, exist_ok=False)
    store = ContextStore(path)
    store.provision_project("demo", "my-project")
    store.set_membership("demo", "my-project", "demo-user", "writer")
    ProjectAdministration(store).provision_administrator("demo", "demo-user")
    identities = IdentityMap(store)
    identities.provision("https://demo-issuer.invalid", "demo-subject", "demo", "demo-user")
    token = secrets.token_urlsafe(32)
    expiration = time.time() + 8 * 3600

    def introspect(request):
        from urllib.parse import parse_qs
        supplied = parse_qs(request.content.decode()).get("token", [""])[0]
        active = secrets.compare_digest(supplied, token) and time.time() < expiration
        return httpx.Response(200, stream=_ResponseStream({"active": active, "iss": "https://demo-issuer.invalid",
            "sub": "demo-subject", "aud": "https://demo-hub.invalid", "exp": expiration,
            "token_type": "Bearer", "scope": "platform.access project.read project.manage application.read application.write context.read context.write artifact.read artifact.write handoff.read handoff.write"}))

    config = IntrospectionConfig(endpoint="https://demo-issuer.invalid/introspect", client_id="demo",
        client_secret="simulated-demo-only", issuer="https://demo-issuer.invalid",
        audience="https://demo-hub.invalid", required_scope="platform.access")
    verifier = TokenVerifier(config, transport=httpx.MockTransport(introspect))
    app = create_app(store, identities, verifier)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1"])
    return app, token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("port must be between 0 and 65535")
    with tempfile.TemporaryDirectory(prefix="ai-hub-demo-") as directory:
        app, token = create_demo(Path(directory) / "demo.sqlite")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", args.port))
            listener.listen(128)
            port = listener.getsockname()[1]
            print(f"Local demo: http://127.0.0.1:{port}/setup", flush=True)
            print(f"Temporary demo access token: {token}", flush=True)
            print("Simulated identity provider; token expires in 8 hours. Ctrl+C deletes demo data.", flush=True)
            uvicorn.Server(uvicorn.Config(app, log_level="warning", access_log=False)).run(sockets=[listener])


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Demo stopped; temporary data deleted.")
