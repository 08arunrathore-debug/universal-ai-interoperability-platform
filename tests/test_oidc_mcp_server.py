"""Operator configuration and fixture OIDC/MCP integration tests."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from urllib.parse import parse_qs

import httpx

from platform_core.context_store import ContextStore
from platform_core.enterprise_sso import ConfigurationError, load_settings
from platform_core.identity_map import IdentityMap
from platform_core.oidc_mcp_server import (
    build_remote_app, check_oidc_metadata, probe_project, read_probe_token,
    validate_mcp_settings,
)


class Stream(httpx.AsyncByteStream):
    def __init__(self, body):
        self.body = body

    async def __aiter__(self):
        yield self.body


def response(value, *, status=200, headers=None):
    return httpx.Response(status, headers=headers or {"Content-Type": "application/json"},
                          stream=Stream(json.dumps(value).encode()))


class OIDCMCPTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "hub.sqlite"
        self.db.touch(mode=0o600)
        self.store = ContextStore(self.db)
        self.identities = IdentityMap(self.store)
        self.store.provision_project("tenant", "project")
        self.store.set_membership("tenant", "project", "user", "writer")
        self.issuer = "https://issuer.example/realms/company"
        self.resource = "https://hub.example/mcp"
        self.identities.provision(self.issuer, "subject", "tenant", "user")
        self.value = {
            "database_path": str(self.db), "resource_origin": "https://hub.example",
            "issuer": self.issuer, "audience": self.resource,
            "introspection_endpoint": self.issuer + "/introspect",
            "client_id": "fixture-resource", "client_secret_env": "UAIP_SSO_CLIENT_SECRET",
            "required_scope": "mcp",
        }
        self.path = self.root / "private.json"
        self.path.touch(mode=0o600)
        self.env = {"UAIP_SSO_CLIENT_SECRET": "fixture-secret"}
        self.metadata = {
            "issuer": self.issuer, "introspection_endpoint": self.issuer + "/introspect",
            "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token",
            "jwks_uri": self.issuer + "/jwks",
            "response_types_supported": ["code"],
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code"],
            "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
        }

    def settings(self, **changes):
        self.path.write_text(json.dumps({**self.value, **changes}))
        return load_settings(self.path, environ=self.env)

    def test_profile_is_explicit_and_check_is_read_only(self):
        settings = self.settings()
        before = self.db.read_bytes()
        self.assertEqual(validate_mcp_settings(settings), self.db)
        self.assertEqual(self.db.read_bytes(), before)
        for changes in (
            {"audience": "enterprise-hub"}, {"resource_origin": "https://hub.example/"},
            {"required_scope": "platform.access"}, {"enable_local_models": True},
        ):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                validate_mcp_settings(self.settings(**changes))
        for origins in (["*"], ["http://browser.example"], ["https://browser.example/"],
                        ["https://browser.example", "https://browser.example"]):
            with self.subTest(origins=origins), self.assertRaises(ConfigurationError):
                validate_mcp_settings(settings, allowed_origins=origins)
        self.assertEqual(validate_mcp_settings(settings, allowed_origins=["https://browser.example"]), self.db)

    async def test_discovery_pins_issuer_and_endpoint_without_sending_secrets(self):
        requests = []
        def fetch(request):
            requests.append(request)
            return response(self.metadata)
        await check_oidc_metadata(self.settings(), transport=httpx.MockTransport(fetch))
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].method, "GET")
        self.assertEqual(str(requests[0].url), self.issuer + "/.well-known/openid-configuration")
        self.assertNotIn("authorization", requests[0].headers)
        self.assertNotIn("fixture-secret", str(requests[0].headers))
        self.assertEqual(requests[0].content, b"")

    async def test_metadata_fails_closed(self):
        settings = self.settings()
        for changes in (
            {"issuer": self.issuer + "/"}, {"introspection_endpoint": "https://attacker.example/introspect"},
            {"authorization_endpoint": "http://issuer.example/authorize"},
            {"token_endpoint": "https://user@issuer.example/token"},
            {"jwks_uri": "https://issuer.example/jwks?x=1"},
            {"response_types_supported": ["token"]},
            {"code_challenge_methods_supported": ["plain"]},
            {"grant_types_supported": ["client_credentials"]},
            {"introspection_endpoint_auth_methods_supported": ["none"]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                await check_oidc_metadata(settings, transport=httpx.MockTransport(
                    lambda request: response({**self.metadata, **changes})))
        for status, headers, body in (
            (302, {"Location": "https://attacker.example/"}, b""),
            (200, {"Content-Type": "text/html"}, b"<html>"),
            (200, {"Content-Type": "application/json", "Content-Encoding": "gzip"}, b"x"),
            (200, {"Content-Type": "application/json"}, b"x" * 65537),
            (200, {"Content-Type": "application/json"}, b'{"issuer":"a","issuer":"b"}'),
        ):
            with self.subTest(status=status, headers=headers), self.assertRaises(ConfigurationError):
                await check_oidc_metadata(settings, transport=httpx.MockTransport(
                    lambda request: httpx.Response(status, headers=headers, stream=Stream(body))))

    async def test_configured_remote_resource_metadata_and_live_probe_fixture(self):
        settings = self.settings()
        claims = {"active": True, "iss": self.issuer, "sub": "subject",
                  "aud": self.resource, "token_type": "Bearer", "scope": "mcp project.read",
                  "exp": time.time() + 300}
        calls = []
        def introspect(request):
            self.assertEqual(str(request.url), self.value["introspection_endpoint"])
            self.assertEqual(parse_qs(request.content.decode())["token"], ["fixture-access-token"])
            calls.append(request)
            return response(claims)
        transport = httpx.MockTransport(introspect)
        app = build_remote_app(settings, allowed_origins=["https://browser.example"], transport=transport)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://hub.example") as client:
            metadata = await client.get("/.well-known/oauth-protected-resource/mcp")
            self.assertEqual(metadata.status_code, 200)
            self.assertEqual(metadata.json()["resource"], self.resource)
            self.assertEqual(metadata.json()["authorization_servers"], [self.issuer])
            self.assertEqual((await client.get("/mcp")).status_code, 401)
            self.assertEqual((await client.get("/mcp", headers={"Host": "wrong.example"})).status_code, 421)
            self.assertEqual((await client.get("/mcp", headers={"Origin": "https://wrong.example"})).status_code, 403)
        self.assertEqual(calls, [])
        await probe_project(settings, "fixture-access-token", "project", "writer", transport=transport)
        self.store.set_membership("tenant", "project", "user", "viewer")
        with self.assertRaises(ConfigurationError):
            await probe_project(settings, "fixture-access-token", "project", "writer", transport=transport)
        await probe_project(settings, "fixture-access-token", "project", "viewer", transport=transport)
        claims["exp"] = time.time() - 1
        with self.assertRaises(ConfigurationError):
            await probe_project(settings, "fixture-access-token", "project", "viewer", transport=transport)
        claims["exp"] = time.time() + 300
        claims["scope"] = "mcp"
        with self.assertRaises(ConfigurationError):
            await probe_project(settings, "fixture-access-token", "project", "viewer", transport=transport)
        claims["scope"] = "mcp project.read"
        self.identities.revoke(self.issuer, "subject")
        with self.assertRaises(ConfigurationError):
            await probe_project(settings, "fixture-access-token", "project", "viewer", transport=transport)
        self.assertGreater(len(calls), 3)

    def test_probe_token_requires_explicit_bounded_reference(self):
        self.assertEqual(read_probe_token("UAIP_TEST_TOKEN", environ={"UAIP_TEST_TOKEN": "abc.def-123"}), "abc.def-123")
        for reference, value in (("HOME", "abc"), ("UAIP_TEST_TOKEN", ""), ("UAIP_TEST_TOKEN", "a b"),
                                 ("UAIP_TEST_TOKEN", "a" * 4097)):
            with self.subTest(reference=reference), self.assertRaises(ConfigurationError):
                read_probe_token(reference, environ={reference: value})
