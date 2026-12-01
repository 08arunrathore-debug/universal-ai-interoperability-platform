import json
import tempfile
import time
import unittest
from pathlib import Path

import httpx

from platform_core.api import create_app
from platform_core.context_store import ContextStore, Principal
from platform_core.identity_map import IdentityMap
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


class ByteStream(httpx.AsyncByteStream):
    def __init__(self, content):
        self.content = content

    async def __aiter__(self):
        yield self.content


class APITests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ContextStore(Path(self.tmp.name) / "test.sqlite")
        self.store.provision_project("tenant-a", "project")
        self.store.set_membership("tenant-a", "project", "alice", "writer")
        self.store.provision_project("tenant-b", "project")
        self.store.set_membership("tenant-b", "project", "bob", "writer")
        self.other = self.store.publish(Principal("tenant-b", "bob"), "project", "private", "other tenant")
        self.identities = IdentityMap(self.store)
        self.identities.provision("https://issuer.example", "alice-sub", "tenant-a", "alice")
        self.calls = 0
        self.introspection_status = 200
        self.claims = {"active": True, "iss": "https://issuer.example", "sub": "alice-sub",
                       "aud": "https://api.example", "scope": "platform.access context.read context.write", "token_type": "Bearer",
                       "exp": time.time() + 3600}

        def introspect(request):
            self.calls += 1
            return httpx.Response(self.introspection_status, stream=ByteStream(json.dumps(self.claims).encode()))

        config = IntrospectionConfig(endpoint="https://issuer.example/introspect", client_id="client",
                                     client_secret="secret", issuer="https://issuer.example",
                                     audience="https://api.example", required_scope="platform.access")
        self.verifier = TokenVerifier(config, transport=httpx.MockTransport(introspect))
        app = create_app(self.store, self.identities, self.verifier)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://api.example")
        self.addAsyncCleanup(self.client.aclose)
        self.headers = {"Authorization": "Bearer test-token"}

    async def test_authenticated_context_roundtrip_checks_every_request(self):
        created = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                         json={"summary": "Decision", "content": "private"})
        self.assertEqual(created.status_code, 201)
        context_id = created.json()["context_id"]
        result = await self.client.get(f"/v1/projects/project/contexts/{context_id}", headers=self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json()["content"], "private")
        self.assertEqual(self.calls, 2)
        self.store.set_membership("tenant-a", "project", "alice", None)
        self.assertEqual((await self.client.get(f"/v1/projects/project/contexts/{context_id}", headers=self.headers)).status_code, 404)
        self.assertEqual(self.calls, 3)

    async def test_invalid_auth_and_cross_tenant_access_denied(self):
        path = "/v1/projects/project/contexts/" + self.other["context_id"]
        self.assertEqual((await self.client.get(path)).status_code, 401)
        self.assertEqual(self.calls, 0)
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 404)
        for claim, value in [("active", False), ("aud", "https://other.example"),
                             ("scope", "other"), ("exp", time.time() - 10)]:
            with self.subTest(claim=claim):
                original = self.claims[claim]
                self.claims[claim] = value
                self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 401)
                self.claims[claim] = original
        self.identities.revoke("https://issuer.example", "alice-sub")
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 403)

    async def test_viewer_cannot_write_and_unknown_identity_is_not_trusted(self):
        self.store.set_membership("tenant-a", "project", "alice", "viewer")
        response = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                          json={"summary": "x", "content": "y"})
        self.assertEqual(response.status_code, 404)
        self.claims["sub"] = "unmapped"
        self.assertEqual((await self.client.get("/v1/projects/project/contexts/x", headers=self.headers)).status_code, 403)

    async def test_grant_scope_intersects_with_project_role(self):
        context = self.store.publish(Principal("tenant-a", "alice"), "project", "title", "content")
        path = "/v1/projects/project/contexts/" + context["context_id"]
        self.claims["scope"] = "platform.access context.read"
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 200)
        write = await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                       json={"summary": "x", "content": "y"})
        self.assertEqual(write.status_code, 403)
        self.assertIn("insufficient_scope", write.headers["www-authenticate"])
        self.claims["scope"] = "platform.access context.write"
        self.assertEqual((await self.client.get(path, headers=self.headers)).status_code, 403)
        self.assertEqual((await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                                json={"summary": "x", "content": "y"})).status_code, 201)
        self.store.set_membership("tenant-a", "project", "alice", "viewer")
        self.assertEqual((await self.client.post("/v1/projects/project/contexts", headers=self.headers,
                                                json={"summary": "x", "content": "y"})).status_code, 404)

    async def test_malformed_bearer_never_reaches_introspection(self):
        for header in ("Basic abc", "Bearer two tokens", "Bearer ", "Bearer " + "a" * 5000):
            self.assertEqual((await self.client.get("/v1/projects/project/contexts/x", headers={"Authorization": header})).status_code, 401)
        self.assertEqual(self.calls, 0)

    async def test_identity_provider_failure_fails_closed_without_exposing_token(self):
        self.introspection_status = 503
        response = await self.client.get("/v1/projects/project/contexts/x", headers=self.headers)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("test-token", response.text)
        self.assertNotIn("secret", response.text)


if __name__ == "__main__":
    unittest.main()
