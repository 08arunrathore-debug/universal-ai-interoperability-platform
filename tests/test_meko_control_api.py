"""Full local resource-server integration; synthetic OAuth and provider only."""
import json
import sys
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from platform_core.api import create_app
from platform_core.context_store import AccessDenied
from platform_core.identity_map import IdentityMap
from platform_core.meko_control_api import MekoControlPlane
from platform_core.meko_provider import MekoUnavailable
from platform_core.meko_sync import MekoSync
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
import test_meko_recovery as recovery_fixtures
import test_meko_sync as fixtures


@unittest.skipUnless(sys.platform == "linux", "managed journal requires Linux")
class ControlAPITests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.SyncTests.setUp
    promote = fixtures.SyncTests.promote
    compose = recovery_fixtures.RecoveryTests.compose
    approve = recovery_fixtures.RecoveryTests.approve
    retention = recovery_fixtures.RecoveryTests.retention
    interrupt_export = recovery_fixtures.RecoveryTests.interrupt_export

    async def asyncSetUp(self):
        self.review, self.sync = self.compose()
        self.control = MekoControlPlane(self.review, self.sync)
        self.identities = IdentityMap(self.kb.store)
        for subject in ("human", "a", "b"):
            self.identities.provision("issuer", subject, "tenant", subject)
        self.kb.store.provision_project("other", "project")
        self.kb.store.set_membership("other", "project", "human", "writer")
        self.identities.provision("issuer", "foreign", "other", "human")
        self.calls = []

        def introspect(request):
            token = parse_qs(request.content.decode())["token"][0]
            self.calls.append(token)
            subject = {"read-only": "human", "foreign": "foreign"}.get(token, token)
            return httpx.Response(200, stream=httpx.ByteStream(json.dumps({
                "active": token != "invalid", "iss": "issuer", "aud": "resource",
                "sub": subject, "exp": time.time() + 100, "token_type": "Bearer",
                "scope": "base" if token == "read-only" else "base knowledge.approve",
            }).encode()))

        self.verifier = TokenVerifier(IntrospectionConfig(
            "https://id.example/introspect", "client", "secret", "issuer", "resource", "base"),
            transport=httpx.MockTransport(introspect))
        self.app = create_app(self.kb.store, self.identities, self.verifier, meko_control=self.control)
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="http://test")
        self.addAsyncCleanup(self.client.aclose)
        self.root = f"/v1/projects/project/knowledge/{self.shared}/meko"
        self.export = self.root + "/exports/" + self.promotion["promotion_id"]

    async def request(self, method, path, token="human", **kwargs):
        headers = {"Authorization": "Bearer " + token} if token else {}
        return await self.client.request(method, path, headers=headers, **kwargs)

    async def test_default_off_and_untrusted_composition(self):
        app = create_app(self.kb.store, self.identities, self.verifier)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            self.assertEqual((await client.get(self.export + "/preview")).status_code, 404)
        with self.assertRaises(ValueError):
            create_app(self.kb.store, self.identities, self.verifier, meko_control=object())
        with self.assertRaises(ValueError):
            MekoControlPlane(self.review, MekoSync(
                self.path, self.scope, self.kb, approve_export=lambda *_: True,
                approve_delete=self.review.authorize_delete, approve_recovery=self.review.authorize_recovery,
                gateway=self.gateway, worker_fencing=True))

    async def test_auth_scope_and_native_acl_before_journal(self):
        operation = "sha256:" + "0" * 64
        path = self.root + "/operations/" + operation + "/preview"
        with patch.object(self.sync, "status", side_effect=AssertionError("journal accessed")):
            for token, status in [(None, 401), ("invalid", 401), ("read-only", 403),
                                  ("a", 404), ("b", 404), ("foreign", 404), ("unknown", 403)]:
                response = await self.request("GET", path, token)
                self.assertEqual(response.status_code, status, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
            for wrong in (path.replace("/project/", "/other/"),
                          path.replace(self.shared, self.private)):
                self.assertEqual((await self.request("GET", wrong)).status_code, 404)
        self.kb.set_approver("tenant", "project", self.shared, "human", False, expected_revision=1)
        self.assertEqual((await self.request("GET", self.export + "/preview")).status_code, 404)

    async def test_export_preview_consent_dispatch_and_revocation(self):
        response = await self.request("GET", self.export + "/preview")
        self.assertEqual(response.status_code, 200, response.text)
        preview = response.json()
        self.assertNotIn(fixtures.CONTENT, response.text)
        self.assertNotIn(self.scope.endpoint, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        body = {"expected_payload_hash": preview["payload_hash"], "consent": True}
        for extra, status in [({"consent": False}, 404), ({"consent": "true"}, 422),
                              ({"expected_payload_hash": "sha256:" + "0"*64}, 409),
                              ({"reviewer": "private-secret"}, 422), ({"datapack": "private-secret"}, 422)]:
            response = await self.request("POST", self.export + "/reviews", json={**body, **extra})
            self.assertEqual(response.status_code, status, response.text)
            self.assertNotIn("private-secret", response.text)
        response = await self.request("POST", self.export + "/reviews", json=body)
        self.assertEqual(response.status_code, 201, response.text)
        ident = response.json()["review_id"]
        self.assertEqual(self.gateway.uploads, [])
        row = self.sync.stage(self.promotion["promotion_id"], reviewer="human", review_id=ident)
        self.assertEqual(row["operation"], preview["operation"])
        revoke = self.root + "/reviews/" + ident + "/revoke"
        self.assertEqual((await self.request("POST", revoke, json={"expected_revision": 2})).status_code, 409)
        self.assertEqual((await self.request("POST", revoke, json={"expected_revision": 1})).status_code, 200)
        self.assertEqual((await self.request("POST", revoke, json={"expected_revision": 1})).status_code, 409)
        self.assertEqual((await self.sync.export(row["operation"]))["state"], "quarantined")
        self.assertEqual(self.gateway.uploads, [])
        self.assertEqual(len(self.calls), 7)

    async def test_delete_exact_preview_and_audit_import(self):
        _, row = self.approve(self.review, self.sync)
        op = row["operation"]
        await self.sync.export(op)
        self.sync.quarantine(op)
        self.retention()
        root = self.root + "/operations/" + op
        response = await self.request("GET", root + "/preview")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn("document-1", response.text)
        preview = response.json()
        body = {"expected_revision": preview["revision"], "expected_document_binding": preview["document_binding"],
                "consent": True}
        for override in ({"expected_revision": preview["revision"]+1},
                         {"expected_document_binding": "sha256:"+"0"*64}):
            response = await self.request("POST", root + "/delete-reviews", json={**body, **override})
            self.assertEqual(response.status_code, 409, response.text)
        response = await self.request("POST", root + "/delete-reviews", json=body)
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(self.gateway.deletes, [])
        await self.sync.delete(op, reviewer="human", review_id=response.json()["review_id"])
        audit = self.root + "/audit/import"
        for invalid in (0, 101, True, "2"):
            self.assertEqual((await self.request("POST", audit, json={"limit": invalid})).status_code, 422)
        for expected in ({"imported": 2, "last_seq": 2, "remaining": True},
                         {"imported": 2, "last_seq": 4, "remaining": True},
                         {"imported": 2, "last_seq": 6, "remaining": False},
                         {"imported": 0, "last_seq": 6, "remaining": False}):
            response = await self.request("POST", audit, json={"limit": 2})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json(), expected)
        self.assertEqual(self.gateway.deletes, ["document-1"])

    async def test_recovery_review_only_fenced_and_revocable(self):
        op = await self.interrupt_export(self.sync)
        root = self.root + "/operations/" + op
        preview = (await self.request("GET", root + "/preview")).json()
        body = {"consent": True, "expected_revision": preview["revision"], "expected_state": preview["state"]}
        with self.sync._worker_fence(require=True):
            response = await self.request("POST", root + "/recovery-reviews", json=body)
            self.assertEqual(response.status_code, 503, response.text)
        response = await self.request("POST", root + "/recovery-reviews", json=body)
        self.assertEqual(response.status_code, 201, response.text)
        ident = response.json()["review_id"]
        self.assertEqual(self.sync.status(op)["state"], "exporting")
        revoke = self.root + "/recovery-reviews/" + ident + "/revoke"
        self.assertEqual((await self.request("POST", revoke, json={"expected_revision": 1})).status_code, 200)
        with self.assertRaises(AccessDenied):
            self.sync.recover_interrupted(op, reviewer="human", review_id=ident)
        self.assertEqual(len(self.gateway.uploads), 1)
        self.assertEqual((await self.request("POST", root + "/dispatch", json={})).status_code, 404)

    async def test_errors_redacted_and_identity_revocation(self):
        with patch.object(self.review, "preview_export", side_effect=MekoUnavailable("private-secret")):
            response = await self.request("GET", self.export + "/preview")
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("private-secret", response.text)
        self.identities.revoke("issuer", "human")
        response = await self.request("GET", self.export + "/preview")
        self.assertEqual(response.status_code, 403)

    async def test_retention_sweep_authenticated_preview_and_execute(self):
        _, row = self.approve(self.review, self.sync)
        self.review.revoke(self.h, row["review_id"], expected_revision=1)
        route = self.root + "/retention/sweep"
        for token, status in ((None, 401), ("read-only", 403), ("a", 404), ("foreign", 404)):
            response = await self.request("POST", route, token, json={"execute": True})
            self.assertEqual(response.status_code, status, response.text)
        for body in ({}, {"execute": "true"}, {"execute": True, "path": "private-secret"}):
            response = await self.request("POST", route, json=body)
            self.assertEqual(response.status_code, 422, response.text)
            self.assertNotIn("private-secret", response.text)
        preview = await self.request("POST", route, json={"execute": False})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertTrue(preview.json()["items"][0]["would_quarantine"])
        self.assertEqual(preview.headers["cache-control"], "no-store")
        self.assertEqual(self.sync.status(row["operation"])["state"], "queued")
        result = await self.request("POST", route, json={"execute": True})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json()["quarantined"], 1)
        self.assertEqual(self.sync.status(row["operation"])["state"], "quarantined")
        self.assertEqual(self.gateway.uploads, [])
        self.assertEqual(self.gateway.deletes, [])
