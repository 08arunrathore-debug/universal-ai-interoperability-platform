"""Native HTTP controls: SQL-shaped fixtures, no provider/network calls."""
import json
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs

import httpx

from platform_core.context_store import AccessDenied, ContextStore, Principal
from platform_core.postgres_api import NativeHumanBindings
from platform_core.postgres_meko_control_api import create_postgres_meko_control_app
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
import test_postgres_meko_deletion as fixtures


def verifier():
    def introspect(request):
        token = parse_qs(request.content.decode())["token"][0]
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps({
            "active": token != "invalid", "iss": "issuer", "aud": "resource",
            "sub": "human" if token == "read-only" else token,
            "exp": time.time() + 100, "token_type": "Bearer",
            "scope": "base" if token == "read-only" else "base knowledge.approve",
        }).encode()))
    return TokenVerifier(IntrospectionConfig(
        "https://id.example/introspect", "client", "secret", "issuer", "resource", "base"),
        transport=httpx.MockTransport(introspect))


class NativeControlTests(unittest.IsolatedAsyncioTestCase):
    setUp = fixtures.DeletionTests.setUp
    request = fixtures.DeletionTests.request
    decide = fixtures.DeletionTests.decide
    review = fixtures.DeletionTests.review
    compose = fixtures.DeletionTests.compose
    stage = fixtures.DeletionTests.stage
    activate = fixtures.DeletionTests.activate
    receipt = fixtures.DeletionTests.receipt
    retention_policy = fixtures.DeletionTests.retention_policy
    second = fixtures.DeletionTests.second

    async def asyncSetUp(self):
        execute = self.f.execute
        self.held = False

        def native_execute(sql, params=()):
            if "pg_catalog.to_regnamespace" in sql:
                return self.f.db.execute("SELECT ?", ("hold" if self.held else None,))
            return execute(sql, params)

        self.f.execute = native_execute

        async def inline(fn, *args, **kwargs):
            # Only the SQL-shaped fixture is thread-affine.
            return fn(*args, **kwargs)

        mock = patch("platform_core.postgres_meko_control_api.asyncio.to_thread", inline)
        mock.start()
        self.addCleanup(mock.stop)
        self.maintenance = PostgresDatabase(PostgresTarget("db", "maintenance"), lambda: None)
        self.maintenance.transaction = self.f.transaction
        self.control_scope = replace(self.scope, dispatch_enabled=False)
        self.bindings = NativeHumanBindings({
            ("issuer", "human"): self.human, ("issuer", "a"): self.a,
            ("issuer", "foreign"): Principal("other", "human"),
        })
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.audit = ContextStore(Path(tmp.name) / "audit.sqlite")
        self.verifier = verifier()
        self.app = self.factory()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url="https://native.example")
        self.addAsyncCleanup(self.client.aclose)
        self.root = f"/v1/projects/p/knowledge/{self.shared}/meko"
        self.export = self.root + "/exports/" + self.ident
        self.operation = self.root + "/operations/" + self.op

    def factory(self, **overrides):
        args = dict(review_database=self.store.database, maintenance_database=self.maintenance,
                    scope=self.control_scope, bindings=self.bindings, verifier=self.verifier, audit_store=self.audit)
        args.update(overrides)
        return create_postgres_meko_control_app(**args)

    async def call(self, method, path, token="human", status=200, **kwargs):
        headers = {"Authorization": "Bearer " + token} if token else {}
        result = await self.client.request(method, path, headers=headers, **kwargs)
        self.assertEqual(result.status_code, status, result.text)
        self.assertEqual(result.headers["cache-control"], "no-store")
        return result.json()

    async def test_auth_and_scope(self):
        path = self.export + "/preview"
        for token, status in [(None, 401), ("invalid", 401), ("read-only", 403),
                              ("a", 404), ("foreign", 404), ("unknown", 403)]:
            await self.call("GET", path, token, status)
        self.assertEqual((await self.client.get(path, headers=[
            ("Authorization", "Bearer human"), ("Authorization", "Bearer human")])).status_code, 401)
        await self.call("GET", path.replace("/p/", "/other/"), status=404)
        await self.call("GET", path.replace(self.shared, self.private), status=404)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','human')")
        await self.call("GET", path, status=404)

    async def test_export_review_strict_consent_and_revocation(self):
        preview = await self.call("GET", self.export + "/preview")
        self.assertEqual(preview, {k: v for k, v in self.row.items() if k != "review_id"})
        self.assertNotIn("pinned text", repr(preview))
        body = dict(expected_payload_hash=preview["payload_hash"], request_key="http-review", consent=True)
        for changes, status in [({"consent": False}, 404), ({"consent": "true"}, 422),
                                ({"worker": "a"}, 422), ({"expected_payload_hash": "sha256:"+"0"*64}, 409)]:
            await self.call("POST", self.export+"/reviews", status=status, json={**body, **changes})
        review = await self.call("POST", self.export+"/reviews", status=201, json=body)
        self.assertEqual(review, await self.call("POST", self.export+"/reviews", status=201, json=body))
        revoke = self.root+"/reviews/"+review["review_id"]+"/revoke"
        await self.call("POST", revoke, json={"expected_revision": 1})
        with self.assertRaises(AccessDenied):
            self.journal.stage(self.a, review["review_id"])

    async def test_quarantine_exact_delete_review_and_revoke(self):
        self.activate()
        preview = await self.call("GET", self.operation+"/preview")
        self.assertEqual(preview, {"operation": self.op, "state": "active", "revision": 3})
        await self.call("POST", self.operation+"/quarantine", json={"expected_revision": 2}, status=409)
        await self.call("POST", self.operation+"/quarantine", json={"expected_revision": 3})
        preview = await self.call("GET", self.operation+"/preview")
        self.assertNotIn("doc-1", repr(preview))
        body = dict(expected_revision=4, expected_document_binding=preview["document_binding"],
                    request_key="delete-http", consent=True)
        await self.call("POST", self.operation+"/delete-reviews", json=body, status=404)
        self.retention_policy()
        await self.call("POST", self.operation+"/delete-reviews", json={**body,
            "expected_document_binding": "sha256:"+"0"*64}, status=409)
        review = await self.call("POST", self.operation+"/delete-reviews", json=body, status=201)
        self.assertEqual(review, await self.call("POST", self.operation+"/delete-reviews", json=body, status=201))
        await self.call("POST", self.root+"/delete-reviews/"+review["review_id"]+"/revoke")
        with self.assertRaises(AccessDenied):
            self.delete.claim(self.a, review["review_id"])

    async def test_retention_sweep_and_outage(self):
        self.stage()
        self.reviews.revoke(self.human, self.row["review_id"], expected_revision=1)
        path = self.root+"/retention/sweep"
        preview = await self.call("POST", path, json={"execute": False})
        self.assertEqual(preview["quarantined"], 0)
        self.assertTrue(preview["items"][0]["would_quarantine"])
        self.assertEqual((await self.call("POST", path, json={"execute": True}))["quarantined"], 1)
        self.held = True
        await self.call("POST", path, json={"execute": False}, status=503)
        self.held = False
        self.f.failure = ("meko_sync_operations", "08006")
        error = await self.call("POST", path, json={"execute": False}, status=503)
        self.assertNotIn("08006", repr(error))

    async def test_factory_and_no_dispatch_routes(self):
        for changes in ({"scope": self.scope}, {"scope": replace(self.control_scope, enabled=False)},
                        {"maintenance_database": self.store.database}, {"bindings": object()}):
            with self.assertRaises(ValueError):
                self.factory(**changes)
        for path in ("/docs", "/openapi.json", self.operation+"/claim",
                     self.operation+"/receipt", self.operation+"/reconcile", self.root+"/stage"):
            self.assertEqual((await self.client.post(path)).status_code, 404)

    def provision_evidence(self, entries, *, recovery=None, reconciliation=None):
        import re
        from platform_core.postgres_meko_control_api import NativeMekoEvidence
        from platform_core.postgres_meko_recovery import RECOVERY_SCHEMA
        from platform_core.postgres_meko_reconciliation import RECONCILIATION_SCHEMA
        for statement in (*RECOVERY_SCHEMA, *RECONCILIATION_SCHEMA):
            sql = re.sub(r" CHECK\(\w+ ~ '[^']+'\)", "", statement.replace(' COLLATE "C"', ""))
            self.f.db.execute(sql.replace("REFERENCES uai_persistence.", "REFERENCES "))
        catalog = NativeMekoEvidence(self.control_scope, entries,
            verify_recovery=recovery or (lambda *_: False),
            verify_reconciliation=reconciliation or (lambda *_: False))
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.factory(evidence=catalog)),
                                        base_url="https://native.example")
        self.addAsyncCleanup(self.client.aclose)
        return catalog

    async def test_evidence_recovery_preview_binding_revocation(self):
        from platform_core.meko_sync import _hash
        from platform_core.postgres_meko_recovery import PostgresMekoRecovery, RecoveryEvidence
        self.stage()
        token = self.journal.claim(self.a, self.op)
        evidence = RecoveryEvidence(self.receipt(), _hash(b"stopped"), _hash(b"indexed"))
        path = self.operation+"/evidence/recovery"
        await self.call("GET", path+"/preview", status=404)
        def verify(scope, op, claim, supplied):
            return (self.verified and scope.binding == self.scope.binding and op == self.op
                    and claim == _hash(token.encode()) and supplied == evidence)
        entries = {(self.op, "recovery"): evidence}
        catalog = self.provision_evidence(entries, recovery=verify)
        entries.clear()
        self.assertEqual(catalog.get(self.control_scope, self.op, "recovery"), evidence)
        for token_value, status in [("a", 404), ("foreign", 404), ("read-only", 403), (None, 401)]:
            await self.call("GET", path+"/preview", token=token_value, status=status)
        self.verified = False
        await self.call("GET", path+"/preview", status=404)
        self.verified = True
        preview = await self.call("GET", path+"/preview")
        self.assertEqual(set(preview), {"operation", "state", "revision", "evidence_binding"})
        for secret in (token, "doc-1", evidence.stopped_worker_hash, evidence.indexed_evidence_hash):
            self.assertNotIn(secret, repr(preview))
        body = dict(expected_revision=2, expected_evidence_binding=preview["evidence_binding"],
                    consent=True, request_key="recovery-http")
        await self.call("POST", path+"/reviews", json={**body, "receipt": {}}, status=422)
        await self.call("POST", path+"/reviews", json={**body, "consent": False}, status=404)
        await self.call("POST", path+"/reviews", json={**body, "expected_evidence_binding": _hash(b"forged")}, status=409)
        self.admin.set_approver("t", "p", self.shared, "human", False, expected_revision=1)
        self.admin.set_approver("t", "p", self.shared, "human", True, expected_revision=2)
        await self.call("POST", path+"/reviews", json=body, status=409)
        preview = await self.call("GET", path+"/preview")
        body["expected_evidence_binding"] = preview["evidence_binding"]
        self.f.fail_audit = True
        await self.call("POST", path+"/reviews", json=body, status=503)
        self.f.fail_audit = False
        review = await self.call("POST", path+"/reviews", json=body, status=201)
        self.assertEqual(review, await self.call("POST", path+"/reviews", json=body, status=201))
        await self.call("POST", self.root+"/evidence/recovery/reviews/"+review["review_id"]+"/revoke")
        from platform_core.context_store import Conflict
        worker = PostgresMekoRecovery(self.journal, verify_evidence=verify)
        with self.assertRaises(Conflict):
            worker.reconcile(self.a, review["review_id"], evidence)
        review = await self.call("POST", path+"/reviews", json={**body, "request_key": "new"}, status=201)
        self.assertEqual(worker.reconcile(self.a, review["review_id"], evidence)["state"], "quarantined")
        await self.call("POST", path+"/reviews", json=body, status=409)

    async def test_evidence_deletion_retention_pin_and_consumption(self):
        from platform_core.meko_sync import DeletedReceipt, _hash
        from platform_core.postgres_meko_reconciliation import PostgresMekoReconciliation, ReconciliationEvidence
        self.retention_policy()
        self.activate()
        self.delete.quarantine(self.human, self.op, expected_revision=3)
        ident = self.delete.review(self.human, self.op, expected_revision=4, expected_document_id="doc-1",
                                   consent=True, request_key="delete-fixture")
        token = self.delete.claim(self.a, ident)
        self.delete.mark_uncertain(self.a, self.op, token)
        evidence = ReconciliationEvidence(_hash(b"fenced"), _hash(b"deleted"),
                                          DeletedReceipt(self.op, self.scope.datapack, "doc-1", True))
        def verify(scope, kind, snapshot, supplied):
            return (scope.binding == self.scope.binding and kind == "deletion" and
                    snapshot[4] == _hash(token.encode()) and supplied == evidence)
        self.provision_evidence({(self.op, "deletion"): evidence}, reconciliation=verify)
        path = self.operation+"/evidence/deletion"
        preview = await self.call("GET", path+"/preview")
        body = dict(expected_revision=6, expected_evidence_binding=preview["evidence_binding"],
                    consent=True, request_key="reconcile-http")
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=1,revision=2")
        await self.call("GET", path+"/preview", status=404)
        self.f.db.execute("UPDATE uai_persistence.project_retention SET hold=0,revision=3")
        await self.call("POST", path+"/reviews", json=body, status=409)
        body["expected_evidence_binding"] = (await self.call("GET", path+"/preview"))["evidence_binding"]
        review = await self.call("POST", path+"/reviews", json=body, status=201)
        await self.call("POST", self.root+"/evidence/reconciliation/reviews/"+review["review_id"]+"/revoke")
        from platform_core.context_store import Conflict
        worker = PostgresMekoReconciliation(self.delete, verify_evidence=verify)
        with self.assertRaises(Conflict):
            worker.reconcile(self.a, review["review_id"], evidence)
        review = await self.call("POST", path+"/reviews", json={**body, "request_key": "again"}, status=201)
        self.assertEqual(worker.reconcile(self.a, review["review_id"], evidence)["state"], "deleted")
        await self.call("POST", path+"/reviews", json=body, status=409)

    async def test_evidence_collision_and_scope_configuration(self):
        from platform_core.meko_sync import _hash
        from platform_core.postgres_meko_control_api import NativeMekoEvidence
        from platform_core.postgres_meko_reconciliation import PostgresMekoReconciliation, ReconciliationEvidence
        self.activate()
        second = self.second()
        self.stage(second)
        token = self.journal.claim(self.a, second["operation"])
        self.journal.accept_indexed(self.a, second["operation"], token, self.receipt(second))
        evidence = ReconciliationEvidence(_hash(b"fenced"), _hash(b"isolated"))
        def verify(scope, kind, snapshot, supplied):
            return scope.binding == self.scope.binding and kind == "collision" and bool(snapshot[1]) and supplied == evidence
        entries = {(self.op, "collision"): evidence}
        catalog = self.provision_evidence(entries, reconciliation=verify)
        with self.assertRaises(ValueError):
            self.factory(evidence=object())
        with self.assertRaises(ValueError):
            self.factory(scope=replace(self.control_scope, datapack="different"), evidence=catalog)
        with self.assertRaises(ValueError):
            NativeMekoEvidence(self.control_scope, {(self.op, "recovery"): evidence},
                               verify_recovery=verify, verify_reconciliation=verify)
        path = self.operation+"/evidence/collision"
        preview = await self.call("GET", path+"/preview")
        self.assertNotIn("doc-1", repr(preview))
        await self.call("GET", self.operation+"/evidence/deletion/preview", status=404)
        review = await self.call("POST", path+"/reviews", status=201, json={
            "expected_revision": preview["revision"], "expected_evidence_binding": preview["evidence_binding"],
            "consent": True, "request_key": "collision-http"})
        worker = PostgresMekoReconciliation(self.delete, verify_evidence=verify)
        self.assertEqual(worker.reconcile(self.a, review["review_id"], evidence)["state"], "collision_retired")
        self.assertEqual(self.journal.status(self.a, second["operation"])["state"], "collision_retired")
        await self.call("POST", path+"/reconcile", status=404)
