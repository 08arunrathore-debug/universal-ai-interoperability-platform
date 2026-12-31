"""SQL-shaped PostgreSQL native policy tests plus real MCP SDK mock wire.

The SQL fixture is not live PostgreSQL or Meko evidence.
"""
from dataclasses import replace
import unittest

import httpx

from platform_core.context_store import AccessDenied, Principal
from platform_core.meko_provider import MekoConfig, MekoDocument, MekoUnavailable
from platform_core.meko_sync import ExportScope
from platform_core.postgres_meko import PostgresMekoAuthority, PostgresMekoProvider
import test_postgres_knowledge_promotion as promotion
import test_meko_provider as wire


class PostgresMekoTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        promotion.PromotionTests.setUp(self)
        # Use the existing fixture's source and shared namespaces at public
        # classification before requesting any promotion; no production downgrade.
        self.f.db.execute("UPDATE uai_persistence.knowledge_namespaces SET classification=0")
        self.approved = self.decide(self.request())
        self.ident = self.approved["promotion_id"]
        self.scope = ExportScope("t", "p", self.shared, "pack", wire.CONFIG.endpoint, "a",
                                 enabled=True, isolated_datapack_approved=True)
        self.authority = PostgresMekoAuthority(self.store.database, self.scope)
        preview = self.authority.preview_export(self.human, self.ident)
        doc = MekoDocument("doc-1", self.ident, 1, preview["content_hash"], preview["promotion_binding"])
        self.config = MekoConfig(enabled=True, isolated_datapack_approved=True, endpoint=self.scope.endpoint,
                                 tenant="t", project="p", namespace=self.shared, datapack="pack",
                                 principals=("a", "b"), query="synthetic convention", documents=(doc,))

    request = promotion.PromotionTests.request
    decide = promotion.PromotionTests.decide
    expire = promotion.PromotionTests._expire

    def provider(self, server, *, guard=lambda *_: True, config=None):
        return PostgresMekoProvider(config or self.config, self.authority,
                                    token="test-token", transport=httpx.MockTransport(server.handle),
                                    mapping_guard=guard)

    async def test_read_only_preview_and_distinct_readers(self):
        self.f.flags.clear()
        preview = self.authority.preview_export(self.human, self.ident)
        self.assertEqual(set(preview), {"operation", "knowledge_id", "content_hash",
                                        "promotion_binding", "payload_hash"})
        self.assertNotIn("pinned text", repr(preview))
        self.assertEqual(self.f.flags, [True])
        server = wire.Server()
        self.f.flags.clear()
        for actor in (self.a, self.b):
            result = await self.provider(server).search(actor, "p")
            self.assertEqual(result["items"][0]["content"], "pinned text")
            self.assertNotIn("provider text", repr(result))
        self.assertEqual(self.f.flags, [True, True, True, True])

    async def test_multiple_pinned_documents_one_snapshot_per_phase(self):
        second = self.store.publish(self.a, "p", self.private, "Second", "another synthetic rule", "second")
        req = self.prom.request_promotion(self.a, "p", self.private, second["knowledge_id"], 1,
                                          self.shared, "second-promotion")
        approved = self.decide(req)
        ident = approved["promotion_id"]
        preview = self.authority.preview_export(self.human, ident)
        doc = MekoDocument("doc-2", ident, 1, preview["content_hash"], preview["promotion_binding"])
        config = replace(self.config, documents=self.config.documents+(doc,))
        server = wire.Server({"results": [{"document_id": "doc-2"}, {"document_id": "doc-1"}]})
        self.f.flags.clear()
        result = await self.provider(server, config=config).search(self.b, "p")
        self.assertEqual([r["knowledge_id"] for r in result["items"]], [ident, self.ident])
        self.assertEqual(self.f.flags, [True, True])

    async def test_unauthorized_scope_human_preview_and_missing_guard(self):
        for who in (self.a, self.b, Principal("other", "human")):
            with self.assertRaises(AccessDenied):
                self.authority.preview_export(who, self.ident)
        server = wire.Server()
        for who, project in ((Principal("other", "b"), "p"), (self.b, "q"), (self.human, "p")):
            with self.assertRaises(AccessDenied):
                await self.provider(server).search(who, project)
        self.assertFalse(server.requests)
        with self.assertRaises(ValueError):
            self.provider(server, guard=None)
        with self.assertRaises(ValueError):
            self.provider(server, config=replace(self.config, namespace="wrong"))
        with self.assertRaises(AccessDenied):
            await self.provider(server, guard=lambda *_: False).search(self.b, "p")
        self.assertFalse(server.requests)

    async def test_revocation_during_lookup_and_worker_permission_denial(self):
        def revoke():
            self.prom.revoke_promotion(self.a, "p", self.shared, self.ident, expected_revision=2)
        server = wire.Server(on_search=revoke)
        with self.assertRaises(AccessDenied):
            await self.provider(server).search(self.b, "p")
        self.assertTrue(server.requests)
        with self.assertRaises(AccessDenied):
            self.authority.preview_export(self.human, self.ident)

    async def test_expiry_and_changed_mapping_fail_before_egress(self):
        doc = replace(self.config.documents[0], content_hash="sha256:"+"0"*64)
        server = wire.Server()
        with self.assertRaises(AccessDenied):
            await self.provider(server, config=replace(self.config, documents=(doc,))).search(self.b, "p")
        self.expire()
        with self.assertRaises(AccessDenied):
            self.authority.preview_export(self.human, self.ident)
        with self.assertRaises(AccessDenied):
            await self.provider(server).search(self.b, "p")
        self.assertFalse(server.requests)

    async def test_public_scope_worker_and_native_collision(self):
        server = wire.Server()
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET subject_type='human' WHERE user_id='a'")
        with self.assertRaises(AccessDenied):
            await self.provider(server).search(self.b, "p")
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET subject_type='service' WHERE user_id='a'")
        self.f.db.execute("INSERT INTO uai_persistence.knowledge_items VALUES (?,?,?,?)",
                          ("t", "p", self.shared, self.ident))
        with self.assertRaises(AccessDenied):
            await self.provider(server).search(self.b, "p")
        self.f.db.execute("DELETE FROM uai_persistence.knowledge_items WHERE namespace_id=?", (self.shared,))
        self.f.db.execute("UPDATE uai_persistence.knowledge_namespaces SET classification=1 WHERE namespace_id=?",
                          (self.shared,))
        with self.assertRaises(AccessDenied):
            await self.provider(server).search(self.b, "p")
        self.assertFalse(server.requests)

    async def test_driver_failure_sanitized_and_guard_revoked_during_read(self):
        server = wire.Server()
        self.f.failure = ("knowledge_namespaces", "08006")
        with self.assertRaisesRegex(MekoUnavailable, "Meko retrieval unavailable"):
            await self.provider(server).search(self.b, "p")
        self.assertFalse(server.requests)
        self.f.failure = None
        allowed = [True]
        server = wire.Server(on_search=lambda: allowed.__setitem__(0, False))
        with self.assertRaises(AccessDenied):
            await self.provider(server, guard=lambda *_: allowed[0]).search(self.b, "p")
