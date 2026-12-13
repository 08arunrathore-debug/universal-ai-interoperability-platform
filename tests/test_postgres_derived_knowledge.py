"""Derived knowledge import and transitive source access checks."""
import unittest
from platform_core.context_store import AccessDenied, Conflict, NotFound
from platform_core.postgres_document_store import _binding
from platform_core.postgres_knowledge_store import _digest
import test_postgres_knowledge_store as fixtures


class DerivedTests(unittest.TestCase):
    def setUp(self):
        fixtures.KnowledgeStoreTests.setUp(self)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.handoffs(tenant_id,project_id,handoff_id,author,summary,instructions,created_at,binding_hash);
            CREATE TABLE uai_persistence.handoff_context_refs(tenant_id,project_id,handoff_id,position,context_id,version);
        """)
        self.f.db.execute("INSERT INTO uai_persistence.context_revisions VALUES ('t','p','ctx',1,'Context','pinned body',?)",(_digest("pinned body"),))
        digest=_binding(("t","p"),"h1","human","Handoff","reviewed instructions","now",
            [["ctx",1,"Context",_digest("pinned body")]])
        self.f.db.execute("INSERT INTO uai_persistence.handoffs VALUES ('t','p','h1','human','Handoff','reviewed instructions','now',?)",(digest,))
        self.f.db.execute("INSERT INTO uai_persistence.handoff_context_refs VALUES ('t','p','h1',0,'ctx',1)")

    def import_handoff(self,key="import",consent=True):
        return self.store.ingest_handoff(self.a,"p",self.private,"h1",key,consent=consent)

    def test_consent_and_immutable_idempotent_import(self):
        with self.assertRaises(ValueError):
            self.import_handoff(consent=False)
        result=self.import_handoff()
        self.assertEqual(result["content"],"reviewed instructions")
        self.assertEqual(result["source"]["kind"],"handoff")
        self.assertEqual(result,self.import_handoff())
        with self.assertRaises(Conflict):
            self.import_handoff(key="second")
        with self.assertRaises(Conflict):
            self.store.publish(self.a,"p",self.private,"changed","new","append",
                knowledge_id=result["knowledge_id"],expected_version=1)

    def test_source_classification_propagates(self):
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context','ctx',3)")
        with self.assertRaises(AccessDenied):
            self.import_handoff()
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_derived_sources").fetchone()[0],0)

    def test_revocation_hides_import_from_get_and_browse(self):
        item=self.import_handoff()
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','handoff','h1',3)")
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.private,item["knowledge_id"])
        self.assertEqual(self.store.browse(self.a,"p",self.private)["items"],[])

    def test_tampered_source_hidden(self):
        item=self.import_handoff()
        self.f.db.execute("UPDATE uai_persistence.handoffs SET instructions='tampered'")
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.private,item["knowledge_id"])

    def test_no_cross_namespace_or_direct_shared_ingestion(self):
        with self.assertRaises(AccessDenied):
            self.store.ingest_handoff(self.b,"p",self.private,"h1","bad",consent=True)
        with self.assertRaises(AccessDenied):
            self.store.ingest_handoff(self.a,"p",self.shared,"h1","bad",consent=True)
