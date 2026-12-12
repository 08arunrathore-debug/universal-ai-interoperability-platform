"""SQL-shaped organization tests; no real PostgreSQL acceptance."""
import unittest
from unittest.mock import patch

from platform_core.context_store import Principal, AccessDenied, Conflict, NotFound
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin
from platform_core.postgres_knowledge_organization import OrganizationKnowledgeAdmin, PostgresOrganizationKnowledge
from test_postgres_knowledge_store import StorageFixture


class OrganizationTests(unittest.TestCase):
    def setUp(self):
        self.f=StorageFixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            ALTER TABLE uai_persistence.project_retention ADD COLUMN hold;
            UPDATE uai_persistence.memberships SET role='writer' WHERE user_id='human';
            INSERT INTO uai_persistence.memberships VALUES ('t','q','low','viewer'),('t','q','human','viewer');
            INSERT INTO uai_persistence.applications VALUES ('t','q','app-q','human','enabled');
            CREATE TABLE uai_persistence.knowledge_promotions(tenant_id,project_id,target_namespace,
                promotion_id,source_namespace,source_id,requester,request_key);
        """)
        owner=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        runtime=PostgresDatabase(PostgresTarget("db","runtime"),lambda:None)
        owner.transaction=runtime.transaction=self.f.transaction
        p=patch("platform_core.postgres_knowledge_authorization.SchemaMigrator._ledger",return_value=7)
        p.start()
        self.addCleanup(p.stop)
        self.admin=KnowledgeNamespaceAdmin(owner)
        self.retention=KnowledgeRetentionAdmin(owner)
        self.org=OrganizationKnowledgeAdmin(owner)
        self.reader=PostgresOrganizationKnowledge(runtime)
        self.store=PostgresKnowledgeStore(runtime)
        self.a=Principal("t","a")
        self.human=Principal("t","human")
        self.ns=self.admin.provision("t","p",classification="internal")
        self.admin.set_grant("t","p",self.ns,"human","writer",expected_revision=0)
        self.private=self.admin.provision("t","q",classification="internal",application_id="app-q",service_principal="a")
        self.record=self.store.publish(self.human,"p",self.ns,"Standards","needle %","native")
        self.collection=self.org.provision("t","p",self.ns,"human","Approved",classification="internal",consent=True)
        self.org.set_grant("t",self.collection,"q","a",True,expected_revision=0,consent=True)

    def export(self):
        kid=self.record["knowledge_id"]
        preview=self.org.preview("t",self.collection,kid,1)
        return self.org.export("t",self.collection,kid,1,binding=preview["binding"],consent=True)

    def get(self,ident):
        return self.reader.get(self.a,"q",self.collection,ident)

    def test_pinned_export_and_no_source_membership(self):
        ident=self.export()
        self.assertEqual(self.get(ident)["content"],"needle %")
        self.store.publish(self.human,"p",self.ns,"New","new body","v2",
                           knowledge_id=self.record["knowledge_id"],expected_version=1)
        self.assertEqual(self.get(ident)["source_version"],1)
        self.assertEqual(self.get(ident)["content"],"needle %")
        with self.assertRaises(AccessDenied):
            self.store.get(self.a,"p",self.ns,self.record["knowledge_id"])
        with self.assertRaises(Conflict):
            self.export()
        for field in ("source_id","project_id","namespace_id","curator"):
            self.assertNotIn(field,self.get(ident))
        self.assertTrue(self.f.flags[-1])

    def test_explicit_consent_classification_and_binding(self):
        with self.assertRaises(ValueError):
            self.org.set_grant("t",self.collection,"q","human",True,expected_revision=0)
        with self.assertRaises(AccessDenied):
            self.org.set_grant("t",self.collection,"q","low",True,expected_revision=0,consent=True)
        with self.assertRaises(Conflict):
            self.org.export("t",self.collection,self.record["knowledge_id"],1,binding="bad",consent=True)
        with self.assertRaises(AccessDenied):
            self.org.provision("t","q",self.private,"a","Private",classification="internal",consent=True)

    def test_current_grants_curator_policy_and_service_identity(self):
        ident=self.export()
        self.org.set_grant("t",self.collection,"q","a",False,expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.get(ident)
        self.org.set_grant("t",self.collection,"q","a",True,expected_revision=2,consent=True)
        self.f.db.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE application_id='app-q'")
        self.assertEqual(self.reader.collections(self.a,"q")["items"],[])
        self.f.db.execute("UPDATE uai_persistence.applications SET status='enabled' WHERE application_id='app-q'")
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','p',1,?,?)",
            ('{"*":["writer","viewer"],"knowledge.organization.consume":[]}','["human","service"]'))
        with self.assertRaises(AccessDenied):
            self.get(ident)
        self.f.db.execute("DELETE FROM uai_persistence.project_access_policies")
        self.admin.set_grant("t","p",self.ns,"human",None,expected_revision=1)
        self.assertEqual(self.reader.collections(self.a,"q")["items"],[])

    def test_search_metadata_revocation_and_pagination(self):
        ident=self.export()
        for i in range(2):
            item=self.store.publish(self.human,"p",self.ns,"needle","body","key-"+str(i))
            prev=self.org.preview("t",self.collection,item["knowledge_id"],1)
            self.org.export("t",self.collection,item["knowledge_id"],1,binding=prev["binding"],consent=True)
        page=self.reader.search(self.a,"q",self.collection,"NEEDLE",limit=1)
        self.assertIsNotNone(page["next_cursor"])
        last=self.reader.search(self.a,"q",self.collection,"needle",limit=2,after=page["next_cursor"])
        self.assertEqual(len(last["items"]),2)
        self.assertIsNone(last["next_cursor"])
        self.assertNotIn("content",page["items"][0])
        self.assertEqual(len(self.reader.search(self.a,"q",self.collection,"%")["items"]),1)
        self.org.revoke("t",self.collection,expected_revision=1,export_id=ident)
        with self.assertRaises(NotFound):
            self.get(ident)
        self.org.revoke("t",self.collection,expected_revision=1)
        self.assertEqual(self.reader.collections(self.a,"q")["items"],[])

    def test_expiry_purge_and_atomic_rollback(self):
        ident=self.export()
        kid=self.record["knowledge_id"]
        self.retention.configure("t","p",self.ns,kid,days=1,expected_revision=0)
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")
        with self.assertRaises(NotFound):
            self.get(ident)
        self.assertEqual(self.reader.search(self.a,"q",self.collection,"needle")["items"],[])
        self.f.db.execute("INSERT INTO uai_persistence.project_retention (tenant_id,project_id,hold) VALUES ('t','p',0)")
        def purge(execute):
            return self.retention.purge("t","p",self.ns,kid,expected_revision=1,execute=execute)
        self.assertEqual(purge(False)["organization_exports"],1)
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            purge(True)
        self.f.fail_audit=False
        self.assertEqual(purge(False)["organization_exports"],1)
        self.assertEqual(purge(True)["organization_exports"],1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.organization_exports").fetchone()[0],0)

    def test_tenant_isolation_and_destination_dlp(self):
        item=self.store.publish(self.human,"p",self.ns,"Card","4111 1111 1111 1111","card")
        prev=self.org.preview("t",self.collection,item["knowledge_id"],1)
        ident=self.org.export("t",self.collection,item["knowledge_id"],1,binding=prev["binding"],consent=True)
        with self.assertRaises(NotFound):
            self.reader.get(Principal("other","a"),"p",self.collection,ident)
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','q',1)")
        with self.assertRaises(NotFound):
            self.get(ident)
