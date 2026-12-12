import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, Conflict, ContextStore, IntegrityError, NotFound, Principal
from platform_core.knowledge_store import KnowledgeStore


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = ContextStore(Path(temporary.name) / "hub.sqlite")
        self.policy = AccessPolicy(self.store)
        self.apps = ApplicationRegistry(self.store)
        self.kb = KnowledgeStore(self.store)
        self.human = Principal("tenant", "owner")
        self.a, self.b = Principal("tenant","tool-a"), Principal("tenant","tool-b")
        for tenant, project in (("tenant","project"), ("tenant","other"), ("other","project")):
            self.store.provision_project(tenant, project)
            for user, subject in (("owner","human"),("tool-a","service"),("tool-b","service")):
                self.store.set_membership(tenant,project,user,"writer")
                self.policy.set_subject(tenant,user,clearance="restricted",subject_type=subject)
        self.app_a = self.apps.register(self.human,"project","A","codex","stdio")["application_id"]
        self.app_b = self.apps.register(self.human,"project","B","claude-code","stdio")["application_id"]
        self.na = self.kb.provision("tenant","project",classification="internal",
                                    application_id=self.app_a,service_principal=self.a.user_id)
        self.nb = self.kb.provision("tenant","project",classification="internal",
                                    application_id=self.app_b,service_principal=self.b.user_id)
        self.shared = self.kb.provision("tenant","project",classification="internal")

    def publish(self, principal, namespace, key="key", **kw):
        return self.kb.publish(principal,"project",namespace,"Finding","Synthetic knowledge",key,**kw)

    def test_private_same_owner_tool_and_tenant_isolation(self):
        entry = self.publish(self.a,self.na)
        ident = entry["knowledge_id"]
        self.assertEqual(self.kb.get(self.a,"project",self.na,ident),entry)
        for principal, project in ((self.b,"project"),(self.human,"project"),(self.a,"other"),
                                   (Principal("other","tool-a"),"project")):
            with self.assertRaises(AccessDenied):
                self.kb.get(principal,project,self.na,ident)
            with self.assertRaises(AccessDenied):
                self.kb.publish(principal,project,self.na,"Try","No","denied")
        with self.assertRaises(NotFound):
            self.kb.get(self.b,"project",self.nb,ident)
        self.assertEqual(self.store.list_latest_page(self.human,"project")["items"],[])
        audit = json.dumps(self.store.audit_list(self.human,"project"))
        self.assertNotIn(ident,audit)
        self.assertNotIn(self.na,audit)

    def test_binding_cannot_be_reassigned_or_granted_to_another(self):
        with self.assertRaises(Conflict):
            self.kb.provision("tenant","project",classification="internal",
                              application_id=self.app_a,service_principal=self.b.user_id)
        with self.assertRaises(AccessDenied):
            self.kb.provision("tenant","project",classification="internal",
                              application_id=self.app_a,service_principal=self.human.user_id)
        with self.assertRaises(NotFound):
            self.kb.set_grant("tenant","project",self.na,self.b.user_id,"writer",expected_revision=0)
        self.assertEqual(self.kb.revoke_namespace("tenant","project",self.na,expected_revision=1),2)
        with self.assertRaises(AccessDenied): self.publish(self.a,self.na)
        with self.assertRaises(Conflict):
            self.kb.provision("tenant","project",classification="internal",
                              application_id=self.app_a,service_principal=self.a.user_id)

    def test_shared_explicit_grants_and_live_revocation(self):
        with self.assertRaises(AccessDenied): self.publish(self.a,self.shared)
        self.kb.set_grant("tenant","project",self.shared,self.a.user_id,"writer",expected_revision=0)
        self.kb.set_grant("tenant","project",self.shared,self.b.user_id,"viewer",expected_revision=0)
        entry = self.publish(self.a,self.shared)
        self.assertEqual(self.kb.get(self.b,"project",self.shared,entry["knowledge_id"]),entry)
        with self.assertRaises(AccessDenied): self.publish(self.b,self.shared)
        with self.assertRaises(Conflict):
            self.kb.set_grant("tenant","project",self.shared,self.b.user_id,None,expected_revision=0)
        self.kb.set_grant("tenant","project",self.shared,self.b.user_id,None,expected_revision=1)
        with self.assertRaises(AccessDenied): self.kb.get(self.b,"project",self.shared,entry["knowledge_id"])
        self.store.set_membership("tenant","project",self.a.user_id,"viewer")
        with self.assertRaises(AccessDenied): self.publish(self.a,self.shared)
        self.store.set_membership("tenant","project",self.a.user_id,None)
        with self.assertRaises(AccessDenied): self.kb.get(self.a,"project",self.shared,entry["knowledge_id"])

    def test_classification_project_policy_and_disabled_application(self):
        entry = self.publish(self.a,self.na)
        def read(): return self.kb.get(self.a,"project",self.na,entry["knowledge_id"])
        self.policy.set_subject("tenant",self.a.user_id,clearance="public",subject_type="service")
        with self.assertRaises(AccessDenied): read()
        self.policy.set_subject("tenant",self.a.user_id,clearance="restricted",subject_type="service")
        self.policy.set_project("tenant","project",classification="internal",
            permissions={"knowledge.read":[],"application.write":["writer"]},subject_types=["service","human"])
        with self.assertRaises(AccessDenied): read()
        self.policy.set_project("tenant","project",classification="internal",
            permissions={"knowledge.read":["writer"],"application.write":["writer"]},
            subject_types=["service","human"],expected_revision=1)
        self.assertEqual(read(),entry)
        self.apps.set_status(self.human,"project",self.app_a,"disabled")
        with self.assertRaises(AccessDenied): read()

    def test_immutable_revisions_idempotency_concurrency_and_integrity(self):
        with ThreadPoolExecutor(max_workers=3) as pool:
            entries = list(pool.map(lambda _: self.publish(self.a,self.na),range(3)))
        first = entries[0]
        self.assertTrue(all(x == first for x in entries))
        ident = first["knowledge_id"]
        second = self.kb.publish(self.a,"project",self.na,"Updated","New content","update",
                                 knowledge_id=ident,expected_version=1)
        self.assertEqual(second["version"],2)
        self.assertEqual(self.kb.get(self.a,"project",self.na,ident,version=1),first)
        self.assertEqual(self.kb.get(self.a,"project",self.na,ident),second)
        self.assertEqual(self.publish(self.a,self.na),first)
        with self.assertRaises(Conflict):
            self.kb.publish(self.a,"project",self.na,"Different","Changed","key")
        with self.assertRaises(Conflict):
            self.publish(self.a,self.na,"stale",knowledge_id=ident,expected_version=1)
        with self.store._connect() as db:
            db.execute("UPDATE knowledge_revisions SET content='corrupt' WHERE knowledge_id=? AND version=2",(ident,))
        with self.assertRaises(IntegrityError):
            self.kb.get(self.a,"project",self.na,ident)

    def test_dlp_audit_rollback(self):
        with self.assertRaises(ContentRejected):
            self.kb.publish(self.a,"project",self.na,"Secret","ghp_"+"A"*36,"secret")
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_knowledge_audit BEFORE INSERT ON knowledge_audit
                WHEN NEW.operation='knowledge.publish' BEGIN SELECT RAISE(ABORT,'audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError): self.publish(self.a,self.na)
        with self.store._connect() as db:
            for table in ("knowledge_items","knowledge_revisions"):
                self.assertEqual(db.execute("SELECT count(*) FROM "+table).fetchone()[0],0)
            db.execute("DROP TRIGGER reject_knowledge_audit")
        self.publish(self.a,self.na)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM knowledge_audit WHERE operation='knowledge.publish'").fetchone()[0],1)
