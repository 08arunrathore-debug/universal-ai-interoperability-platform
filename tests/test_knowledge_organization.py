import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.knowledge_store import KnowledgeStore
from platform_core.knowledge_organization import OrganizationKnowledge
from platform_core.knowledge_lifecycle import KnowledgeLifecycle
from platform_core.retention import ProjectRetention


class OrganizationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.store=ContextStore(Path(tmp.name)/"hub.sqlite")
        self.policy=AccessPolicy(self.store)
        self.kb=KnowledgeStore(self.store);self.org=OrganizationKnowledge(self.kb)
        self.h,self.a,self.b=(Principal("t",u) for u in ("human","a","b"))
        for tenant,project,users in (("t","source",("human","a")),("t","receiver",("human","b")),
                                     ("t","other",("b",)),("other","receiver",("b",))):
            self.store.provision_project(tenant,project)
            for user in users:
                self.store.set_membership(tenant,project,user,"writer")
                self.policy.set_subject(tenant,user,clearance="restricted",subject_type="human" if user=="human" else "service")
        self.apps=ApplicationRegistry(self.store)
        app=self.apps.register(self.h,"receiver","B","other","stdio")["application_id"]
        self.private=self.kb.provision("t","receiver",classification="internal",application_id=app,service_principal="b")
        self.app=app
        app=self.apps.register(self.h,"source","A","other","stdio")["application_id"]
        self.source_private=self.kb.provision("t","source",classification="internal",application_id=app,service_principal="a")
        self.shared=self.kb.provision("t","source",classification="internal")
        for u in ("human","a"):
            self.kb.set_grant("t","source",self.shared,u,"writer",expected_revision=0)
        self.item=self.kb.publish(self.a,"source",self.shared,"Finding","Synthetic original","first")
        self.collection=self.org.provision("t","source",self.shared,"human","Approved collection",classification="internal",consent=True)

    def export(self,item=None):
        item=item or self.item
        preview=self.org.preview("t",self.collection,item["knowledge_id"],item["version"])
        return self.org.export("t",self.collection,item["knowledge_id"],item["version"],
                               binding=preview["binding"],consent=True)

    def grant(self,enabled=True,revision=0):
        return self.org.set_grant("t",self.collection,"receiver","b",enabled,expected_revision=revision,consent=enabled)

    def get(self,export):
        return self.org.get(self.b,"receiver",self.collection,export)

    def test_exact_export_cross_project_and_tenant_isolation(self):
        export=self.export()
        self.assertEqual(self.org.collections(self.b,"receiver")["items"],[])
        with self.assertRaises(AccessDenied):self.get(export)
        with self.assertRaises(ValueError):
            self.org.set_grant("t",self.collection,"receiver","b",True,expected_revision=0)
        self.grant()
        with self.assertRaises(AccessDenied):
            self.kb.get(self.b,"source",self.shared,self.item["knowledge_id"])
        self.assertEqual(self.get(export)["content"],"Synthetic original")
        self.kb.publish(self.a,"source",self.shared,"Revised","New content","second",
                        knowledge_id=self.item["knowledge_id"],expected_version=1)
        self.assertEqual(self.get(export)["content"],"Synthetic original")
        self.assertEqual(self.org.search(self.b,"receiver",self.collection,"Original")["items"][0]["export_id"],export)
        self.assertEqual(self.org.search(self.b,"receiver",self.collection,"New content")["items"],[])
        for secret in (self.shared,self.item["knowledge_id"]):
            self.assertNotIn(secret,json.dumps(self.get(export)))
        for actor,project in ((self.b,"other"),(self.h,"receiver"),(Principal("other","b"),"receiver")):
            self.assertEqual(self.org.collections(actor,project)["items"],[])
            with self.assertRaises((AccessDenied,NotFound)):self.org.get(actor,project,self.collection,export)
        self.grant(False,1)
        with self.assertRaises(AccessDenied):self.get(export)
        self.assertEqual(self.org.collections(self.b,"receiver")["items"],[])

    def test_private_and_promoted_reexport_denied_and_binding_cas(self):
        private=self.kb.publish(self.a,"source",self.source_private,"Private","Private content","private")
        with self.assertRaises(AccessDenied):
            self.org.provision("t","source",self.source_private,"a","Private",classification="internal",consent=True)
        with self.assertRaises(NotFound):self.export(private)
        self.kb.set_approver("t","source",self.shared,"human",True,expected_revision=0)
        p=self.kb.request_promotion(self.a,"source",self.source_private,private["knowledge_id"],1,self.shared,"p")
        self.kb.decide_promotion(self.h,"source",self.shared,p["promotion_id"],True,expected_revision=1,binding_hash=p["binding_hash"])
        with self.assertRaises(NotFound):self.org.preview("t",self.collection,p["promotion_id"],1)
        with self.assertRaises(Conflict):
            self.org.export("t",self.collection,self.item["knowledge_id"],1,binding="wrong",consent=True)
        export=self.export();self.grant()
        with self.assertRaises(Conflict):self.export()
        with self.assertRaises(Conflict):self.org.revoke("t",self.collection,export_id=export,expected_revision=0)
        self.org.revoke("t",self.collection,export_id=export,expected_revision=1)
        with self.assertRaises(NotFound):self.get(export)

    def test_live_source_and_receiving_policy_and_identity(self):
        export=self.export();self.grant()
        self.policy.set_subject("t","b",clearance="public",subject_type="service")
        with self.assertRaises(AccessDenied):self.get(export)
        self.policy.set_subject("t","b",clearance="restricted",subject_type="service")
        self.apps.set_status(self.h,"receiver",self.app,"disabled")
        with self.assertRaises(AccessDenied):self.get(export)
        self.apps.set_status(self.h,"receiver",self.app,"enabled")
        self.policy.set_project("t","source",classification="internal",permissions={"*":["writer"],"knowledge.organization.consume":[]},
                                subject_types=["human","service"])
        with self.assertRaises(AccessDenied):self.get(export)
        self.policy.set_project("t","source",classification="internal",permissions={"*":["writer"],"knowledge.organization.consume":["viewer"]},
                                subject_types=["human","service"],expected_revision=1)
        self.assertEqual(self.get(export)["content"],"Synthetic original")
        self.kb.set_grant("t","source",self.shared,"human",None,expected_revision=1)
        with self.assertRaises(AccessDenied):self.get(export)
        self.assertEqual(self.org.collections(self.b,"receiver")["items"],[])

    def test_expiry_purge_and_audit_atomicity(self):
        self.grant()
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER deny_export BEFORE INSERT ON knowledge_audit
                WHEN NEW.operation='organization.export' BEGIN SELECT RAISE(ABORT,'audit'); END""")
        with self.assertRaises(sqlite3.IntegrityError):self.export()
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM organization_exports").fetchone()[0],0)
            db.execute("DROP TRIGGER deny_export")
        export=self.export()
        life=KnowledgeLifecycle(self.kb);ret=ProjectRetention(self.store)
        ret.configure("t","source",retention_days=30,hold=False,expected_revision=0)
        ident=self.item["knowledge_id"]
        expiry=life.configure("t","source",self.shared,ident,days=1,expected_revision=0)
        with patch("platform_core.knowledge_lifecycle.time.time",return_value=expiry["expires_at"]+1):
            with self.assertRaises(NotFound):self.get(export)
            self.assertEqual(self.org.search(self.b,"receiver",self.collection,"Synthetic")["items"],[])
            self.assertEqual(life.purge("t","source",self.shared,ident,expected_revision=1)["organization_exports"],1)
            life.purge("t","source",self.shared,ident,expected_revision=1,execute=True)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM organization_exports").fetchone()[0],0)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
