import json
import sqlite3
from pathlib import Path
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.knowledge_store import KnowledgeStore


class PromotionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store=ContextStore(Path(tmp.name)/"hub.sqlite")
        self.store.provision_project("t","p")
        self.policy=AccessPolicy(self.store)
        self.kb=KnowledgeStore(self.store)
        self.a,self.b,self.h=(Principal("t",u) for u in ("a","b","human"))
        for principal,kind in ((self.a,"service"),(self.b,"service"),(self.h,"human")):
            self.store.set_membership("t","p",principal.user_id,"writer")
            self.policy.set_subject("t",principal.user_id,clearance="restricted",subject_type=kind)
        self.apps=ApplicationRegistry(self.store)
        self.app=self.apps.register(self.h,"p","Source","other","stdio")["application_id"]
        self.private=self.kb.provision("t","p",classification="internal",application_id=self.app,service_principal="a")
        self.shared=self.kb.provision("t","p",classification="internal")
        for principal,role in ((self.a,"writer"),(self.b,"viewer"),(self.h,"writer")):
            self.kb.set_grant("t","p",self.shared,principal.user_id,role,expected_revision=0)
        self.kb.set_approver("t","p",self.shared,"human",True,expected_revision=0)
        self.item=self.kb.publish(self.a,"p",self.private,"Finding","Unique original","first")

    def request(self,key="request",version=1):
        return self.kb.request_promotion(self.a,"p",self.private,self.item["knowledge_id"],version,self.shared,key)

    def decide(self,p,actor=None,approved=True):
        return self.kb.decide_promotion(actor or self.h,"p",self.shared,p["promotion_id"],approved,
            expected_revision=p["revision"],binding_hash=p["binding_hash"])

    def read(self,p):
        return self.kb.get(self.b,"p",self.shared,p["promotion_id"])

    def test_exact_revision_independent_review_and_no_private_identifier_leaks(self):
        p=self.request()
        self.assertEqual(self.request(),p)
        with self.assertRaises(NotFound): self.read(p)
        with self.assertRaises(AccessDenied): self.decide(p,self.a)
        with self.assertRaises(AccessDenied): self.kb.review_promotion(self.b,"p",self.shared,p["promotion_id"])
        preview=self.kb.review_promotion(self.h,"p",self.shared,p["promotion_id"])
        self.assertEqual(preview["content"],"Unique original")
        with self.assertRaises(AccessDenied): self.kb.get(self.h,"p",self.private,self.item["knowledge_id"])
        self.kb.publish(self.a,"p",self.private,"New title","New private content","second",
                        knowledge_id=self.item["knowledge_id"],expected_version=1)
        approved=self.decide(p)
        self.assertEqual(approved["status"],"approved")
        r=self.read(p)
        self.assertEqual(r["content"],"Unique original")
        self.assertEqual(r["source_version"],1)
        self.assertNotIn(self.private,json.dumps(r))
        self.assertNotIn(self.item["knowledge_id"],json.dumps(r))
        self.assertEqual(self.kb.search(self.b,"p",self.shared,"unique")["items"][0]["knowledge_id"],p["promotion_id"])
        self.assertEqual(self.kb.search(self.b,"p",self.shared,"New private")["items"],[])
        self.assertEqual(len(self.kb.history(self.b,"p",self.shared,p["promotion_id"])["items"]),1)
        with self.assertRaises(NotFound):
            self.kb.publish(self.h,"p",self.shared,"Overwrite","No","overwrite",
                            knowledge_id=p["promotion_id"],expected_version=1)
        with self.assertRaises(Conflict): self.request(version=2)

    def test_live_policy_and_revocation_hide_all_surfaces(self):
        p=self.decide(self.request())
        self.assertEqual(self.read(p)["content"],"Unique original")
        def hidden():
            with self.assertRaises(NotFound): self.read(p)
            with self.assertRaises(NotFound): self.kb.history(self.b,"p",self.shared,p["promotion_id"])
            self.assertEqual(self.kb.search(self.b,"p",self.shared,"Unique")["items"],[])
        self.kb.set_approver("t","p",self.shared,"human",False,expected_revision=1)
        hidden()
        self.kb.set_approver("t","p",self.shared,"human",True,expected_revision=2)
        self.assertEqual(self.read(p)["content"],"Unique original")
        self.store.set_membership("t","p","a","viewer")
        hidden()
        self.store.set_membership("t","p","a","writer")
        self.apps.set_status(self.h,"p",self.app,"disabled")
        hidden()
        self.apps.set_status(self.h,"p",self.app,"enabled")
        result=self.kb.revoke_promotion(self.a,"p",self.shared,p["promotion_id"],expected_revision=2)
        self.assertEqual(result["status"],"revoked")
        hidden()
        with self.assertRaises(Conflict): self.decide(p)

    def test_digest_binding_and_atomic_approval_race(self):
        p=self.request()
        with self.assertRaises(Conflict):
            self.kb.decide_promotion(self.h,"p",self.shared,p["promotion_id"],True,
                expected_revision=1,binding_hash="sha256:wrong")
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_promotion BEFORE INSERT ON knowledge_audit
                WHEN NEW.operation='promotion.approved' BEGIN SELECT RAISE(ABORT,'audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError): self.decide(p)
        with self.assertRaises(NotFound): self.read(p)
        with self.store._connect() as db: db.execute("DROP TRIGGER reject_promotion")
        def decide(_):
            try: return self.decide(p)["status"]
            except Conflict: return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(decide,range(2))),["approved","conflict"])
        self.assertEqual(self.read(p)["content"],"Unique original")

    def test_classification_denial_and_rejected_request(self):
        p=self.request()
        self.assertEqual(self.decide(p,approved=False)["status"],"rejected")
        with self.assertRaises(NotFound): self.read(p)
        with self.store._connect() as db:
            db.execute("UPDATE knowledge_namespaces SET classification=2 WHERE namespace_id=?",(self.private,))
        with self.assertRaises(AccessDenied): self.request("higher")
        with self.assertRaises(AccessDenied):
            self.kb.set_approver("t","p",self.shared,"a",True,expected_revision=0)

    def test_mixed_shared_search_pagination(self):
        p=self.decide(self.request())
        normal=self.kb.publish(self.h,"p",self.shared,"Ordinary","Unique ordinary","ordinary")
        page=self.kb.search(self.b,"p",self.shared,"Unique",limit=1)
        nextpage=self.kb.search(self.b,"p",self.shared,"Unique",limit=1,after=page["next_cursor"])
        self.assertEqual({page["items"][0]["knowledge_id"],nextpage["items"][0]["knowledge_id"]},
                         {p["promotion_id"],normal["knowledge_id"]})
        self.assertIsNone(nextpage["next_cursor"])
