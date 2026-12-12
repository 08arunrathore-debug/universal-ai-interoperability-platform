import sqlite3
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.document_policy import DocumentPolicy
from platform_core.handoff_store import HandoffStore
from platform_core.knowledge_store import KnowledgeStore
from platform_core.knowledge_lifecycle import KnowledgeLifecycle
from platform_core.knowledge_semantic import KnowledgeSemantic
from platform_core.retention import ProjectRetention


class Embedder:
    fingerprint="fixture"
    def embed(self,texts): return [[1,0] for _ in texts]


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.store=ContextStore(Path(tmp.name)/"hub.sqlite")
        self.store.provision_project("t","p")
        policy=AccessPolicy(self.store)
        self.a,self.b,self.h=(Principal("t",u) for u in ("a","b","h"))
        for actor,kind in ((self.a,"service"),(self.b,"service"),(self.h,"human")):
            self.store.set_membership("t","p",actor.user_id,"writer")
            policy.set_subject("t",actor.user_id,clearance="restricted",subject_type=kind)
        self.kb=KnowledgeStore(self.store)
        app=ApplicationRegistry(self.store).register(self.h,"p","A","other","stdio")["application_id"]
        self.private=self.kb.provision("t","p",classification="internal",application_id=app,service_principal="a")
        self.shared=self.kb.provision("t","p",classification="internal")
        for actor,role in ((self.a,"writer"),(self.b,"viewer"),(self.h,"writer")):
            self.kb.set_grant("t","p",self.shared,actor.user_id,role,expected_revision=0)
        self.kb.set_approver("t","p",self.shared,"h",True,expected_revision=0)
        self.life=KnowledgeLifecycle(self.kb)
        self.source=self.store.publish(self.a,"p","Finding","Synthetic source")
        self.sem=KnowledgeSemantic(self.store,Embedder())

    def ingest(self,key="import",consent=True):
        return self.life.ingest(self.a,"p",self.private,"context",self.source["context_id"],1,key,consent=consent)

    def promote(self,ident):
        p=self.kb.request_promotion(self.a,"p",self.private,ident,1,self.shared,"promotion")
        self.kb.decide_promotion(self.h,"p",self.shared,p["promotion_id"],True,expected_revision=1,binding_hash=p["binding_hash"])
        return p["promotion_id"]

    def test_consent_provenance_dedup_and_immutable_import(self):
        with self.assertRaises(ValueError): self.ingest(consent=False)
        item=self.ingest()
        self.assertEqual(self.ingest(),item)
        self.assertEqual(self.kb.get(self.a,"p",self.private,item["knowledge_id"]),item)
        with self.assertRaises(Conflict): self.ingest("duplicate")
        with self.assertRaises(Conflict):
            self.kb.publish(self.a,"p",self.private,"Edit","Changed","edit",knowledge_id=item["knowledge_id"],expected_version=1)
        with self.assertRaises(AccessDenied):
            self.life.ingest(self.a,"p",self.shared,"context",self.source["context_id"],1,"shared",consent=True)

    def test_source_label_blocks_native_promoted_and_vector_paths(self):
        item=self.ingest()["knowledge_id"]; shared=self.promote(item)
        self.sem.index(self.a,"p",self.private,item)
        self.sem.index(self.a,"p",self.shared,shared)
        self.assertEqual(len(self.sem.search(self.b,"p",self.shared,"source")["items"]),1)
        DocumentPolicy(self.store).set_label("t","p","context",self.source["context_id"],classification="restricted")
        for actor,ns,ident in ((self.a,self.private,item),(self.b,self.shared,shared)):
            with self.assertRaises(NotFound): self.kb.get(actor,"p",ns,ident)
            with self.assertRaises(NotFound): self.kb.history(actor,"p",ns,ident)
            self.assertEqual(self.kb.search(actor,"p",ns,"source")["items"],[])
            self.assertEqual(self.sem.search(actor,"p",ns,"source")["items"],[])

    def test_expiry_hold_dry_run_atomic_purge_and_replay(self):
        item=self.ingest()["knowledge_id"]; shared=self.promote(item)
        self.sem.index(self.a,"p",self.private,item); self.sem.index(self.a,"p",self.shared,shared)
        retention=ProjectRetention(self.store)
        retention.configure("t","p",retention_days=30,hold=True,expected_revision=0)
        policy=self.life.configure("t","p",self.private,item,days=1,expected_revision=0)
        with patch("platform_core.knowledge_lifecycle.time.time",return_value=policy["expires_at"]+1):
            with self.assertRaises(NotFound): self.kb.get(self.a,"p",self.private,item)
            self.assertEqual(self.sem.search(self.b,"p",self.shared,"source")["items"],[])
            with self.assertRaises(Conflict): self.life.purge("t","p",self.private,item,expected_revision=1,execute=True)
            retention.configure("t","p",retention_days=30,hold=False,expected_revision=1)
            result=self.life.purge("t","p",self.private,item,expected_revision=1)
            self.assertEqual((result["executed"],result["revisions"],result["promotions"],result["vectors"]),(False,1,1,2))
            with self.store._connect() as db:
                db.execute("""CREATE TRIGGER reject_purge BEFORE INSERT ON knowledge_audit
                    WHEN NEW.operation='knowledge.purged' BEGIN SELECT RAISE(ABORT,'audit failed'); END""")
            with self.assertRaises(sqlite3.IntegrityError): self.life.purge("t","p",self.private,item,expected_revision=1,execute=True)
            with self.store._connect() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM knowledge_vectors").fetchone()[0],2)
                db.execute("DROP TRIGGER reject_purge")
            self.assertTrue(self.life.purge("t","p",self.private,item,expected_revision=1,execute=True)["executed"])
            with self.assertRaises(Conflict): self.ingest()
        with self.store._connect() as db:
            for table in ("knowledge_vectors","knowledge_sources","knowledge_revisions","knowledge_promotions"):
                self.assertEqual(db.execute("SELECT count(*) FROM "+table).fetchone()[0],0)
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(),[])
        self.assertEqual(self.store.get(self.a,"p",self.source["context_id"])["content"],"Synthetic source")

    def test_handoff_import_only_summary_and_inherited_policy(self):
        handoff=HandoffStore(self.store).create(self.a,"p","Handoff summary text","Do not import instructions",
                [{"context_id":self.source["context_id"],"version":1}])
        item=self.life.ingest(self.a,"p",self.private,"handoff",handoff["handoff_id"],1,"handoff",consent=True)
        self.assertEqual(item["content"],"Handoff summary text")
        DocumentPolicy(self.store).set_label("t","p","context",self.source["context_id"],classification="restricted")
        with self.assertRaises(NotFound): self.kb.get(self.a,"p",self.private,item["knowledge_id"])

    def test_completed_task_result_only(self):
        from platform_core.agent_registry import AgentRegistry
        from platform_core.model_gateway import ModelRegistry,LocalModelTarget
        from platform_core.task_store import TaskStore
        models=ModelRegistry(self.store)
        models.provision("t","p","local",LocalModelTarget("local:latest","a"*64))
        agents=AgentRegistry(models); agents.provision("t","p","agent","local",["plan"])
        tasks=TaskStore(agents)
        task=tasks.submit(self.a,"p","agent","Not imported objective","task",["plan"],[])
        ident=task["envelope"]["task_id"]
        with self.assertRaises(NotFound):
            self.life.ingest(self.a,"p",self.private,"task",ident,1,"task-import",consent=True)
        tasks.decide(self.a,"p",ident,True,expected_revision=1)
        claimed=tasks.claim(self.a,"p",ident,expected_revision=2)
        self.assertTrue(tasks.finish(self.a,"p",ident,claimed["claim_token"],result={"text":"Completed finding","usage":{"prompt_tokens":1,"completion_tokens":1}}))
        item=self.life.ingest(self.a,"p",self.private,"task",ident,4,"task-import",consent=True)
        self.assertEqual(item["content"],"Completed finding")
