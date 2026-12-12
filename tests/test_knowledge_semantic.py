"""Deterministic embedding fixture, not an Ollama quality benchmark."""
import json
import sqlite3
import tempfile
from pathlib import Path
import unittest

from platform_core.access_policy import AccessPolicy
from platform_core.application_registry import ApplicationRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, NotFound, Principal
from platform_core.knowledge_store import KnowledgeStore
from platform_core.knowledge_semantic import KnowledgeSemantic
from platform_core.semantic_memory import EmbeddingUnavailable


class Fixture:
    fingerprint = "fixture-v1"
    def __init__(self):
        self.callback = None
        self.calls = []
    def embed(self,texts):
        self.calls.extend(texts)
        if self.callback:
            callback,self.callback=self.callback,None
            callback()
        return [[1,0] if any(word in text.lower() for word in ("account","password","recover")) else [0,1]
                for text in texts]


class KnowledgeSemanticTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store=ContextStore(Path(tmp.name)/"hub.sqlite")
        self.store.provision_project("t","p")
        policy=AccessPolicy(self.store)
        self.a,self.b,self.h=(Principal("t",u) for u in ("a","b","h"))
        for principal,kind in ((self.a,"service"),(self.b,"service"),(self.h,"human")):
            self.store.set_membership("t","p",principal.user_id,"writer")
            policy.set_subject("t",principal.user_id,clearance="restricted",subject_type=kind)
        self.kb=KnowledgeStore(self.store)
        apps=ApplicationRegistry(self.store)
        app=apps.register(self.h,"p","A","other","stdio")["application_id"]
        self.private=self.kb.provision("t","p",classification="internal",application_id=app,service_principal="a")
        self.shared=self.kb.provision("t","p",classification="internal")
        for principal,role in ((self.a,"writer"),(self.b,"viewer"),(self.h,"writer")):
            self.kb.set_grant("t","p",self.shared,principal.user_id,role,expected_revision=0)
        self.kb.set_approver("t","p",self.shared,"h",True,expected_revision=0)
        self.embedder=Fixture()
        self.sem=KnowledgeSemantic(self.store,self.embedder)

    def publish(self,ns,text,key):
        return self.kb.publish(self.a,"p",ns,"Finding",text,key)["knowledge_id"]

    def index(self,ns,ident):
        return self.sem.index(self.a,"p",ns,ident)

    def search(self,ns,query="recover",actor=None,**kw):
        return self.sem.search(actor or self.a,"p",ns,query,**kw)["items"]

    def test_ranking_hybrid_model_separation_and_revision_invalidation(self):
        account=self.publish(self.shared,"Password help","a")
        weather=self.publish(self.shared,"Weather forecast","w")
        for item in (account,weather): self.index(self.shared,item)
        self.assertEqual(self.search(self.shared,actor=self.b)[0]["knowledge_id"],account)
        self.assertAlmostEqual(self.search(self.shared,actor=self.b)[0]["score"],1)
        hybrid=self.search(self.shared,"Password",mode="hybrid")
        self.assertEqual(hybrid[0]["knowledge_id"],account)
        self.assertAlmostEqual(hybrid[0]["score"],1)
        self.assertTrue(all("content" not in r for r in hybrid))
        different=Fixture(); different.fingerprint="fixture-v2"
        self.assertEqual(KnowledgeSemantic(self.store,different).search(self.b,"p",self.shared,"recover")["items"],[])
        self.kb.publish(self.a,"p",self.shared,"Changed","New decision","rev",knowledge_id=account,expected_version=1)
        self.assertNotIn(account,[x["knowledge_id"] for x in self.search(self.shared)])
        self.index(self.shared,account)
        self.assertEqual(next(x for x in self.search(self.shared) if x["knowledge_id"]==account)["version"],2)

    def test_private_isolation_and_no_embedding_for_unauthorized_caller(self):
        ident=self.publish(self.private,"Account private","private")
        self.index(self.private,ident)
        calls=len(self.embedder.calls)
        with self.assertRaises(AccessDenied): self.search(self.private,actor=self.b)
        with self.assertRaises(AccessDenied): self.sem.index(self.b,"p",self.private,ident)
        self.assertEqual(len(self.embedder.calls),calls)
        self.assertEqual(self.search(self.shared,actor=self.b),[])
        self.embedder.callback=lambda:self.store.set_membership("t","p","a",None)
        with self.assertRaises(AccessDenied): self.search(self.private)

    def test_promoted_revision_and_hidden_corrupt_vectors_never_rank(self):
        ident=self.publish(self.private,"Account private","private")
        p=self.kb.request_promotion(self.a,"p",self.private,ident,1,self.shared,"share")
        self.kb.decide_promotion(self.h,"p",self.shared,p["promotion_id"],True,
                                expected_revision=1,binding_hash=p["binding_hash"])
        promoted=p["promotion_id"]
        self.index(self.shared,promoted)
        self.kb.publish(self.a,"p",self.private,"New","Other private","rev",knowledge_id=ident,expected_version=1)
        r=self.search(self.shared,actor=self.b)[0]
        self.assertEqual(r["knowledge_id"],promoted)
        self.assertEqual(r["source_version"],1)
        self.assertNotIn(self.private,json.dumps(r))
        self.kb.set_approver("t","p",self.shared,"h",False,expected_revision=1)
        with self.store._connect() as db:
            db.execute("UPDATE knowledge_vectors SET vector='corrupt' WHERE knowledge_id=?",(promoted,))
        self.assertEqual(self.search(self.shared,actor=self.b),[])
        self.kb.set_approver("t","p",self.shared,"h",True,expected_revision=2)
        with self.assertRaises(EmbeddingUnavailable): self.search(self.shared,actor=self.b)
        self.kb.revoke_promotion(self.a,"p",self.shared,promoted,expected_revision=2)
        self.assertEqual(self.search(self.shared,actor=self.b),[])
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM knowledge_vectors WHERE knowledge_id=?",(promoted,)).fetchone()[0],0)

    def test_concurrent_change_and_atomic_audit_failure(self):
        ident=self.publish(self.private,"Password","item")
        self.embedder.callback=lambda:self.kb.publish(self.a,"p",self.private,"Changed","Weather","rev",
                                                       knowledge_id=ident,expected_version=1)
        with self.assertRaises(Conflict): self.index(self.private,ident)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM knowledge_vectors").fetchone()[0],0)
            db.execute("""CREATE TRIGGER reject_index BEFORE INSERT ON knowledge_audit
                WHEN NEW.operation='knowledge.index' BEGIN SELECT RAISE(ABORT,'audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError): self.index(self.private,ident)
        self.assertEqual(self.search(self.private),[])

    def test_invalid_vectors_limits_and_revocation_cleanup(self):
        ident=self.publish(self.private,"Password","item")
        self.index(self.private,ident)
        self.kb.revoke_namespace("t","p",self.private,expected_revision=1)
        with self.assertRaises(AccessDenied): self.search(self.private)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM knowledge_vectors").fetchone()[0],0)
        for limit in (0,51,True):
            with self.assertRaises(ValueError): self.search(self.shared,limit=limit)
        self.embedder.embed=lambda texts:[[0,0] for _ in texts]
        with self.assertRaises(EmbeddingUnavailable): self.search(self.shared)
