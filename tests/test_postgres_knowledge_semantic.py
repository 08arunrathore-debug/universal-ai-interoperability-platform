"""SQL-shaped pgvector fixtures; substitute math functions, not real pgvector."""
import json
import math
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal
from platform_core.content_policy import ContentRejected
from platform_core.semantic_memory import EmbeddingUnavailable
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_knowledge_semantic import PostgresKnowledgeSemantic
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_promotion import PromotionAdmin, PostgresKnowledgePromotion
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin
from test_postgres_knowledge_store import StorageFixture


class VectorFixture(StorageFixture):
    def __init__(self):
        super().__init__()
        self.scored=[]
        self.db.create_function("vector_dims",1,lambda value:len(json.loads(value)))
        def distance(left,right):
            a,b=json.loads(left),json.loads(right)
            self.scored.append(left)
            return 1-sum(x*y for x,y in zip(a,b))/(math.hypot(*a)*math.hypot(*b))
        self.db.create_function("cosine_distance",2,distance)
        self.db.executescript("""
            CREATE TABLE uai_persistence.knowledge_approvers(tenant_id,project_id,target_namespace,
                principal_id,enabled,revision,PRIMARY KEY(tenant_id,project_id,target_namespace,principal_id));
            CREATE TABLE uai_persistence.knowledge_promotions(tenant_id,project_id,target_namespace,
                promotion_id,source_namespace,source_id,source_version,binding_hash,requester,request_key,
                classification,created_at,PRIMARY KEY(tenant_id,project_id,target_namespace,promotion_id),
                UNIQUE(tenant_id,project_id,requester,request_key));
            CREATE TABLE uai_persistence.knowledge_promotion_events(tenant_id,project_id,target_namespace,
                promotion_id,revision,status,actor_id,created_at,PRIMARY KEY(tenant_id,project_id,target_namespace,promotion_id,revision));
            ALTER TABLE uai_persistence.project_retention ADD COLUMN hold;
            UPDATE uai_persistence.memberships SET role='writer' WHERE user_id='human';
        """)

    def execute(self,sql,params=()):
        sql=(sql.replace("uai_persistence.vector_dims","vector_dims")
             .replace("uai_persistence.cosine_distance","cosine_distance")
             .replace("CAST(%s AS uai_persistence.vector)","%s"))
        return super().execute(sql,params)


class Embedder:
    fingerprint="fixture-v1"

    def __init__(self):
        self.calls=[]
        self.callback=None
        self.invalid=False

    def embed(self,texts):
        self.calls.extend(texts)
        if self.callback is not None:
            self.callback()
        if self.invalid:
            return [[0,0] for _ in texts]
        return [[1,0] if "needle" in text.lower() else [0,1] for text in texts]


class SemanticTests(unittest.TestCase):
    def setUp(self):
        self.f=VectorFixture()
        self.addCleanup(self.f.db.close)
        owner=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        runtime=PostgresDatabase(PostgresTarget("db","runtime"),lambda:None)
        owner.transaction=runtime.transaction=self.f.transaction
        p=patch("platform_core.postgres_knowledge_authorization.SchemaMigrator._ledger",return_value=9)
        p.start()
        self.addCleanup(p.stop)
        self.admin=PromotionAdmin(owner)
        self.retention=KnowledgeRetentionAdmin(owner)
        self.store=PostgresKnowledgeStore(runtime)
        self.prom=PostgresKnowledgePromotion(runtime)
        self.embed=Embedder()
        self.sem=PostgresKnowledgeSemantic(runtime,self.embed)
        self.a,self.b,self.human=Principal("t","a"),Principal("t","b"),Principal("t","human")
        self.private=self.admin.provision("t","p",classification="internal",application_id="app-a",service_principal="a")
        self.shared=self.admin.provision("t","p",classification="internal")
        for user,role in (("a","writer"),("b","viewer"),("human","writer")):
            self.admin.set_grant("t","p",self.shared,user,role,expected_revision=0)
        self.admin.set_approver("t","p",self.shared,"human",True,expected_revision=0)

    def publish(self,body="needle",key="one",namespace=None):
        return self.store.publish(self.a,"p",namespace or self.shared,"Title",body,key)

    def index(self,item,namespace=None):
        return self.sem.index(self.a,"p",namespace or self.shared,item["knowledge_id"])

    def search(self,query="needle",namespace=None,principal=None,**kw):
        return self.sem.search(principal or self.b,"p",namespace or self.shared,query,**kw)

    def promote(self):
        item=self.publish(namespace=self.private)
        p=self.prom.request_promotion(self.a,"p",self.private,item["knowledge_id"],1,self.shared,"p")
        self.prom.decide_promotion(self.human,"p",self.shared,p["promotion_id"],True,
            expected_revision=1,binding_hash=p["binding_hash"])
        return item,p

    def test_rank_hybrid_replay_and_metadata(self):
        a=self.publish()
        b=self.publish("different","two")
        first=self.index(a)
        self.assertEqual(first,self.index(a))
        self.index(b)
        self.assertEqual(len(self.search()["items"]),2)
        self.assertEqual(self.search(limit=1)["items"][0]["knowledge_id"],a["knowledge_id"])
        result=self.search(mode="hybrid")["items"]
        self.assertAlmostEqual(result[0]["score"],1.0)
        self.assertNotIn("content",result[0])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_vectors").fetchone()[0],2)

    def test_revision_change_and_model_isolation(self):
        a=self.publish()
        self.index(a)
        second=self.store.publish(self.a,"p",self.shared,"Updated","different","v2",
            knowledge_id=a["knowledge_id"],expected_version=1)
        self.f.scored.clear()
        self.assertEqual(self.search()["items"],[])
        self.assertEqual(self.f.scored,[])
        self.index(second)
        self.assertEqual(self.search()["items"][0]["version"],2)
        self.embed.fingerprint="changed"
        with self.assertRaises(EmbeddingUnavailable):
            self.search()

    def test_authorization_before_embedding_and_scoring(self):
        private=self.publish(namespace=self.private)
        self.index(private,self.private)
        calls=len(self.embed.calls)
        with self.assertRaises(AccessDenied):
            self.search(namespace=self.private)
        self.assertEqual(len(self.embed.calls),calls)
        item,p=self.promote()
        self.sem.index(self.a,"p",self.shared,p["promotion_id"])
        self.assertEqual(len(self.search()["items"]),1)
        self.prom.revoke_promotion(self.a,"p",self.shared,p["promotion_id"],expected_revision=2)
        self.f.scored.clear()
        self.assertEqual(self.search()["items"],[])
        self.assertEqual(self.f.scored,[])
        with self.assertRaises(AccessDenied):
            self.sem.index(self.b,"p",self.shared,p["promotion_id"])

    def test_revocation_during_embedding_prevents_commit(self):
        item=self.publish()
        def revoke():
            self.admin.set_grant("t","p",self.shared,"a",None,expected_revision=1)
        self.embed.callback=revoke
        with self.assertRaises(AccessDenied):
            self.index(item)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_vectors").fetchone()[0],0)

    def test_expiry_and_purge_delete_native_and_promotion_vectors(self):
        item,p=self.promote()
        self.index(item,self.private)
        self.sem.index(self.a,"p",self.shared,p["promotion_id"])
        self.retention.configure("t","p",self.private,item["knowledge_id"],days=1,expected_revision=0)
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")
        self.f.scored.clear()
        self.assertEqual(self.search()["items"],[])
        self.assertEqual(self.search(namespace=self.private,principal=self.a)["items"],[])
        self.assertEqual(self.f.scored,[])
        self.f.db.execute("INSERT INTO uai_persistence.project_retention (tenant_id,project_id,hold) VALUES ('t','p',0)")
        result=self.retention.purge("t","p",self.private,item["knowledge_id"],expected_revision=1,execute=True)
        self.assertEqual(result["vectors"],2)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_vectors").fetchone()[0],0)

    def test_current_dlp_and_atomic_audit(self):
        item=self.publish("4111 1111 1111 1111")
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            self.index(item)
        self.f.fail_audit=False
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_vectors").fetchone()[0],0)
        self.index(item)
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        self.f.scored.clear()
        self.assertEqual(self.search()["items"],[])
        self.assertEqual(self.f.scored,[])
        with self.assertRaises(ContentRejected):
            self.search("4111 1111 1111 1111")

    def test_incomplete_vectors_and_invalid_embedding(self):
        item=self.publish()
        self.embed.invalid=True
        with self.assertRaises(EmbeddingUnavailable):
            self.index(item)
        self.embed.invalid=False
        self.index(item)
        self.f.db.execute("UPDATE uai_persistence.knowledge_vectors SET embedding='[1]'")
        with self.assertRaises(IntegrityError):
            self.search()
        self.assertEqual(self.f.scored,[])
