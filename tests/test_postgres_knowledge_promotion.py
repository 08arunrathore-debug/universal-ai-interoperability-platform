"""SQL-shaped promotion workflow fixtures; not real PostgreSQL evidence."""
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, NotFound, Principal
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_promotion import PromotionAdmin, PostgresKnowledgePromotion
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin
from test_postgres_knowledge_store import StorageFixture


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.f=StorageFixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.knowledge_approvers(tenant_id,project_id,target_namespace,
                principal_id,enabled,revision,PRIMARY KEY(tenant_id,project_id,target_namespace,principal_id));
            CREATE TABLE uai_persistence.knowledge_promotions(tenant_id,project_id,target_namespace,
                promotion_id,source_namespace,source_id,source_version,binding_hash,requester,request_key,
                classification,created_at,PRIMARY KEY(tenant_id,project_id,target_namespace,promotion_id),
                UNIQUE(tenant_id,project_id,requester,request_key));
            CREATE TABLE uai_persistence.knowledge_promotion_events(tenant_id,project_id,target_namespace,
                promotion_id,revision,status,actor_id,created_at,
                PRIMARY KEY(tenant_id,project_id,target_namespace,promotion_id,revision));
            UPDATE uai_persistence.memberships SET role='writer' WHERE user_id='human';
        """)
        owner=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        runtime=PostgresDatabase(PostgresTarget("db","runtime"),lambda:None)
        owner.transaction=runtime.transaction=self.f.transaction
        p=patch("platform_core.postgres_knowledge_authorization.SchemaMigrator._ledger",return_value=9)
        p.start()
        self.addCleanup(p.stop)
        self.admin=PromotionAdmin(owner)
        self.retention=KnowledgeRetentionAdmin(owner)
        self.f.db.execute("ALTER TABLE uai_persistence.project_retention ADD COLUMN hold")
        self.store=PostgresKnowledgeStore(runtime)
        self.prom=PostgresKnowledgePromotion(runtime)
        self.a,self.b,self.human=Principal("t","a"),Principal("t","b"),Principal("t","human")
        self.private=self.admin.provision("t","p",classification="internal",application_id="app-a",service_principal="a")
        self.shared=self.admin.provision("t","p",classification="internal")
        for user,role in (("a","writer"),("b","viewer"),("human","writer")):
            self.admin.set_grant("t","p",self.shared,user,role,expected_revision=0)
        self.admin.set_approver("t","p",self.shared,"human",True,expected_revision=0)
        self.record=self.store.publish(self.a,"p",self.private,"Original","pinned text","record")

    def request(self,key="promote",version=1):
        return self.prom.request_promotion(self.a,"p",self.private,self.record["knowledge_id"],version,self.shared,key)

    def decide(self,r,approved=True):
        return self.prom.decide_promotion(self.human,"p",self.shared,r["promotion_id"],approved,
            expected_revision=r["revision"],binding_hash=r["binding_hash"])

    def get(self,r,principal=None):
        return self.prom.get_approved(principal or self.b,"p",self.shared,r["promotion_id"])

    def test_pinned_review_and_approved_reference(self):
        r=self.request()
        self.assertEqual(self.request(),r)
        with self.assertRaises(NotFound):
            self.get(r)
        preview=self.prom.review_promotion(self.human,"p",self.shared,r["promotion_id"])
        self.assertEqual(preview["content"],"pinned text")
        self.assertNotIn("source_id",preview)
        self.assertNotIn("source_namespace",preview)
        self.store.publish(self.a,"p",self.private,"Updated","new text","v2",knowledge_id=self.record["knowledge_id"],expected_version=1)
        with self.assertRaises(Conflict):
            self.request(version=2)
        approved=self.decide(r)
        self.assertEqual(approved["revision"],2)
        self.assertEqual(self.get(r)["content"],"pinned text")
        self.assertEqual(self.get(r)["source_version"],1)
        with self.assertRaises(AccessDenied):
            self.store.get(self.b,"p",self.private,self.record["knowledge_id"])
        self.assertEqual(self.request(),approved)

    def test_independent_review_and_binding_cas(self):
        r=self.request()
        with self.assertRaises(AccessDenied):
            self.admin.set_approver("t","p",self.shared,"a",True,expected_revision=0)
        for actor in (self.a,self.b,Principal("other","a")):
            with self.assertRaises(AccessDenied):
                self.prom.review_promotion(actor,"p",self.shared,r["promotion_id"])
        with self.assertRaises(Conflict):
            self.prom.decide_promotion(self.human,"p",self.shared,r["promotion_id"],True,expected_revision=1,binding_hash="bad")
        self.decide(r,False)
        with self.assertRaises(Conflict):
            self.decide(r)
        with self.assertRaises(NotFound):
            self.get(r)

    def test_revocation_and_current_authority(self):
        r=self.request()
        self.decide(r)
        self.admin.set_approver("t","p",self.shared,"human",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.get(r)
        self.admin.set_approver("t","p",self.shared,"human",True,expected_revision=2)
        self.get(r)
        self.f.db.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND application_id='app-a'")
        with self.assertRaises(NotFound):
            self.get(r)
        revoked=self.prom.revoke_promotion(self.a,"p",self.shared,r["promotion_id"],expected_revision=2)
        self.assertEqual(revoked["status"],"revoked")
        self.f.db.execute("UPDATE uai_persistence.applications SET status='enabled' WHERE tenant_id='t' AND application_id='app-a'")
        with self.assertRaises(NotFound):
            self.get(r)
        with self.assertRaises(Conflict):
            self.prom.revoke_promotion(self.a,"p",self.shared,r["promotion_id"],expected_revision=3)

    def test_classification_and_policy(self):
        self.f.db.execute("UPDATE uai_persistence.knowledge_namespaces SET classification=2 WHERE namespace_id=?",(self.private,))
        with self.assertRaises(AccessDenied):
            self.request()
        self.f.db.execute("UPDATE uai_persistence.knowledge_namespaces SET classification=1 WHERE namespace_id=?",(self.private,))
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','p',0,?,?)",
            ('{"*":["writer","viewer"],"knowledge.share":[]}','["human","service"]'))
        with self.assertRaises(AccessDenied):
            self.request()

    def test_atomic_audit_failure(self):
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            self.request()
        self.f.fail_audit=False
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_promotions").fetchone()[0],0)
        r=self.request()
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            self.decide(r)
        self.f.fail_audit=False
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_promotion_events").fetchone()[0],0)
        self.decide(r)
        self.get(r)

    def test_dlp_and_source_integrity_hide_approved_reference(self):
        r=self.request()
        self.decide(r)
        self.f.db.execute("UPDATE uai_persistence.knowledge_revisions SET content='tampered'")
        with self.assertRaises(NotFound):
            self.get(r)

    def test_unified_get_history_and_private_scope(self):
        r=self.request()
        ident=r["promotion_id"]
        with self.assertRaises(NotFound):
            self.prom.get(self.b,"p",self.shared,ident)
        self.decide(r)
        self.assertEqual(self.prom.get(self.b,"p",self.shared,ident),self.get(r))
        self.assertEqual(self.prom.get(self.b,"p",self.shared,ident,version=1),self.get(r))
        with self.assertRaises(NotFound):
            self.prom.get(self.b,"p",self.shared,ident,version=2)
        history=self.prom.history(self.b,"p",self.shared,ident)
        self.assertEqual(history["items"][0]["version"],1)
        self.assertNotIn("content",history["items"][0])
        self.assertEqual(self.prom.history(self.b,"p",self.shared,ident,after=1)["items"],[])
        self.assertEqual(self.prom.get(self.a,"p",self.private,self.record["knowledge_id"]),self.record)
        with self.assertRaises(AccessDenied):
            self.prom.get(self.b,"p",self.private,self.record["knowledge_id"])
        with self.assertRaises(NotFound):
            self.prom.history(self.a,"p",self.private,ident)
        with self.assertRaises(AccessDenied):
            self.prom.get(Principal("other","a"),"p",self.shared,ident)

    def test_unified_pages_and_literal_search(self):
        native=self.store.publish(self.a,"p",self.shared,"Native","NEEDLE %","n")
        approved=[self.request("p"+str(i)) for i in range(3)]
        for r in approved:
            self.decide(r)
        hidden=self.request("pending")
        self.store.publish(self.a,"p",self.private,"Private","needle","private-other")
        ids=sorted([native["knowledge_id"]]+[r["promotion_id"] for r in approved])
        actual=[]
        cursor=None
        while True:
            page=self.prom.browse(self.b,"p",self.shared,limit=1,after=cursor)
            actual.extend(row["knowledge_id"] for row in page["items"])
            for item in page["items"]:
                for field in ("content","request_key","source_namespace","source_id"):
                    self.assertNotIn(field,item)
            cursor=page["next_cursor"]
            if cursor is None:
                break
        self.assertEqual(actual,ids)
        self.assertNotIn(hidden["promotion_id"],actual)
        for query in ("needle","%"):
            self.assertEqual([r["knowledge_id"] for r in self.prom.search(self.b,"p",self.shared,query)["items"]],
                [native["knowledge_id"]])
        self.assertEqual([r["knowledge_id"] for r in self.prom.search(self.b,"p",self.shared,"PINNED")["items"]],
            sorted(r["promotion_id"] for r in approved))
        self.assertEqual(self.prom.search(self.b,"p",self.shared,"_")["items"],[])

    def test_queue_filters_and_live_permissions(self):
        pending=[self.request("q"+str(i)) for i in range(3)]
        approved=self.request("approved")
        self.decide(approved)
        rejected=self.request("rejected")
        self.decide(rejected,False)
        revoked=self.request("revoked")
        self.prom.revoke_promotion(self.a,"p",self.shared,revoked["promotion_id"],expected_revision=1)
        ids=sorted(r["promotion_id"] for r in pending)
        page=self.prom.pending_promotions(self.human,"p",self.shared,limit=2)
        self.assertEqual([r["promotion_id"] for r in page["items"]],ids[:2])
        self.assertEqual(page["next_cursor"],ids[1])
        self.assertEqual(set(page["items"][0]),{"promotion_id","namespace_id","status","revision","binding_hash"})
        last=self.prom.pending_promotions(self.human,"p",self.shared,limit=2,after=page["next_cursor"])
        self.assertEqual([r["promotion_id"] for r in last["items"]],ids[2:])
        self.assertIsNone(last["next_cursor"])
        for actor in (self.a,self.b):
            with self.assertRaises(AccessDenied):
                self.prom.pending_promotions(actor,"p",self.shared)
        self.f.db.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND application_id='app-a'")
        self.assertEqual(self.prom.pending_promotions(self.human,"p",self.shared)["items"],[])
        self.assertEqual(self.prom.browse(self.b,"p",self.shared)["items"],[])
        self.assertEqual(self.prom.search(self.b,"p",self.shared,"pinned")["items"],[])
        with self.assertRaises(NotFound):
            self.prom.history(self.b,"p",self.shared,approved["promotion_id"],after=1)

    def test_collision_native_precedence_and_hidden_cursor(self):
        r=self.request()
        self.decide(r)
        native=self.store.publish(self.a,"p",self.shared,"native","native body","n")
        # Fixture-only forced collision: native identity consistently wins.
        ident=r["promotion_id"]
        for table in ("knowledge_items","knowledge_revisions"):
            self.f.db.execute("UPDATE uai_persistence."+table+" SET knowledge_id=? WHERE knowledge_id=?",
                (ident,native["knowledge_id"]))
        rows=self.prom.browse(self.b,"p",self.shared)["items"]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["author"],"a")
        self.assertEqual(self.prom.get(self.b,"p",self.shared,ident)["content"],"native body")
        self.assertEqual(self.prom.search(self.b,"p",self.shared,"pinned")["items"],[])
        self.assertEqual(self.prom.history(self.b,"p",self.shared,ident)["items"][0]["author"],"a")

    def test_candidate_batch_and_visible_lookahead(self):
        # 65 hidden pending candidates before the only currently valid request.
        # Use actual requests, then simulate a corrupted binding for the first 65.
        with patch("platform_core.postgres_knowledge_promotion.uuid4",side_effect=[
            value for i in range(66) for value in ("id-%03d"%i,"audit-%03d"%i)
        ]):
            requests=[self.request("batch-"+str(i)) for i in range(66)]
        self.f.db.execute("UPDATE uai_persistence.knowledge_promotions SET binding_hash='bad' WHERE promotion_id<?",("id-065",))
        page=self.prom.pending_promotions(self.human,"p",self.shared,limit=1)
        self.assertEqual(page["items"],[requests[-1]])
        self.assertIsNone(page["next_cursor"])

    def test_revocation_and_integrity_hide_reference_from_all_reads(self):
        r=self.request()
        self.decide(r)
        ident=r["promotion_id"]
        self.f.db.execute("UPDATE uai_persistence.knowledge_revisions SET content='tampered'")
        self.assertEqual(self.prom.browse(self.b,"p",self.shared)["items"],[])
        self.assertEqual(self.prom.search(self.b,"p",self.shared,"tampered")["items"],[])
        for action in (lambda:self.prom.get(self.b,"p",self.shared,ident),
                       lambda:self.prom.history(self.b,"p",self.shared,ident)):
            with self.assertRaises(NotFound):
                action()
        self.prom.revoke_promotion(self.a,"p",self.shared,ident,expected_revision=2)
        self.assertEqual(self.prom.browse(self.b,"p",self.shared)["items"],[])

    def test_discovery_input_validation_and_read_transaction(self):
        for limit in (0,51,True):
            with self.assertRaises(ValueError):
                self.prom.pending_promotions(self.human,"p",self.shared,limit=limit)
        for query in ("","bad\x00text","x"*1025):
            with self.assertRaises(ValueError):
                self.prom.search(self.b,"p",self.shared,query)
        self.prom.browse(self.b,"p",self.shared)
        self.assertTrue(self.f.flags[-1])
        self.f.commit_failure="08006"
        with self.assertRaises(PersistenceError):
            self.prom.pending_promotions(self.human,"p",self.shared)

    def _expire(self):
        self.retention.configure("t","p",self.private,self.record["knowledge_id"],days=1,expected_revision=0)
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")

    def _purge(self,execute=False):
        return self.retention.purge("t","p",self.private,self.record["knowledge_id"],
                                    expected_revision=1,execute=execute)

    def test_expiry_hides_every_native_and_promoted_read(self):
        r=self.request()
        self.decide(r)
        pending=self.request("pending")
        self._expire()
        kid=self.record["knowledge_id"]
        for reader in (self.store,self.prom):
            self.assertEqual(reader.browse(self.a,"p",self.private)["items"],[])
            self.assertEqual(reader.search(self.a,"p",self.private,"pinned")["items"],[])
            for call in (lambda:reader.get(self.a,"p",self.private,kid),
                         lambda:reader.history(self.a,"p",self.private,kid)):
                with self.assertRaises(NotFound):
                    call()
        for call in (lambda:self.get(r),lambda:self.prom.get(self.b,"p",self.shared,r["promotion_id"]),
                     lambda:self.prom.history(self.b,"p",self.shared,r["promotion_id"]),
                     lambda:self.prom.review_promotion(self.human,"p",self.shared,pending["promotion_id"]),
                     lambda:self.request()):
            with self.assertRaises(NotFound):
                call()
        self.assertEqual(self.prom.browse(self.b,"p",self.shared)["items"],[])
        self.assertEqual(self.prom.pending_promotions(self.human,"p",self.shared)["items"],[])
        with self.assertRaises(NotFound):
            self.store.publish(self.a,"p",self.private,"Original","pinned text","record")
        with self.assertRaises(NotFound):
            self.store.publish(self.a,"p",self.private,"updated","new","v2",knowledge_id=kid,expected_version=1)

    def test_hold_and_expiry_cas(self):
        kid=self.record["knowledge_id"]
        self.retention.configure("t","p",self.private,kid,days=1,expected_revision=0)
        with self.assertRaises(Conflict):
            self.retention.configure("t","p",self.private,kid,days=2,expected_revision=0)
        with self.assertRaises(Conflict):
            self._purge()
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")
        with self.assertRaises(Conflict):
            self.retention.configure("t","p",self.private,kid,days=2,expected_revision=1)
        with self.assertRaises(Conflict):
            self._purge()
        self.f.db.execute("INSERT INTO uai_persistence.project_retention (tenant_id,project_id,hold) VALUES ('t','p',1)")
        with self.assertRaises(Conflict):
            self._purge(True)
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.private,kid)

    def test_purge_preview_atomic_deletion_and_retired_keys(self):
        r=self.request()
        self.decide(r)
        self.request("pending")
        self._expire()
        self.f.db.execute("INSERT INTO uai_persistence.project_retention (tenant_id,project_id,hold) VALUES ('t','p',0)")
        self.assertEqual(self._purge(),{"executed":False,"revisions":1,"promotions":2,"revision":1,"organization_exports":0,"vectors":0})
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            self._purge(True)
        self.f.fail_audit=False
        self.assertEqual(self._purge()["promotions"],2)
        self.assertEqual(self._purge(True),{"executed":True,"revisions":1,"promotions":2,"revision":2,"organization_exports":0,"vectors":0})
        for table in ("knowledge_revisions","knowledge_promotions","knowledge_promotion_events"):
            self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_items").fetchone()[0],1)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_erased_keys").fetchone()[0],3)
        with self.assertRaises(Conflict):
            self.store.publish(self.a,"p",self.private,"Original","pinned text","record")
        fresh=self.store.publish(self.a,"p",self.private,"Fresh","new body","fresh")
        with self.assertRaises(Conflict):
            self.prom.request_promotion(self.a,"p",self.private,fresh["knowledge_id"],1,self.shared,"promote")
        with self.assertRaises(Conflict):
            self._purge(True)

    def test_retention_scoping_and_visible_page(self):
        self._expire()
        fresh=self.store.publish(self.a,"p",self.private,"Fresh","new body","fresh")
        self.assertEqual([r["knowledge_id"] for r in self.prom.browse(self.a,"p",self.private,limit=1)["items"]],
                         [fresh["knowledge_id"]])
        with self.assertRaises(NotFound):
            self.retention.configure("t","p",self.shared,self.record["knowledge_id"],days=1,expected_revision=0)
        for days in (0,True,3651):
            with self.assertRaises(ValueError):
                self.retention.configure("t","p",self.private,fresh["knowledge_id"],days=days,expected_revision=0)

    def _ingest(self,key="import",consent=True):
        return self.store.ingest_context(self.a,"p",self.private,"ctx",1,key,consent=consent)

    def _context(self,title="Context",content="source text"):
        from platform_core.postgres_knowledge_store import _digest
        self.f.db.execute("INSERT INTO uai_persistence.context_revisions VALUES ('t','p','ctx',1,?,?,?)",
                          (title,content,_digest(content)))

    def test_context_ingest_consent_replay_and_immutable(self):
        self._context()
        with self.assertRaises(ValueError):
            self._ingest(consent=False)
        r=self._ingest()
        self.assertEqual(r,self._ingest())
        self.assertEqual(r["source"]["id"],"ctx")
        self.assertEqual(self.store.get(self.a,"p",self.private,r["knowledge_id"]),r)
        self.assertEqual(self.prom.get(self.a,"p",self.private,r["knowledge_id"]),r)
        with self.assertRaises(Conflict):
            self._ingest("another")
        with self.assertRaises(Conflict):
            self.store.publish(self.a,"p",self.private,"changed","changed","new",
                               knowledge_id=r["knowledge_id"],expected_version=1)
        with self.assertRaises(AccessDenied):
            self.store.ingest_context(self.a,"p",self.shared,"ctx",1,"shared",consent=True)

    def test_derived_visibility_rechecks_source_label_and_policy(self):
        self._context()
        r=self._ingest()
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context','ctx',2)")
        for reader in (self.store,self.prom):
            self.assertEqual(reader.search(self.a,"p",self.private,"source text")["items"],[])
            with self.assertRaises(NotFound):
                reader.get(self.a,"p",self.private,r["knowledge_id"])
            with self.assertRaises(NotFound):
                reader.history(self.a,"p",self.private,r["knowledge_id"])
        self.assertEqual([x["knowledge_id"] for x in self.store.browse(self.a,"p",self.private,limit=1)["items"]],
                         [self.record["knowledge_id"]])
        with self.assertRaises(AccessDenied):
            self._ingest()

    def test_derived_promotion_requires_independent_source_access(self):
        self._context()
        item=self._ingest()
        r=self.prom.request_promotion(self.a,"p",self.private,item["knowledge_id"],1,self.shared,"derived")
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','p',1,?,?)",
                          ('{"*":["writer","viewer"],"context.read":["writer"]}','["human","service"]'))
        self.f.db.execute("UPDATE uai_persistence.memberships SET role='viewer' WHERE user_id='b'")
        self.assertEqual(len(self.prom.pending_promotions(self.human,"p",self.shared)["items"]),1)
        self.decide(r)
        with self.assertRaises(NotFound):
            self.get(r)
        self.assertEqual(self.prom.browse(self.b,"p",self.shared)["items"],[])
        self.assertNotIn("source",self.get(r,self.human))
        self.f.db.execute("UPDATE uai_persistence.project_access_policies SET permissions=?",
                          ('{"*":["writer","viewer"],"context.read":[]}',))
        self.assertEqual(self.prom.browse(self.human,"p",self.shared)["items"],[])

    def test_source_tamper_and_purge_retire_ingestion_key(self):
        self._context()
        item=self._ingest()
        self.f.db.execute("UPDATE uai_persistence.context_revisions SET summary='tampered'")
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.private,item["knowledge_id"])
        self.f.db.execute("UPDATE uai_persistence.context_revisions SET summary='Context'")
        self.retention.configure("t","p",self.private,item["knowledge_id"],days=1,expected_revision=0)
        self.f.db.execute("UPDATE uai_persistence.knowledge_retention SET expires_at=1")
        self.f.db.execute("INSERT INTO uai_persistence.project_retention (tenant_id,project_id,hold) VALUES ('t','p',0)")
        self.retention.purge("t","p",self.private,item["knowledge_id"],expected_revision=1,execute=True)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_sources").fetchone()[0],0)
        with self.assertRaises(Conflict):
            self._ingest()
        self.assertNotEqual(self._ingest("fresh")["knowledge_id"],item["knowledge_id"])

    def test_ingestion_atomic_audit_failure(self):
        self._context()
        self.f.fail_audit=True
        with self.assertRaises(PersistenceError):
            self._ingest()
        self.f.fail_audit=False
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_sources").fetchone()[0],0)
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_items").fetchone()[0],1)
        self._ingest()
