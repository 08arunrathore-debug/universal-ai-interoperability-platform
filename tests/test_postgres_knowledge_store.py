"""SQL-shaped tests for native knowledge storage; no live PostgreSQL claims."""
from contextlib import contextmanager
import sqlite3
import unittest
from unittest.mock import patch

from platform_core.content_policy import ContentRejected
from platform_core.context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_persistence import PersistenceError, PostgresDatabase, PostgresTarget
from test_postgres_knowledge_authorization import Fixture


class DriverFailure(Exception):
    def __init__(self,state):
        super().__init__("sensitive driver detail")
        self.sqlstate = state


class StorageFixture(Fixture):
    def __init__(self):
        super().__init__()
        self.flags = []
        self.failure = None
        self.commit_failure = None
        self.db.executescript("""
            CREATE TABLE uai_persistence.project_dlp_policies(tenant_id,project_id,personal_data);
            CREATE TABLE uai_persistence.knowledge_items(tenant_id,project_id,namespace_id,knowledge_id,
                PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id));
            CREATE TABLE uai_persistence.knowledge_revisions(tenant_id,project_id,namespace_id,
                knowledge_id,version,author,title,content,content_hash,created_at,request_key,request_hash,
                PRIMARY KEY(tenant_id,project_id,namespace_id,knowledge_id,version),
                UNIQUE(tenant_id,project_id,namespace_id,author,request_key));
        """)

    @contextmanager
    def transaction(self, *, read_only=False):
        self.flags.append(read_only)
        with super().transaction() as conn:
            yield conn
            if self.commit_failure:
                raise DriverFailure(self.commit_failure)

    def execute(self,sql,params=()):
        if self.failure and self.failure[0] in sql:
            raise DriverFailure(self.failure[1])
        return super().execute(sql,params)


class KnowledgeStoreTests(unittest.TestCase):
    def setUp(self):
        self.f = StorageFixture()
        self.addCleanup(self.f.db.close)
        owner = PostgresDatabase(PostgresTarget("db","owner"), lambda: None)
        runtime = PostgresDatabase(PostgresTarget("db","runtime"), lambda: None)
        owner.transaction = runtime.transaction = self.f.transaction
        p = patch("platform_core.postgres_knowledge_authorization.SchemaMigrator._ledger",return_value=3)
        p.start()
        self.addCleanup(p.stop)
        self.admin = KnowledgeNamespaceAdmin(owner)
        self.store = PostgresKnowledgeStore(runtime)
        self.a, self.b = Principal("t","a"), Principal("t","b")
        self.human = Principal("t","human")
        self.private = self.admin.provision("t","p",classification="confidential",
                                            application_id="app-a",service_principal="a")
        self.shared = self.admin.provision("t","p",classification="internal")
        self.admin.set_grant("t","p",self.shared,"a","writer",expected_revision=0)
        self.admin.set_grant("t","p",self.shared,"b","writer",expected_revision=0)
        self.admin.set_grant("t","p",self.shared,"human","viewer",expected_revision=0)

    def publish(self, title="Decision", content="approved text", key="request-1", **kw):
        return self.store.publish(self.a,"p",self.private,title,content,key,**kw)

    def count(self,table):
        return self.f.db.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()[0]

    def test_publish_append_and_pinned_reads(self):
        first = self.publish()
        kid = first["knowledge_id"]
        self.assertEqual(first["classification"],"confidential")
        self.assertEqual(first["trust_level"],"untrusted")
        self.assertNotIn("request_hash",first)
        second = self.publish(content="new text",key="request-2",knowledge_id=kid,expected_version=1)
        self.assertEqual(second["version"],2)
        self.assertEqual(self.store.get(self.a,"p",self.private,kid),second)
        self.assertEqual(self.store.get(self.a,"p",self.private,kid,version=1),first)
        self.assertTrue(self.f.flags[-1])
        with self.assertRaises(Conflict):
            self.publish(key="request-3",knowledge_id=kid,expected_version=1)
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.private,kid,version=3)
        self.assertEqual(self.count("knowledge_revisions"),2)

    def test_idempotency_payload_binding_and_audit(self):
        before = self.count("knowledge_audit")
        first = self.publish()
        self.assertEqual(self.publish(),first)
        with self.assertRaises(Conflict):
            self.publish(content="different")
        kid = first["knowledge_id"]
        second = self.publish(key="request-2",knowledge_id=kid,expected_version=1)
        self.assertEqual(self.publish(key="request-2",knowledge_id=kid,expected_version=1),second)
        with self.assertRaises(Conflict):
            self.publish(key="request-2",knowledge_id=kid,expected_version=2)
        self.assertEqual(self.count("knowledge_audit"),before+2)
        self.assertEqual(self.count("knowledge_items"),1)
        rows = self.f.db.execute("SELECT namespace_id,actor_id,resource_id,resource_version FROM uai_persistence.knowledge_audit WHERE operation='knowledge.publish' ORDER BY resource_version").fetchall()
        self.assertEqual(rows,[(self.private,"a",kid,1),(self.private,"a",kid,2)])

    def test_private_shared_actor_and_namespace_scope(self):
        private = self.publish()
        shared = self.store.publish(self.a,"p",self.shared,"title","body","request-1")
        another = self.store.publish(self.b,"p",self.shared,"title","body","request-1")
        self.assertNotEqual(shared["knowledge_id"],another["knowledge_id"])
        self.assertEqual(self.store.get(self.human,"p",self.shared,shared["knowledge_id"]),shared)
        with self.assertRaises(AccessDenied):
            self.store.get(self.b,"p",self.private,private["knowledge_id"])
        with self.assertRaises(AccessDenied):
            self.store.get(Principal("other","a"),"p",self.private,private["knowledge_id"])
        with self.assertRaises(NotFound):
            self.store.get(self.a,"p",self.shared,private["knowledge_id"])
        with self.assertRaises(AccessDenied):
            self.store.publish(self.human,"p",self.shared,"title","body","x")

    def test_current_revocation_blocks_replay_and_read(self):
        first = self.publish()
        self.f.db.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND application_id='app-a'")
        with self.assertRaises(AccessDenied):
            self.publish()
        with self.assertRaises(AccessDenied):
            self.store.get(self.a,"p",self.private,first["knowledge_id"])
        shared = self.store.publish(self.a,"p",self.shared,"title","body","shared-key")
        self.admin.set_grant("t","p",self.shared,"a",None,expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.store.publish(self.a,"p",self.shared,"title","body","shared-key")
        with self.assertRaises(AccessDenied):
            self.store.get(self.a,"p",self.shared,shared["knowledge_id"])

    def test_dlp_and_corruption(self):
        first = self.publish(content="4111 1111 1111 1111")
        self.f.db.execute("INSERT INTO uai_persistence.project_dlp_policies VALUES ('t','p',1)")
        with self.assertRaises(ContentRejected):
            self.publish(content="4111 1111 1111 1111")
        with self.assertRaises(ContentRejected):
            self.publish(key="secret",content="-----BEGIN PRIVATE KEY-----")
        self.f.db.execute("UPDATE uai_persistence.knowledge_revisions SET content='tampered'")
        with self.assertRaises(IntegrityError):
            self.store.get(self.a,"p",self.private,first["knowledge_id"])
        self.f.db.execute("UPDATE uai_persistence.project_dlp_policies SET personal_data=0")
        with self.assertRaises(IntegrityError):
            self.publish(content="4111 1111 1111 1111")

    def test_atomic_audit_failure_and_commit_conflict(self):
        before = self.count("knowledge_audit")
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.publish()
        self.f.fail_audit = False
        self.f.commit_failure = "40001"
        with self.assertRaises(Conflict):
            self.publish()
        self.f.commit_failure = "08006"
        with self.assertRaises(PersistenceError) as error:
            self.publish()
        self.assertNotIn("sensitive",str(error.exception))
        self.assertEqual(self.count("knowledge_items"),0)
        self.assertEqual(self.count("knowledge_revisions"),0)
        self.assertEqual(self.count("knowledge_audit"),before)

    def test_validation_and_uniqueness_race(self):
        for version in (True,-1,2**63-1):
            with self.assertRaises(ValueError):
                self.publish(expected_version=version)
        with self.assertRaises(ValueError):
            self.publish(content="bad\x00text")
        with self.assertRaises(ValueError):
            self.publish(key="")
        self.f.failure = ("INSERT INTO uai_persistence.knowledge_revisions","23505")
        with self.assertRaises(Conflict):
            self.publish()
        self.assertEqual(self.count("knowledge_items"),0)
        self.f.failure = None
        record = self.publish(content="' OR 1=1 --")
        self.assertEqual(self.store.get(self.a,"p",self.private,record["knowledge_id"])["content"],"' OR 1=1 --")
