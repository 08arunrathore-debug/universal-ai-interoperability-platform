"""SQL-shaped lease/receipt tests. Real CI exercises transactional triggers."""
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, Principal
from platform_core.postgres_execution_outbox import PostgresExecutionOutbox
from test_postgres_execution_admission import AdmissionFixture


class OutboxTests(AdmissionFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.execution_outbox(tenant_id,project_id,event_id,task_id,kind,created_at,
                PRIMARY KEY(tenant_id,project_id,event_id));
            CREATE TABLE uai_persistence.outbox_leases(tenant_id,project_id,event_id,attempt,token,worker,leased_at,expires_at,
                PRIMARY KEY(tenant_id,project_id,event_id,attempt));
            CREATE TABLE uai_persistence.outbox_receipts(tenant_id,project_id,event_id,attempt,token,worker,status,finished_at,retry_at,
                PRIMARY KEY(tenant_id,project_id,event_id,attempt));
        """)
        self.outbox=PostgresExecutionOutbox(self.database)
        self.now=1000.0
        p=patch("platform_core.postgres_execution_outbox._now",side_effect=lambda conn:self.now)
        p.start()
        self.addCleanup(p.stop)
        self.ident=self.task()
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES ('t','p','e1',?,'intent.approval',999)",(self.ident,))

    def finish(self,delivery,ack=True,actor=None):
        return self.outbox.finish(actor or self.w,"p",delivery["event"]["event_id"],delivery["token"],acknowledged=ack)

    def test_acknowledgement_and_metadata_only(self):
        delivery=self.outbox.claim(self.w,"p")
        self.assertEqual(set(delivery["event"]),{"tenant_id","project_id","event_id","task_id","kind","created_at"})
        self.assertIsNone(self.outbox.claim(self.w2,"p"))
        self.assertEqual(self.finish(delivery),"acknowledged")
        self.assertIsNone(self.outbox.claim(self.w,"p"))
        with self.assertRaises(Conflict):
            self.finish(delivery)

    def test_expired_lease_redelivery_and_stale_ack(self):
        first=self.outbox.claim(self.w,"p")
        self.now+=30
        with self.assertRaises(Conflict):
            self.finish(first)
        second=self.outbox.claim(self.w2,"p")
        self.assertEqual(first["event"],second["event"])
        self.assertNotEqual(first["token"],second["token"])
        self.assertEqual(second["attempt"],2)
        with self.assertRaises(Conflict):
            self.finish(first)
        self.assertEqual(self.finish(second,actor=self.w2),"acknowledged")

    def test_defer_and_backoff(self):
        first=self.outbox.claim(self.w,"p")
        self.assertEqual(self.finish(first,ack=False),"deferred")
        self.assertIsNone(self.outbox.claim(self.w,"p"))
        self.now+=2
        second=self.outbox.claim(self.w,"p")
        self.assertEqual(second["attempt"],2)
        self.finish(second,ack=False)
        self.now+=3
        self.assertIsNone(self.outbox.claim(self.w,"p"))
        self.now+=1
        self.assertEqual(self.outbox.claim(self.w,"p")["attempt"],3)

    def test_current_identity_and_task_visibility(self):
        with self.assertRaises(AccessDenied):
            self.outbox.claim(self.r,"p")
        first=self.outbox.claim(self.w,"p")
        with self.assertRaises(Conflict):
            self.finish(first,actor=self.w2)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','worker')")
        with self.assertRaises(AccessDenied):
            self.finish(first)
        self.now+=30
        self.f.db.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','task',?,3)",(self.ident,))
        self.assertIsNone(self.outbox.claim(self.w2,"p"))
        self.f.db.execute("DELETE FROM uai_persistence.document_labels")
        self.assertEqual(self.outbox.claim(self.w2,"p")["attempt"],2)

    def test_project_scope_and_rollback(self):
        from platform_core.postgres_persistence import PersistenceError
        self.f.fail=("INSERT INTO uai_persistence.outbox_leases","XX000")
        with self.assertRaises(PersistenceError):
            self.outbox.claim(self.w,"p")
        self.f.fail=None
        first=self.outbox.claim(self.w,"p")
        self.assertEqual(first["attempt"],1)
        self.f.fail=("INSERT INTO uai_persistence.outbox_receipts","XX000")
        with self.assertRaises(PersistenceError):
            self.finish(first)
        self.f.fail=None
        self.assertEqual(self.finish(first),"acknowledged")

    def test_skip_deferred_event_and_deliver_next(self):
        other=self.task("other")
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES ('t','p','e2',?,'intent.approval',999)",(other,))
        first=self.outbox.claim(self.w,"p")
        self.finish(first,ack=False)
        self.assertEqual(self.outbox.claim(self.w,"p")["event"]["event_id"],"e2")
