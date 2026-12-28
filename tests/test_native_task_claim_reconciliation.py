"""Evidence-bound local receipts with SQL-shaped native attempt observations."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sqlite3
import ssl
import tempfile
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, IntegrityError, NotFound, Principal
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.native_task_claim_journal import NativeTaskClaimJournal
from platform_core.native_task_claim_poller import NativeTaskClaimPoller
from platform_core.native_task_claim_reconciliation import TaskPollReviewScope, reconcile_task_poll, acknowledge_task_poll
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from test_postgres_execution_attempts import AttemptFixture


class ReconciliationTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.deployment=NativeDeployment(NativeEndpoint("db.example"),{
            "attempt":PostgresDatabase(PostgresTarget("db","attempt"),lambda:None)})
        self.scope=TaskPollReviewScope(self.deployment,self.w,8777,"p",(self.ident,),3,0.1)
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path=Path(temp.name)/"poll.sqlite"
        path.touch(mode=0o600)
        self.journal=NativeTaskClaimJournal.initialize(path)
        self.journal.upgrade()
        for p in (patch("platform_core.native_task_claim_reconciliation._HumanDatabase",return_value=self.database),
                  patch("platform_core.native_task_claim_reconciliation._clock",side_effect=lambda conn:self.clock)):
            p.start()
            self.addCleanup(p.stop)
        p=patch.object(self.deployment,"verify_runtime",return_value={"verified":True})
        self.verify=p.start()
        self.addCleanup(p.stop)

    def record(self,scope=None,state="claim_acquired"):
        scope=scope or self.scope
        run=self.journal.start(scope.digest,scope.max_rounds,evidence_required=True)
        self.journal.finish(run,{"state":state,"rounds":1,"dispatch_enabled":False})
        return run

    def review(self,run,scope=None,reviewer=None):
        return reconcile_task_poll(scope or self.scope,self.journal,run,reviewer or self.r)

    def ack(self,run,report,scope=None):
        return acknowledge_task_poll(scope or self.scope,self.journal,run,self.r,
            expected_review_digest=report["review_digest"],confirmed=True)

    def test_current_claim_read_only_review_then_receipt(self):
        run=self.record()
        before=self.journal.path.read_bytes()
        flags=len(self.f.flags)
        report=self.review(run)
        self.assertEqual(report["assigned_states"],{"claimed":1})
        self.assertTrue(report["project_claim_pending"])
        self.assertEqual(report["unresolved_assigned_claims"],1)
        self.assertEqual(self.journal.path.read_bytes(),before)
        self.assertTrue(all(self.f.flags[flags:]))
        for private in (self.ident,self.claim["claim_id"],self.claim["binding"]):
            self.assertNotIn(private,str(report))
        with self.assertRaisesRegex(RuntimeError,"nonterminal"):
            self.ack(run,report)
        with self.assertRaises(RuntimeError):
            self.journal.acknowledge(run,self.scope.digest,confirmed=True)
        self.finish(self.start(),result="private answer")
        with self.assertRaisesRegex(RuntimeError,"evidence changed"):
            self.ack(run,report)
        report=self.review(run)
        self.assertEqual(report["assigned_states"],{"completed":1})
        self.assertFalse(report["project_claim_pending"])
        self.assertNotIn("private answer",str(report))
        self.clock+=timedelta(seconds=10)
        receipt=self.ack(run,report)["receipt"]
        snapshot=self.journal.snapshot()
        self.assertEqual(snapshot["pending_review"],0)
        self.assertEqual(snapshot["runs"][0]["review_receipt"],receipt)
        self.assertEqual(snapshot["runs"][0]["state"],"claim_acquired")
        with self.assertRaises(RuntimeError):
            self.ack(run,report)
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("DELETE FROM task_poll_review_receipts")
        with self.assertRaisesRegex(RuntimeError,"missing task poll review receipt"):
            self.journal.snapshot()

    def test_outside_cohort_claim_blocks_and_expired_unknown_can_be_reviewed(self):
        other=self.task("outside")
        scope=replace(self.scope,task_ids=(other,))
        run=self.record(scope,state="inspection_required")
        report=self.review(run,scope)
        self.assertEqual(report["assigned_states"],{})
        self.assertTrue(report["project_claim_pending"])
        with self.assertRaisesRegex(RuntimeError,"nonterminal"):
            self.ack(run,report,scope)
        self.clock+=timedelta(seconds=90)
        self.recover()
        report=self.review(run,scope)
        self.assertFalse(report["project_claim_pending"])
        self.ack(run,report,scope)

    def test_exact_scope_auth_and_active_gate(self):
        run=self.record()
        for scope in (replace(self.scope,worker=self.w2),replace(self.scope,max_rounds=4),
                      replace(self.scope,task_ids=("missing",)),replace(self.scope,port=8778)):
            with self.assertRaises(RuntimeError):
                self.review(run,scope)
        self.verify.assert_not_called()
        with self.assertRaises(ValueError):
            self.review(run,reviewer=Principal("other","reviewer"))
        with self.assertRaises(AccessDenied):
            self.review(run,reviewer=self.w2)
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?",(self.r.user_id,))
        with self.assertRaises(AccessDenied):
            self.review(run)

    def test_guarded_mode_is_bound_to_review_receipt(self):
        guarded=replace(self.scope,server_guarded_batch=True)
        self.assertNotEqual(guarded.poll_digest,self.scope.poll_digest)
        self.assertNotEqual(guarded.digest,self.scope.digest)
        run=self.record(guarded,state="inspection_required")
        with self.assertRaises(RuntimeError):
            self.review(run)
        self.verify.assert_not_called()
        report=self.review(run,guarded)
        self.assertEqual(report["journal_rounds"],1)
        self.assertEqual(report["journal_rounds_authority"],"upper_bound")
        self.assertTrue(report["project_claim_pending"])
        with self.assertRaises(RuntimeError):
            self.ack(run,report,guarded)
        self.finish(self.start())
        self.ack(run,self.review(run,guarded),guarded)
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        for kw in (dict(max_rounds=4),dict(interval_seconds=0.1234),dict(server_guarded_batch=1)):
            with self.assertRaises(ValueError):
                replace(guarded,**kw)

    def test_supervised_review_exact_mode_batch_count_cooldown_and_limit(self):
        scope=replace(self.scope,server_guarded_run=True,max_batches=2,batch_interval_seconds=0.1)
        run=self.journal.start(scope.digest,6,evidence_required=True)
        self.journal.finish(run,{"state":"inspection_required","rounds":6,"dispatch_enabled":False})
        for wrong in (self.scope,replace(self.scope,server_guarded_batch=True),
                      replace(scope,max_batches=3),replace(scope,batch_interval_seconds=0.2)):
            with self.assertRaises(RuntimeError):
                self.review(run,wrong)
        self.verify.assert_not_called()
        report=self.review(run,scope)
        self.assertEqual((report["journal_rounds"],report["journal_rounds_authority"]),(6,"upper_bound"))
        self.finish(self.start())
        self.ack(run,self.review(run,scope),scope)
        wrong_limit=self.journal.start(scope.digest,3,evidence_required=True)
        self.journal.finish(wrong_limit,{"state":"inspection_required","rounds":3,"dispatch_enabled":False})
        with self.assertRaisesRegex(RuntimeError,"journal limit"):
            self.review(wrong_limit,scope)

    def test_missing_native_record_fails_closed(self):
        scope=replace(self.scope,task_ids=("missing",))
        run=self.record(scope)
        with self.assertRaises(NotFound):
            self.review(run,scope)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_v2_scope_required_and_legacy_manual_ack_preserved(self):
        with self.assertRaises(RuntimeError):
            self.journal.start(self.scope.digest,3)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version=ssl.TLSVersion.TLSv1_3
        with self.assertRaises(ValueError):
            NativeTaskClaimPoller(port=8778,tls=tls,project="p",task_ids=[self.ident],
                max_rounds=3,interval_seconds=0.1,journal=self.journal,review_pin=self.scope.pin)
        path=self.journal.path.parent/"legacy.sqlite"
        path.touch(mode=0o600)
        legacy=NativeTaskClaimJournal.initialize(path)
        run=legacy.start("a"*64,3)
        legacy.finish(run,{"state":"inspection_required","rounds":1,"dispatch_enabled":False})
        legacy.upgrade()
        legacy.acknowledge(run,"a"*64,confirmed=True)
        self.assertEqual(legacy.snapshot()["pending_review"],0)
        self.assertIsNone(legacy.snapshot()["runs"][0]["review_receipt"])

    def test_unexpected_schema_blocks_receipt(self):
        run=self.record()
        self.finish(self.start())
        report=self.review(run)
        # Fail the receipt insert without permitting partial acknowledgement.
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("CREATE TRIGGER deny_receipt BEFORE INSERT ON task_poll_review_receipts BEGIN SELECT RAISE(ABORT,'deny'); END")
        # Unexpected schema objects themselves block review.
        with self.assertRaises(RuntimeError):
            self.ack(run,report)
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("DROP TRIGGER deny_receipt")
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.ack(run,report)


    def test_corrupt_outcome_and_receipt_rollback(self):
        run=self.record()
        self.finish(self.start())
        report=self.review(run)
        original=self.journal._connection
        class FailingWrite:
            def __init__(self,conn):
                self.conn=conn
            def execute(self,sql,args=()):
                if sql.startswith("UPDATE task_poll_runs SET acknowledged_at"):
                    raise sqlite3.OperationalError("simulated failure")
                return self.conn.execute(sql,args)
        @contextmanager
        def connection(*,read_only=False):
            with original(read_only=read_only) as conn:
                yield conn if read_only else FailingWrite(conn)
        with patch.object(self.journal,"_connection",side_effect=connection),self.assertRaises(sqlite3.OperationalError):
            self.ack(run,report)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.assertIsNone(self.journal.snapshot()["runs"][0]["review_receipt"])
        self.f.db.execute("UPDATE uai_persistence.execution_outcomes SET result='corrupted'")
        with self.assertRaises(IntegrityError):
            self.review(run)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)


    def test_recorded_claim_without_current_assigned_evidence_is_blocked(self):
        self.finish(self.start())
        other=self.task("unclaimed")
        scope=replace(self.scope,task_ids=(other,))
        run=self.record(scope)
        report=self.review(run,scope)
        self.assertFalse(report["project_claim_pending"])
        with self.assertRaisesRegex(RuntimeError,"no matching assigned claim"):
            self.ack(run,report,scope)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
