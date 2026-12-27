"""Current evidence only; SQL-shaped fence plus real local journal."""
from datetime import timedelta
from pathlib import Path
import tempfile
import sqlite3
import json
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, NotFound
from platform_core.native_deployment import NativeDeployment, NativeEndpoint
from platform_core.native_workflow_journal import NativeWorkflowJournal, scope_digest
from platform_core.native_workflow_reconciliation import acknowledge_workflow_review, preflight_workflow_scope, reconcile_workflow_run
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_worker import WorkflowWorkerPin
from test_native_workflow_journal import status
from test_postgres_execution_attempts import AttemptFixture


class ReconciliationTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        contexts=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        contexts.transaction=self.f.transaction
        self.registry=PostgresWorkflowRegistry(contexts,self.database)
        graph=self.registry.create(self.a,"p",{self.ident:[]})
        self.pin=WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])
        self.pins=[self.pin]
        self.f.db.executescript("""CREATE TABLE uai_persistence.execution_outbox
            (tenant_id,project_id,event_id,task_id,kind,created_at);
            CREATE TABLE uai_persistence.outbox_leases(tenant_id,project_id,event_id);
            CREATE TABLE uai_persistence.outbox_receipts(tenant_id,project_id,event_id);""")
        self.f.db.execute("INSERT INTO uai_persistence.execution_outbox VALUES ('t','p','private-event',?,'execution.admitted',?)",
                          (self.ident,self.clock.timestamp()-1))
        self.deployment=NativeDeployment(NativeEndpoint("db.example"),
            {name:PostgresDatabase(PostgresTarget("db",name),lambda:None) for name in ("execution","outbox")})
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/"journal.sqlite"
        path.touch(mode=0o600)
        self.journal=NativeWorkflowJournal.initialize(path)
        for name in ("platform_core.native_workflow_reconciliation._clock","platform_core.postgres_workflow_planner._clock"):
            p=patch(name,side_effect=lambda conn:self.clock)
            p.start()
            self.addCleanup(p.stop)
        p=patch("platform_core.postgres_execution_outbox._now",side_effect=lambda _:self.clock.timestamp())
        p.start()
        self.addCleanup(p.stop)
        # SQL-shaped fixture; real TLS/role verification covered by hosted CI.
        p=patch("platform_core.native_workflow_reconciliation._ServiceDatabase",return_value=self.database)
        p.start()
        self.addCleanup(p.stop)
        p=patch.object(self.deployment,"verify_runtime",return_value={"verified":True})
        self.verify=p.start()
        self.addCleanup(p.stop)

    def record(self,state="claim_acquired"):
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,status(state))
        return run

    def reconcile(self,run,pins=None,**options):
        return reconcile_workflow_run(self.deployment,pins or self.pins,self.journal,run,**options)

    def test_claim_evidence_is_read_only_and_not_attributed(self):
        run=self.record()
        original=self.journal.path.read_bytes()
        call_count=len(self.f.calls)
        flags=len(self.f.flags)
        report=self.reconcile(run)
        self.assertEqual(report["comparison"],"assigned_claim_observed")
        self.assertEqual(report["assigned_claim_states"],{"claimed":1})
        self.assertEqual(report["admission_notifications_verified"],1)
        self.assertEqual(report["unresolved_assigned_claims"],1)
        self.assertTrue(report["operator_review_required"])
        self.assertFalse(report["acknowledgement_performed"])
        self.assertEqual(self.journal.path.read_bytes(),original)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.assertTrue(all(self.f.flags[flags:]))
        self.assertTrue(all(sql.startswith("SELECT") or sql.startswith("SHOW")
                            for sql,_ in self.f.calls[call_count:]))
        for private in (self.ident,self.pin.workflow_id,self.pin.expected_digest,self.claim["claim_id"],"private-event"):
            self.assertNotIn(private,str(report))

    def test_completion_is_current_evidence_only(self):
        run=self.record("completed")
        self.assertEqual(self.reconcile(run)["comparison"],"completion_not_observed")
        self.finish(self.start(),result="private answer")
        report=self.reconcile(run)
        self.assertEqual(report["comparison"],"completion_observed")
        self.assertEqual(report["assigned_claim_states"],{"completed":1})
        self.assertEqual(report["unresolved_assigned_claims"],0)
        self.assertNotIn("private answer",str(report))

    def test_cancelled_expired_claim_remains_visible_without_recovery(self):
        run=self.record()
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.clock+=timedelta(seconds=100)
        self.registry.close(self.a,"p",self.pin.workflow_id,expected_digest=self.pin.expected_digest,consent=True)
        report=self.reconcile(run)
        self.assertEqual(report["workflows"][0]["task_states"],{"cancelled":1})
        self.assertTrue(report["workflows"][0]["scheduling_closed"])
        self.assertEqual(report["assigned_claim_states"],{"expired":1})
        self.assertEqual(report["unresolved_assigned_claims"],1)

    def test_scope_mismatch_active_journal_and_access_revocation(self):
        run=self.record()
        bad=WorkflowWorkerPin(self.w,"p",self.pin.workflow_id,"sha256:"+"0"*64)
        with self.assertRaises(RuntimeError):
            self.reconcile(run,[bad])
        self.verify.assert_not_called()
        self.journal.acknowledge(run,confirmed=True)
        active=self.journal.start(scope_digest(self.deployment,self.pins))
        try:
            with self.assertRaises(BlockingIOError):
                self.reconcile(active)
            self.verify.assert_not_called()
        finally:
            self.journal.finish(active,status("failed"))
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?",(self.w.user_id,))
        with self.assertRaises(AccessDenied):
            self.reconcile(active)

    def test_missing_outbox_never_returns_partial_success(self):
        run=self.record()
        self.f.db.execute("DELETE FROM uai_persistence.execution_outbox")
        with self.assertRaises(NotFound):
            self.reconcile(run)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)


    def test_shared_tasks_are_counted_once_and_pin_order_is_bound(self):
        graph=self.registry.create(self.a,"p",{self.ident:[]},request_key="another-workflow")
        second=WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])
        self.pins.append(second)
        run=self.record()
        report=self.reconcile(run)
        self.assertEqual(len(report["workflows"]),2)
        self.assertEqual(report["unique_tasks"],1)
        self.assertEqual(report["assigned_admissions"],1)
        self.assertEqual(report["assigned_claim_states"],{"claimed":1})
        self.assertEqual(report["admission_notifications_verified"],1)
        with self.assertRaises(RuntimeError):
            self.reconcile(run,list(reversed(self.pins)))

    def review_ack(self,run,digest,confirmed=True,**options):
        return acknowledge_workflow_review(self.deployment,self.pins,self.journal,run,
            expected_review_digest=digest,confirmed=confirmed,**options)

    def test_review_receipt_requires_current_terminal_evidence(self):
        run=self.record()
        initial=self.reconcile(run)["review_digest"]
        self.clock+=timedelta(seconds=1)
        self.assertEqual(initial,self.reconcile(run)["review_digest"])
        with self.assertRaises(ValueError):
            self.review_ack(run,initial,False)
        with self.assertRaises(RuntimeError):
            self.review_ack(run,initial)
        self.finish(self.start(),result="private answer")
        with self.assertRaises(RuntimeError):
            self.review_ack(run,initial)
        current=self.reconcile(run)["review_digest"]
        calls=len(self.f.calls)
        report=self.review_ack(run,current)
        self.assertFalse(report["dispatch_enabled"])
        self.assertFalse(report["historical_outcome_changed"])
        self.assertTrue(all(sql.startswith("SELECT") or sql.startswith("SHOW")
                            for sql,_ in self.f.calls[calls:]))
        saved=self.journal.snapshot()
        self.assertEqual(saved["pending_review"],0)
        self.assertEqual(saved["runs"][0]["state"],"claim_acquired")
        self.assertEqual(saved["runs"][0]["review_receipt"],report["receipt"])
        self.assertEqual(report["receipt"]["review_digest"],current)
        with self.assertRaises(RuntimeError):
            self.review_ack(run,current)

    def test_equal_counts_changed_event_invalidates_review(self):
        run=self.record()
        self.finish(self.start(),result="private answer")
        before=self.reconcile(run)
        self.f.db.execute("UPDATE uai_persistence.execution_outbox SET event_id='changed-event'")
        after=self.reconcile(run)
        self.assertEqual(before["admission_notifications_verified"],after["admission_notifications_verified"])
        self.assertNotEqual(before["review_digest"],after["review_digest"])
        with self.assertRaises(RuntimeError):
            self.review_ack(run,before["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_receipt_failure_rolls_back_acknowledgement(self):
        run=self.record()
        self.finish(self.start(),result="private answer")
        report=self.reconcile(run)
        before=self.journal.path.read_bytes()
        with patch.object(self.journal,"_insert_review_receipt",side_effect=sqlite3.IntegrityError("fixture write failure")):
            with self.assertRaises(sqlite3.IntegrityError):
                self.review_ack(run,report["review_digest"])
        self.assertEqual(self.journal.path.read_bytes(),before)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.assertIsNone(self.journal.snapshot()["runs"][0]["review_receipt"])

    def preflight(self,pins=None):
        return preflight_workflow_scope(self.deployment,pins or self.pins,self.journal)

    def test_preflight_observes_native_barrier_and_then_completion_without_side_effects(self):
        original=self.journal.path.read_bytes()
        calls=len(self.f.calls)
        flags=len(self.f.flags)
        report=self.preflight()
        self.assertFalse(report["preflight_passed"])
        self.assertEqual(report["blockers"],["native_claim_inspection_required"])
        self.assertEqual(report["inspection_required_workflows"],1)
        self.assertTrue(report["native_evidence_checked"])
        self.assertFalse(report["dispatch_enabled"])
        self.assertFalse(report["run_started"])
        self.assertTrue(all(self.f.flags[flags:]))
        self.assertTrue(all(sql.startswith("SELECT") or sql.startswith("SHOW")
                            for sql,_ in self.f.calls[calls:]))
        self.assertEqual(original,self.journal.path.read_bytes())
        for private in (self.ident,self.pin.workflow_id,self.pin.expected_digest,self.claim["claim_id"],"private-event"):
            self.assertNotIn(private,str(report))
        self.finish(self.start(),result="private answer")
        after=self.preflight()
        self.assertTrue(after["preflight_passed"])
        self.assertEqual(after["blockers"],[])
        self.assertEqual(after["assigned_claim_states"],{"completed":1})
        self.assertEqual(self.journal.snapshot()["runs"],[])

    def test_preflight_blocks_active_and_pending_journal_before_native_access(self):
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        try:
            with self.assertRaises(BlockingIOError):
                self.preflight()
        finally:
            self.journal.finish(run,status("failed"))
        original=self.journal.path.read_bytes()
        blocked=self.preflight()
        self.assertFalse(blocked["preflight_passed"])
        self.assertFalse(blocked["native_evidence_checked"])
        self.assertEqual(blocked["blockers"],["pending_journal_review"])
        self.assertEqual(blocked["pending_review"],1)
        self.verify.assert_not_called()
        self.assertEqual(original,self.journal.path.read_bytes())

    def test_preflight_closed_graph_and_revoked_access(self):
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.registry.close(self.a,"p",self.pin.workflow_id,expected_digest=self.pin.expected_digest,consent=True)
        report=self.preflight()
        self.assertEqual(report["blockers"],["workflow_scheduling_closed","native_claim_inspection_required"])
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?",(self.w.user_id,))
        with self.assertRaises(AccessDenied):
            self.preflight()

    def test_preflight_missing_notification_fails_closed(self):
        self.f.db.execute("DELETE FROM uai_persistence.execution_outbox")
        with self.assertRaises(NotFound):
            self.preflight()

    def test_preflight_digest_binds_exact_evidence_not_observation_time(self):
        self.finish(self.start(),result="private answer")
        before=self.preflight()
        self.assertTrue(before["preflight_passed"])
        self.assertRegex(before["preflight_digest"],r"^[a-f0-9]{64}$")
        self.clock+=timedelta(seconds=1)
        self.assertEqual(self.preflight()["preflight_digest"],before["preflight_digest"])
        self.f.db.execute("UPDATE uai_persistence.execution_outbox SET event_id='replacement-event'")
        changed=self.preflight()
        self.assertTrue(changed["preflight_passed"])
        self.assertEqual(changed["assigned_claim_states"],before["assigned_claim_states"])
        self.assertNotEqual(changed["preflight_digest"],before["preflight_digest"])
        self.assertNotIn("replacement-event",str(changed))

    def test_project_claim_preflight_blocks_unpinned_nonterminal_without_identifiers(self):
        # Pinned graph has no assigned claim; the existing claimed task is
        # outside that graph and must not be disclosed in the report.
        other=self.task("independent")
        graph=self.registry.create(self.a,"p",{other:[]})
        pin=WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])
        def observe():
            return preflight_workflow_scope(self.deployment,[pin],self.journal,
                require_project_claim_fence=True)
        blocked=observe()
        self.assertEqual(blocked["blockers"],["journal_policy_upgrade_required"])
        self.assertFalse(blocked["native_evidence_checked"])
        self.verify.assert_not_called()
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        legacy=self.preflight([pin])
        self.assertTrue(legacy["preflight_passed"])
        before=self.journal.path.read_bytes()
        strict=observe()
        self.assertFalse(strict["preflight_passed"])
        self.assertTrue(strict["project_claim_pending"])
        self.assertEqual(strict["blockers"],["project_worker_claim_pending"])
        self.assertEqual(strict["assigned_claim_states"],{})
        self.assertNotIn(self.ident,str(strict))
        self.assertNotIn(self.claim["claim_id"],str(strict))
        self.finish(self.start())
        cleared=observe()
        self.assertTrue(cleared["preflight_passed"])
        self.assertFalse(cleared["project_claim_pending"])
        self.assertNotEqual(cleared["preflight_digest"],strict["preflight_digest"])
        self.assertNotEqual(cleared["preflight_digest"],legacy["preflight_digest"])
        self.assertEqual(cleared["preflight_digest"],observe()["preflight_digest"])
        self.assertEqual(before,self.journal.path.read_bytes())

    def test_v3_review_binds_startup_receipt_and_preserves_old_digest(self):
        self.finish(self.start(),result="private answer")
        legacy=self.record("completed")
        old=self.reconcile(legacy)["review_digest"]
        self.journal.upgrade(target_version=3)
        self.assertEqual(self.reconcile(legacy)["review_digest"],old)
        self.assertIsNone(self.reconcile(legacy)["startup_receipt"])
        inspected=self.preflight()
        run=self.journal.start(scope_digest(self.deployment,self.pins),before_start=lambda:
            dict(preflight_digest=inspected["preflight_digest"],expected_preflight_digest=None,
                 execution_as_of=inspected["execution_as_of"]))
        self.journal.finish(run,status("failed"))
        before=self.reconcile(run)
        self.assertEqual(before["startup_receipt"]["preflight_digest"],inspected["preflight_digest"])
        # Simulate a changed local receipt; no count or PostgreSQL evidence changes.
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("UPDATE workflow_startup_receipts SET expected_preflight_digest=preflight_digest WHERE run_id=?",
                         (run,))
        changed=self.reconcile(run)
        self.assertNotEqual(before["review_digest"],changed["review_digest"])
        with self.assertRaises(RuntimeError):
            self.review_ack(run,before["review_digest"])
        self.review_ack(run,changed["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_strict_review_blocks_unpinned_claim_until_native_quarantine(self):
        other=self.task("review-independent")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        run=self.record("failed")
        original=self.journal.path.read_bytes()
        options=dict(require_project_claim_fence=True)
        legacy=self.reconcile(run)
        self.assertNotIn("project_claim_pending",legacy)
        strict=self.reconcile(run,**options)
        self.assertTrue(strict["project_claim_pending"])
        self.assertEqual(strict["assigned_claim_states"],{})
        self.assertNotEqual(strict["review_digest"],legacy["review_digest"])
        for private in (self.ident,self.claim["claim_id"],self.pin.workflow_id):
            self.assertNotIn(private,str(strict))
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,legacy["review_digest"],**options)
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,strict["review_digest"],**options)
        self.clock+=timedelta(seconds=90)
        expired=self.reconcile(run,**options)
        self.assertEqual(strict["review_digest"],expired["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,expired["review_digest"],**options)
        self.assertEqual(original,self.journal.path.read_bytes())
        self.assertEqual(self.recover()["status"],"unknown")
        cleared=self.reconcile(run,**options)
        self.assertFalse(cleared["project_claim_pending"])
        self.assertEqual(legacy["review_digest"],self.reconcile(run)["review_digest"])
        self.assertNotEqual(cleared["review_digest"],legacy["review_digest"])
        self.assertNotEqual(cleared["review_digest"],strict["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,strict["review_digest"],**options)
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,legacy["review_digest"],**options)
        self.assertEqual(original,self.journal.path.read_bytes())
        flags=len(self.f.flags)
        receipt=self.review_ack(run,cleared["review_digest"],**options)
        self.assertTrue(all(self.f.flags[flags:]))
        self.assertFalse(receipt["dispatch_enabled"])
        self.assertEqual(receipt["receipt"]["review_digest"],cleared["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_strict_review_flag_requires_boolean_before_native_access(self):
        run=self.record("failed")
        for invalid in (1,"true",None):
            with self.assertRaises(ValueError):
                self.reconcile(run,require_project_claim_fence=invalid)
            with self.assertRaises(ValueError):
                self.review_ack(run,"a"*64,require_project_claim_fence=invalid)
        self.verify.assert_not_called()
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_new_unpinned_claim_invalidates_previously_clear_strict_review(self):
        self.finish(self.start())
        other=self.task("new-unpinned-claim")
        admitted=self.admit(other)
        run=self.record("failed")
        options=dict(require_project_claim_fence=True)
        before=self.reconcile(run,**options)
        self.assertFalse(before["project_claim_pending"])
        original=self.journal.path.read_bytes()
        claim=self.service.claim(self.w,"p",other,binding=admitted["binding"])
        after=self.reconcile(run,**options)
        self.assertEqual(before["assigned_claim_states"],after["assigned_claim_states"])
        self.assertTrue(after["project_claim_pending"])
        self.assertNotIn(other,str(after))
        self.assertNotIn(claim["claim_id"],str(after))
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,before["review_digest"],**options)
        self.assertEqual(self.journal.path.read_bytes(),original)
        with patch("platform_core.postgres_workflow_scheduler.PostgresWorkflowScheduler._project_claim_pending") as predicate:
            self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?",(self.w.user_id,))
            with self.assertRaises(AccessDenied):
                self.reconcile(run,**options)
            predicate.assert_not_called()
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_recorded_runtime_blocker_is_bound_to_review_digest(self):
        self.finish(self.start())
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,dict(status("failed"),failure_blocker="project_worker_claim_pending"))
        before=self.reconcile(run)
        self.assertEqual(before["failure_blocker"],"project_worker_claim_pending")
        with sqlite3.connect(self.journal.path) as conn:
            counters=json.loads(conn.execute("SELECT counters FROM workflow_runs WHERE run_id=?",(run,)).fetchone()[0])
            counters["failure_blocker"]="native_claim_inspection_required"
            conn.execute("UPDATE workflow_runs SET counters=? WHERE run_id=?",(json.dumps(counters),run))
        changed=self.reconcile(run)
        self.assertEqual(changed["failure_blocker"],"native_claim_inspection_required")
        self.assertNotEqual(before["review_digest"],changed["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,before["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.review_ack(run,changed["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_recorded_project_blocker_requires_project_review_without_flag(self):
        other=self.task("historical-project-blocker")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,dict(status("failed"),failure_blocker="project_worker_claim_pending"))
        original=self.journal.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            self.journal.acknowledge(run,confirmed=True)
        strict=dict(require_project_claim_fence=True)
        pending=self.reconcile(run)
        self.assertTrue(pending["project_claim_pending"])
        self.assertEqual(pending["assigned_claim_states"],{})
        self.assertEqual(pending["review_digest"],self.reconcile(run,**strict)["review_digest"])
        for private in (self.ident,self.claim["claim_id"],self.pin.workflow_id):
            self.assertNotIn(private,str(pending))
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,pending["review_digest"],require_project_claim_fence=False)
        self.clock+=timedelta(seconds=90)
        expired=self.reconcile(run)
        self.assertEqual(expired["review_digest"],pending["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,expired["review_digest"])
        self.assertEqual(original,self.journal.path.read_bytes())
        self.assertEqual(self.recover()["status"],"unknown")
        cleared=self.reconcile(run)
        self.assertFalse(cleared["project_claim_pending"])
        self.assertEqual(cleared["review_digest"],self.reconcile(run,**strict)["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,pending["review_digest"])
        self.assertEqual(original,self.journal.path.read_bytes())
        receipt=self.review_ack(run,cleared["review_digest"])
        self.assertEqual(receipt["receipt"]["review_digest"],cleared["review_digest"])
        self.assertFalse(receipt["dispatch_enabled"])
        self.assertFalse(receipt["historical_outcome_changed"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        self.assertEqual(self.reconcile(run)["journal_state"],"failed")

    def test_recorded_contention_requires_project_evidence_even_without_flag(self):
        other=self.task("historical-contention")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,dict(status("failed"),failure_blocker="project_worker_claim_contended"))
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            self.journal.acknowledge(run,confirmed=True)
        pending=self.reconcile(run)
        self.assertEqual(pending["failure_blocker"],"project_worker_claim_contended")
        self.assertTrue(pending["project_claim_pending"])
        self.assertEqual(pending["assigned_claim_states"],{})
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,pending["review_digest"])
        self.clock+=timedelta(seconds=90)
        self.recover()
        cleared=self.reconcile(run)
        self.assertFalse(cleared["project_claim_pending"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,pending["review_digest"])
        self.review_ack(run,cleared["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_supervisor_guard_blocker_requires_project_evidence(self):
        other=self.task("historical-supervisor-guard")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,dict(status("failed"),steps_started=0,failure_blocker="project_supervisor_contended"))
        pending=self.reconcile(run)
        self.assertTrue(pending["project_claim_pending"])
        self.assertEqual(pending["failure_blocker"],"project_supervisor_contended")
        self.assertEqual(pending["assigned_claim_states"],{})
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,pending["review_digest"])
        self.clock+=timedelta(seconds=90)
        self.recover()
        cleared=self.reconcile(run)
        self.assertFalse(cleared["project_claim_pending"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,pending["review_digest"])
        self.review_ack(run,cleared["review_digest"])

    def test_recorded_pinned_blocker_does_not_expand_legacy_review_scope(self):
        other=self.task("historical-pinned-blocker")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        run=self.journal.start(scope_digest(self.deployment,self.pins))
        self.journal.finish(run,dict(status("failed"),failure_blocker="native_claim_inspection_required"))
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            self.journal.acknowledge(run,confirmed=True)
        legacy=self.reconcile(run)
        self.assertNotIn("project_claim_pending",legacy)
        strict=self.reconcile(run,require_project_claim_fence=True)
        self.assertTrue(strict["project_claim_pending"])
        self.assertNotEqual(legacy["review_digest"],strict["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,legacy["review_digest"],require_project_claim_fence=True)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.review_ack(run,legacy["review_digest"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_invalid_recorded_blocker_fails_before_native_access(self):
        run=self.record("failed")
        with sqlite3.connect(self.journal.path) as conn:
            counters=json.loads(conn.execute("SELECT counters FROM workflow_runs WHERE run_id=?",(run,)).fetchone()[0])
            counters["failure_blocker"]="private unrecognized detail"
            conn.execute("UPDATE workflow_runs SET counters=? WHERE run_id=?",(json.dumps(counters),run))
        with self.assertRaisesRegex(RuntimeError,"invalid journal failure blocker"):
            self.reconcile(run)
        with self.assertRaisesRegex(RuntimeError,"invalid journal failure blocker"):
            self.review_ack(run,"a"*64)
        self.verify.assert_not_called()
        with self.assertRaisesRegex(RuntimeError,"invalid journal failure blocker"):
            self.journal.snapshot()
        with sqlite3.connect(self.journal.path) as conn:
            self.assertIsNone(conn.execute("SELECT acknowledged_at FROM workflow_runs WHERE run_id=?",(run,)).fetchone()[0])

    def test_guarded_generic_failure_requires_current_project_evidence(self):
        other=self.task("guarded-generic-failure")
        graph=self.registry.create(self.a,"p",{other:[]})
        self.pins=[WorkflowWorkerPin(self.w,"p",graph["workflow_id"],graph["content_hash"])]
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        run=self.journal.start(scope_digest(self.deployment,self.pins),require_project_claim_fence=True)
        self.journal.finish(run,status("failed"))
        before=self.journal.path.read_bytes()
        pending=self.reconcile(run)
        self.assertTrue(pending["project_claim_fence_required"])
        self.assertTrue(pending["project_claim_pending"])
        self.assertNotIn("failure_blocker",pending)
        self.assertNotIn(self.claim["claim_id"],str(pending))
        self.assertEqual(pending["review_digest"],self.reconcile(run,require_project_claim_fence=True)["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            self.journal.acknowledge(run,confirmed=True)
        with self.assertRaisesRegex(RuntimeError,"project worker has an unresolved claim"):
            self.review_ack(run,pending["review_digest"],require_project_claim_fence=False)
        self.assertEqual(self.journal.path.read_bytes(),before)
        self.finish(self.start())
        clear=self.reconcile(run)
        self.assertFalse(clear["project_claim_pending"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,pending["review_digest"])
        receipt=self.review_ack(run,clear["review_digest"])
        self.assertFalse(receipt["dispatch_enabled"])
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_recorded_policy_is_bound_even_when_current_flag_is_strict(self):
        self.finish(self.start())
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        run=self.journal.start(scope_digest(self.deployment,self.pins),require_project_claim_fence=True)
        self.journal.finish(run,status("failed"))
        options=dict(require_project_claim_fence=True)
        original=self.reconcile(run,**options)
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("DELETE FROM workflow_run_policies WHERE run_id=?",(run,))
        changed=self.reconcile(run,**options)
        self.assertFalse(changed["project_claim_pending"])
        self.assertNotEqual(original["review_digest"],changed["review_digest"])
        with self.assertRaisesRegex(RuntimeError,"review evidence changed"):
            self.review_ack(run,original["review_digest"],**options)

    def test_corrupt_policy_inventory_blocks_preflight_before_native_access(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        run=self.journal.start(scope_digest(self.deployment,self.pins),require_project_claim_fence=True)
        self.journal.finish(run,status("completed"))
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("UPDATE workflow_run_policies SET scope_digest=? WHERE run_id=?",("f"*64,run))
        before=self.journal.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
            preflight_workflow_scope(self.deployment,self.pins,self.journal,require_project_claim_fence=True)
        self.verify.assert_not_called()
        self.assertEqual(self.journal.path.read_bytes(),before)

    def test_premature_review_receipt_fails_before_native_access(self):
        run=self.record("failed")
        scope=scope_digest(self.deployment,self.pins)
        with sqlite3.connect(self.journal.path) as conn:
            conn.execute("INSERT INTO workflow_review_receipts VALUES (?,?,?,?,?)",
                (run,scope,"a"*64,"2026-01-01T00:00:00+00:00","2026-01-01T00:00:00+00:00"))
        before=self.journal.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"invalid journal review receipt"):
            self.reconcile(run)
        with self.assertRaisesRegex(RuntimeError,"invalid journal review receipt"):
            self.review_ack(run,"a"*64)
        with self.assertRaisesRegex(RuntimeError,"invalid journal review receipt"):
            self.preflight()
        self.verify.assert_not_called()
        self.assertEqual(self.journal.path.read_bytes(),before)

    def test_corrupt_terminal_counters_block_preflight_before_native_access(self):
        run=self.record("completed")
        with sqlite3.connect(self.journal.path) as conn:
            counters=json.loads(conn.execute("SELECT counters FROM workflow_runs WHERE run_id=?",(run,)).fetchone()[0])
            counters["steps_finished"]=0
            conn.execute("UPDATE workflow_runs SET counters=? WHERE run_id=?",(json.dumps(counters),run))
        before=self.journal.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"invalid journal counters"):
            self.preflight()
        with self.assertRaisesRegex(RuntimeError,"invalid journal counters"):
            self.reconcile(run)
        self.verify.assert_not_called()
        self.assertEqual(self.journal.path.read_bytes(),before)
