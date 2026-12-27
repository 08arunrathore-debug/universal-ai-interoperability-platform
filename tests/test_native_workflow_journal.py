"""Durable local observations and explicit recovery review."""
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

from platform_core.native_workflow_journal import NativeWorkflowJournal


def status(state="completed"):
    outcomes=dict(idle=0,completed=0,claim_acquired=0,inspection_required=0)
    if state in outcomes:
        outcomes[state]=1
    return dict(state=state,workflow_count=1,rounds=1,steps_started=1,
        steps_finished=sum(outcomes.values()),outcomes=outcomes,
        errors=int(state=="failed"),in_flight=False,dispatch_enabled=False,attention={"claim_id":"secret"})


class JournalTests(unittest.TestCase):
    def setUp(self):
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path=Path(root.name)/"journal.sqlite"
        self.path.touch(mode=0o600)
        self.journal=NativeWorkflowJournal.initialize(self.path)

    def test_terminal_history_reopens_without_secrets(self):
        run=self.journal.start("a"*64)
        self.journal.finish(run,status())
        second=NativeWorkflowJournal(self.path)
        snapshot=second.snapshot()
        self.assertEqual(snapshot["pending_review"],0)
        self.assertEqual(snapshot["runs"][0]["state"],"completed")
        self.assertEqual(snapshot["runs"][0]["counters"]["steps_finished"],1)
        self.assertNotIn("secret",json.dumps(snapshot))
        second.finish(second.start("b"*64),status())
        self.assertEqual(len(second.snapshot()["runs"]),2)
        self.assertEqual(len(second.snapshot(1)["runs"]),1)

    def test_attention_requires_explicit_acknowledgement(self):
        run=self.journal.start("a"*64)
        self.journal.finish(run,status("claim_acquired"))
        reopened=NativeWorkflowJournal(self.path)
        self.assertEqual(reopened.snapshot()["pending_review"],1)
        with self.assertRaises(RuntimeError):
            reopened.start("b"*64)
        with self.assertRaises(ValueError):
            reopened.acknowledge(run)
        reopened.acknowledge(run,confirmed=True)
        snapshot=reopened.snapshot()
        self.assertEqual(snapshot["pending_review"],0)
        self.assertEqual(snapshot["runs"][0]["state"],"claim_acquired")
        self.assertIsNotNone(snapshot["runs"][0]["acknowledged_at"])
        with self.assertRaises(RuntimeError):
            reopened.acknowledge(run,confirmed=True)
        reopened.finish(reopened.start("b"*64),status())

    def test_startup_inspection_holds_lock_and_denial_leaves_no_run(self):
        other=NativeWorkflowJournal(self.path)
        def blocked():
            self.assertEqual(other.snapshot()["runs"],[])
            with self.assertRaises(BlockingIOError):
                other.start("b"*64)
            raise RuntimeError("native gate blocked")
        with self.assertRaisesRegex(RuntimeError,"native gate blocked"):
            self.journal.start("a"*64,before_start=blocked)
        self.assertEqual(other.snapshot()["runs"],[])
        calls=[]
        run=other.start("b"*64,before_start=lambda:calls.append("checked"))
        self.assertEqual(calls,["checked"])
        other.finish(run,status("failed"))
        with self.assertRaises(RuntimeError):
            self.journal.start("a"*64,before_start=lambda:calls.append("unexpected"))
        self.assertEqual(calls,["checked"])

    def test_active_run_locked_until_terminal(self):
        run=self.journal.start("a"*64)
        try:
            other=NativeWorkflowJournal(self.path)
            with self.assertRaises(BlockingIOError):
                other.start("b"*64)
            with self.assertRaises(BlockingIOError):
                other.acknowledge(run,confirmed=True)
            self.assertEqual(other.snapshot()["runs"][0]["state"],"started")
        finally:
            self.journal.finish(run,status("failed"))
        self.assertEqual(other.snapshot()["pending_review"],1)

    def test_abrupt_process_exit_is_unknown_not_success(self):
        result=subprocess.run([sys.executable,"-c",
            "import sys,os; from platform_core.native_workflow_journal import NativeWorkflowJournal; "
            "NativeWorkflowJournal(sys.argv[1]).start('a'*64); os._exit(0)",str(self.path)],
            capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        reopened=NativeWorkflowJournal(self.path)
        record=reopened.snapshot()["runs"][0]
        self.assertEqual(record["state"],"started")
        self.assertIsNone(record["finished_at"])
        self.assertIsNone(record["counters"])
        with self.assertRaises(RuntimeError):
            reopened.start("b"*64)
        reopened.acknowledge(record["run_id"],confirmed=True)
        self.assertEqual(reopened.snapshot()["runs"][0]["state"],"started")
        reopened.finish(reopened.start("b"*64),status())

    def test_failed_terminal_persistence_remains_pending(self):
        run=self.journal.start("a"*64)
        with self.assertRaises(ValueError):
            self.journal.finish(run,{**status(),"dispatch_enabled":True})
        other=NativeWorkflowJournal(self.path)
        self.assertEqual(other.snapshot()["pending_review"],1)
        self.assertEqual(other.snapshot()["runs"][0]["state"],"started")
        with self.assertRaises(RuntimeError):
            other.start("b"*64)

    def test_file_permissions_and_explicit_initialization(self):
        with self.assertRaises(ValueError):
            NativeWorkflowJournal.initialize(self.path)
        self.path.chmod(0o644)
        with self.assertRaises(Exception):
            NativeWorkflowJournal(self.path)
        self.path.chmod(0o600)
        empty=self.path.with_name("empty")
        empty.touch(mode=0o600)
        with self.assertRaises(RuntimeError):
            NativeWorkflowJournal(empty)
        self.assertEqual(empty.stat().st_size,0)

    def test_v1_upgrade_preserves_pending_and_legacy_acknowledgement(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TABLE workflow_review_receipts")
            conn.execute("PRAGMA user_version=1")
        run=self.journal.start("a"*64)
        self.journal.finish(run,status("failed"))
        self.journal.acknowledge(run,confirmed=True)
        pending=self.journal.start("b"*64)
        self.journal.finish(pending,status("claim_acquired"))
        before=self.journal.snapshot()
        self.journal.upgrade()
        after=self.journal.snapshot()
        self.assertEqual(after["pending_review"],1)
        for old,new in zip(before["runs"],after["runs"]):
            self.assertIsNone(new.pop("review_receipt"))
            self.assertEqual(old,new)
        with self.assertRaises(RuntimeError):
            self.journal.upgrade()

    def test_v3_upgrade_preserves_old_history_and_review_receipts(self):
        run=self.journal.start("a"*64)
        self.journal.finish(run,status("failed"))
        with self.journal.review(run,"a"*64):
            self.journal._commit_review(run,"a"*64,"failed","c"*64,"2026-01-01T00:00:00+00:00")
        before=self.journal.snapshot()
        self.journal.upgrade(target_version=3)
        after=self.journal.snapshot()
        self.assertIsNone(after["runs"][0].pop("startup_receipt"))
        self.assertEqual(before,after)
        with self.assertRaises(RuntimeError):
            self.journal.upgrade(target_version=3)
        run=self.journal.start("a"*64)
        self.journal.finish(run,status())
        self.assertIsNone(self.journal.snapshot()["runs"][0]["startup_receipt"])

    @staticmethod
    def startup_evidence(expected=None):
        return dict(preflight_digest="c"*64,expected_preflight_digest=expected,
                    execution_as_of="2026-01-01T00:00:00+00:00")

    def test_v3_observation_commits_with_start_and_survives_terminal(self):
        self.journal.upgrade(target_version=3)
        other=NativeWorkflowJournal(self.path)
        def inspect():
            self.assertEqual(other.snapshot()["runs"],[])
            with self.assertRaises(BlockingIOError):
                other.start("b"*64)
            return self.startup_evidence("c"*64)
        run=self.journal.start("a"*64,before_start=inspect)
        started=other.snapshot()["runs"][0]
        self.assertEqual(started["state"],"started")
        receipt=dict(run_id=run,scope_digest="a"*64,**self.startup_evidence("c"*64))
        self.assertEqual(started["startup_receipt"],receipt)
        self.journal.finish(run,status("failed"))
        with other.review(run,"a"*64) as record:
            self.assertEqual(record["startup_receipt"],receipt)
        self.assertEqual(other.snapshot()["runs"][0]["startup_receipt"],receipt)

    def test_v3_receipt_failure_and_invalid_evidence_leave_no_start(self):
        self.journal.upgrade(target_version=3)
        for invalid in (None,{},self.startup_evidence("b"*64),
                        {**self.startup_evidence(),"execution_as_of":"private text"}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.journal.start("a"*64,before_start=lambda:invalid)
            self.assertEqual(self.journal.snapshot()["runs"],[])
        with patch.object(self.journal,"_insert_startup_receipt",side_effect=sqlite3.IntegrityError("fixture")), \
                self.assertRaises(sqlite3.IntegrityError):
            self.journal.start("a"*64,before_start=self.startup_evidence)
        self.assertEqual(self.journal.snapshot()["runs"],[])
        self.journal.finish(self.journal.start("a"*64,before_start=self.startup_evidence),status())
        self.assertIsNone(self.journal.snapshot()["runs"][0]["startup_receipt"]["expected_preflight_digest"])

    def test_v3_abrupt_exit_retains_receipt_and_pending_review(self):
        self.journal.upgrade(target_version=3)
        result=subprocess.run([sys.executable,"-c",
            "import sys,os,json; from platform_core.native_workflow_journal import NativeWorkflowJournal; "
            "NativeWorkflowJournal(sys.argv[1]).start('a'*64,before_start=lambda:json.loads(sys.argv[2])); os._exit(0)",
            str(self.path),json.dumps(self.startup_evidence("c"*64))],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        snapshot=NativeWorkflowJournal(self.path).snapshot()
        self.assertEqual(snapshot["pending_review"],1)
        self.assertEqual(snapshot["runs"][0]["state"],"started")
        self.assertEqual(snapshot["runs"][0]["startup_receipt"]["preflight_digest"],"c"*64)

    def test_upgrade_refuses_skipping_v1_and_active_run(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TABLE workflow_review_receipts")
            conn.execute("PRAGMA user_version=1")
        with self.assertRaises(RuntimeError):
            self.journal.upgrade(target_version=3)
        self.journal.upgrade()
        run=self.journal.start("a"*64)
        try:
            with self.assertRaises(BlockingIOError):
                NativeWorkflowJournal(self.path).upgrade(target_version=3)
        finally:
            self.journal.finish(run,status())

    def test_supervisor_guard_failure_counters_require_evidence_review(self):
        for code,started in (("project_supervisor_contended",0),
                             ("project_supervisor_guard_lost",0),
                             ("project_supervisor_guard_lost",1)):
            run=self.journal.start("a"*64)
            self.journal.finish(run,dict(status("failed"),steps_started=started,failure_blocker=code))
            reopened=NativeWorkflowJournal(self.path)
            self.assertEqual(reopened.snapshot()["runs"][0]["counters"]["failure_blocker"],code)
            with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
                reopened.acknowledge(run,confirmed=True)
            with reopened.review(run,"a"*64):
                reopened._commit_review(run,"a"*64,"failed","c"*64,"2026-01-01T00:00:00+00:00")
        run=self.journal.start("a"*64)
        with self.assertRaises(ValueError):
            self.journal.finish(run,dict(status("failed"),failure_blocker="project_supervisor_contended"))

    def test_fixed_blocker_is_durable_and_unknown_codes_cannot_be_persisted(self):
        for code in ("project_worker_claim_pending","project_worker_claim_contended","native_claim_inspection_required"):
            run=self.journal.start("a"*64)
            self.journal.finish(run,dict(status("failed"),failure_blocker=code))
            reopened=NativeWorkflowJournal(self.path)
            snapshot=reopened.snapshot()
            self.assertEqual(snapshot["runs"][0]["counters"]["failure_blocker"],code)
            self.assertEqual(snapshot["pending_review"],1)
            self.assertFalse("secret" in str(snapshot))
            with self.assertRaises(RuntimeError):
                reopened.start("a"*64)
            before=self.path.read_bytes()
            with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
                reopened.acknowledge(run,confirmed=True)
            self.assertEqual(self.path.read_bytes(),before)
            # Exercise the private receipt transaction in isolation; native
            # authorization and evidence are covered by reconciliation tests.
            with reopened.review(run,"a"*64):
                reopened._commit_review(run,"a"*64,"failed","c"*64,"2026-01-01T00:00:00+00:00")
        for invalid in (dict(status("failed"),failure_blocker="private-detail"),
                        dict(status("failed"),failure_blocker=None),
                        dict(status("completed"),failure_blocker="project_worker_claim_pending")):
            run=self.journal.start("a"*64)
            with self.assertRaises(ValueError):
                self.journal.finish(run,invalid)
            snapshot=self.journal.snapshot()
            self.assertEqual(snapshot["runs"][0]["state"],"started")
            self.assertIsNone(snapshot["runs"][0]["counters"])
            self.assertEqual(snapshot["pending_review"],1)
            self.assertNotIn("private-detail",str(snapshot))
            self.journal.acknowledge(run,confirmed=True)


    def test_manual_review_denies_recorded_blockers_in_v1_and_v3(self):
        with sqlite3.connect(self.path) as conn:
            conn.execute("DROP TABLE workflow_review_receipts")
            conn.execute("PRAGMA user_version=1")
        run=self.journal.start("a"*64)
        self.journal.finish(run,dict(status("failed"),failure_blocker="project_worker_claim_pending"))
        for version in (1,2,3):
            if version>1:
                self.journal.upgrade(target_version=version)
            before=self.path.read_bytes()
            with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
                self.journal.acknowledge(run,confirmed=True)
            self.assertEqual(self.path.read_bytes(),before)
            self.assertEqual(self.journal.snapshot()["pending_review"],1)
            with self.assertRaisesRegex(RuntimeError,"prior run requires operator inspection"):
                self.journal.start("b"*64)

    def test_manual_review_fails_closed_for_malformed_blocker_counters(self):
        run=self.journal.start("a"*64)
        self.journal.finish(run,status("failed"))
        for malformed in ({"failure_blocker":"private-detail"},
                          {"failure_blocker":"project_worker_claim_pending","errors":True},
                          [], "malformed"):
            with sqlite3.connect(self.path) as conn:
                conn.execute("UPDATE workflow_runs SET counters=? WHERE run_id=?",
                             (json.dumps(malformed),run))
            before=self.path.read_bytes()
            with self.assertRaisesRegex(RuntimeError,"invalid journal"):
                self.journal.acknowledge(run,confirmed=True)
            self.assertEqual(self.path.read_bytes(),before)
            with self.assertRaisesRegex(RuntimeError,"invalid journal"):
                self.journal.snapshot()
            with sqlite3.connect(self.path) as conn:
                self.assertIsNone(conn.execute("SELECT acknowledged_at FROM workflow_runs WHERE run_id=?",(run,)).fetchone()[0])

    def test_guarded_start_survives_abrupt_exit_and_requires_review(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        result=subprocess.run([sys.executable,"-c",
            "import sys,os; from platform_core.native_workflow_journal import NativeWorkflowJournal; "
            "NativeWorkflowJournal(sys.argv[1]).start('a'*64,require_project_claim_fence=True); os._exit(0)",
            str(self.path)],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        reopened=NativeWorkflowJournal(self.path)
        record=reopened.snapshot()["runs"][0]
        self.assertEqual(record["state"],"started")
        self.assertIsNone(record["counters"])
        self.assertTrue(record["project_claim_fence_required"])
        before=self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            reopened.acknowledge(record["run_id"],confirmed=True)
        with self.assertRaises(RuntimeError):
            reopened.start("b"*64)
        self.assertEqual(self.path.read_bytes(),before)

    def test_guarded_start_requires_v4_and_upgrade_preserves_history(self):
        old=self.journal.start("a"*64)
        self.journal.finish(old,status("failed"))
        self.journal.acknowledge(old,confirmed=True)
        gate=[]
        for version in (2,3):
            if version==3:
                self.journal.upgrade(target_version=3)
            before=self.path.read_bytes()
            with self.assertRaisesRegex(RuntimeError,"upgrade journal to version 4"):
                self.journal.start("a"*64,require_project_claim_fence=True,before_start=lambda:gate.append(True))
            self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(gate,[])
        before=self.journal.snapshot()
        self.journal.upgrade(target_version=4)
        self.assertEqual(before,self.journal.snapshot())
        run=self.journal.start("a"*64,require_project_claim_fence=True)
        with self.assertRaises(ValueError):
            self.journal.finish(run,dict(status("failed"),dispatch_enabled=True))
        with self.journal.review(run,"a"*64) as record:
            self.assertTrue(record["project_claim_fence_required"])
            self.assertEqual(record["state"],"started")
        with self.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            self.journal.acknowledge(run,confirmed=True)

    def test_policy_is_validated_and_not_supplied_by_terminal_status(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        for invalid in (None,1,"true"):
            with self.assertRaises(ValueError):
                self.journal.start("a"*64,require_project_claim_fence=invalid)
        run=self.journal.start("a"*64)
        self.journal.finish(run,dict(status("failed"),project_claim_fence_required=True))
        self.assertNotIn("project_claim_fence_required",self.journal.snapshot()["runs"][0])
        self.journal.acknowledge(run,confirmed=True)
        run=self.journal.start("a"*64,require_project_claim_fence=True)
        self.journal.finish(run,dict(status("failed"),project_claim_fence_required=False))
        self.assertTrue(self.journal.snapshot()["runs"][0]["project_claim_fence_required"])
        with sqlite3.connect(self.path) as conn:
            conn.execute("UPDATE workflow_run_policies SET scope_digest=? WHERE run_id=?",("b"*64,run))
        before=self.path.read_bytes()
        with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
            self.journal.acknowledge(run,confirmed=True)
        with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
            with self.journal.review(run,"a"*64):
                self.fail("malformed policy must not be reviewed")
        self.assertEqual(self.path.read_bytes(),before)

    def test_policy_inventory_checks_hidden_history_and_orphans(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        old=self.journal.start("a"*64,require_project_claim_fence=True)
        self.journal.finish(old,status())
        pending=self.journal.start("b"*64)
        self.journal.finish(pending,status("failed"))
        self.assertNotIn("project_claim_fence_required",self.journal.snapshot(1)["runs"][0])
        for kind in ("scope","orphan","flag"):
            with self.subTest(kind=kind):
                with sqlite3.connect(self.path) as conn:
                    if kind=="scope":
                        conn.execute("UPDATE workflow_run_policies SET scope_digest=? WHERE run_id=?",("c"*64,old))
                    elif kind=="orphan":
                        conn.execute("INSERT INTO workflow_run_policies VALUES (?,?,1)",("f"*32,"a"*64))
                    else:
                        conn.execute("PRAGMA ignore_check_constraints=ON")
                        conn.execute("UPDATE workflow_run_policies SET project_claim_fence_required=0 WHERE run_id=?",(old,))
                before=self.path.read_bytes()
                for action in (
                    lambda: NativeWorkflowJournal(self.path),
                    lambda: self.journal.snapshot(1),
                    lambda: self.journal.check_launch_policy(require_project_claim_fence=True),
                    lambda: self.journal.start("b"*64),
                    lambda: self.journal.acknowledge(pending,confirmed=True)):
                    with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
                        action()
                with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
                    with self.journal.preflight():
                        self.fail("corrupt inventory must not pass preflight")
                with self.assertRaisesRegex(RuntimeError,"invalid journal project claim fence policy"):
                    with self.journal.review(pending,"b"*64):
                        self.fail("corrupt inventory must not pass review")
                self.assertEqual(self.path.read_bytes(),before)
                with sqlite3.connect(self.path) as conn:
                    conn.execute("DELETE FROM workflow_run_policies WHERE run_id=?",("f"*32,))
                    conn.execute("UPDATE workflow_run_policies SET scope_digest=?,project_claim_fence_required=1 WHERE run_id=?",("a"*64,old))
        self.assertEqual(self.journal.snapshot()["pending_review"],1)
        self.journal.acknowledge(pending,confirmed=True)

    def test_policy_foreign_key_enforced_on_journal_connections(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.journal._connection() as conn:
                conn.execute("INSERT INTO workflow_run_policies VALUES (?,?,1)",("f"*32,"a"*64))
        self.assertEqual(self.journal.snapshot()["runs"],[])

    def test_receipt_inventory_rejects_corrupt_hidden_history(self):
        self.journal.upgrade(target_version=3)
        old=self.journal.start("a"*64,before_start=self.startup_evidence)
        self.journal.finish(old,status("failed"))
        with self.journal.review(old,"a"*64):
            receipt=self.journal._commit_review(old,"a"*64,"failed","c"*64,"2026-01-01T00:00:00+00:00")
        pending=self.journal.start("b"*64)
        self.journal.finish(pending,status("failed"))
        self.assertIsNone(self.journal.snapshot(1)["runs"][0]["review_receipt"])
        for table,column,invalid,original,label in (
            ("workflow_review_receipts","scope_digest","b"*64,"a"*64,"review"),
            ("workflow_review_receipts","review_digest","private text","c"*64,"review"),
            ("workflow_review_receipts","execution_as_of","2026-01-01T00:00:00",receipt["execution_as_of"],"review"),
            ("workflow_review_receipts","acknowledged_at","2026-01-01T00:00:00+00:00",receipt["acknowledged_at"],"review"),
            ("workflow_startup_receipts","scope_digest","b"*64,"a"*64,"startup"),
            ("workflow_startup_receipts","preflight_digest","private text","c"*64,"startup"),
            ("workflow_startup_receipts","execution_as_of","2026-01-01T00:00:00",self.startup_evidence()["execution_as_of"],"startup")):
            with self.subTest(table=table,column=column):
                with sqlite3.connect(self.path) as conn:
                    conn.execute(f"UPDATE {table} SET {column}=? WHERE run_id=?",(invalid,old))
                before=self.path.read_bytes()
                for action in (lambda:NativeWorkflowJournal(self.path),lambda:self.journal.snapshot(1),
                               lambda:self.journal.acknowledge(pending,confirmed=True),
                               lambda:self.journal.start("b"*64)):
                    with self.assertRaisesRegex(RuntimeError,f"invalid journal {label} receipt"):
                        action()
                with self.assertRaisesRegex(RuntimeError,f"invalid journal {label} receipt"):
                    with self.journal.preflight():
                        self.fail("corrupt receipts must not pass preflight")
                self.assertEqual(self.path.read_bytes(),before)
                with sqlite3.connect(self.path) as conn:
                    conn.execute(f"UPDATE {table} SET {column}=? WHERE run_id=?",(original,old))
        self.journal.acknowledge(pending,confirmed=True)
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_acknowledged_guarded_policy_requires_matching_review_receipt(self):
        self.journal.upgrade(target_version=3)
        self.journal.upgrade(target_version=4)
        legacy=self.journal.start("a"*64)
        self.journal.finish(legacy,status("failed"))
        self.journal.acknowledge(legacy,confirmed=True)
        run=self.journal.start("b"*64,require_project_claim_fence=True)
        self.journal.finish(run,status("failed"))
        with self.journal.review(run,"b"*64):
            self.journal._commit_review(run,"b"*64,"failed","c"*64,"2026-01-01T00:00:00+00:00")
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        with sqlite3.connect(self.path) as conn:
            conn.execute("DELETE FROM workflow_review_receipts WHERE run_id=?",(run,))
        before=self.path.read_bytes()
        for action in (lambda:self.journal.snapshot(),lambda:self.journal.start("a"*64),
                       lambda:self.journal.check_launch_policy(require_project_claim_fence=True)):
            with self.assertRaisesRegex(RuntimeError,"guarded journal acknowledgement missing review receipt"):
                action()
        self.assertEqual(self.path.read_bytes(),before)

    def test_receipt_timestamp_validation_rejects_invalid_write(self):
        run=self.journal.start("a"*64)
        self.journal.finish(run,status("failed"))
        before=self.path.read_bytes()
        with self.journal.review(run,"a"*64):
            for invalid in ("private text","2026-01-01T00:00:00","2026-01-01"):
                with self.assertRaisesRegex(ValueError,"valid review evidence required"):
                    self.journal._commit_review(run,"a"*64,"failed","c"*64,invalid)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.journal.snapshot()["pending_review"],1)

    def test_orphan_receipts_are_rejected_before_local_review(self):
        self.journal.upgrade(target_version=3)
        for table,row in (
            ("workflow_review_receipts",("f"*32,"a"*64,"b"*64,"2026-01-01T00:00:00+00:00","2026-01-01T00:00:00+00:00")),
            ("workflow_startup_receipts",("f"*32,"a"*64,"b"*64,None,"2026-01-01T00:00:00+00:00"))):
            with sqlite3.connect(self.path) as conn:
                conn.execute(f"INSERT INTO {table} VALUES (?,?,?,?,?)",row)
            with self.assertRaisesRegex(RuntimeError,"invalid journal .* receipt"):
                self.journal.snapshot()
            with sqlite3.connect(self.path) as conn:
                conn.execute(f"DELETE FROM {table}")
        self.assertEqual(self.journal.snapshot()["runs"],[])

    def test_run_inventory_validates_hidden_history_before_operations(self):
        old=self.journal.start("a"*64)
        self.journal.finish(old,status())
        original=self.journal.snapshot()["runs"][0]
        pending=self.journal.start("b"*64)
        self.journal.finish(pending,status("failed"))
        self.assertEqual(self.journal.snapshot(1)["runs"][0]["run_id"],pending)
        counters=original["counters"]
        malformed_counters=(
            "not-json",json.dumps({**counters,"private_extra":"private data"}),
            json.dumps({**counters,"errors":True}),json.dumps({**counters,"rounds":-1}),
            json.dumps({**counters,"steps_finished":0}),
            json.dumps({**counters,"outcomes":[]}),
            json.dumps({k:v for k,v in counters.items() if k!="rounds"}),
            json.dumps(counters)[:-1]+',"errors":0}'," "*4097)
        mutations=[("scope_digest","private data",original["scope_digest"]),
                   ("started_at","2026-01-01",original["started_at"]),
                   ("finished_at","2026-01-01T00:00:00",original["finished_at"]),
                   ("acknowledged_at",original["finished_at"],None),
                   ("state","invalid",original["state"])]
        mutations.extend(("counters",raw,json.dumps(counters)) for raw in malformed_counters)
        for field,value,restore in mutations:
            with self.subTest(field=field):
                with sqlite3.connect(self.path) as conn:
                    conn.execute("PRAGMA ignore_check_constraints=ON")
                    conn.execute(f"UPDATE workflow_runs SET {field}=? WHERE run_id=?",(value,old))
                before=self.path.read_bytes()
                for action in (lambda:NativeWorkflowJournal(self.path),lambda:self.journal.snapshot(1),
                               lambda:self.journal.acknowledge(pending,confirmed=True),
                               lambda:self.journal.start("b"*64)):
                    with self.assertRaisesRegex(RuntimeError,"invalid journal (run record|counters)"):
                        action()
                with self.assertRaisesRegex(RuntimeError,"invalid journal (run record|counters)"):
                    with self.journal.preflight():
                        self.fail("corrupt run must not pass preflight")
                with self.assertRaisesRegex(RuntimeError,"invalid journal (run record|counters)"):
                    with self.journal.review(pending,"b"*64):
                        self.fail("corrupt run must not pass review")
                self.assertEqual(self.path.read_bytes(),before)
                with sqlite3.connect(self.path) as conn:
                    conn.execute(f"UPDATE workflow_runs SET {field}=? WHERE run_id=?",(restore,old))
        self.journal.acknowledge(pending,confirmed=True)
        self.assertEqual(self.journal.snapshot()["pending_review"],0)

    def test_legacy_started_and_terminal_history_remains_valid(self):
        completed=self.journal.start("a"*64)
        self.journal.finish(completed,status())
        result=subprocess.run([sys.executable,"-c",
            "import sys,os; from platform_core.native_workflow_journal import NativeWorkflowJournal; "
            "NativeWorkflowJournal(sys.argv[1]).start('b'*64); os._exit(0)",
            str(self.path)],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr)
        record=self.journal.snapshot()["runs"][0]
        self.assertIsNone(record["counters"])
        self.journal.acknowledge(record["run_id"],confirmed=True)
        self.assertEqual(self.journal.snapshot()["pending_review"],0)
        self.assertEqual(self.journal.snapshot()["runs"][0]["state"],"started")
