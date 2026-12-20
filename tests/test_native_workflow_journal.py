"""Durable local observations and explicit recovery review."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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
