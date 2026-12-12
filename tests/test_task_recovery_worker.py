"""Automatic recovery tests: no actual model execution or provider requests."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from platform_core.agent_registry import AgentRegistry
from platform_core.context_store import AccessDenied, Conflict, ContextStore, Principal
from platform_core.access_policy import AccessPolicy
from platform_core.document_policy import DocumentPolicy
from platform_core.model_gateway import LocalModelTarget, ModelRegistry
from platform_core.task_store import TaskStore


class TaskRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "hub.sqlite"
        self.path.touch(mode=0o600)
        self.store = ContextStore(self.path)
        self.user = Principal("tenant", "writer")
        self.recoverer = Principal("tenant", "recovery")
        self.models = ModelRegistry(self.store)
        self.agents = AgentRegistry(self.models)
        self.tasks = TaskStore(self.agents)
        for tenant, project in (("tenant","project"), ("tenant","other"), ("other","project")):
            self.store.provision_project(tenant, project)
            self.store.set_membership(tenant, project, "writer", "writer")
            self.store.set_membership(tenant, project, "recovery", "writer")
            self.models.provision(tenant, project, "local", LocalModelTarget("local:latest", "a"*64))
            self.agents.provision(tenant, project, "agent", "local", ["plan"])
        self.store.set_membership("tenant", "project", "reader", "viewer")
        self.now = time.time()

    def running(self, key, *, tenant="tenant", project="project", age=60, refs=None):
        principal = Principal(tenant, "writer")
        task = self.tasks.submit(principal, project, "agent", "Synthetic task", key,
                                 ["plan"], refs or [], max_runtime_seconds=10)
        ident = task["envelope"]["task_id"]
        self.tasks.decide(principal, project, ident, True, expected_revision=1)
        with patch("platform_core.task_store.time.time", return_value=self.now-age):
            claim = self.tasks.claim(principal, project, ident, expected_revision=2)
        return ident, claim["claim_token"]

    def sweep(self, limit=50):
        with patch("platform_core.task_store.time.time", return_value=self.now):
            return self.tasks.recover_due(self.recoverer, "project", limit=limit)

    def test_bounded_scope_grace_and_fencing(self):
        old, token = self.running("old", age=90)
        newer, _ = self.running("newer", age=50)
        boundary, _ = self.running("boundary", age=40)
        live, _ = self.running("live", age=0)
        other, _ = self.running("other", project="other")
        isolated, _ = self.running("isolated", tenant="other")
        self.assertEqual(self.sweep(1), {"recovered":1,"limit":1})
        self.assertEqual(self.tasks.get(self.user,"project",old)["result"], {"error_code":"unknown_outcome"})
        self.assertFalse(self.tasks.finish(self.user,"project",old,token,result={"text":"late"}))
        self.assertEqual(self.tasks.costs.get(self.user,"project",old)["state"], "unknown")
        self.assertEqual(self.sweep(1)["recovered"],1)
        self.assertEqual(self.sweep()["recovered"],0)
        for tenant,project,ident in (("tenant","project",boundary),("tenant","project",live),
                                     ("tenant","other",other),("other","project",isolated)):
            self.assertEqual(self.tasks.get(Principal(tenant,"writer"),project,ident)["envelope"]["status"],"running")
        self.assertEqual(self.tasks.get(self.user,"project",newer)["revision"],4)
        self.assertEqual(sum(e["status"]=="failed" for e in self.tasks.events(self.user,"project")["items"]),2)

    def test_current_authorization_and_inherited_document_visibility(self):
        context = self.store.publish(self.user,"project","Restricted","Synthetic source")
        ident,_ = self.running("restricted",refs=[{"context_id":context["context_id"],"version":1}])
        DocumentPolicy(self.store).set_label("tenant","project","context",context["context_id"],
                                             classification="restricted")
        self.assertEqual(self.sweep()["recovered"],0)
        with self.assertRaises(AccessDenied):
            self.tasks.recover_due(Principal("tenant","reader"),"project")
        policy = AccessPolicy(self.store)
        policy.set_subject("tenant","recovery",clearance="restricted",subject_type="service")
        policy.set_project("tenant","project",classification="internal",
                           permissions={"task.manage":[]},subject_types=["service"])
        with self.assertRaises(AccessDenied): self.sweep()
        policy.set_project("tenant","project",classification="internal",
                           permissions={"task.manage":["writer"]},subject_types=["service"],expected_revision=1)
        self.store.set_membership("tenant","project","writer",None)
        self.assertEqual(self.sweep()["recovered"],1)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT status FROM tasks WHERE task_id=?",(ident,)).fetchone()[0],"failed")
        self.store.set_membership("tenant","project","recovery",None)
        with self.assertRaises(AccessDenied): self.sweep()

    def test_concurrent_sweeps_and_audit_failure_are_atomic(self):
        ident,token = self.running("first")
        self.running("second")
        with self.store._connect() as db:
            db.execute("""CREATE TRIGGER reject_recovery BEFORE INSERT ON audit_events
                WHEN NEW.operation='task.failed' BEGIN SELECT RAISE(ABORT,'audit failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError): self.sweep()
        self.assertEqual(self.tasks.get(self.user,"project",ident)["envelope"]["status"],"running")
        self.assertEqual(self.tasks.costs.get(self.user,"project",ident)["state"],"reserved")
        with self.store._connect() as db:
            db.execute("DROP TRIGGER reject_recovery")
        with patch("platform_core.task_store.time.time",return_value=self.now):
            with ThreadPoolExecutor(max_workers=2) as pool:
                counts=list(pool.map(lambda _:self.tasks.recover_due(self.recoverer,"project")["recovered"],range(2)))
        self.assertEqual(sorted(counts),[0,2])
        self.assertFalse(self.tasks.finish(self.user,"project",ident,token,result={"text":"late"}))

    def test_cli_one_shot_and_invalid_paths_or_limits(self):
        self.running("cli")
        command=[sys.executable,"-m","platform_core.task_recovery_worker","--db",str(self.path),
                 "--tenant","tenant","--project","project","--user","recovery"]
        result=subprocess.run(command,capture_output=True,text=True,timeout=20)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout),{"recovered":1,"limit":50})
        self.assertEqual(json.loads(subprocess.run(command,capture_output=True,text=True,timeout=20,check=True).stdout)["recovered"],0)
        self.assertNotEqual(subprocess.run(command+["--limit","0"],capture_output=True,timeout=20).returncode,0)
        self.store.set_membership("tenant","project","recovery",None)
        self.assertNotEqual(subprocess.run(command,capture_output=True,timeout=20).returncode,0)
        for limit in (0,101,True):
            with self.assertRaises(ValueError): self.tasks.recover_due(self.recoverer,"project",limit=limit)
