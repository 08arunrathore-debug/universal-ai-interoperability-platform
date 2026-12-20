"""Metadata-only snapshot and recovery dashboard boundary regressions."""
import unittest
from datetime import timedelta
from unittest.mock import patch

import httpx
from fastapi import FastAPI

from platform_core.context_store import AccessDenied, IntegrityError
from platform_core.native_workflow_dashboard import install_workflow_dashboard, _JS
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_workflow_execution import PostgresWorkflowRecovery
from platform_core.postgres_workflow_execution_api import WorkflowPin, RecoveryConsent, DiscoveryQuery, HistoryQuery
from platform_core.postgres_workflow_monitor import PostgresWorkflowMonitor
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from test_postgres_execution_attempts import AttemptFixture


class MonitorTests(AttemptFixture,unittest.TestCase):
    def setUp(self):
        super().setUp()
        contexts=PostgresDatabase(PostgresTarget("db","context"),lambda:None)
        contexts.transaction=self.f.transaction
        self.registry=PostgresWorkflowRegistry(contexts,self.database)
        self.other=self.task("other",approved=False)
        graph=self.registry.create(self.a,"p",{self.ident:[],self.other:[]})
        self.wid,self.digest=graph["workflow_id"],graph["content_hash"]
        self.monitor=PostgresWorkflowMonitor(self.database)
        for name in ("platform_core.postgres_workflow_monitor._clock","platform_core.postgres_workflow_planner._clock"):
            p=patch(name,side_effect=lambda conn:self.clock)
            p.start()
            self.addCleanup(p.stop)

    def snapshot(self,actor=None,digest=None):
        return self.monitor.snapshot(actor or self.r,"p",self.wid,expected_digest=digest or self.digest)

    def test_status_counts_and_metadata_only(self):
        snapshot=self.snapshot()
        self.assertEqual(snapshot["state"],"in_progress")
        self.assertEqual(snapshot["counts"],{"awaiting_approval":1,"claimed":1})
        self.assertEqual(snapshot["quarantine_available"],0)
        self.assertEqual(snapshot["task_count"],2)
        self.assertTrue(self.f.flags[-1])
        self.finish(self.start(),result="private model answer")
        result=self.snapshot()
        self.assertEqual(result["counts"],{"awaiting_approval":1,"completed":1})
        for forbidden in ("private model answer","objective","outcome_binding","dispatch_binding","request_key"):
            self.assertNotIn(forbidden,str(result))
        self.assertFalse(result["dispatch_enabled"])

    def test_cancelled_expired_closed_claim_can_be_quarantined(self):
        self.intents.cancel(self.a,"p",self.ident,expected_revision=2)
        self.clock+=timedelta(seconds=100)
        self.registry.close(self.a,"p",self.wid,expected_digest=self.digest,consent=True)
        snapshot=self.snapshot()
        self.assertEqual(snapshot["state"],"closed")
        self.assertEqual(snapshot["ready_for_admission"],0)
        self.assertEqual(snapshot["quarantine_available"],1)
        row=next(row for row in snapshot["tasks"] if row["task_id"]==self.ident)
        self.assertEqual(row["status"],"cancelled")
        self.assertEqual(row["claim"]["status"],"expired")
        PostgresWorkflowRecovery(self.database,self.wid,self.digest).recover_expired(
            self.r,"p",self.ident,claim_id=self.claim["claim_id"],consent=True)
        subsequent=self.snapshot()
        self.assertEqual(subsequent["quarantine_available"],0)
        row=next(row for row in subsequent["tasks"] if row["task_id"]==self.ident)
        self.assertEqual(row["claim"]["status"],"unknown")
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.execution_claims").fetchone()[0],1)

    def test_human_only_digest_and_revocation(self):
        with self.assertRaises(AccessDenied):
            self.snapshot(self.w)
        with self.assertRaises(IntegrityError):
            self.snapshot(digest="sha256:"+"0"*64)
        self.f.db.execute("DELETE FROM uai_persistence.memberships WHERE user_id=?", (self.r.user_id,))
        with self.assertRaises(AccessDenied):
            self.snapshot()


class DashboardBoundaryTests(unittest.IsolatedAsyncioTestCase):
    async def test_fixed_origin_and_explicit_consent_forwarding(self):
        app=FastAPI()
        calls=[]
        async def snapshot(project,workflow,body,auth):
            calls.append(("read",project,workflow,body.expected_digest,auth))
            return {"state":"pending"}
        async def quarantine(project,workflow,task,body,auth):
            calls.append(("quarantine",project,workflow,task,body.consent,auth))
            return {"status":"unknown"}
        async def catalog(project,body,auth):
            calls.append(("catalog",project,body.query,body.limit,auth))
            return {"items":[]}
        async def history(project,workflow,body,auth):
            calls.append(("history",project,workflow,body.task_id,body.event_kind,auth))
            return {"events":[]}
        install_workflow_dashboard(app,8443,snapshot,quarantine,WorkflowPin,RecoveryConsent,
            read_catalog=catalog,read_history=history,CatalogBody=DiscoveryQuery,HistoryBody=HistoryQuery)
        endpoint="/v1/workflow-admin/projects/p/workflows/w"
        payload={"expected_digest":"sha256:"+"a"*64}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://127.0.0.1:8443") as c:
            page=await c.get("/workflow-recovery")
            self.assertEqual(page.status_code,200)
            self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
            self.assertEqual(page.headers["cache-control"],"no-store")
            self.assertNotIn("localStorage",_JS)
            self.assertNotIn("innerHTML",_JS)
            for headers in ({"host":"example.com"},{"origin":"https://example.com"},{"sec-fetch-site":"cross-site"}):
                response=await c.post(endpoint+"/snapshot",json=payload,headers=headers)
                self.assertEqual(response.status_code,403)
            self.assertEqual(calls,[])
            response=await c.post(endpoint+"/snapshot",json=payload,headers={"Authorization":"Bearer token"})
            self.assertEqual(response.status_code,200)
            self.assertEqual(calls[-1],("read","p","w",payload["expected_digest"],["Bearer token"]))
            path=endpoint+"/tasks/t/quarantine"
            response=await c.post(path,json={**payload,"claim_id":"c","consent":"true"})
            self.assertEqual(response.status_code,422)
            response=await c.post(path,json={**payload,"claim_id":"c","consent":True},
                                  headers={"Authorization":"Bearer token"})
            self.assertEqual(response.status_code,200)
            self.assertEqual(calls[-1],("quarantine","p","w","t",True,["Bearer token"]))

            catalog_path="/v1/workflow-admin/projects/p/workflows/discover"
            headers={"Authorization":"Bearer token"}
            self.assertEqual((await c.post(catalog_path,json={"limit":True},headers=headers)).status_code,422)
            self.assertEqual((await c.post(catalog_path,json={},headers={**headers,"Origin":"https://evil.example"})).status_code,403)
            self.assertEqual((await c.post(catalog_path,json={"query":"w","limit":1},headers=headers)).status_code,200)
            self.assertEqual(calls[-1],("catalog","p","w",1,["Bearer token"]))
            self.assertEqual((await c.post(endpoint+"/history",json={**payload,"task_id":"t","event_kind":"execution.completed"},
                                          headers=headers)).status_code,200)
            self.assertEqual(calls[-1],("history","p","w","t","execution.completed",["Bearer token"]))
