"""Disposable v19 PostgreSQL TLS workflow service rehearsal, using existing task."""
import asyncio

import httpx

from platform_core.native_deployment import NativeDeployment
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


def create_v19_workflow_service(test,database,roles,deployment,writer,worker,project,task_id):
    test.assertEqual(database.target.database,"uai_ci_v19_reference")
    test.assertEqual(deployment.schema_version,19)
    test.assertIsNone(deployment.recovery_activation)
    test.assertEqual(project,"native-task-api")
    # Match the actual role endpoints provisioned by the disposable activation
    # rehearsal; do not replace transport/catalog probes with mocks.
    scheduler_deployment=NativeDeployment(deployment.endpoint,
        {name:roles[name] for name in ("execution","outbox")},schema_version=19)
    test.assertEqual(scheduler_deployment.verify_owner(database)["schema_version"],19)
    contexts=NativeDeployment(deployment.endpoint,{"context":roles["context"]},schema_version=19)
    graph=PostgresWorkflowRegistry(contexts.runtime_database("context"),
        deployment.runtime_database("attempt")).create(writer,project,{task_id:[]},
            request_key="native-v19-workflow-service")
    pin=WorkflowWorkerPin(worker,project,graph["workflow_id"],graph["content_hash"])
    service=NativeWorkflowService(scheduler_deployment,[pin],max_rounds=1)
    return service,pin


async def run_v19_workflow_service(test,service,expected):
    app=service.create_app(monitor_interval=10,probe_deadline=30)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://fixture.example") as client:
        test.assertEqual((await client.get("/readyz")).status_code,503)
        async with app.router.lifespan_context(app):
            async def until_terminal():
                while service.status()["state"] in ("ready","running"):
                    await asyncio.sleep(0.01)
            await asyncio.wait_for(until_terminal(),timeout=30)
            status=await client.get("/ops/workflow-status")
            test.assertEqual(status.status_code,200)
            test.assertEqual(status.json()["state"],expected)
            test.assertEqual(status.json()["steps_finished"],1)
            test.assertFalse(status.json()["dispatch_enabled"])
            test.assertNotIn("claim_id",status.text)
            test.assertNotIn("workflow_id",status.text)
            test.assertEqual((await client.get("/livez")).status_code,200)
            test.assertEqual((await client.get("/readyz")).status_code,503)
    report=service.report()
    test.assertIsNotNone(report)
    test.assertEqual(report["state"],expected)
    test.assertFalse(report["dispatch_enabled"])
    print("Native v19 workflow service:",expected,"verified with actual TLS PostgreSQL roles")
    return report
