"""Disposable fresh/recovered v19 PostgreSQL TLS workflow service rehearsal."""
import asyncio

import httpx

from platform_core.native_deployment import NativeDeployment
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_workflow_registry import PostgresWorkflowRegistry
from platform_core.postgres_workflow_worker import WorkflowWorkerPin


def create_v19_workflow_service(test,database,roles,deployment,writer,worker,project,task_id):
    test.assertEqual(deployment.schema_version,19)
    digest=deployment.recovery_activation
    test.assertEqual((database.target.database,project),
        ("uai_ci_v19_reference","native-task-api") if digest is None else
        ("uai_ci_v19_fenced","v19-recovered-supervised-task"))
    # Match the actual role endpoints provisioned by the disposable activation
    # rehearsal; do not replace transport/catalog probes with mocks.
    scheduler_deployment=NativeDeployment(deployment.endpoint,
        {name:roles[name] for name in ("execution","outbox")},schema_version=19,recovery_activation=digest)
    test.assertEqual(scheduler_deployment.verify_owner(database)["schema_version"],19)
    contexts=NativeDeployment(deployment.endpoint,{"context":roles["context"]},schema_version=19,recovery_activation=digest)
    registry=PostgresWorkflowRegistry(contexts.runtime_database("context"),
        deployment.runtime_database("attempt"))
    graph=registry.create(writer,project,{task_id:[]},request_key="native-v19-workflow-service")
    pin=WorkflowWorkerPin(worker,project,graph["workflow_id"],graph["content_hash"])
    pins=[pin]
    if digest is None:
        # Second exact workflow pin shares the existing task. The fresh v19
        # TLS claim must validate both graphs without adding another reservation.
        second=registry.create(writer,project,{task_id:[]},request_key="native-v19-workflow-cohort")
        pins.append(WorkflowWorkerPin(worker,project,second["workflow_id"],second["content_hash"]))
    service=NativeWorkflowService(scheduler_deployment,pins,max_rounds=1,
        require_project_claim_fence=True)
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
    pins=service._supervisor.pins
    if expected=="claim_acquired" and len(pins)==2:
        cohort=tuple((p.workflow_id,p.expected_digest) for p in pins)
        second=pins[1]
        observed=service._supervisor.scheduler.worker_step(second.principal,second.project,
            second.workflow_id,expected_digest=second.expected_digest,_cohort=cohort)
        test.assertEqual(observed["state"],"inspection_required")
        test.assertEqual(observed["workflow_id"],pins[0].workflow_id)
        test.assertEqual(observed["claim"]["claim_id"],report["attention"]["claim"]["claim_id"])
        test.assertFalse(observed["dispatch_enabled"])
    print("Native v19 workflow service:",expected,"verified with actual TLS PostgreSQL roles")
    return report


async def verify_recovered_workflow_denials(test,database,roles,deployment,pin):
    """Missing/wrong activation and historical scope must not acquire a claim."""
    for invalid in (None,"0"*64):
        denied=NativeDeployment(deployment.endpoint,
            {name:roles[name] for name in ("execution","outbox")},
            schema_version=19,recovery_activation=invalid)
        service=NativeWorkflowService(denied,[pin],max_rounds=1)
        app=service.create_app()
        with test.assertRaises(PersistenceError):
            async with app.router.lifespan_context(app):
                test.fail("unverified recovered activation started")
        test.assertEqual(service.status()["steps_started"],0)
        test.assertIsNone(service.report())

    historical="v19-after-release"
    def snapshot():
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("""SELECT count(*) FROM
                uai_recovery_fence.historical_projects WHERE tenant_id='t'
                AND project_id=%s""",(historical,)).fetchone(),(1,))
            return tuple(conn.execute("SELECT count(*) FROM uai_persistence."+table+
                " WHERE tenant_id='t' AND project_id=%s",(historical,)).fetchone()[0]
                for table in ("execution_admissions","execution_outbox","context_revisions"))
    before=snapshot()
    historical_pin=WorkflowWorkerPin(pin.principal,historical,pin.workflow_id,pin.expected_digest)
    service=NativeWorkflowService(deployment,[historical_pin],max_rounds=1)
    app=service.create_app()
    async with app.router.lifespan_context(app):
        async def until_stopped():
            while not service._stop.is_set():
                await asyncio.sleep(0.01)
        await asyncio.wait_for(until_stopped(),timeout=30)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="https://fixture.example") as client:
            test.assertEqual((await client.get("/readyz")).status_code,503)
            status=(await client.get("/ops/workflow-status")).json()
            test.assertEqual(status["state"],"failed")
            test.assertEqual(status["errors"],1)
            test.assertEqual(status["steps_finished"],0)
            test.assertEqual(status["outcomes"]["claim_acquired"],0)
    test.assertIsNone(service.report())
    test.assertEqual(snapshot(),before)


async def verify_recovered_workflow_launcher(test,root,dsn,role_dsns,pin,digest):
    """Reopen a completed fresh workflow using the real private TLS launcher."""
    import io
    import json
    import os
    import ssl
    import subprocess
    import sys
    from unittest.mock import patch
    from psycopg.conninfo import conninfo_to_dict
    from native_mcp_tls_fixture import _listener,_serve
    from platform_core.native_workflow_launcher import load_config,prepare,main
    from platform_core.native_workflow_journal import NativeWorkflowJournal

    params=conninfo_to_dict(dsn)
    test.assertEqual(params["dbname"],"uai_ci_v19_fenced")
    def private(name,value):
        path=root/name
        path.write_text(value)
        path.chmod(0o600)
        return str(path)
    specs={}
    for name in ("execution","outbox"):
        target=conninfo_to_dict(role_dsns[name])
        specs[name]={"role":target["user"],"password_file":private("workflow-"+name+".secret",target["password"])}
    history=private("workflow-history.sqlite","")
    NativeWorkflowJournal.initialize(history)
    with patch("sys.stdout",new_callable=io.StringIO):
        main(["upgrade-history","--journal",history,"--target-version","3"])
    with _listener() as listener:
        port=listener.getsockname()[1]
        obj={"version":1,"port":port,"database":params["dbname"],"host":params["host"],
            "db_port":int(params["port"]),"db_ca":str(root/"db-ca.pem"),"roles":specs,
            "certificate":str(root/"server.pem"),"key":str(root/"server.key"),
            "tenant":pin.principal.tenant_id,"worker":pin.principal.user_id,"project":pin.project,
            "workflows":[{"workflow_id":pin.workflow_id,"digest":pin.expected_digest}],
            "max_rounds":1,"interval_seconds":0.1,"monitor_interval":10,"probe_deadline":30,
            "schema_version":19,"recovery_activation":digest,"history_file":history,
            "require_operational_preflight":True,"require_project_claim_fence":True}
        path=private("workflow-launcher.json",json.dumps(obj))
        # The strict policy must be persisted before a guarded run starts.
        # Exercise the real CLI refusal on the old inventory, then explicitly upgrade.
        before_upgrade=NativeWorkflowJournal(history).snapshot()
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            with test.assertRaisesRegex(RuntimeError,"upgrade journal to version 4"):
                prepare(load_config(path))
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),before_upgrade)
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            with test.assertRaises(SystemExit) as blocked:
                main(["preflight","--config",path])
            test.assertEqual(blocked.exception.code,2)
            blocked_report=json.loads(output.getvalue())
        test.assertEqual(blocked_report["blockers"],["journal_policy_upgrade_required"])
        test.assertEqual(blocked_report["journal_version"],3)
        test.assertFalse(blocked_report["native_evidence_checked"])
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),before_upgrade)
        with patch("sys.stdout",new_callable=io.StringIO):
            main(["upgrade-history","--journal",history,"--target-version","4"])
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),before_upgrade)
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server,service=prepare(load_config(path))
        test.assertEqual(service.status()["steps_started"],0)
        test.assertEqual(NativeWorkflowJournal(history).snapshot()["runs"],[])
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["preflight","--config",path])
            preflight=json.loads(output.getvalue())
        test.assertTrue(preflight["preflight_passed"])
        test.assertTrue(preflight["native_evidence_checked"])
        test.assertFalse(preflight["project_claim_pending"])
        test.assertEqual(preflight["journal_version"],4)
        test.assertEqual(preflight["assigned_claim_states"],{"completed":1})
        test.assertFalse(preflight["run_started"])
        test.assertEqual(NativeWorkflowJournal(history).snapshot()["runs"],[])
        test.assertRegex(preflight["preflight_digest"],r"^[a-f0-9]{64}$")
        obj["expected_preflight_digest"]=preflight["preflight_digest"]
        private("workflow-launcher.json",json.dumps(obj))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
            server,service=prepare(load_config(path))
        test.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
        async with _serve(server,listener):
            context=ssl.create_default_context(cafile=str(root/"ca.pem"))
            async with httpx.AsyncClient(verify=context,trust_env=False,timeout=15,
                                         base_url=f"https://127.0.0.1:{port}") as client:
                async def terminal():
                    while True:
                        response=await client.get("/ops/workflow-status")
                        test.assertEqual(response.status_code,200)
                        if response.json()["state"] not in ("ready","running"):
                            return response
                        await asyncio.sleep(0.02)
                status=await asyncio.wait_for(terminal(),timeout=30)
                test.assertEqual(status.json()["state"],"completed")
                test.assertEqual(status.json()["steps_finished"],1)
                test.assertFalse(status.json()["dispatch_enabled"])
                for private_value in (pin.workflow_id,pin.expected_digest,pin.principal.user_id,digest):
                    test.assertNotIn(private_value,status.text)
                test.assertEqual((await client.get("/livez")).status_code,200)
                test.assertEqual((await client.get("/readyz")).status_code,503)
                test.assertEqual((await client.post("/ops/workflow-status")).status_code,503)
        test.assertIsNone(service.report()["attention"])
        test.assertEqual(service.report()["state"],"completed")
        test.assertEqual(service.status()["journal_status"],"recorded")
        saved=NativeWorkflowJournal(history).snapshot()
        test.assertEqual(saved["pending_review"],0)
        test.assertEqual(len(saved["runs"]),1)
        test.assertEqual(saved["runs"][0]["state"],"completed")
        test.assertEqual(saved["runs"][0]["counters"]["steps_finished"],1)
        test.assertTrue(saved["runs"][0]["project_claim_fence_required"])
        startup=saved["runs"][0]["startup_receipt"]
        test.assertEqual(startup["preflight_digest"],obj["expected_preflight_digest"])
        test.assertEqual(startup["expected_preflight_digest"],obj["expected_preflight_digest"])
        test.assertEqual(startup["run_id"],saved["runs"][0]["run_id"])
        for private_value in (pin.workflow_id,pin.expected_digest,pin.principal.user_id,digest):
            test.assertNotIn(private_value,str(saved))
        before=NativeWorkflowJournal(history).snapshot()
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["reconcile","--config",path,"--run-id",saved["runs"][0]["run_id"]])
            reconciliation=json.loads(output.getvalue())
        test.assertEqual(reconciliation["comparison"],"completion_observed")
        test.assertEqual(reconciliation["startup_receipt"],startup)
        test.assertTrue(reconciliation["project_claim_fence_required"])
        test.assertFalse(reconciliation["project_claim_pending"])
        test.assertEqual(reconciliation["assigned_claim_states"],{"completed":1})
        test.assertEqual(reconciliation["admission_notifications_verified"],1)
        test.assertEqual(reconciliation["unresolved_assigned_claims"],0)
        test.assertTrue(reconciliation["operator_review_required"])
        test.assertFalse(reconciliation["acknowledgement_performed"])
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),before)
        for private_value in (pin.workflow_id,pin.expected_digest,pin.principal.user_id,digest):
            test.assertNotIn(private_value,str(reconciliation))
        # Rehearse a process exit immediately after committing the start, before
        # any worker polling; subsequently inspect the real recovered database.
        subprocess.run([sys.executable,"-c",
            "import os,sys; from platform_core.native_workflow_journal import NativeWorkflowJournal; "
            "NativeWorkflowJournal(sys.argv[1]).start(sys.argv[2],require_project_claim_fence=True); os._exit(0)",
            history,saved["runs"][0]["scope_digest"]],check=True,timeout=15)
        interrupted=NativeWorkflowJournal(history).snapshot()
        test.assertEqual(interrupted["pending_review"],1)
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            with test.assertRaises(SystemExit) as blocked:
                main(["preflight","--config",path])
            test.assertEqual(blocked.exception.code,2)
            preflight=json.loads(output.getvalue())
        test.assertEqual(preflight["blockers"],["pending_journal_review"])
        test.assertFalse(preflight["native_evidence_checked"])
        run=interrupted["runs"][0]["run_id"]
        test.assertEqual(interrupted["runs"][0]["state"],"started")
        test.assertIsNone(interrupted["runs"][0]["startup_receipt"])
        test.assertTrue(interrupted["runs"][0]["project_claim_fence_required"])
        with test.assertRaisesRegex(RuntimeError,"requires evidence-bound review"):
            NativeWorkflowJournal(history).acknowledge(run,confirmed=True)
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),interrupted)
        # Deliberately omit the current flag; the persisted policy must still
        # require the wider observation during both review and acknowledgement.
        obj.pop("require_project_claim_fence")
        private("workflow-launcher.json",json.dumps(obj))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["reconcile","--config",path,"--run-id",run])
            reviewed=json.loads(output.getvalue())
        test.assertEqual(reviewed["assigned_claim_states"],{"completed":1})
        test.assertTrue(reviewed["project_claim_fence_required"])
        test.assertFalse(reviewed["project_claim_pending"])
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["acknowledge-reviewed","--config",path,"--run-id",run,
                  "--review-digest",reviewed["review_digest"],"--confirm-inspected"])
            receipt=json.loads(output.getvalue())
        after=NativeWorkflowJournal(history).snapshot()
        test.assertEqual(after["pending_review"],0)
        test.assertEqual(after["runs"][0]["state"],"started")
        test.assertEqual(after["runs"][0]["review_receipt"],receipt["receipt"])
        test.assertEqual(receipt["receipt"]["review_digest"],reviewed["review_digest"])
        test.assertFalse(receipt["dispatch_enabled"])
        test.assertEqual(after["runs"][1],saved["runs"][0])
        test.assertTrue(after["runs"][0]["project_claim_fence_required"])
        obj["require_project_claim_fence"]=True
        private("workflow-launcher.json",json.dumps(obj))
        with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True), \
                patch("sys.stdout",new_callable=io.StringIO) as output:
            main(["preflight","--config",path])
            preflight=json.loads(output.getvalue())
        test.assertTrue(preflight["preflight_passed"])
        test.assertEqual(NativeWorkflowJournal(history).snapshot(),after)
    print("Recovered v19 private workflow launcher: real TLS, pinned completion, review receipt and no replay verified")
