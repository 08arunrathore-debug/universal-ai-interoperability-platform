"""Disposable v19 task listener activation; no live credentials or endpoint."""
import asyncio

import httpx
import psycopg
from fastapi import FastAPI
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from platform_core.context_store import Principal
from platform_core.native_deployment import (
    NativeDeployment, NativeEndpoint, guard_native_listener, _PROFILES,
)
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_runtime_role import (
    ContextRuntimeRole, TaskIntentRuntimeRole, ExecutionAdmissionRuntimeRole,
    ExecutionAttemptRuntimeRole, LocalDispatchRuntimeRole,
)
from native_task_api_fixture import verify_native_task_api


def verify_v19_activation(test,database,owner_dsn,role_dsns):
    test.assertEqual(database.target,PostgresTarget("uai_ci_v19_reference","uai_ci_owner"))
    params=conninfo_to_dict(owner_dsn)
    test.assertEqual(params["sslmode"],"verify-full")
    endpoint=NativeEndpoint(params["host"],int(params["port"]))
    profiles=dict(_PROFILES)
    roles={}
    for name,profile in profiles.items():
        role="uai_ci_"+name
        plan=profile(database,role)
        test.assertTrue(plan.configure(execute=True,schema_version=19)["verified"])
        test.assertTrue(plan.configure(schema_version=19)["verified"])
        with database.transaction() as conn:
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE uai_ci_v19_reference TO {}").format(sql.Identifier(role)))
        dsn=make_conninfo(role_dsns[name],dbname=database.target.database)
        roles[name]=PostgresDatabase(PostgresTarget(database.target.database,role),
            lambda dsn=dsn:psycopg.connect(dsn,autocommit=True))
    task_roles={name:roles[name] for name in ("intent","execution","attempt","dispatch")}
    deployment=NativeDeployment(endpoint,task_roles,schema_version=19)
    try:
        all_roles=NativeDeployment(endpoint,roles,schema_version=19)
        test.assertEqual(all_roles.verify_owner(database)["profiles"],sorted(profiles))
        test.assertTrue(all_roles.verify_runtime()["verified"])
        test.assertEqual(deployment.verify_owner(database)["schema_version"],19)
        test.assertTrue(deployment.verify_runtime()["verified"])
        legacy=NativeDeployment(endpoint,task_roles)
        with test.assertRaises(PersistenceError):
            legacy.verify_owner(database)
        with test.assertRaises(PersistenceError):
            legacy.verify_runtime()
        for name,profile in profiles.items():
            role=roles[name].target.role
            test.assertEqual(profile(roles[name],role,runtime_only=True).verify_runtime(
                schema_version=19,connection_check=endpoint.check)["schema_inventory_version"],19)
        async def exercise():
            writer,reviewer,worker=(Principal("t",name) for name in ("writer","reviewer","worker"))
            await verify_native_task_api(test,database,roles,writer,reviewer,worker,
                schema_version=19,deployment=deployment)
            # A second independently measured scope remains unconsumed
            # until the final v20 durable journal settlement acceptance.
            await verify_native_task_api(test,database,roles,writer,reviewer,worker,
                schema_version=19,deployment=deployment,project="native-journal-approved")
            from platform_core.postgres_execution_usage import PostgresExecutionUsage
            report=PostgresExecutionUsage(deployment.runtime_database("attempt"),
                accounting_version=19).summary(reviewer,"v19-atomic-dispatch")
            test.assertEqual(report["reserved_output_tokens"],128)
            test.assertEqual(report["reported_completed_output_tokens"],7)
            test.assertEqual(report["provider_usage"]["completed_executions"],2)
            test.assertEqual(report["provider_usage"]["measured_completed_executions"],1)
            test.assertEqual(report["provider_usage"]["unmeasured_completed_executions"],1)
            test.assertEqual(report["provider_usage"]["measured_prompt_tokens"],"20")
            test.assertEqual(report["provider_usage"]["measured_completion_tokens"],4)
            test.assertEqual(report["provider_usage"]["unmeasured_reported_completion_tokens"],3)
            test.assertEqual(len(report["provider_usage"]["models"]),1)
            from native_v19_billing_rehearsal import verify_billing_comparison
            legacy_pins=verify_billing_comparison(test,database,deployment.runtime_database("attempt"),
                writer,reviewer,worker)
            from native_supervised_task_fixture import verify_supervised_task
            await verify_supervised_task(test,database,
                make_conninfo(owner_dsn,dbname=database.target.database),
                roles,role_dsns,writer,reviewer,worker,schema_version=19)
            from native_v19_settlement_rehearsal import verify_settlement
            settlement_pins=verify_settlement(test,database,writer,reviewer,worker)
            from native_v20_global_billing_rehearsal import verify_global_billing_approval
            test.assertFalse(set(legacy_pins)&set(settlement_pins))
            verify_global_billing_approval(test,database,legacy_pins|settlement_pins,writer,reviewer,
                runtime_roles=tuple(runtime.target.role for runtime in roles.values()))
            from native_v19_service_rehearsal import verify_remaining_services
            await verify_remaining_services(test,database,
                make_conninfo(owner_dsn,dbname=database.target.database),
                roles,role_dsns,writer,reviewer,worker)
            from native_workflow_project_fence_fixture import verify_project_claim_race
            verify_project_claim_race(test,database,roles,schema_version=19)
            app=FastAPI()
            @app.get("/resource")
            async def resource():
                return {"ok":True}
            guard_native_listener(app,deployment)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                    base_url="https://fixture.example") as client:
                async with app.router.lifespan_context(app):
                    test.assertEqual((await client.get("/readyz")).status_code,200)
                    with database.transaction() as conn:
                        conn.execute("REVOKE INSERT ON uai_persistence.execution_token_usage FROM uai_ci_dispatch")
                    try:
                        test.assertEqual((await client.get("/readyz")).status_code,503)
                        test.assertEqual((await client.get("/resource")).status_code,503)
                    finally:
                        LocalDispatchRuntimeRole(database,"uai_ci_dispatch").configure(execute=True,schema_version=19)
                    test.assertEqual((await client.get("/readyz")).status_code,503)
                async with app.router.lifespan_context(app):
                    test.assertEqual((await client.get("/readyz")).status_code,200)
                    with database.transaction() as conn:
                        conn.execute("CREATE SCHEMA uai_recovery_hold")
                        conn.execute("REVOKE ALL ON SCHEMA uai_recovery_hold FROM PUBLIC")
                    try:
                        with test.assertRaises(PersistenceError):
                            deployment.verify_owner(database)
                        with test.assertRaises(PersistenceError):
                            LocalDispatchRuntimeRole(database,"uai_ci_dispatch").configure(execute=True,schema_version=19)
                        test.assertEqual((await client.get("/readyz")).status_code,503)
                    finally:
                        with database.transaction() as conn:
                            conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
            return legacy_pins|settlement_pins,writer,reviewer
        pins,writer,reviewer=asyncio.run(exercise())
    finally:
        with database.transaction() as conn:
            for runtime in roles.values():
                conn.execute(sql.SQL("REVOKE CONNECT ON DATABASE uai_ci_v19_reference FROM {}").format(
                    sql.Identifier(runtime.target.role)))
    from native_v20_global_billing_rehearsal import verify_committed_billing_upgrade
    archive_trust=verify_committed_billing_upgrade(test,database,pins,writer,reviewer)
    print("Native v19 task activation: TLS owner/runtime checks, HTTP usage persistence, legacy refusal and latched readiness verified")
    return archive_trust
