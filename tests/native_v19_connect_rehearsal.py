"""Disposable recovered v19 TLS acceptance, no production connections."""
import asyncio
from unittest.mock import patch

import httpx
import psycopg
from fastapi import FastAPI
from psycopg.conninfo import make_conninfo

from platform_core.context_store import AccessDenied, NotFound, Principal
from platform_core.native_deployment import NativeDeployment, guard_native_listener
from platform_core.postgres_context_store import PostgresContextStore
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_recovery_acceptance import Approval
from platform_core.postgres_v19_runtime_activation import (
    ActivationPolicy, activation_payload, activate_runtime_connections,
)
from platform_core.recovery import RecoveryError


def verify_connect(test,database,role_dsns,promotion,old_approvals,prepared,keys,key,now):
    test.assertEqual(database.target.database,"uai_ci_v19_fenced")
    policy=ActivationPolicy(promotion,prepared["approval_digest"],"9"*64)
    approvals=tuple(Approval(role,now,signer.sign(activation_payload(policy,role,signed_at=now)))
        for role,signer in zip(("operator","reviewer"),keys))

    def activate(approvals=approvals):
        return activate_runtime_connections(database,policy,approvals,key,now=now,
            isolated=True,consent=True)

    def no_connect():
        with database.transaction(read_only=True) as conn:
            test.assertEqual(conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_activation')").fetchone(),(None,))
            for _,role in promotion.profiles:
                test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT')",
                    (role,)).fetchone()[0])

    no_connect()
    with test.assertRaises(RecoveryError):
        activate(old_approvals)
    with patch("platform_core.postgres_v19_runtime_activation._owner_check",
            side_effect=RecoveryError("fixture after CONNECT grant")):
        with test.assertRaisesRegex(RecoveryError,"fixture after CONNECT grant"):
            activate()
    no_connect()
    result=activate()
    test.assertTrue(result["postcommit_verified"])
    test.assertFalse(result["historical_projects_released"])
    digest=result["activation_digest"]
    with test.assertRaises(RecoveryError):
        activate()

    roles={}
    for name,role in promotion.profiles:
        dsn=make_conninfo(role_dsns[name],dbname=database.target.database)
        roles[name]=PostgresDatabase(PostgresTarget(database.target.database,role),
            lambda dsn=dsn:psycopg.connect(dsn,autocommit=True))
    deployment=NativeDeployment(promotion.endpoint,roles,schema_version=19,recovery_activation=digest)
    try:
        test.assertTrue(deployment.verify_owner(database)["verified"])
        test.assertTrue(deployment.verify_runtime()["verified"])
        for invalid in (None,"0"*64):
            denied=NativeDeployment(promotion.endpoint,roles,schema_version=19,recovery_activation=invalid)
            with test.assertRaises(PersistenceError):
                denied.verify_runtime()
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('t','v19-new-runtime')")
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','v19-new-user',3,'human')")
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','v19-new-runtime','v19-new-user','writer')")
        store=PostgresContextStore(deployment.runtime_database("context"))
        actor=Principal("t","v19-new-user")
        item=store.publish(actor,"v19-new-runtime","Recovered runtime fixture","Synthetic fresh project context")
        test.assertEqual(store.get(actor,"v19-new-runtime",item["context_id"])["content"],
            "Synthetic fresh project context")
        with test.assertRaises((AccessDenied,NotFound)):
            store.list_latest(actor,"v19-after-release")
        with test.assertRaises(psycopg.errors.RaiseException):
            with deployment.runtime_database("context").transaction() as conn:
                conn.execute("""INSERT INTO uai_persistence.context_revisions
                    SELECT * FROM uai_persistence.context_revisions WHERE tenant_id='t'
                    AND project_id='v19-after-release'""")
                # Guaranteed historical row mutation attempt; the row guard
                # executes even if the requested value would be unchanged.
                conn.execute("INSERT INTO uai_persistence.audit_events (tenant_id,project_id,actor,operation,resource_id,resource_version,created_at) VALUES ('t','v19-after-release','fixture','fixture','fixture',1,'now')")
        with database.transaction(read_only=True) as conn:
            test.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_attempt',current_database(),'CONNECT')").fetchone()[0])

        async def readiness():
            app=FastAPI()
            guard_native_listener(app,deployment)
            async with app.router.lifespan_context(app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://fixture.example") as client:
                    test.assertEqual((await client.get("/readyz")).status_code,200)
                    with database.transaction() as conn:
                        conn.execute("REVOKE EXECUTE ON FUNCTION uai_recovery_activation.authorized(text,text) FROM uai_ci_context")
                    try:
                        test.assertEqual((await client.get("/readyz")).status_code,503)
                    finally:
                        with database.transaction() as conn:
                            conn.execute("GRANT EXECUTE ON FUNCTION uai_recovery_activation.authorized(text,text) TO uai_ci_context")
                    test.assertEqual((await client.get("/readyz")).status_code,503)
        asyncio.run(readiness())
    finally:
        with database.transaction() as conn:
            for _,role in promotion.profiles:
                conn.execute('REVOKE CONNECT ON DATABASE "'+database.target.database+'" FROM "'+role+'"')
    print("Native recovered v19: separate signed CONNECT, exact profile readiness, fresh project and historical denial verified")
