"""Real certificate-verified PostgreSQL startup and runtime transport guard."""
from pathlib import Path
import os
import tempfile
import time
import json

import httpx
import psycopg
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from platform_core.context_store import ContextStore
from platform_core.native_deployment import NativeDeployment, NativeEndpoint, DeploymentError, guard_native_listener
from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
from platform_core.postgres_persistence import PostgresDatabase, PersistenceError
from platform_core.token_verifier import IntrospectionConfig, TokenVerifier


async def verify_native_deployment_tls(test,owner,dsn,roles,role_dsns,writer):
    params=conninfo_to_dict(dsn)
    test.assertEqual(params["sslmode"],"verify-full")
    test.assertEqual(params["host"],"127.0.0.1")
    endpoint=NativeEndpoint(params["host"],int(params["port"]))
    deployment=NativeDeployment(endpoint,{name:roles[name] for name in ("context","document")})
    # The driver may populate hostaddr even when the original DSN does not.
    # Confirm the negotiated peer, configured host and effective TLS mode.
    with owner.transaction(read_only=True) as conn:
        test.assertEqual(conn.info.host,params["host"])
        test.assertEqual(conn.info.hostaddr,params["host"])
        test.assertEqual(conn.info.get_parameters()["sslmode"],"verify-full")
        endpoint.check(conn)
    test.assertEqual(deployment.verify_owner(owner)["schema_version"],18)
    test.assertTrue(deployment.verify_runtime()["verified"])

    # Test actual libpq rejection of an unrelated CA, not merely a mocked flag.
    wrong_ca=os.environ["UAI_TEST_POSTGRES_WRONG_CA"]
    with test.assertRaises(psycopg.OperationalError):
        psycopg.connect(make_conninfo(role_dsns["context"],sslrootcert=wrong_ca),autocommit=True)
    insecure=PostgresDatabase(roles["context"].target,
        lambda:psycopg.connect(make_conninfo(role_dsns["context"],sslmode="require"),autocommit=True))
    insecure_deployment=NativeDeployment(endpoint,{"context":insecure})
    with test.assertRaises(PersistenceError):
        insecure_deployment.verify_runtime()
    with test.assertRaises(PersistenceError):
        with insecure_deployment.runtime_database("context").transaction(read_only=True):
            test.fail("unverified TLS must never reach application SQL")

    issuer="https://issuer.example"
    claims={"active":True,"iss":issuer,"sub":"writer","aud":"deployment-fixture",
        "scope":"platform.access context.read context.write","token_type":"Bearer","exp":time.time()+3600}
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self): yield json.dumps(claims).encode()
    verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
        client_secret="fixture",issuer=issuer,audience="deployment-fixture",required_scope="platform.access"),
        transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
    # Reuse the existing CI project for read-only HTTP probes. A new project
    # would change the downstream backup/quarantine inventory and its exact
    # historical-scope assertions. Do not remove or loosen those assertions.
    project="p"
    with owner.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute(
            "SELECT role FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",
            (project,writer.user_id)).fetchone(),("writer",))
    with tempfile.TemporaryDirectory() as tmp:
        audit=ContextStore(Path(tmp)/"audit.sqlite")
        app=create_postgres_app(deployment.runtime_database("context"),deployment.runtime_database("document"),
            NativeHumanBindings({(issuer,"writer"):writer}),verifier,audit_store=audit)
        guard_native_listener(app,deployment)
        path="/v1/projects/"+project+"/contexts"
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://fixture.example",
                headers={"Authorization":"Bearer fixture"}) as client:
            test.assertEqual((await client.get(path)).status_code,503)
            async with app.router.lifespan_context(app):
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await client.get(path)).status_code,200)
                with owner.transaction() as conn:
                    conn.execute("GRANT DELETE ON uai_persistence.contexts TO uai_ci_context")
                try:
                    response=await client.get("/readyz")
                    test.assertEqual(response.status_code,503)
                    test.assertEqual(response.json(),{"status":"not-ready"})
                    test.assertEqual((await client.get(path)).status_code,503)
                finally:
                    with owner.transaction() as conn:
                        conn.execute("REVOKE DELETE ON uai_persistence.contexts FROM uai_ci_context")
                test.assertEqual((await client.get("/readyz")).status_code,503)
            async with app.router.lifespan_context(app):
                test.assertEqual((await client.get("/readyz")).json(),{"status":"ready"})
                test.assertEqual((await client.get(path)).status_code,200)
            test.assertEqual((await client.get(path)).status_code,503)
    print("Native deployment TLS: verified owner and runtime sessions, wrong CA and insecure mode denial, real startup/readiness latch verified")
