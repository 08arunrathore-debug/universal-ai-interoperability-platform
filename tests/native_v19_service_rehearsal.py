"""Required disposable v19 service compatibility, never production activation."""
import importlib
import json
import os
from pathlib import Path
import ssl
import tempfile
from unittest.mock import patch

import httpx
from psycopg.conninfo import conninfo_to_dict

from native_mcp_tls_fixture import _certificates, _listener, _serve
from native_supervised_mcp_fixture import verify_supervised_mcp
from native_workload_service_fixture import verify_supervised_workload
from native_supervised_event_fixture import verify_supervised_events
from native_supervised_action_fixture import verify_supervised_action

from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_organization import OrganizationKnowledgeAdmin
from platform_core.postgres_knowledge_promotion import PromotionAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin


_ADMIN_PROFILES=("project-admin","membership-admin","application-admin","identity-admin",
    "policy-admin","policy-expansion","document-governance","management-dashboard")


async def verify_remaining_services(test,database,dsn,roles,role_dsns,writer,reviewer,worker):
    test.assertEqual(database.target.database,"uai_ci_v19_reference")
    await verify_supervised_mcp(test,database,dsn,role_dsns,writer,schema_version=19)
    await verify_supervised_workload(test,database,dsn,role_dsns,schema_version=19)
    await verify_supervised_events(test,database,dsn,roles,role_dsns,writer,schema_version=19)
    if os.environ.get("UAI_TEST_POSTGRES_LIVE_VAULT")=="1":
        await verify_supervised_action(test,database,dsn,role_dsns,writer,reviewer,worker,schema_version=19)

    project="v19-knowledge-admin"
    with database.transaction() as conn:
        conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
        for principal in (writer,reviewer):
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,'writer')",
                (project,principal.user_id))
    admin=KnowledgeNamespaceAdmin(database,schema_version=19)
    namespace=admin.provision("t",project,classification="internal")
    for principal in (writer,reviewer):
        admin.set_grant("t",project,namespace,principal.user_id,"writer",expected_revision=0)
    PromotionAdmin(database,schema_version=19).set_approver(
        "t",project,namespace,reviewer.user_id,True,expected_revision=0)
    collection=OrganizationKnowledgeAdmin(database,schema_version=19).provision(
        "t",project,namespace,writer.user_id,"V19 fixture collection",classification="internal",consent=True)
    test.assertIsInstance(collection,str)
    item=PostgresKnowledgeStore(roles["knowledge"]).publish(writer,project,namespace,
        "V19 retention fixture","Synthetic retention record","v19-retention")
    retention=KnowledgeRetentionAdmin(database,schema_version=19).configure(
        "t",project,namespace,item["knowledge_id"],days=30,expected_revision=0)
    test.assertEqual(retention["revision"],1)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_persistence.organization_collections
            WHERE tenant_id='t' AND project_id=%s AND collection_id=%s""",(project,collection)).fetchone(),(1,))

    params=conninfo_to_dict(dsn)
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        _certificates(root)
        def private(name,value):
            path=root/name
            path.write_text(value)
            path.chmod(0o600)
            return str(path)
        ca=private("db-ca.pem",Path(params["sslrootcert"]).read_text())
        specs={}
        for name in ("context","document"):
            target=conninfo_to_dict(role_dsns[name])
            specs[name]={"role":target["user"],"password_file":private(name+".secret",target["password"])}
        for name,profile_names in (("content",("context","document")),):
            module=importlib.import_module("platform_core.native_"+name.replace("-","_")+"_service")
            with _listener() as listener:
                port=listener.getsockname()[1]
                obj={"version":1,"schema_version":19,"port":port,"database":params["dbname"],
                    "host":params["host"],"db_port":int(params["port"]),"db_ca":ca,
                    "roles":{profile:specs[profile] for profile in profile_names},
                    "issuer":"https://issuer.example","introspection_endpoint":"https://issuer.example/introspect",
                    "client_id":"fixture","client_secret_file":private(name+".oauth","fixture"),
                    "audience":name+"-fixture","identities":[{"subject":"writer","tenant":"t","user":writer.user_id}],
                    "certificate":str(root/"server.pem"),"key":str(root/"server.key"),
                    "audit_path":private(name+".sqlite",""),"monitor_interval":30}
                config=module.load_config(private(name+".json",json.dumps(obj)))
                test.assertEqual(config.schema_version,19)
                with patch.dict(os.environ,{k:v for k,v in os.environ.items() if not k.startswith("PG")},clear=True):
                    server=module.prepare(config)
                test.assertEqual(server.ssl.minimum_version,ssl.TLSVersion.TLSv1_3)
                async with _serve(server,listener):
                    tls=ssl.create_default_context(cafile=str(root/"ca.pem"))
                    async with httpx.AsyncClient(base_url=f"https://127.0.0.1:{port}",
                            verify=tls,trust_env=False,timeout=15) as client:
                        response=await client.get("/readyz")
                        test.assertEqual(response.status_code,200,name)
                        test.assertEqual(response.json(),{"status":"ready"},name)
                        test.assertEqual(response.headers["cache-control"],"no-store",name)
    # Reuse the full version-18 mutation, authorization, restricted-role
    # and browser contract, rather than a readiness-only substitute.
    for profile in _ADMIN_PROFILES:
        fixture=profile.replace("-","_")
        module=importlib.import_module("native_"+fixture+"_fixture")
        await getattr(module,"verify_"+fixture)(test,database,dsn,roles,role_dsns,schema_version=19)
    print("Native v19 compatibility: MCP, workload, outbox, content and full administration TLS/browser fixtures verified")
