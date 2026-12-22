"""Disposable recovered v19 fixture; never a production acceptance claim."""
import os

from platform_core.context_store import AccessDenied, Conflict, NotFound, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
from platform_core.postgres_knowledge_organization import OrganizationKnowledgeAdmin, PostgresOrganizationKnowledge
from platform_core.postgres_persistence import PersistenceError
from platform_core.postgres_project_admin import PostgresProjectAdministration
from native_supervised_task_fixture import verify_supervised_task


async def verify_fresh_lifecycle(test,database,dsn,roles,role_dsns,deployment,digest):
    test.assertEqual(database.target.database,"uai_ci_v19_fenced")
    writer,reviewer,worker=(Principal("t",name) for name in
        ("recovered-writer","recovered-reviewer","recovered-worker"))
    with database.transaction() as conn:
        for actor,kind in ((writer,"human"),(reviewer,"human"),(worker,"service")):
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES (%s,%s,3,%s)",
                (actor.tenant_id,actor.user_id,kind))
    guarded={name:deployment.runtime_database(name) for name in roles}
    project="v19-recovered-knowledge"
    projects=PostgresProjectAdministration(guarded["project-admin"],frozenset((writer,)))
    test.assertTrue(projects.capabilities(writer)["can_create_project"])
    test.assertEqual(projects.create_project(writer,project,1)["project_id"],project)
    with test.assertRaises(Conflict):
        projects.create_project(writer,"v19-after-release",1)
    test.assertEqual([item["project_id"] for item in projects.projects(writer)["items"]],[project])

    for factory,operation in (
        (DeploymentAdmin,lambda admin:admin.provision_model("t","v19-after-release",
            "forbidden",LocalModelTarget("fixture:tag","a"*64,64))),
        (ExecutionBudgetAdmin,lambda admin:admin.provision("t","v19-after-release",128)),
        (KnowledgeNamespaceAdmin,lambda admin:admin.provision("t","v19-after-release",classification="internal")),
    ):
        with test.assertRaises(PersistenceError):
            operation(factory(database,schema_version=19,recovery_activation=digest))
    for invalid in (None,"0"*64):
        with test.assertRaises(PersistenceError):
            KnowledgeNamespaceAdmin(database,schema_version=19,recovery_activation=invalid).provision(
                "t",project,classification="internal")

    admin=KnowledgeNamespaceAdmin(database,schema_version=19,recovery_activation=digest)
    namespace=admin.provision("t",project,classification="internal")
    admin.set_grant("t",project,namespace,writer.user_id,"writer",expected_revision=0)
    knowledge=PostgresKnowledgeStore(guarded["knowledge"])
    item=knowledge.publish(writer,project,namespace,"Recovered fixture","Fresh synthetic knowledge","recovered-knowledge")
    test.assertEqual(knowledge.get(writer,project,namespace,item["knowledge_id"])["content"],"Fresh synthetic knowledge")
    with test.assertRaises((AccessDenied,NotFound)):
        knowledge.get(reviewer,project,namespace,item["knowledge_id"])
    with test.assertRaises((AccessDenied,NotFound)):
        knowledge.get(writer,"v19-after-release",namespace,item["knowledge_id"])
    retention=KnowledgeRetentionAdmin(database,schema_version=19,recovery_activation=digest)
    test.assertEqual(retention.configure("t",project,namespace,item["knowledge_id"],
        days=30,expected_revision=0)["revision"],1)
    recipient="v19-recovered-recipient"
    PostgresProjectAdministration(guarded["project-admin"],frozenset((reviewer,))).create_project(
        reviewer,recipient,1)
    for invalid in (None,"0"*64):
        with test.assertRaises(PersistenceError):
            OrganizationKnowledgeAdmin(database,schema_version=19,recovery_activation=invalid).provision(
                "t",project,namespace,writer.user_id,"Recovered collection",classification="internal",consent=True)
    org=OrganizationKnowledgeAdmin(database,schema_version=19,recovery_activation=digest)
    with test.assertRaises(PersistenceError):
        org.provision("t","v19-after-release",namespace,writer.user_id,"Historical collection",
            classification="internal",consent=True)
    collection=org.provision("t",project,namespace,writer.user_id,"Recovered collection",
        classification="internal",consent=True)
    for enabled in (False,True):
        with test.assertRaises(PersistenceError):
            org.set_grant("t",collection,"v19-after-release",reviewer.user_id,enabled,
                expected_revision=0,consent=True)
    preview=org.preview("t",collection,item["knowledge_id"],1)
    with test.assertRaises(Conflict):
        org.export("t",collection,item["knowledge_id"],1,binding="wrong",consent=True)
    export=org.export("t",collection,item["knowledge_id"],1,binding=preview["binding"],consent=True)
    read=PostgresOrganizationKnowledge(guarded["organization"])
    with test.assertRaises((AccessDenied,NotFound)):
        read.get(reviewer,recipient,collection,export)
    test.assertEqual(org.set_grant("t",collection,recipient,reviewer.user_id,True,
        expected_revision=0,consent=True),1)
    test.assertEqual(read.get(reviewer,recipient,collection,export)["content"],item["content"])
    with test.assertRaises((AccessDenied,NotFound)):
        read.get(reviewer,"v19-after-release",collection,export)
    with test.assertRaises((AccessDenied,NotFound)):
        knowledge.get(reviewer,project,namespace,item["knowledge_id"])
    test.assertEqual(org.set_grant("t",collection,recipient,reviewer.user_id,False,expected_revision=1),2)
    with test.assertRaises((AccessDenied,NotFound)):
        read.get(reviewer,recipient,collection,export)
    test.assertEqual(org.revoke("t",collection,expected_revision=1,export_id=export),2)
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    if os.environ.get("UAI_TEST_POSTGRES_LIVE_VAULT")=="1":
        from native_supervised_action_fixture import verify_supervised_action
        await verify_supervised_action(test,database,dsn,role_dsns,writer,reviewer,worker,
            schema_version=19,recovery_activation=digest)
    await verify_supervised_task(test,database,dsn,guarded,role_dsns,writer,reviewer,worker,
        schema_version=19,recovery_activation=digest,workflow_fixture=(roles,deployment))
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id='v19-recovered-supervised-task'""").fetchall(),[(20,4)])
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_recovery_fence.historical_projects
            WHERE tenant_id='t' AND project_id IN ('v19-recovered-knowledge','v19-recovered-supervised-task')""").fetchone(),(0,))
    from native_v19_billing_evidence_rehearsal import verify_recovered_retention
    verify_recovered_retention(test,database,writer,reviewer,worker,digest)
    from native_v19_recovered_governance import verify_recovered_governance
    await verify_recovered_governance(test,database,dsn,guarded,role_dsns,deployment,digest)
    from native_workflow_project_fence_fixture import verify_project_claim_race
    verify_project_claim_race(test,database,guarded,schema_version=19,recovery_activation=digest)
    print("Recovered v19 fresh lifecycle: administration, knowledge and retention, supervised execution and FinOps verified")
