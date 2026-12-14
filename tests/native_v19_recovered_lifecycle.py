"""Disposable recovered v19 fixture; never a production acceptance claim."""
from platform_core.context_store import AccessDenied, Conflict, NotFound, Principal
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_deployment_registry import DeploymentAdmin
from platform_core.postgres_execution_admission import ExecutionBudgetAdmin
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
from platform_core.postgres_knowledge_retention import KnowledgeRetentionAdmin
from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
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
    test.assertTrue(deployment.verify_owner(database)["verified"])
    test.assertTrue(deployment.verify_runtime()["verified"])
    await verify_supervised_task(test,database,dsn,guarded,role_dsns,writer,reviewer,worker,
        schema_version=19,recovery_activation=digest)
    with database.transaction(read_only=True) as conn:
        test.assertEqual(conn.execute("""SELECT prompt_tokens,completion_tokens
            FROM uai_persistence.execution_token_usage
            WHERE tenant_id='t' AND project_id='v19-recovered-supervised-task'""").fetchall(),[(20,4)])
        test.assertEqual(conn.execute("""SELECT count(*) FROM uai_recovery_fence.historical_projects
            WHERE tenant_id='t' AND project_id IN ('v19-recovered-knowledge','v19-recovered-supervised-task')""").fetchone(),(0,))
    print("Recovered v19 fresh lifecycle: administration, knowledge and retention, supervised execution and FinOps verified")
