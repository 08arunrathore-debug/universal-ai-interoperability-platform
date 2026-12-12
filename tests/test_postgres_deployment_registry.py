"""SQL-shaped registry fixtures. No actual PostgreSQL or model execution."""
import unittest
from unittest.mock import patch

from platform_core.context_store import Principal, AccessDenied, Conflict, IntegrityError, NotFound
from platform_core.model_gateway import LocalModelTarget
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from platform_core.postgres_deployment_registry import DeploymentAdmin, PostgresDeploymentRegistry
from test_postgres_context_store import Fixture


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture()
        self.addCleanup(self.f.db.close)
        self.f.db.executescript("""
            CREATE TABLE uai_persistence.model_deployments(tenant_id,project_id,model_id,model,digest,max_tokens,
                enabled,revision,PRIMARY KEY(tenant_id,project_id,model_id));
            CREATE TABLE uai_persistence.agents(tenant_id,project_id,agent_id,model_id,capabilities,
                enabled,revision,PRIMARY KEY(tenant_id,project_id,agent_id));
        """)
        db=PostgresDatabase(PostgresTarget("db","owner"),lambda:None)
        db.transaction=self.f.transaction
        p=patch("platform_core.postgres_deployment_registry.SchemaMigrator._ledger",return_value=11)
        p.start()
        self.addCleanup(p.stop)
        self.admin=DeploymentAdmin(db)
        self.registry=PostgresDeploymentRegistry(db)
        self.a,self.b=Principal("t","alice"),Principal("t","bob")
        self.target=LocalModelTarget("llama3.2:latest","a"*64,512)
        self.admin.provision_model("t","p","m",self.target)
        self.admin.provision_agent("t","p","a","m",["plan","text.generate"])

    def resolve(self,principal=None,**kw):
        return self.registry.resolve(principal or self.a,"p","a",["text.generate"],**kw)

    def test_pinned_configuration_capabilities_and_budgets(self):
        row=self.resolve(execute=True)
        self.assertEqual(row["model"]["digest"],"a"*64)
        self.assertEqual(row,self.resolve(execute=True,expected_binding=row["binding"]))
        self.assertEqual(self.resolve(self.b),row)
        with self.assertRaises(AccessDenied):
            self.resolve(self.b,execute=True)
        with self.assertRaises(AccessDenied):
            self.registry.resolve(self.a,"p","a",["review"])
        with self.assertRaises(ValueError):
            self.resolve(max_tokens=513)
        self.assertTrue(self.f.flags[-1])

    def test_disable_reenable_fences_old_binding(self):
        original=self.resolve()
        model=self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        self.assertEqual(model["revision"],2)
        with self.assertRaises(NotFound):
            self.resolve()
        self.assertFalse(self.registry.list_agents(self.a,"p")["items"][0]["model_enabled"])
        with self.assertRaises(Conflict):
            self.admin.set_model_enabled("t","p","m",True,expected_revision=1)
        with self.assertRaises(NotFound):
            self.admin.set_agent_enabled("t","p","a",True,expected_revision=1)
        self.admin.set_model_enabled("t","p","m",True,expected_revision=2)
        with self.assertRaises(Conflict):
            self.resolve(expected_binding=original["binding"])
        current=self.resolve()
        self.admin.set_agent_enabled("t","p","a",False,expected_revision=1)
        with self.assertRaises(NotFound):
            self.resolve()
        self.admin.set_agent_enabled("t","p","a",True,expected_revision=2)
        with self.assertRaises(Conflict):
            self.resolve(expected_binding=current["binding"])

    def test_no_overwrite_cross_scope_and_missing_model(self):
        with self.assertRaises(Conflict):
            self.admin.provision_model("t","p","m",self.target)
        with self.assertRaises(Conflict):
            self.admin.provision_agent("t","p","a","m",["review"])
        with self.assertRaises(NotFound):
            self.admin.provision_agent("t","q","a","m",["plan"])
        with self.assertRaises(NotFound):
            self.registry.resolve(Principal("other","alice"),"p","a",["plan"])
        self.admin.provision_model("other","p","m",LocalModelTarget("other:tag","b"*64,100))
        self.assertEqual(self.registry.get_model(Principal("other","alice"),"p","m")["digest"],"b"*64)

    def test_current_abac_and_revocation(self):
        self.f.db.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','alice',2,'human')")
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','p',0,?,?)",
            ('{"*":["writer"],"model.execute":[]}','["human"]'))
        self.resolve()
        with self.assertRaises(AccessDenied):
            self.resolve(execute=True)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','alice')")
        with self.assertRaises(AccessDenied):
            self.resolve()
        with self.assertRaises(AccessDenied):
            self.registry.list_models(self.a,"p")

    def test_corrupt_descriptor_and_input_rejection(self):
        for caps in ([],["shell"],["plan","plan"]):
            with self.assertRaises(ValueError):
                self.admin.provision_agent("t","p","b","m",caps)
        with self.assertRaises(TypeError):
            self.admin.provision_model("t","p","bad",{"endpoint":"https://example.test"})
        self.f.db.execute("UPDATE uai_persistence.agents SET capabilities='{}'")
        with self.assertRaises(IntegrityError):
            self.resolve()
        self.f.db.execute("UPDATE uai_persistence.agents SET capabilities='[\"text.generate\"]'")
        self.f.db.execute("UPDATE uai_persistence.model_deployments SET digest='bad'")
        with self.assertRaises(IntegrityError):
            self.resolve()

    def test_metadata_pages_and_archived_disable(self):
        self.admin.provision_model("t","p","z",self.target)
        self.admin.provision_agent("t","p","z","z",["review"])
        page=self.registry.list_models(self.b,"p",limit=1)
        self.assertEqual(page["next_cursor"],"m")
        self.assertNotIn("digest",page["items"][0])
        self.assertEqual(self.registry.list_models(self.b,"p",after="m")["items"][0]["model_id"],"z")
        self.assertEqual(self.registry.list_agents(self.b,"p",limit=1)["next_cursor"],"a")
        self.f.db.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','p',1)")
        with self.assertRaises(AccessDenied):
            self.resolve()
        self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(AccessDenied):
            self.admin.set_model_enabled("t","p","m",True,expected_revision=2)

    def test_atomic_audit_and_noop(self):
        self.assertEqual(self.admin.set_agent_enabled("t","p","a",True,expected_revision=1)["revision"],1)
        before=self.f.db.execute("SELECT count(*) FROM uai_persistence.audit_events").fetchone()[0]
        self.assertEqual(before,2)
        self.f.fail=("INSERT INTO uai_persistence.audit_events","XX000")
        with self.assertRaises(PersistenceError):
            self.admin.set_model_enabled("t","p","m",False,expected_revision=1)
        with self.assertRaises(PersistenceError):
            self.admin.provision_agent("t","p","new","m",["review"])
        self.assertEqual(self.resolve()["model"]["revision"],1)
        self.assertEqual(len(self.registry.list_agents(self.a,"p")["items"]),1)
