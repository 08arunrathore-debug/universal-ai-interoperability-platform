"""SQL-shaped fixtures for PostgreSQL knowledge administration and authorization."""
from contextlib import contextmanager
import json
import sqlite3
import unittest
from unittest.mock import patch

from platform_core.context_store import AccessDenied, Conflict, NotFound, Principal
from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin, authorize_namespace
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError


class Fixture:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.info = type("Info", (), {"transaction_status": 2})()
        self.fail_audit = False
        self.db.executescript("""
            ATTACH DATABASE ':memory:' AS uai_persistence;
            CREATE TABLE uai_persistence.projects(tenant_id,project_id);
            CREATE TABLE uai_persistence.memberships(tenant_id,project_id,user_id,role);
            CREATE TABLE uai_persistence.principal_suspensions(tenant_id,user_id);
            CREATE TABLE uai_persistence.principal_attributes(tenant_id,user_id,clearance,subject_type);
            CREATE TABLE uai_persistence.project_retention(tenant_id,project_id,archived_at);
            CREATE TABLE uai_persistence.project_access_policies(tenant_id,project_id,classification,permissions,subject_types);
            CREATE TABLE uai_persistence.applications(tenant_id,project_id,application_id,registered_by,status);
            CREATE TABLE uai_persistence.knowledge_namespaces(tenant_id,project_id,namespace_id,kind,
                application_id,owner_principal,classification,enabled,revision,
                PRIMARY KEY(tenant_id,project_id,namespace_id));
            CREATE TABLE uai_persistence.knowledge_grants(tenant_id,project_id,namespace_id,principal_id,
                role,revision,PRIMARY KEY(tenant_id,project_id,namespace_id,principal_id));
            CREATE TABLE uai_persistence.knowledge_audit(tenant_id,project_id,namespace_id,event_id,
                actor_id,operation,resource_id,resource_version,created_at);
            INSERT INTO uai_persistence.projects VALUES ('t','p'),('other','p'),('t','q');
            INSERT INTO uai_persistence.memberships VALUES
                ('t','p','a','writer'),('t','p','b','writer'),('t','p','human','viewer'),
                ('t','p','low','viewer'),('other','p','a','writer'),('t','q','a','writer');
            INSERT INTO uai_persistence.principal_attributes VALUES
                ('t','a',3,'service'),('t','b',2,'service'),('t','human',3,'human'),
                ('t','low',0,'human'),('other','a',3,'service');
            INSERT INTO uai_persistence.applications VALUES
                ('t','p','app-a','human','enabled'),('t','p','app-b','human','enabled'),
                ('t','p','app-self','a','enabled'),('other','p','app-a','human','enabled');
        """)

    @contextmanager
    def transaction(self):
        self.db.commit()
        self.db.execute("BEGIN")
        try:
            yield self
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def execute(self, sql, params=()):
        if self.fail_audit and "INSERT INTO uai_persistence.knowledge_audit" in sql:
            raise RuntimeError("sensitive driver message")
        if sql == "SHOW transaction_isolation":
            return self.db.execute("SELECT 'serializable'")
        return self.db.execute(sql.replace("%s", "?"), params)


class KnowledgeAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.db.close)
        db = PostgresDatabase(PostgresTarget("db","owner"), lambda: None)
        db.transaction = self.f.transaction
        self.admin = KnowledgeNamespaceAdmin(db)
        patcher = patch("platform_core.postgres_knowledge_authorization.SchemaMigrator._ledger", return_value=3)
        self.ledger = patcher.start()
        self.addCleanup(patcher.stop)
        self.a, self.b = Principal("t","a"), Principal("t","b")
        self.human = Principal("t","human")

    def private(self):
        return self.admin.provision("t","p",classification="confidential",
                                    application_id="app-a",service_principal="a")

    def shared(self):
        return self.admin.provision("t","p",classification="internal")

    def access(self, principal, namespace, *, write=False, project="p"):
        with self.f.transaction() as conn:
            return authorize_namespace(conn,principal,project,namespace,write=write)

    def grant(self, namespace, user, role, revision=0):
        return self.admin.set_grant("t","p",namespace,user,role,expected_revision=revision)

    def test_private_owner_application_and_tenant_scope(self):
        ns = self.private()
        self.assertEqual(self.access(self.a,ns,write=True)[1]["kind"], "private")
        for principal, project in ((self.b,"p"),(self.human,"p"),(Principal("other","a"),"p"),(self.a,"q")):
            with self.assertRaises(AccessDenied):
                self.access(principal,ns,project=project)
        self.f.db.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND application_id='app-a'")
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        self.f.db.execute("UPDATE uai_persistence.applications SET status='enabled' WHERE tenant_id='t' AND application_id='app-a'")
        self.assertEqual(self.access(self.a,ns)[1]["classification"],2)
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET subject_type='human' WHERE tenant_id='t' AND user_id='a'")
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)

    def test_shared_grants_cannot_elevate_membership_or_clearance(self):
        ns = self.shared()
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        self.assertEqual(self.grant(ns,"a","writer"),1)
        self.assertEqual(self.grant(ns,"human","viewer"),1)
        self.assertEqual(self.access(self.a,ns,write=True)[0],("t","p",ns))
        self.access(self.human,ns)
        for user,role in (("human","writer"),("low","viewer")):
            with self.assertRaises(AccessDenied):
                self.grant(ns,user,role,1 if user=="human" else 0)
        with self.assertRaises(AccessDenied):
            self.access(self.human,ns,write=True)
        with self.assertRaises(NotFound):
            self.grant(self.private(),"b","viewer")

    def test_provisioning_validates_dedicated_identity_and_binding(self):
        for app, user, level in (("app-self","a","internal"),("app-a","human","internal"),
                                 ("app-b","b","restricted"),("missing","a","internal")):
            with self.assertRaises(AccessDenied):
                self.admin.provision("t","p",classification=level,application_id=app,service_principal=user)
        ns = self.private()
        self.admin.revoke_namespace("t","p",ns,expected_revision=1)
        with self.assertRaises(Conflict):
            self.private()
        with self.assertRaises(Conflict):
            self.admin.provision("t","p",classification="internal",application_id="app-b",service_principal="a")
        self.shared()
        with self.assertRaises(Conflict):
            self.shared()

    def test_revocation_cas_and_current_suspension(self):
        ns = self.shared()
        self.grant(ns,"a","writer")
        with self.assertRaises(Conflict):
            self.grant(ns,"a",None)
        self.assertEqual(self.grant(ns,"a",None,1),2)
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        self.grant(ns,"a","writer",2)
        self.f.db.execute("INSERT INTO uai_persistence.principal_suspensions VALUES ('t','a')")
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        self.assertEqual(self.grant(ns,"a",None,3),4)
        with self.assertRaises(Conflict):
            self.admin.revoke_namespace("t","p",ns,expected_revision=0)
        self.assertEqual(self.admin.revoke_namespace("t","p",ns,expected_revision=1),2)
        with self.assertRaises(Conflict):
            self.admin.revoke_namespace("t","p",ns,expected_revision=2)

    def test_live_project_policy_archive_and_clearance(self):
        ns = self.private()
        self.f.db.execute("INSERT INTO uai_persistence.project_access_policies VALUES (?,?,?,?,?)",
                          ("t","p",1,json.dumps({"*":["writer"],"knowledge.write":[]}),json.dumps(["service"])))
        self.access(self.a,ns)
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns,write=True)
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET clearance=1 WHERE tenant_id='t' AND user_id='a'")
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        self.f.db.execute("UPDATE uai_persistence.principal_attributes SET clearance=3 WHERE tenant_id='t' AND user_id='a'")
        self.f.db.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','p',123)")
        with self.assertRaises(AccessDenied):
            self.access(self.a,ns)
        with self.assertRaises(AccessDenied):
            self.shared()

    def test_audit_is_scoped_and_failure_rolls_back(self):
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError) as error:
            self.shared()
        self.assertNotIn("sensitive",str(error.exception))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM uai_persistence.knowledge_namespaces").fetchone()[0],0)
        self.f.fail_audit = False
        ns = self.shared()
        self.grant(ns,"a","writer")
        self.f.fail_audit = True
        with self.assertRaises(PersistenceError):
            self.grant(ns,"a",None,1)
        with self.assertRaises(PersistenceError):
            self.admin.revoke_namespace("t","p",ns,expected_revision=1)
        self.access(self.a,ns,write=True)
        rows = self.f.db.execute("SELECT namespace_id,operation,resource_version FROM uai_persistence.knowledge_audit ORDER BY created_at").fetchall()
        self.assertEqual(rows,[(ns,"namespace.provision",1),(ns,"grant.change",1)])

    def test_schema_and_input_guards(self):
        self.ledger.return_value = 2
        with self.assertRaises(PersistenceError):
            self.shared()
        self.ledger.return_value = 3
        with self.assertRaises(ValueError):
            self.admin.provision("t","p",classification="unknown")
        with self.assertRaises(ValueError):
            self.admin.provision("t","p",classification="internal",application_id="app-a")
        ns = self.shared()
        with self.assertRaises(ValueError):
            self.grant(ns,"a","writer",True)
        with self.assertRaises(ValueError):
            self.access(self.a,ns,write=1)
        self.f.info.transaction_status = 0
        with self.assertRaises(PersistenceError):
            self.access(self.a,ns)
