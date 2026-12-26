"""Transaction/ledger fixtures; optional real PostgreSQL in a disposable database."""
from contextlib import contextmanager
from copy import deepcopy
import os
import unittest

from platform_core.postgres_migrations import MIGRATIONS
from platform_core.postgres_persistence import (
    MigrationConflict, PersistenceError, PostgresDatabase, PostgresTarget, SchemaMigrator)
from platform_core.persistence import sqlite_connection


class Rows:
    def __init__(self,rows): self.rows=rows
    def fetchone(self): return self.rows[0] if self.rows else None
    def fetchall(self): return self.rows


class Fixture:
    def __init__(self):
        self.schema=False;self.tables=set();self.ledger=[];self.calls=[];self.fail=None
        self.closed=0;self.commits=0;self.rollbacks=0;self.role="uai";self.version=160000
    def connect(self):return Connection(self)


class Connection:
    autocommit=True
    def __init__(self,state):
        self.s=state
        self.info=type("Info",(),{"server_version":state.version,"transaction_status":0})()
    @contextmanager
    def transaction(self):
        state=deepcopy((self.s.schema,self.s.tables,self.s.ledger))
        try:yield
        except BaseException:
            self.s.schema,self.s.tables,self.s.ledger=state
            self.s.rollbacks+=1;raise
        else:self.s.commits+=1
    def close(self):self.s.closed+=1
    def execute(self,sql,params=()):
        s=self.s;s.calls.append((sql,params))
        if s.fail and s.fail in sql:raise RuntimeError("sensitive driver details")
        if "current_database()" in sql:return Rows([("testdb",s.role)])
        if "to_regnamespace" in sql:return Rows([("uai_persistence" if s.schema else None,)])
        if "to_regclass" in sql:return Rows([(params[0] if params[0] in s.tables else None,)])
        if sql.startswith("SELECT version,digest"):return Rows(list(s.ledger))
        if sql.startswith("CREATE SCHEMA"):s.schema=True
        if sql.startswith("CREATE TABLE"):s.tables.add(sql.split()[2])
        if sql.startswith("INSERT INTO uai_persistence.schema_migrations"):s.ledger.append(tuple(params))
        return Rows([])


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.f=Fixture()
        self.db=PostgresDatabase(PostgresTarget("testdb","uai"),self.f.connect)
        self.m=SchemaMigrator(self.db)

    def test_dry_run_is_read_only_and_explicit_apply(self):
        result=self.m.migrate(expected_version=0)
        self.assertEqual(result,{"version":0,"target_version":18,"pending":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18],"executed":False})
        self.assertFalse(self.f.schema)
        self.assertIn("SERIALIZABLE READ ONLY",self.f.calls[0][0])
        self.assertFalse(any("advisory" in sql for sql,_ in self.f.calls))
        self.f.calls.clear()
        result=self.m.migrate(expected_version=0,execute=True)
        self.assertEqual(result["applied"],[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger,[(m.version,m.digest) for m in MIGRATIONS])
        statements=[sql for sql,_ in self.f.calls]
        self.assertLess(next(i for i,x in enumerate(statements) if "advisory" in x),
                        next(i for i,x in enumerate(statements) if "to_regnamespace" in x))
        self.assertIn("READ COMMITTED READ WRITE",statements[0])
        self.assertEqual(self.m.status()["version"],18)
        self.assertEqual(self.m.migrate(expected_version=18,execute=True)["applied"],[])
        with self.assertRaises(MigrationConflict):self.m.migrate(expected_version=0,execute=True)
        self.assertEqual(self.f.closed,self.f.commits+self.f.rollbacks)

    def test_rollback_and_sanitized_failure(self):
        self.f.fail="CREATE TABLE uai_persistence.context_revisions"
        with self.assertRaises(PersistenceError) as caught:self.m.migrate(expected_version=0,execute=True)
        self.assertNotIn("sensitive",str(caught.exception))
        self.assertFalse(self.f.schema);self.assertEqual(self.f.ledger,[])
        self.assertEqual(self.f.tables,set());self.assertEqual(self.f.rollbacks,1)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=0,execute=True)["version"],18)

    def test_unknown_schema_and_history_drift_denied(self):
        self.f.schema=True
        with self.assertRaises(MigrationConflict):self.m.migrate(expected_version=0,execute=True)
        self.f.schema=False
        self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        for history in ([],[(1,"bad")],original+[(19,"future")],[original[1]]):
            self.f.ledger=history
            with self.assertRaises(MigrationConflict):self.m.status()
        self.f.ledger=original
        self.f.tables.remove("uai_persistence.contexts")
        with self.assertRaises(MigrationConflict):self.m.status()

    def test_target_pin_version_flags_and_transaction_rollback(self):
        self.f.role="wrong"
        with self.assertRaises(PersistenceError):self.m.migrate(expected_version=0,execute=True)
        self.assertFalse(self.f.schema)
        self.f.role="uai";self.f.version=140000
        with self.assertRaises(PersistenceError):self.m.status()
        self.f.version=160000
        for v in (True,-1,19):
            with self.assertRaises(ValueError):self.m.migrate(expected_version=v)
        with self.assertRaises(ValueError):self.m.migrate(expected_version=0,execute=1)
        with self.assertRaises(RuntimeError):
            with self.db.transaction() as conn:
                self.assertIn("SERIALIZABLE READ WRITE",self.f.calls[-5][0])
                raise RuntimeError("caller failure")
        self.assertFalse(self.f.schema)

    def test_knowledge_upgrade_preserves_history_and_rolls_back(self):
        from unittest.mock import patch
        # Simulate an existing deployment running the original migrations.
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:2]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.assertEqual(self.m.status(),{"version":2,"target_version":18,"pending":[3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18]})
        self.f.fail="CREATE TABLE uai_persistence.knowledge_revisions"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=2,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=2,execute=True)["applied"],[3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:2],original)
        self.assertIn("uai_persistence.knowledge_audit",self.f.tables)

    def test_promotion_migration_preserves_v3_and_rolls_back(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:3]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.knowledge_promotion_events"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=3,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=3,execute=True)["applied"],[4,5,6,7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:3],original)

    def test_retention_upgrade_preserves_v4_and_rolls_back(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:4]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.knowledge_erased_keys"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=4,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=4,execute=True)["applied"],[5,6,7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:4],original)

    def test_source_migration_preserves_v5(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:5]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        self.f.fail="CREATE TABLE uai_persistence.knowledge_sources"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=5,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=5,execute=True)["applied"],[6,7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:5],original)

    def test_organization_migration_preserves_v6(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:6]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        self.f.fail="CREATE TABLE uai_persistence.organization_exports"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=6,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=6,execute=True)["applied"],[7,8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:6],original)

    def test_document_migration_preserves_v7(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:7]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        self.f.fail="CREATE TABLE uai_persistence.handoff_context_refs"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=7,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=7,execute=True)["applied"],[8,9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:7],original)

    def test_vector_migration_preserves_v8_and_rolls_back(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:8]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        for failure in ("CREATE EXTENSION vector","CREATE TABLE uai_persistence.knowledge_vectors"):
            self.f.fail=failure
            with self.assertRaises(PersistenceError):
                self.m.migrate(expected_version=8,execute=True)
            self.assertEqual(self.f.ledger,original)
            self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=8,execute=True)["applied"],[9,10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:8],original)

    def test_task_intent_migration_preserves_v9(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:9]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.task_intent_events"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=9,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=9,execute=True)["applied"],[10,11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:9],original)

    def test_registry_migration_preserves_v10(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:10]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.agents"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=10,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=10,execute=True)["applied"],[11,12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:10],original)

    def test_execution_migration_preserves_v11(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:11]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.execution_claims"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=11,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=11,execute=True)["applied"],[12,13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:11],original)

    def test_attempt_migration_preserves_v12(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:12]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.execution_outcomes"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=12,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=12,execute=True)["applied"],[13,14,15,16,17,18])
        self.assertEqual(self.f.ledger[:12],original)

    def test_outbox_migration_preserves_v13(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:13]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TRIGGER capture_outcome_event"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=13,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=13,execute=True)["applied"],[14,15,16,17,18])
        self.assertEqual(self.f.ledger[:13],original)

    def test_dispatch_migration_preserves_v14(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:14]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.local_dispatch_consents"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=14,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=14,execute=True)["applied"],[15,16,17,18])
        self.assertEqual(self.f.ledger[:14],original)

    def test_external_action_migration_preserves_v15(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:15]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.external_action_reconciliations"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=15,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=15,execute=True)["applied"],[16,17,18])
        self.assertEqual(self.f.ledger[:15],original)

    def test_credential_migration_preserves_v16(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:16]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.connector_credential_uses"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=16,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=16,execute=True)["applied"],[17,18])
        self.assertEqual(self.f.ledger[:16],original)

    def test_derived_migration_preserves_v17(self):
        from unittest.mock import patch
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:17]):
            self.m.migrate(expected_version=0,execute=True)
        original=list(self.f.ledger)
        tables=set(self.f.tables)
        self.f.fail="CREATE TABLE uai_persistence.knowledge_derived_sources"
        with self.assertRaises(PersistenceError):
            self.m.migrate(expected_version=17,execute=True)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.f.fail=None
        self.assertEqual(self.m.migrate(expected_version=17,execute=True)["applied"],[18])
        self.assertEqual(self.f.ledger[:17],original)

    def test_sqlite_connection_semantics_preserved(self):
        import tempfile
        from pathlib import Path
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"db"
            with sqlite_connection(path) as db:
                self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0],1)
                db.execute("CREATE TABLE records(id TEXT PRIMARY KEY)")
                db.execute("INSERT INTO records VALUES ('one')")
            with self.assertRaises(RuntimeError):
                with sqlite_connection(path) as db:
                    db.execute("INSERT INTO records VALUES ('two')")
                    raise RuntimeError("rollback")
            with sqlite_connection(path) as db:
                self.assertEqual([r["id"] for r in db.execute("SELECT id FROM records")],["one"])
            with self.assertRaises(sqlite3.ProgrammingError):db.execute("SELECT 1")


@unittest.skipUnless(os.environ.get("UAI_TEST_POSTGRES_DSN"),"optional disposable PostgreSQL integration")
class RealPostgresTests(unittest.TestCase):
    def test_fresh_migration_concurrency_constraints_and_rollback(self):
        # Explicitly supplied dedicated EMPTY test database, never production.
        import psycopg
        from concurrent.futures import ThreadPoolExecutor
        dsn=os.environ["UAI_TEST_POSTGRES_DSN"]
        target=PostgresTarget(os.environ["UAI_TEST_POSTGRES_DB"],os.environ["UAI_TEST_POSTGRES_ROLE"])
        database=PostgresDatabase(target,lambda:psycopg.connect(dsn,autocommit=True))
        migrator=SchemaMigrator(database)
        self.assertEqual(migrator.status()["version"],0,"fresh disposable database required")
        def migrate(_):
            try:return migrator.migrate(expected_version=0,execute=True)["version"]
            except MigrationConflict:return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(migrate,range(2)))
        self.assertCountEqual(results,[18,"conflict"])
        self.assertEqual(migrator.status()["version"],18)
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",("t","p"))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",("other","p","u","writer"))
        with self.assertRaises(RuntimeError):
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",("t","rollback"))
                raise RuntimeError("rollback")
        with database.transaction(read_only=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0],1)
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.applications VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                         ("t","p","app","Test","codex","stdio","enabled","operator","now"))
            conn.execute("INSERT INTO uai_persistence.knowledge_namespaces VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                         ("t","p","private","private","app","service",1,1,1))
            conn.execute("INSERT INTO uai_persistence.knowledge_namespaces VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                         ("t","p","shared","shared",None,None,1,1,1))
        with self.assertRaises(psycopg.errors.ForeignKeyViolation):
            with database.transaction() as conn:
                conn.execute("""INSERT INTO uai_persistence.knowledge_grants
                    (tenant_id,project_id,namespace_id,principal_id,role,revision)
                    VALUES (%s,%s,%s,%s,%s,%s)""",("t","p","private","other","viewer",1))
        with self.assertRaises(psycopg.errors.UniqueViolation):
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.knowledge_namespaces VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                             ("t","p","duplicate","shared",None,None,1,1,1))
        # The explicit integration environment must install a trusted pgvector package.
        with database.transaction(read_only=True) as conn:
            row=conn.execute("SELECT uai_persistence.cosine_distance(CAST(%s AS uai_persistence.vector),CAST(%s AS uai_persistence.vector))",("[1,0]","[0,1]")).fetchone()
            self.assertAlmostEqual(row[0],1.0)
        # Dedicated CI-only opt-in: create restricted roles in the disposable
        # cluster. Never attempt to create roles on a caller's normal database.
        if os.environ.get("UAI_TEST_POSTGRES_RUNTIME_ROLES") == "1":
            self._runtime_checks(database,dsn,target)
        # Intentionally no automatic DROP; operator disposes of dedicated database.

    def _runtime_checks(self,database,dsn,target):
        import psycopg
        import secrets
        from psycopg import sql
        from psycopg.conninfo import make_conninfo
        from platform_core.context_store import Principal, AccessDenied, Conflict, NotFound
        from platform_core.model_gateway import LocalModelTarget
        from platform_core.postgres_context_store import PostgresContextStore
        from platform_core.postgres_deployment_registry import DeploymentAdmin, PostgresDeploymentRegistry
        from platform_core.postgres_runtime_role import (
            ContextRuntimeRole, RegistryRuntimeRole, KnowledgeRuntimeRole,
            PromotionRuntimeRole, IngestionRuntimeRole, OrganizationRuntimeRole,
            DocumentRuntimeRole, SemanticRuntimeRole, TaskIntentRuntimeRole, ExecutionAdmissionRuntimeRole, ExecutionAttemptRuntimeRole, OutboxRuntimeRole, LocalDispatchRuntimeRole, ExternalActionRuntimeRole, CredentialActionRuntimeRole, ProjectAdminRuntimeRole, MembershipAdminRuntimeRole, ApplicationAdminRuntimeRole, IdentityAdminRuntimeRole, PolicyAdminRuntimeRole, PolicyExpansionRuntimeRole, DocumentGovernanceRuntimeRole, ManagementDashboardRuntimeRole,
        )

        self.assertEqual((target.database,target.role),("uai_ci_test","uai_ci_owner"),
                         "role creation requires the dedicated CI database")
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','writer','writer'),('t','p','viewer','viewer')")
        roles={}
        role_dsns={}
        for name,profile in (
            ("context",ContextRuntimeRole),("registry",RegistryRuntimeRole),
            ("knowledge",KnowledgeRuntimeRole),("promotion",PromotionRuntimeRole),
            ("ingest",IngestionRuntimeRole),("organization",OrganizationRuntimeRole),
            ("document",DocumentRuntimeRole),("semantic",SemanticRuntimeRole),
            ("intent",TaskIntentRuntimeRole),("execution",ExecutionAdmissionRuntimeRole),("attempt",ExecutionAttemptRuntimeRole),("outbox",OutboxRuntimeRole),("dispatch",LocalDispatchRuntimeRole),("external",ExternalActionRuntimeRole),("broker",CredentialActionRuntimeRole),("project-admin",ProjectAdminRuntimeRole),("membership-admin",MembershipAdminRuntimeRole),("application-admin",ApplicationAdminRuntimeRole),("identity-admin",IdentityAdminRuntimeRole),("policy-admin",PolicyAdminRuntimeRole),("policy-expansion",PolicyExpansionRuntimeRole),("document-governance",DocumentGovernanceRuntimeRole),("management-dashboard",ManagementDashboardRuntimeRole),
        ):
            role="uai_ci_"+name
            password=secrets.token_hex(24)
            with database.transaction() as conn:
                conn.execute(sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD {}").format(
                    sql.Identifier(role),sql.Literal(password)))
            grants=profile(database,role)
            self.assertFalse(grants.configure()["verified"])
            self.assertTrue(grants.configure(execute=True)["verified"])
            self.assertTrue(grants.configure()["verified"])
            runtime_dsn=make_conninfo(dsn,user=role,password=password)
            role_dsns[name]=runtime_dsn
            roles[name]=PostgresDatabase(PostgresTarget(target.database,role),
                lambda value=runtime_dsn:psycopg.connect(value,autocommit=True))
        # Self-inspection runs with actual restricted connections, not owner grants.
        for name,profile in (("context",ContextRuntimeRole),("document",DocumentRuntimeRole),
                ("knowledge",KnowledgeRuntimeRole),("promotion",PromotionRuntimeRole),
                ("ingest",IngestionRuntimeRole),("organization",OrganizationRuntimeRole),
                ("semantic",SemanticRuntimeRole),("intent",TaskIntentRuntimeRole),
                ("registry",RegistryRuntimeRole),("execution",ExecutionAdmissionRuntimeRole),
                ("attempt",ExecutionAttemptRuntimeRole),("dispatch",LocalDispatchRuntimeRole),
                ("outbox",OutboxRuntimeRole),("broker",CredentialActionRuntimeRole),("project-admin",ProjectAdminRuntimeRole),("membership-admin",MembershipAdminRuntimeRole),("application-admin",ApplicationAdminRuntimeRole),("identity-admin",IdentityAdminRuntimeRole),("policy-admin",PolicyAdminRuntimeRole),("policy-expansion",PolicyExpansionRuntimeRole),("document-governance",DocumentGovernanceRuntimeRole),("management-dashboard",ManagementDashboardRuntimeRole)):
            runtime=roles[name]
            self.assertTrue(profile(runtime,runtime.target.role,runtime_only=True).verify_runtime()["verified"])
        from platform_core.postgres_runtime_role import RuntimeRoleError
        from platform_core.native_deployment import NativeEndpoint, NativeDeployment
        check=ContextRuntimeRole(roles["context"],roles["context"].target.role,runtime_only=True)
        with database.transaction() as conn:
            conn.execute("GRANT DELETE ON uai_persistence.contexts TO uai_ci_context")
        try:
            with self.assertRaises(RuntimeRoleError):
                check.verify_runtime()
        finally:
            with database.transaction() as conn:
                conn.execute("REVOKE DELETE ON uai_persistence.contexts FROM uai_ci_context")
        self.assertTrue(check.verify_runtime()["verified"])
        # A mismatched configured endpoint must fail closed.
        preflight=NativeDeployment(NativeEndpoint("production.invalid"),{"context":roles["context"]})
        from platform_core.postgres_persistence import PersistenceError
        with self.assertRaises(PersistenceError):
            preflight.verify_runtime()
        print("Native deployment: actual restricted runtime role self-inspection and grant drift denial verified")
        writer,viewer=Principal("t","writer"),Principal("t","viewer")
        store=PostgresContextStore(roles["context"])
        first=store.publish(writer,"p","CI example","pinned body")
        ident=first["context_id"]
        self.assertEqual(store.get(viewer,"p",ident),first)
        with self.assertRaises(AccessDenied):
            store.publish(viewer,"p","denied","body")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["context"].transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.context_revisions")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["context"].transaction(read_only=True) as conn:
                conn.execute("SELECT * FROM uai_persistence.model_deployments")

        admin=DeploymentAdmin(database)
        admin.provision_model("t","p","model",LocalModelTarget("fixture:tag","a"*64,512))
        admin.provision_agent("t","p","agent","model",["text.generate"])
        registry=PostgresDeploymentRegistry(roles["registry"])
        bound=registry.resolve(writer,"p","agent",["text.generate"],execute=True)
        self.assertEqual(bound["model"]["digest"],"a"*64)
        with self.assertRaises(AccessDenied):
            registry.resolve(viewer,"p","agent",["text.generate"],execute=True)
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["registry"].transaction() as conn:
                conn.execute("UPDATE uai_persistence.agents SET enabled=0")
        admin.set_model_enabled("t","p","model",False,expected_revision=1)
        with self.assertRaises(NotFound):
            registry.resolve(writer,"p","agent",["text.generate"])
        admin.set_model_enabled("t","p","model",True,expected_revision=2)
        with self.assertRaises(Conflict):
            registry.resolve(writer,"p","agent",["text.generate"],expected_binding=bound["binding"])

        from platform_core.postgres_execution_admission import ExecutionBudgetAdmin, PostgresExecutionAdmission
        from platform_core.postgres_task_intents import PostgresTaskIntentStore
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','reviewer','writer'),('t','p','worker','writer')")
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','writer',2,'human'),('t','reviewer',2,'human'),('t','worker',2,'service')")
        reviewer,worker=Principal("t","reviewer"),Principal("t","worker")
        if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
            import asyncio
            from native_deployment_tls_fixture import verify_native_deployment_tls
            asyncio.run(verify_native_deployment_tls(self,database,dsn,roles,role_dsns,writer))
        intents=PostgresTaskIntentStore(roles["intent"])
        task=intents.submit(writer,"p","agent","summarize","ci-admit",["text.generate"],
                            [dict(context_id=ident,version=1)],max_tokens=256)
        intents.decide(reviewer,"p",task["task_id"],True,expected_revision=1,binding=task["binding"])
        ExecutionBudgetAdmin(database).provision("t","p",512)
        admission=PostgresExecutionAdmission(roles["execution"])
        preview=admission.preview(reviewer,"p",task["task_id"],"worker")
        admission.approve(reviewer,"p",task["task_id"],"worker",binding=preview["binding"],consent=True)
        claim=admission.claim(worker,"p",task["task_id"],binding=preview["binding"])
        self.assertFalse(claim["dispatch_enabled"])
        with self.assertRaises(Conflict):
            admission.claim(worker,"p",task["task_id"],binding=preview["binding"])
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["execution"].transaction() as conn:
                conn.execute("UPDATE uai_persistence.execution_budgets SET token_limit=100000")

        from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
        attempts=PostgresExecutionAttempts(roles["attempt"])
        action=attempts.start(worker,"p",task["task_id"],claim["claim_id"],"text.generate")
        outcome=attempts.finish(worker,"p",task["task_id"],claim["claim_id"],action["attempt_id"],
            action_binding=action["action_binding"],result="fixture result",reported_tokens=4)
        self.assertEqual(outcome["status"],"completed")
        self.assertEqual(attempts.get(viewer,"p",task["task_id"])["outcome"]["result"],"fixture result")
        with self.assertRaises(Conflict):
            attempts.start(worker,"p",task["task_id"],claim["claim_id"],"text.generate")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["attempt"].transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.execution_claims")

        from platform_core.postgres_execution_outbox import PostgresExecutionOutbox
        outbox=PostgresExecutionOutbox(roles["outbox"])
        seen=set()
        for _ in range(6):
            delivery=outbox.claim(worker,"p")
            self.assertIsNotNone(delivery)
            event=delivery["event"]
            self.assertEqual(event["task_id"],task["task_id"])
            self.assertNotIn("result",event)
            seen.add(event["kind"])
            self.assertEqual(outbox.finish(worker,"p",event["event_id"],delivery["token"],acknowledged=True),"acknowledged")
            with self.assertRaises(Conflict):
                outbox.finish(worker,"p",event["event_id"],delivery["token"],acknowledged=True)
        self.assertEqual(seen,{"intent.approval","intent.approved","execution.admitted",
                              "execution.claimed","execution.started","execution.completed"})
        self.assertIsNone(outbox.claim(worker,"p"))
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["outbox"].transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.execution_outbox")
        # Trigger insertion must roll back with the source operation.
        with self.assertRaises(RuntimeError):
            with database.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.task_intent_events (tenant_id,project_id,task_id,revision,event_id,status,actor_id,created_at) VALUES ('t','p',%s,3,'ci-rollback-cancel','cancelled','writer','2026-01-01')",(task["task_id"],))
                raise RuntimeError("rollback fixture")
        self.assertIsNone(outbox.claim(worker,"p"))

        import asyncio
        from platform_core.postgres_local_dispatch import PostgresLocalDispatch
        live=os.environ.get("UAI_TEST_POSTGRES_LIVE_MODEL")=="1"
        target=LocalModelTarget(os.environ["UAIP_INJECTION_MODEL"],os.environ["UAIP_INJECTION_MODEL_DIGEST"],64) if live else LocalModelTarget("fixture:tag","a"*64,64)
        admin.provision_model("t","p","dispatch-model",target)
        admin.provision_agent("t","p","dispatch-agent","dispatch-model",["text.generate"])
        second=intents.submit(writer,"p","dispatch-agent","Write a short summary of the context.","ci-dispatch",["text.generate"],
            [dict(context_id=ident,version=1)],max_tokens=64,max_runtime_seconds=90)
        intents.decide(reviewer,"p",second["task_id"],True,expected_revision=1,binding=second["binding"])
        preview=admission.preview(reviewer,"p",second["task_id"],"worker")
        admission.approve(reviewer,"p",second["task_id"],"worker",binding=preview["binding"],consent=True)
        claimed=admission.claim(worker,"p",second["task_id"],binding=preview["binding"])
        class FixtureClient:
            async def complete(self,target,messages,max_tokens):
                return {"text":"fixture dispatch","usage":{"prompt_tokens":20,"completion_tokens":4}}
        dispatch=PostgresLocalDispatch(roles["dispatch"],client=None if live else FixtureClient())
        preview=dispatch.preview(reviewer,"p",second["task_id"],claimed["claim_id"])
        with self.assertRaises(AccessDenied):
            asyncio.run(dispatch.run(worker,"p",second["task_id"],claimed["claim_id"],dispatch_binding=preview["dispatch_binding"]))
        dispatch.approve(reviewer,"p",second["task_id"],claimed["claim_id"],dispatch_binding=preview["dispatch_binding"],consent=True)
        result=asyncio.run(dispatch.run(worker,"p",second["task_id"],claimed["claim_id"],dispatch_binding=preview["dispatch_binding"]))
        self.assertEqual(result["status"],"completed")
        self.assertEqual(result["trust_level"],"untrusted")
        self.assertTrue(result["result"].strip())
        self.assertLessEqual(result["reported_tokens"],64)
        self.assertEqual(attempts.get(viewer,"p",second["task_id"])["outcome"]["result"],result["result"])
        if live:
            print("Native PostgreSQL local Ollama dispatch: approved inference and durable result verified")

        from platform_core.postgres_approved_actions import PostgresApprovedActions, HandlerBinding
        class EffectFixture:
            calls=0
            def validate(self,payload):
                if payload!={"message":"fixture"}:
                    raise ValueError("unexpected fixture payload")
            async def execute(self,payload):
                self.calls+=1
                return {"receipt":"fixture"}
        handler=EffectFixture()
        actions=PostgresApprovedActions(roles["external"],{("t","p","fixture"):
            HandlerBinding("disposable fixture","b"*64,handler)})
        requested=actions.submit(writer,"p","fixture",{"message":"fixture"},"ci-action")
        aid=requested["action_id"]
        approval=actions.preview(reviewer,"p",aid,"worker")["approval_binding"]
        with self.assertRaises(AccessDenied):
            asyncio.run(actions.run(worker,"p",aid,approval_binding=approval))
        actions.decide(reviewer,"p",aid,"worker",approval_binding=approval,approved=True)
        self.assertEqual(asyncio.run(actions.run(worker,"p",aid,approval_binding=approval))["status"],"completed")
        self.assertEqual(actions.get(viewer,"p",aid)["result"],{"receipt":"fixture"})
        with self.assertRaises(Conflict):
            asyncio.run(actions.run(worker,"p",aid,approval_binding=approval))
        self.assertEqual(handler.calls,1)
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["external"].transaction() as conn:
                conn.execute("UPDATE uai_persistence.external_action_outcomes SET status='unknown'")

        import httpx
        from platform_core.credential_broker import CredentialMaterial
        from platform_core.postgres_credential_broker import ConnectorCredentialAdmin, PostgresBrokeredActions, brokered_binding
        class Provider:
            calls=0
            def validate_reference(self,reference):
                if reference!="uaip/fixture":
                    raise ValueError("invalid test reference")
            async def read(self,reference):
                self.calls+=1
                return CredentialMaterial("fixture-connector-secret",1)
        provider=Provider()
        providers={"fixture":provider}
        admin=ConnectorCredentialAdmin(database,providers)
        descriptor=admin.provision("t","p","github","github.create","github","owner/repo","fixture","uaip/fixture",material_version=1)
        effects=[]
        def endpoint(request):
            effects.append((request.method,str(request.url)))
            if request.headers["authorization"]!="Bearer fixture-connector-secret":
                raise AssertionError("wrong fixture credential")
            return httpx.Response(201,json={"number":1})
        broker=PostgresBrokeredActions(roles["broker"],{("t","p","github.create"):
            brokered_binding(descriptor,transport=httpx.MockTransport(endpoint))},providers)
        action=broker.submit(writer,"p","github.create",{"operation":"create_issue","title":"Fixture","body":"Reviewed"},"ci-credential")
        action_id=action["action_id"]
        approval=broker.preview(reviewer,"p",action_id,"worker")["approval_binding"]
        with self.assertRaises(AccessDenied):
            asyncio.run(broker.run(worker,"p",action_id,approval_binding=approval))
        self.assertEqual(provider.calls,0)
        broker.decide(reviewer,"p",action_id,"worker",approval_binding=approval,approved=True)
        result=asyncio.run(broker.run(worker,"p",action_id,approval_binding=approval))
        self.assertEqual(result["result"]["number"],1)
        self.assertEqual(effects,[("POST","https://api.github.com/repos/owner/repo/issues")])
        self.assertEqual(provider.calls,1)
        with self.assertRaises(Conflict):
            asyncio.run(broker.run(worker,"p",action_id,approval_binding=approval))
        with roles["broker"].transaction(read_only=True) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.connector_credential_uses").fetchone()[0],1)
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["broker"].transaction() as conn:
                conn.execute("UPDATE uai_persistence.connector_credentials SET enabled=0")

        from platform_core.postgres_document_store import PostgresHandoffStore
        from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','service','writer')")
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','service',2,'service')")
        service=Principal("t","service")
        knowledge=PostgresKnowledgeStore(roles["ingest"])
        handoff=PostgresHandoffStore(roles["document"]).create(writer,"p","Handoff summary","reviewed instructions",
            [dict(context_id=ident,version=1)])
        h=knowledge.ingest_handoff(service,"p","private",handoff["handoff_id"],"ci-handoff",consent=True)
        self.assertEqual(h["source"]["kind"],"handoff")
        self.assertEqual(h["content"],"reviewed instructions")
        r=knowledge.ingest_task_result(service,"p","private",task["task_id"],"ci-result",consent=True)
        self.assertEqual(r["source"]["kind"],"task")
        self.assertEqual(r["content"],"fixture result")
        reader=PostgresKnowledgeStore(roles["knowledge"])
        self.assertEqual(reader.get(service,"p","private",r["knowledge_id"])["content"],"fixture result")
        with self.assertRaises(AccessDenied):
            reader.get(worker,"p","private",r["knowledge_id"])
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with roles["knowledge"].transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.knowledge_derived_sources")
        intents.cancel(writer,"p",task["task_id"],expected_revision=2)
        with self.assertRaises(NotFound):
            reader.get(service,"p","private",r["knowledge_id"])
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',%s,3,1)",(ident,))
        with self.assertRaises(NotFound):
            reader.get(service,"p","private",h["knowledge_id"])

        # Logical recovery verification runs against the complete disposable schema.
        from platform_core.postgres_recovery_verification import (
            capture_manifest, verify_manifest, RecoveryVerificationError)
        key = b"r" * 32
        manifest = capture_manifest(database, expected_version=18, key=key)
        self.assertEqual(verify_manifest(database, manifest, key=key), manifest)
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('recovery-ci','changed')")
        with self.assertRaises(RecoveryVerificationError):
            verify_manifest(database, manifest, key=key)
        with database.transaction() as conn:
            conn.execute("DELETE FROM uai_persistence.projects WHERE tenant_id='recovery-ci' AND project_id='changed'")
        self.assertEqual(verify_manifest(database, manifest, key=key), manifest)


        # Only the dedicated hosted PostgreSQL fixture has this pinned Docker
        # container. No database creation against caller-supplied environments.
        if not live and os.environ.get("GITHUB_ACTIONS") == "true":
            self._backup_roundtrip(database, dsn)
        if os.environ.get("UAI_TEST_POSTGRES_LIVE_VAULT")=="1":
            asyncio.run(self._live_vault_broker(database,roles["broker"],writer,reviewer,worker))
        if os.environ.get("UAI_TEST_POSTGRES_NATIVE_HTTP")=="1":
            asyncio.run(self._native_http_checks(database,roles,writer,reviewer,worker))
            asyncio.run(self._native_knowledge_http_checks(database,roles,writer,reviewer,worker))
            asyncio.run(self._native_workload_http_checks(database,roles,reviewer,worker))
            asyncio.run(self._native_discovery_ingestion_checks(database,roles,role_dsns,writer,reviewer,worker,second["task_id"],task["task_id"]))
            asyncio.run(self._native_organization_http_checks(database,roles,role_dsns,writer,reviewer))
            asyncio.run(self._native_mcp_stdio_checks(database,roles,role_dsns,writer,reviewer))
            asyncio.run(self._native_remote_mcp_checks(database,roles,writer,reviewer))
            from native_mcp_tls_fixture import verify_native_network_tls
            asyncio.run(verify_native_network_tls(self,database,roles,writer))
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
                from native_supervised_mcp_fixture import verify_supervised_mcp
                asyncio.run(verify_supervised_mcp(self,database,dsn,role_dsns,writer))
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
                from native_workload_service_fixture import verify_supervised_workload
                asyncio.run(verify_supervised_workload(self,database,dsn,role_dsns))
            from native_task_api_fixture import verify_native_task_api
            asyncio.run(verify_native_task_api(self,database,roles,writer,reviewer,worker))
            from native_token_accounting_rehearsal import verify_token_accounting_candidate
            verify_token_accounting_candidate(self,database,roles)
            if not live and os.environ.get("GITHUB_ACTIONS") == "true":
                from native_v19_backup_rehearsal import verify_v19_archive_rehearsal
                verify_v19_archive_rehearsal(self,database,dsn,role_dsns)
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
                from native_supervised_task_fixture import verify_supervised_task
                asyncio.run(verify_supervised_task(self,database,dsn,roles,role_dsns,writer,reviewer,worker))
            from native_action_api_fixture import verify_native_action_api
            asyncio.run(verify_native_action_api(self,database,roles,writer,reviewer,worker))
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1" and os.environ.get("UAI_TEST_POSTGRES_LIVE_VAULT")=="1":
                from native_supervised_action_fixture import verify_supervised_action
                asyncio.run(verify_supervised_action(self,database,dsn,role_dsns,writer,reviewer,worker))
            from native_outbox_api_fixture import verify_native_outbox_api
            asyncio.run(verify_native_outbox_api(self,database,roles,writer,worker))
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
                from native_supervised_event_fixture import verify_supervised_events
                asyncio.run(verify_supervised_events(self,database,dsn,roles,role_dsns,writer))
            from native_end_to_end_fixture import verify_native_end_to_end
            asyncio.run(verify_native_end_to_end(self,database,roles,role_dsns,writer,reviewer,worker))
            if os.environ.get("UAI_TEST_POSTGRES_NATIVE_CODEX")=="1":
                from native_codex_host_fixture import verify_native_codex_host
                verify_native_codex_host(self,database,roles,role_dsns,writer,reviewer)
            if os.environ.get("UAI_TEST_POSTGRES_TLS")=="1":
                from native_project_admin_fixture import verify_project_admin
                asyncio.run(verify_project_admin(self,database,dsn,roles,role_dsns))
                from native_membership_admin_fixture import verify_membership_admin
                asyncio.run(verify_membership_admin(self,database,dsn,roles,role_dsns))
                from native_application_admin_fixture import verify_application_admin
                asyncio.run(verify_application_admin(self,database,dsn,roles,role_dsns))
                from native_identity_admin_fixture import verify_identity_admin
                asyncio.run(verify_identity_admin(self,database,dsn,roles,role_dsns))
                from native_policy_admin_fixture import verify_policy_admin
                asyncio.run(verify_policy_admin(self,database,dsn,roles,role_dsns))
                from native_policy_expansion_fixture import verify_policy_expansion
                asyncio.run(verify_policy_expansion(self,database,dsn,roles,role_dsns))
                from native_document_governance_fixture import verify_document_governance
                asyncio.run(verify_document_governance(self,database,dsn,roles,role_dsns))
                from native_management_dashboard_fixture import verify_management_dashboard
                asyncio.run(verify_management_dashboard(self,database,dsn,roles,role_dsns))

            # Last native runtime-role scenario: separate disposable project,
            # genuinely overlapping serializable claims on disjoint graph pins.
            from native_workflow_project_fence_fixture import verify_project_claim_race
            verify_project_claim_race(self,database,roles)

    async def _native_remote_mcp_checks(self,database,roles,writer,reviewer):
        import json
        import tempfile
        import time
        from pathlib import Path
        from urllib.parse import parse_qs
        import httpx
        from mcp import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_api import NativeHumanBindings
        from platform_core.postgres_workload_api import NativeServiceBindings
        from platform_core.postgres_remote_mcp import create_native_remote_app
        from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
        from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer

        project="mcp-http-native"
        service=Principal("t","mcp-http-service")
        other=Principal("http-other","other")
        with database.transaction() as conn:
            for tenant in ("t","http-other"):
                conn.execute("INSERT INTO uai_persistence.projects VALUES (%s,%s)",(tenant,project))
            for actor,role in ((writer,"writer"),(reviewer,"viewer"),(service,"writer"),(other,"writer")):
                conn.execute("INSERT INTO uai_persistence.memberships VALUES (%s,%s,%s,%s)",
                    (actor.tenant_id,project,actor.user_id,role))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(service.user_id,))
            conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'mcp-http-app','Remote fixture','codex','streamable-http','enabled','writer','now')",(project,))
        admin=KnowledgeNamespaceAdmin(database)
        shared=admin.provision("t",project,classification="internal")
        private=admin.provision("t",project,classification="internal",application_id="mcp-http-app",
                                service_principal=service.user_id)
        for actor,role in ((writer,"writer"),(reviewer,"viewer"),(service,"writer")):
            admin.set_grant("t",project,shared,actor.user_id,role,expected_revision=0)
        issuer="https://issuer.example"
        resource="https://native-mcp.example/mcp"
        scopes="mcp project.read context.read context.write artifact.read artifact.write handoff.read handoff.write knowledge.read knowledge.write knowledge.share knowledge.ingest"
        tokens={"writer":("writer-sub",scopes),"reviewer":("reviewer-sub",scopes),
                "other":("other-sub",scopes),"service":("service-sub",scopes),
                "read-only":("writer-sub","mcp context.read"),
                "ingest-only":("service-sub","mcp knowledge.ingest"),
                "write-only":("service-sub","mcp knowledge.write")}
        class Stream(httpx.AsyncByteStream):
            def __init__(self,data):
                self.data=data
            async def __aiter__(self):
                yield self.data
        def introspect(request):
            token=parse_qs(request.content.decode()).get("token",[""])[0]
            match=tokens.get(token)
            claims={"active":False} if match is None else {
                "active":True,"iss":issuer,"sub":match[0],"aud":resource,
                "scope":match[1],"token_type":"Bearer","exp":time.time()+3600}
            return httpx.Response(200,stream=Stream(json.dumps(claims).encode()))
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience=resource,required_scope="mcp"),
            transport=httpx.MockTransport(introspect))
        mappings={(issuer,"writer-sub"):writer,(issuer,"reviewer-sub"):reviewer,
                  (issuer,"other-sub"):other,(issuer,"service-sub"):service}
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            uri="spiffe://fixture.example/native-mcp"
            registry.provision("e"*64,uri,"t",service.user_id)
            peer=VerifiedPeer("e"*64,(uri,),time.time()-60,time.time()+3600)
            targets=tuple(roles[name] for name in ("context","document","knowledge","promotion"))
            from platform_core.semantic_memory import EmbeddingUnavailable
            class Embedder:
                fingerprint="native-mcp-semantic-fixture-v1"
                calls=0
                unavailable=False
                def embed(self,texts):
                    self.calls+=1
                    if self.unavailable:
                        raise EmbeddingUnavailable("private runtime detail")
                    return [[1.0,0.0] if "shared" in text else [0.0,1.0] for text in texts]
            embedder=Embedder()
            options=dict(audit_store=audit,resource_url=resource,issuer_url=issuer,
                         allowed_hosts=["native-mcp.example"],allowed_origins=[],
                         semantic_database=roles["semantic"],embedder=embedder)
            human=create_native_remote_app(*targets,NativeHumanBindings(mappings),verifier,**options)
            workload=create_native_remote_app(*targets,NativeServiceBindings(mappings),verifier,
                                               workloads=registry,ingestion_database=roles["ingest"],**options)
            async def adapter(scope,receive,send):
                await workload({**scope,"uaip.verified_peer":peer},receive,send)
            def client(app,token):
                return httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://native-mcp.example",
                                         headers={"Authorization":"Bearer "+token})
            async def call(session,name,args):
                result=await session.call_tool(name,args)
                self.assertFalse(result.isError,result.content)
                return result.structuredContent
            async with human.router.lifespan_context(human),workload.router.lifespan_context(workload):
                async with client(human,"writer") as http, client(human,"other") as other_http:
                    metadata=await http.get("/.well-known/oauth-protected-resource/mcp")
                    self.assertEqual(metadata.json()["resource"],resource)
                    self.assertEqual((await http.get("/mcp",headers={"Host":"unexpected.example"})).status_code,421)
                    self.assertEqual((await http.get("/mcp",headers={"Origin":"https://unexpected.example"})).status_code,403)
                    async with client(human,"read-only") as limited:
                        denied=await limited.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/call",
                            "params":{"name":"context_publish","arguments":{}}},
                            headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(denied.status_code,403)
                        self.assertIn("context.write",denied.headers["www-authenticate"])
                    async with client(human,"service") as denied:
                        self.assertEqual((await denied.get("/mcp")).status_code,403)
                    async with streamable_http_client(resource,http_client=http) as (ar,aw,_), \
                            streamable_http_client(resource,http_client=other_http) as (br,bw,_):
                        async with ClientSession(ar,aw) as alice, ClientSession(br,bw) as bob:
                            await alice.initialize()
                            await bob.initialize()
                            tools=await alice.list_tools()
                            self.assertNotIn("knowledge_promote_request",{tool.name for tool in tools.tools})
                            self.assertNotIn("knowledge_ingest",{tool.name for tool in tools.tools})
                            self.assertNotIn("knowledge_org_get",{tool.name for tool in tools.tools})
                            for tool in tools.tools:
                                self.assertTrue({"tenant","user","principal"}.isdisjoint(tool.inputSchema.get("properties",{})))
                            first=await call(alice,"context_publish",{"project_id":project,"summary":"Remote exchange","content":"human body"})
                            second=await call(bob,"context_publish",{"project_id":project,"summary":"Other tenant","content":"other body"})
                            cid=first["context_id"]
                            self.assertEqual(first["tenant_id"],"t")
                            self.assertEqual(second["tenant_id"],"http-other")
                            self.assertTrue((await bob.call_tool("context_get",{"project_id":project,"context_id":cid})).isError)
                            artifact=await call(alice,"artifact_publish",{"project_id":project,"title":"Remote bytes","content_base64":"aGVsbG8="})
                            handoff=await call(alice,"handoff_create",{"project_id":project,"summary":"Remote handoff",
                                "instructions":"Review pinned input","context_refs":[{"context_id":cid,"version":1}]})
                            item=await call(alice,"knowledge_publish",{"project_id":project,"namespace_id":shared,
                                "title":"Remote knowledge","content":"shared body","request_key":"remote-native-shared"})
                            index_args={"project_id":project,"namespace_id":shared,"knowledge_id":item["knowledge_id"]}
                            query_args={"project_id":project,"namespace_id":shared,"query":"shared"}
                            self.assertEqual((await call(alice,"knowledge_semantic_index",index_args))["version"],1)
                            self.assertEqual((await call(alice,"knowledge_semantic_search",query_args))["items"][0]["knowledge_id"],item["knowledge_id"])
                            before=embedder.calls
                            self.assertTrue((await bob.call_tool("knowledge_semantic_search",query_args)).isError)
                            self.assertEqual(embedder.calls,before)
                            http.headers["Authorization"]="Bearer reviewer"
                            hybrid=await call(alice,"knowledge_semantic_search",{**query_args,"mode":"hybrid"})
                            self.assertEqual(hybrid["items"][0]["knowledge_id"],item["knowledge_id"])
                            self.assertNotIn("content",hybrid["items"][0])
                            before=embedder.calls
                            self.assertTrue((await alice.call_tool("knowledge_semantic_index",index_args)).isError)
                            self.assertEqual(embedder.calls,before)
                            embedder.unavailable=True
                            failed=await alice.call_tool("knowledge_semantic_search",query_args)
                            self.assertTrue(failed.isError)
                            self.assertNotIn("private runtime detail",str(failed.content))
                            embedder.unavailable=False
                            self.assertEqual((await call(alice,"context_get",{"project_id":project,"context_id":cid}))["content"],"human body")
                            self.assertEqual((await call(alice,"artifact_get",{"project_id":project,"artifact_id":artifact["artifact_id"]}))["content_base64"],"aGVsbG8=")
                            self.assertEqual((await call(alice,"handoff_get",{"project_id":project,"handoff_id":handoff["handoff_id"]}))["context_refs"],
                                [{"context_id":cid,"version":1}])
                            self.assertEqual((await call(alice,"knowledge_get",{"project_id":project,"namespace_id":shared,
                                "knowledge_id":item["knowledge_id"]}))["content"],"shared body")
                            self.assertTrue((await alice.call_tool("context_publish",{"project_id":project,"summary":"denied","content":"viewer"})).isError)
                            http.headers["Authorization"]="Bearer other"
                            self.assertTrue((await alice.call_tool("context_get",{"project_id":project,"context_id":cid})).isError)
                            self.assertEqual((await call(alice,"context_get",{"project_id":project,"context_id":second["context_id"]}))["content"],"other body")
                            http.headers["Authorization"]="Bearer reviewer"
                            with database.transaction() as conn:
                                conn.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",(project,reviewer.user_id))
                            self.assertTrue((await alice.call_tool("context_get",{"project_id":project,"context_id":cid})).isError)
                            before=embedder.calls
                            self.assertTrue((await alice.call_tool("knowledge_semantic_search",query_args)).isError)
                            self.assertEqual(embedder.calls,before)
                async with client(workload,"service") as missing:
                    self.assertEqual((await missing.get("/mcp",headers={"X-Client-Cert":"e"*64})).status_code,401)
                async with client(adapter,"writer") as mismatch:
                    self.assertEqual((await mismatch.get("/mcp")).status_code,403)
                for token in ("ingest-only","write-only"):
                    async with client(adapter,token) as limited:
                        denied=await limited.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/call",
                            "params":{"name":"knowledge_ingest","arguments":{}}},
                            headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(denied.status_code,403)
                        self.assertIn("knowledge.ingest",denied.headers["www-authenticate"])
                        self.assertIn("knowledge.write",denied.headers["www-authenticate"])
                async with client(adapter,"service") as http:
                    meta=await http.get("/.well-known/oauth-protected-resource/mcp")
                    self.assertIn("knowledge.ingest",meta.json()["scopes_supported"])
                    async with streamable_http_client(resource,http_client=http) as (read,write,_):
                        async with ClientSession(read,write) as session:
                            await session.initialize()
                            namespaces=await call(session,"knowledge_namespaces",{"project_id":project})
                            self.assertEqual({row["namespace_id"] for row in namespaces["items"]},{private,shared})
                            item=await call(session,"knowledge_publish",{"project_id":project,"namespace_id":private,
                                "title":"Remote private","content":"private body","request_key":"remote-native-private"})
                            imported_args={"project_id":project,"namespace_id":private,"kind":"context",
                                "source_id":cid,"source_version":1,"request_key":"remote-native-ingest","consent":True}
                            self.assertTrue((await session.call_tool("knowledge_ingest",{**imported_args,"consent":False})).isError)
                            self.assertTrue((await session.call_tool("knowledge_ingest",{**imported_args,"namespace_id":shared})).isError)
                            self.assertTrue((await session.call_tool("knowledge_ingest",{**imported_args,"source_id":second["context_id"]})).isError)
                            imported=await call(session,"knowledge_ingest",imported_args)
                            self.assertEqual(imported["content"],"human body")
                            self.assertEqual(imported["source"]["kind"],"context")
                            self.assertEqual(await call(session,"knowledge_ingest",imported_args),imported)
                            self.assertTrue((await session.call_tool("knowledge_ingest",{**imported_args,"request_key":"remote-native-duplicate"})).isError)
                            hargs={**imported_args,"kind":"handoff","source_id":handoff["handoff_id"],"request_key":"remote-native-handoff"}
                            self.assertTrue((await session.call_tool("knowledge_ingest",{**hargs,"source_version":2})).isError)
                            h=await call(session,"knowledge_ingest",hargs)
                            self.assertEqual(h["content"],"Review pinned input")
                            self.assertEqual(h["source"]["kind"],"handoff")
                            private_args={"project_id":project,"namespace_id":private,"knowledge_id":item["knowledge_id"]}
                            self.assertEqual((await call(session,"knowledge_semantic_index",private_args))["version"],1)
                            private_query={"project_id":project,"namespace_id":private,"query":"private"}
                            self.assertEqual((await call(session,"knowledge_semantic_search",private_query))["items"][0]["knowledge_id"],item["knowledge_id"])
                            pending=await call(session,"knowledge_promote_request",{"project_id":project,
                                "source_namespace":private,"knowledge_id":item["knowledge_id"],"source_version":1,
                                "target_namespace":shared,"request_key":"remote-native-promotion"})
                            self.assertEqual(pending["status"],"pending")
                            self.assertTrue((await session.call_tool("knowledge_get",{"project_id":project,
                                "namespace_id":shared,"knowledge_id":pending["promotion_id"]})).isError)
                            with database.transaction() as conn:
                                conn.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND project_id=%s AND application_id='mcp-http-app'",(project,))
                            self.assertTrue((await session.call_tool("knowledge_get",{"project_id":project,
                                "namespace_id":private,"knowledge_id":item["knowledge_id"]})).isError)
                            self.assertTrue((await session.call_tool("knowledge_semantic_search",private_query)).isError)
                            self.assertTrue((await session.call_tool("knowledge_ingest",imported_args)).isError)
                    registry.set_enabled("e"*64,False)
                    self.assertEqual((await http.get("/mcp")).status_code,401)
            with audit._connect() as conn:
                rows=[dict(row) for row in conn.execute("SELECT * FROM security_events")]
                for forbidden in ("human body","private body","other body",cid):
                    self.assertNotIn(forbidden,json.dumps(rows))
        print("Native PostgreSQL remote MCP SDK sessions: OAuth scopes, request identity, shared exchange, workload isolation and revocation verified")

    async def _native_mcp_stdio_checks(self,database,roles,role_dsns,writer,reviewer):
        import json
        import sys
        from pathlib import Path
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
        from platform_core.context_store import Principal
        from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin

        project="mcp-native"
        service=Principal("t","mcp-service")
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
            for user,role in ((writer.user_id,"writer"),(reviewer.user_id,"viewer"),(service.user_id,"writer")):
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,%s)",(project,user,role))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t',%s,2,'service')",(service.user_id,))
            conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'mcp-app','MCP fixture','codex','stdio','enabled','writer','now')",(project,))
        admin=KnowledgeNamespaceAdmin(database)
        shared=admin.provision("t",project,classification="internal")
        private=admin.provision("t",project,classification="internal",
                                application_id="mcp-app",service_principal=service.user_id)
        for actor,role in ((writer,"writer"),(reviewer,"viewer"),(service,"writer")):
            admin.set_grant("t",project,shared,actor.user_id,role,expected_revision=0)

        def params(actor,subject_type):
            # Test-only process configuration. No passwords in argv or logs.
            config={"tenant":actor.tenant_id,"user":actor.user_id,"project":project,
                    "subject_type":subject_type,"roles":{
                        name:{"database":roles[name].target.database,"role":roles[name].target.role,
                              "dsn":role_dsns[name]} for name in ("context","document","knowledge","promotion","semantic","ingest")}}
            return StdioServerParameters(command=sys.executable,
                args=[str(Path(__file__).with_name("native_mcp_stdio_fixture.py"))],
                cwd=Path(__file__).resolve().parents[1],
                env={"UAI_NATIVE_MCP_TEST_CONFIG":json.dumps(config),
                     "PYTHONPATH":str(Path(__file__).resolve().parents[1])})
        async def call(client,name,args):
            result=await client.call_tool(name,args)
            self.assertFalse(result.isError,result.content)
            return result.structuredContent

        async with stdio_client(params(writer,"human")) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                tools=await client.list_tools()
                names={tool.name for tool in tools.tools}
                self.assertNotIn("knowledge_promote_request",names)
                self.assertNotIn("knowledge_ingest",names)
                self.assertNotIn("knowledge_org_get",names)
                for tool in tools.tools:
                    self.assertTrue({"tenant","user","project","principal","project_id"}.isdisjoint(
                        tool.inputSchema.get("properties",{})))
                first=await call(client,"context_publish",{"summary":"Native MCP exchange","content":"first revision"})
                cid=first["context_id"]
                await call(client,"context_publish",{"summary":"Native MCP exchange","content":"second revision",
                    "context_id":cid,"expected_version":1})
                self.assertTrue((await client.call_tool("context_publish",{"summary":"stale","content":"stale",
                    "context_id":cid,"expected_version":1})).isError)
                artifact=await call(client,"artifact_publish",{"title":"MCP bytes","content_base64":"aGVsbG8="})
                handoff=await call(client,"handoff_create",{"summary":"MCP handoff","instructions":"Review pinned input",
                    "context_refs":[{"context_id":cid,"version":1}]})
                item=await call(client,"knowledge_publish",{"namespace_id":shared,"title":"MCP knowledge",
                    "content":"shared content","request_key":"mcp-native-shared"})
                self.assertTrue((await client.call_tool("knowledge_get",{"namespace_id":private,
                    "knowledge_id":item["knowledge_id"]})).isError)
                indexed=await call(client,"knowledge_semantic_index",{"namespace_id":shared,"knowledge_id":item["knowledge_id"]})
                self.assertEqual(indexed["version"],1)
                self.assertEqual((await call(client,"knowledge_semantic_search",{"namespace_id":shared,"query":"shared"}))["items"][0]["knowledge_id"],item["knowledge_id"])
        # Separate actual SDK client and server process, same native persisted data.
        async with stdio_client(params(reviewer,"human")) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                self.assertEqual((await call(client,"context_get",{"context_id":cid,"version":1}))["content"],"first revision")
                self.assertEqual((await call(client,"context_get",{"context_id":cid}))["content"],"second revision")
                self.assertEqual((await call(client,"artifact_get",{"artifact_id":artifact["artifact_id"]}))["content_base64"],"aGVsbG8=")
                self.assertEqual((await call(client,"handoff_get",{"handoff_id":handoff["handoff_id"]}))["context_refs"],
                    [{"context_id":cid,"version":1}])
                self.assertEqual((await call(client,"knowledge_get",{"namespace_id":shared,
                    "knowledge_id":item["knowledge_id"]}))["content"],"shared content")
                hybrid=await call(client,"knowledge_semantic_search",{"namespace_id":shared,"query":"shared","mode":"hybrid"})
                self.assertEqual(hybrid["items"][0]["knowledge_id"],item["knowledge_id"])
                self.assertNotIn("content",hybrid["items"][0])
                self.assertTrue((await client.call_tool("knowledge_semantic_index",{"namespace_id":shared,"knowledge_id":item["knowledge_id"]})).isError)
                self.assertTrue((await client.call_tool("context_publish",{"summary":"denied","content":"viewer"})).isError)
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.memberships WHERE tenant_id='t' AND project_id=%s AND user_id=%s",
                                 (project,reviewer.user_id))
                self.assertTrue((await client.call_tool("context_get",{"context_id":cid})).isError)
                self.assertTrue((await client.call_tool("knowledge_semantic_search",{"namespace_id":shared,"query":"shared"})).isError)
        async with stdio_client(params(service,"service")) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                self.assertEqual({row["namespace_id"] for row in (await call(client,"knowledge_namespaces",{}))["items"]},
                                 {shared,private})
                private_item=await call(client,"knowledge_publish",{"namespace_id":private,"title":"MCP private",
                    "content":"private body","request_key":"mcp-native-private"})
                args={"namespace_id":private,"kind":"context","source_id":cid,"source_version":1,
                    "request_key":"stdio-native-ingest","consent":True}
                self.assertTrue((await client.call_tool("knowledge_ingest",{**args,"consent":False})).isError)
                imported=await call(client,"knowledge_ingest",args)
                self.assertEqual(imported["content"],"first revision")
                self.assertEqual(imported["source"]["kind"],"context")
                self.assertEqual(await call(client,"knowledge_ingest",args),imported)
                h=await call(client,"knowledge_ingest",{**args,"kind":"handoff",
                    "source_id":handoff["handoff_id"],"request_key":"stdio-native-handoff"})
                self.assertEqual(h["source"]["kind"],"handoff")
                self.assertEqual(h["content"],"Review pinned input")
                pending=await call(client,"knowledge_promote_request",{"source_namespace":private,
                    "knowledge_id":private_item["knowledge_id"],"source_version":1,"target_namespace":shared,
                    "request_key":"mcp-native-promotion"})
                self.assertEqual(pending["status"],"pending")
                self.assertTrue((await client.call_tool("knowledge_get",{"namespace_id":shared,
                    "knowledge_id":pending["promotion_id"]})).isError)
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND project_id=%s AND application_id='mcp-app'",(project,))
                self.assertTrue((await client.call_tool("knowledge_get",{"namespace_id":private,
                    "knowledge_id":private_item["knowledge_id"]})).isError)
                self.assertTrue((await client.call_tool("knowledge_ingest",args)).isError)
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions (tenant_id,user_id,event_id,created_at) VALUES ('t',%s,'mcp-fixture-suspension','2026-12-13T00:00:00+00:00')",(service.user_id,))
                self.assertTrue((await client.call_tool("context_get",{"context_id":cid})).isError)
        print("Native PostgreSQL independent SDK stdio processes: contexts, artifacts, handoffs, private/shared knowledge and live revocation verified")

    async def _native_organization_http_checks(self,database,roles,role_dsns,writer,reviewer):
        import json
        import tempfile
        import time
        from pathlib import Path
        import httpx
        import sys
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client
        from mcp.client.streamable_http import streamable_http_client
        from platform_core.postgres_remote_mcp import create_native_remote_app
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
        from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
        from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
        from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
        from platform_core.postgres_knowledge_organization import OrganizationKnowledgeAdmin
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
        from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer

        source_project="org-source"
        recipient_project="org-recipient"
        service=Principal("t","org-service")
        other=Principal("http-other","other")
        with database.transaction() as conn:
            for project in (source_project,recipient_project):
                conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
            for project,user,role in ((source_project,writer.user_id,"writer"),
                    (recipient_project,reviewer.user_id,"viewer"),
                    (recipient_project,service.user_id,"writer")):
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,%s,%s)",(project,user,role))
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('t','org-service',2,'service')")
            conn.execute("INSERT INTO uai_persistence.applications VALUES ('t',%s,'org-app','Receiver','codex','stdio','enabled','writer','now')",(recipient_project,))
        namespaces=KnowledgeNamespaceAdmin(database)
        shared=namespaces.provision("t",source_project,classification="internal")
        namespaces.set_grant("t",source_project,shared,writer.user_id,"writer",expected_revision=0)
        namespaces.provision("t",recipient_project,classification="internal",
                             application_id="org-app",service_principal=service.user_id)
        store=PostgresKnowledgeStore(roles["knowledge"])
        authored=store.publish(writer,source_project,shared,"Organization fixture","Pinned approved body","org-http-source")
        admin=OrganizationKnowledgeAdmin(database)
        collection=admin.provision("t",source_project,shared,writer.user_id,"Organization collection",
                                   classification="internal",consent=True)
        preview=admin.preview("t",collection,authored["knowledge_id"],1)
        export=admin.export("t",collection,authored["knowledge_id"],1,binding=preview["binding"],consent=True)
        admin.set_grant("t",collection,recipient_project,reviewer.user_id,True,expected_revision=0,consent=True)
        admin.set_grant("t",collection,recipient_project,service.user_id,True,expected_revision=0,consent=True)
        store.publish(writer,source_project,shared,"Organization fixture","New unexported body","org-http-update",
                      knowledge_id=authored["knowledge_id"],expected_version=1)
        issuer="https://issuer.example"
        scopes="platform.access knowledge.read knowledge.organization.read"
        claims={"active":True,"iss":issuer,"sub":"reviewer-sub","aud":"org-api",
                "scope":scopes,"token_type":"Bearer","exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="org-api",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        mappings={(issuer,"reviewer-sub"):reviewer,(issuer,"service-sub"):service,
                  (issuer,"writer-sub"):writer,(issuer,"other-sub"):other}
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            human=create_postgres_app(roles["context"],roles["document"],NativeHumanBindings(mappings),
                verifier,audit_store=audit,knowledge_database=roles["knowledge"],
                promotion_database=roles["promotion"],organization_database=roles["organization"])
            registry=WorkloadRegistry(audit)
            uri="spiffe://fixture.example/org-service"
            registry.provision("d"*64,uri,"t",service.user_id)
            peer=VerifiedPeer("d"*64,(uri,),time.time()-60,time.time()+3600)
            workload=create_postgres_workload_app(roles["knowledge"],roles["promotion"],
                NativeServiceBindings(mappings),verifier,audit_store=audit,workloads=registry,
                organization_database=roles["organization"])
            async def adapter(scope,receive,send):
                await workload({**scope,"uaip.verified_peer":peer},receive,send)
            resource="https://native-org.example/mcp"
            class RemoteStream(httpx.AsyncByteStream):
                async def __aiter__(self):
                    yield json.dumps({**claims,"aud":resource}).encode()
            remote_verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",
                client_id="fixture",client_secret="fixture",issuer=issuer,audience=resource,
                required_scope="platform.access"),transport=httpx.MockTransport(
                    lambda request:httpx.Response(200,stream=RemoteStream())))
            targets=tuple(roles[name] for name in ("context","document","knowledge","promotion"))
            opts=dict(audit_store=audit,resource_url=resource,issuer_url=issuer,
                      allowed_hosts=["native-org.example"],allowed_origins=[])
            with self.assertRaises(ValueError):
                create_native_remote_app(*targets,NativeHumanBindings(mappings),remote_verifier,
                    organization_database=roles["knowledge"],**opts)
            remote_human=create_native_remote_app(*targets,NativeHumanBindings(mappings),remote_verifier,
                organization_database=roles["organization"],**opts)
            remote_service=create_native_remote_app(*targets,NativeServiceBindings(mappings),remote_verifier,
                organization_database=roles["organization"],workloads=registry,**opts)
            async def remote_adapter(scope,receive,send):
                await remote_service({**scope,"uaip.verified_peer":peer},receive,send)
            org_args={"project_id":recipient_project,"collection_id":collection,"export_id":export}
            async def mcp_call(app,name,args,*,denied=False,inspect_tools=False):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                        base_url="https://native-org.example",headers={"Authorization":"Bearer fixture"}) as http:
                    async with streamable_http_client(resource,http_client=http) as (read,write,_):
                        async with ClientSession(read,write) as session:
                            await session.initialize()
                            if inspect_tools:
                                names={tool.name for tool in (await session.list_tools()).tools}
                                self.assertEqual({n for n in names if n.startswith("knowledge_org_")},
                                    {"knowledge_org_collections","knowledge_org_search","knowledge_org_get"})
                            result=await session.call_tool(name,args)
                            self.assertEqual(result.isError,denied,result.content)
                            return result.structuredContent
            async def stdio_get(actor,subject_type,*,denied=False):
                config={"tenant":actor.tenant_id,"user":actor.user_id,"project":recipient_project,
                    "subject_type":subject_type,"roles":{
                        name:{"database":roles[name].target.database,"role":roles[name].target.role,
                              "dsn":role_dsns[name]} for name in
                              ("context","document","knowledge","promotion","semantic","ingest","organization")}}
                params=StdioServerParameters(command=sys.executable,
                    args=[str(Path(__file__).with_name("native_mcp_stdio_fixture.py"))],
                    cwd=Path(__file__).resolve().parents[1],
                    env={"UAI_NATIVE_MCP_TEST_CONFIG":json.dumps(config),
                         "PYTHONPATH":str(Path(__file__).resolve().parents[1])})
                async with stdio_client(params) as (read,write):
                    async with ClientSession(read,write) as session:
                        await session.initialize()
                        names={tool.name for tool in (await session.list_tools()).tools}
                        self.assertEqual({n for n in names if n.startswith("knowledge_org_")},
                            {"knowledge_org_collections","knowledge_org_search","knowledge_org_get"})
                        result=await session.call_tool("knowledge_org_get",{"collection_id":collection,"export_id":export})
                        self.assertEqual(result.isError,denied,result.content)
                        if not denied:
                            self.assertEqual(result.structuredContent["content"],"Pinned approved body")
                            rows=await session.call_tool("knowledge_org_search",{"collection_id":collection,"query":"Pinned approved"})
                            self.assertFalse(rows.isError,rows.content)
                            self.assertEqual([row["export_id"] for row in rows.structuredContent["items"]],[export])
                            self.assertNotIn("content",rows.structuredContent["items"][0])
                            visible=await session.call_tool("knowledge_org_collections",{})
                            self.assertFalse(visible.isError,visible.content)
                            self.assertEqual([row["collection_id"] for row in visible.structuredContent["items"]],[collection])
            root="/v1/projects/"+recipient_project+"/knowledge/organization"
            path=root+"/"+collection+"/exports/"+export
            headers={"Authorization":"Bearer fixture"}
            async with remote_human.router.lifespan_context(remote_human),remote_service.router.lifespan_context(remote_service), \
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=human),base_url="https://human.example") as client, \
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),base_url="https://workload.example") as service_client:
                async def call(client,method,path,status,body=None):
                    kwargs={} if body is None else {"json":body}
                    response=await client.request(method,path,headers=headers,**kwargs)
                    self.assertEqual(response.status_code,status,f"{method} {path}: {response.text}")
                    self.assertEqual(response.headers.get("cache-control"),"no-store")
                    return response.json()
                for scope in ("knowledge.read","knowledge.organization.read"):
                    claims["scope"]="platform.access "+scope
                    await call(client,"GET",root,403)
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=remote_human),
                            base_url="https://native-org.example",headers=headers) as http:
                        denied=await http.post("/mcp",json={"jsonrpc":"2.0","id":1,"method":"tools/call",
                            "params":{"name":"knowledge_org_get","arguments":org_args}},
                            headers={"Accept":"application/json, text/event-stream"})
                        self.assertEqual(denied.status_code,403)
                        self.assertIn("knowledge.read",denied.headers["www-authenticate"])
                        self.assertIn("knowledge.organization.read",denied.headers["www-authenticate"])
                claims["scope"]=scopes
                self.assertEqual((await call(client,"GET",root,200))["items"],
                    [{"collection_id":collection,"title":"Organization collection","classification":"internal"}])
                self.assertEqual((await call(client,"GET",root+"?after="+collection,200))["items"],[])
                found=await call(client,"POST",root+"/"+collection+"/search",200,{"query":"Pinned approved"})
                self.assertEqual([row["export_id"] for row in found["items"]],[export])
                self.assertNotIn("content",found["items"][0])
                result=await call(client,"GET",path,200)
                self.assertEqual(result["content"],"Pinned approved body")
                self.assertEqual(result["source_version"],1)
                self.assertNotIn("source_id",result)
                got=await mcp_call(remote_human,"knowledge_org_get",org_args,inspect_tools=True)
                self.assertEqual(got,result)
                listing=await mcp_call(remote_human,"knowledge_org_collections",{"project_id":recipient_project})
                self.assertEqual([row["collection_id"] for row in listing["items"]],[collection])
                matched=await mcp_call(remote_human,"knowledge_org_search",{"project_id":recipient_project,
                    "collection_id":collection,"query":"Pinned approved"})
                self.assertEqual(matched,found)
                await stdio_get(reviewer,"human")
                await call(client,"GET","/v1/projects/"+source_project+"/knowledge/"+shared+
                           "/items/"+authored["knowledge_id"],404)
                claims["sub"]="other-sub"
                await call(client,"GET",path,404)
                await mcp_call(remote_human,"knowledge_org_get",org_args,denied=True)
                claims["sub"]="service-sub"
                await call(client,"GET",path,404)
                self.assertEqual((await call(service_client,"GET",path,200))["content"],"Pinned approved body")
                self.assertEqual((await mcp_call(remote_adapter,"knowledge_org_get",org_args))["content"],"Pinned approved body")
                await stdio_get(service,"service")
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND project_id=%s AND application_id='org-app'",(recipient_project,))
                await call(service_client,"GET",path,404)
                await mcp_call(remote_adapter,"knowledge_org_get",org_args,denied=True)
                await stdio_get(service,"service",denied=True)
                self.assertEqual((await call(service_client,"GET",root,200))["items"],[])
                claims["sub"]="reviewer-sub"
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t',%s,1,%s,%s,1)",
                                 (source_project,'{"*":["viewer","writer"],"knowledge.organization.consume":[]}','["human","service"]'))
                await call(client,"GET",path,404)
                await mcp_call(remote_human,"knowledge_org_get",org_args,denied=True)
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.project_access_policies WHERE tenant_id='t' AND project_id=%s",(source_project,))
                await call(client,"GET",path,200)
                admin.set_grant("t",collection,recipient_project,reviewer.user_id,False,expected_revision=1)
                await call(client,"GET",path,404)
                await mcp_call(remote_human,"knowledge_org_get",org_args,denied=True)
                await stdio_get(reviewer,"human",denied=True)
                self.assertEqual((await call(client,"GET",root,200))["items"],[])
                admin.set_grant("t",collection,recipient_project,reviewer.user_id,True,expected_revision=2,consent=True)
                admin.revoke("t",collection,expected_revision=1,export_id=export)
                await call(client,"GET",path,404)
                await mcp_call(remote_human,"knowledge_org_get",org_args,denied=True)
                self.assertEqual((await call(client,"POST",root+"/"+collection+"/search",200,{"query":"Pinned approved"}))["items"],[])
                await call(client,"POST",root+"/"+collection+"/exports",404,{})
        print("Native PostgreSQL organization HTTP: scoped same-tenant pinned exports, live policy and grant revocation verified")

    async def _native_discovery_ingestion_checks(self,database,roles,role_dsns,writer,reviewer,worker,restricted,cancelled):
        import json
        import tempfile
        import time
        from pathlib import Path
        import httpx
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
        from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
        from platform_core.postgres_context_store import PostgresContextStore
        from platform_core.postgres_document_store import PostgresHandoffStore
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
        from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer

        service=Principal("t","service")
        with database.transaction() as conn:
            for project in ("discovery-a","discovery-b-denied","discovery-c-archived"):
                conn.execute("INSERT INTO uai_persistence.projects VALUES ('t',%s)",(project,))
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,'service','viewer'),('t',%s,'writer','viewer')",(project,project))
            conn.execute("INSERT INTO uai_persistence.project_access_policies VALUES ('t','discovery-b-denied',0,%s,%s,1)",('{"*":[]}','["human","service"]'))
            conn.execute("INSERT INTO uai_persistence.project_retention VALUES ('t','discovery-c-archived',30,0,1,1)")
            conn.execute("INSERT INTO uai_persistence.applications VALUES ('t','p','inventory-other','Other application','cursor','stdio','enabled','writer','now')")
        source=PostgresContextStore(roles["context"]).publish(writer,"p","Import fixture","Pinned import body")
        handoff=PostgresHandoffStore(roles["document"]).create(writer,"p","Import handoff","Pinned handoff body",
            [{"context_id":source["context_id"],"version":1}])
        # The earlier completed task references a context deliberately relabelled
        # above the private namespace's clearance. Keep that negative fixture.
        # Complete a new task using the fresh, accessible pinned source instead.
        from platform_core.postgres_task_intents import PostgresTaskIntentStore
        from platform_core.postgres_execution_admission import PostgresExecutionAdmission
        from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
        intents=PostgresTaskIntentStore(roles["intent"])
        admission=PostgresExecutionAdmission(roles["execution"])
        attempts=PostgresExecutionAttempts(roles["attempt"])
        task=intents.submit(writer,"p","agent","Summarize import fixture","http-ingest-task-source",
            ["text.generate"],[{"context_id":source["context_id"],"version":1}],
            max_tokens=32,max_runtime_seconds=60)
        completed=task["task_id"]
        intents.decide(reviewer,"p",completed,True,expected_revision=1,binding=task["binding"])
        preview=admission.preview(reviewer,"p",completed,worker.user_id)
        admission.approve(reviewer,"p",completed,worker.user_id,binding=preview["binding"],consent=True)
        claim=admission.claim(worker,"p",completed,binding=preview["binding"])
        attempt=attempts.start(worker,"p",completed,claim["claim_id"],"text.generate")
        outcome=attempts.finish(worker,"p",completed,claim["claim_id"],attempt["attempt_id"],
            action_binding=attempt["action_binding"],result="Reviewed task import result",reported_tokens=4)
        self.assertEqual(outcome["status"],"completed")
        issuer="https://issuer.example"
        scopes="platform.access project.read application.read knowledge.read knowledge.write knowledge.ingest"
        claims={"active":True,"iss":issuer,"sub":"service-sub","aud":"native-discovery",
                "scope":scopes,"token_type":"Bearer","exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="native-discovery",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        mappings={(issuer,"service-sub"):service,(issuer,"writer-sub"):writer}
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            uri="spiffe://fixture.example/service"
            registry.provision("a"*64,uri,"t","service")
            peer=VerifiedPeer("a"*64,(uri,),time.time()-60,time.time()+3600)
            bindings=NativeServiceBindings(mappings)
            for invalid in (roles["knowledge"],roles["promotion"]):
                with self.assertRaises(ValueError):
                    create_postgres_workload_app(roles["knowledge"],roles["promotion"],bindings,verifier,
                        audit_store=audit,workloads=registry,ingestion_database=invalid)
            app=create_postgres_workload_app(roles["knowledge"],roles["promotion"],bindings,verifier,
                audit_store=audit,workloads=registry,ingestion_database=roles["ingest"])
            async def adapter(scope,receive,send):
                await app({**scope,"uaip.verified_peer":peer},receive,send)
            headers={"Authorization":"Bearer fixture"}
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),base_url="https://workload.example") as client:
                async def call(method,path,status,body=None):
                    kwargs={} if body is None else {"json":body}
                    response=await client.request(method,path,headers=headers,**kwargs)
                    self.assertEqual(response.status_code,status,
                        f"{method} {path}: {body.get('kind', '-') if body else '-'}: {response.text}")
                    return response.json()
                first=await call("GET","/v1/projects?limit=1",200)
                self.assertEqual(first["items"],[{"project_id":"discovery-a","role":"viewer"}])
                self.assertEqual(first["next_cursor"],"discovery-a")
                page=await call("GET","/v1/projects?after=discovery-a",200)
                self.assertEqual(page["items"],[{"project_id":"p","role":"writer"}])
                self.assertIsNone(page["next_cursor"])
                apps=await call("GET","/v1/projects/p/applications",200)
                self.assertEqual([row["application_id"] for row in apps["items"]],["app"])
                self.assertEqual(apps["items"][0]["connection_state"],"unverified")
                await call("GET","/v1/projects/discovery-b-denied/applications",404)
                base="/v1/projects/p/knowledge"
                route=base+"/private/ingest"
                body={"kind":"context","source_id":source["context_id"],"source_version":1,
                      "request_key":"http-ingest-context","consent":True}
                claims["scope"]="platform.access knowledge.write"
                await call("POST",route,403,body)
                claims["scope"]="platform.access knowledge.ingest"
                await call("POST",route,403,body)
                claims["scope"]=scopes
                await call("POST",route,422,{**body,"consent":False})
                await call("POST",base+"/shared/ingest",404,body)
                result=await call("POST",route,201,body)
                self.assertEqual(result["content"],"Pinned import body")
                self.assertEqual(result["source"]["kind"],"context")
                self.assertEqual(await call("POST",route,201,body),result)
                await call("POST",route,409,{**body,"request_key":"http-ingest-duplicate"})
                item=base+"/private/items/"+result["knowledge_id"]
                self.assertEqual((await call("GET",item,200))["source"],result["source"])
                hbody={**body,"kind":"handoff","source_id":handoff["handoff_id"],"request_key":"http-ingest-handoff"}
                await call("POST",route,422,{**hbody,"source_version":2})
                h=await call("POST",route,201,hbody)
                self.assertEqual(h["source"]["kind"],"handoff")
                self.assertEqual(h["content"],"Pinned handoff body")
                t=await call("POST",route,201,{**body,"kind":"task","source_id":completed,"request_key":"http-ingest-task"})
                self.assertEqual(t["source"]["kind"],"task")
                self.assertEqual(t["content"],"Reviewed task import result")
                await call("POST",route,404,{**body,"kind":"task","source_id":restricted,"request_key":"http-ingest-restricted"})
                await call("POST",route,404,{**body,"kind":"task","source_id":cancelled,"request_key":"http-ingest-cancelled"})
                # Real MCP subprocess reuses the exact native completed task binding.
                import sys
                from mcp import ClientSession
                from mcp.client.stdio import StdioServerParameters, stdio_client
                config={"tenant":"t","user":"service","project":"p","subject_type":"service",
                    "roles":{name:{"database":roles[name].target.database,"role":roles[name].target.role,
                        "dsn":role_dsns[name]} for name in ("context","document","knowledge","promotion","semantic","ingest")}}
                params=StdioServerParameters(command=sys.executable,
                    args=[str(Path(__file__).with_name("native_mcp_stdio_fixture.py"))],
                    cwd=Path(__file__).resolve().parents[1],
                    env={"UAI_NATIVE_MCP_TEST_CONFIG":json.dumps(config),
                         "PYTHONPATH":str(Path(__file__).resolve().parents[1])})
                async with stdio_client(params) as (read,write):
                    async with ClientSession(read,write) as session:
                        await session.initialize()
                        task_args={**body,"namespace_id":"private","kind":"task","source_id":completed,
                            "request_key":"http-ingest-task"}
                        replay=await session.call_tool("knowledge_ingest",task_args)
                        self.assertFalse(replay.isError,replay.content)
                        self.assertEqual(replay.structuredContent,t)
                        denied=await session.call_tool("knowledge_ingest",{**task_args,"source_id":cancelled,
                            "request_key":"mcp-ingest-cancelled"})
                        self.assertTrue(denied.isError)
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',%s,3,1)",(source["context_id"],))
                await call("GET",item,404)
                await call("GET",base+"/private/items/"+h["knowledge_id"],404)
                await call("GET",base+"/private/items/"+t["knowledge_id"],404)
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND project_id='p' AND application_id='app'")
                self.assertEqual((await call("GET","/v1/projects/p/applications",200))["items"],[])
            claims["sub"]="writer-sub"
            human=create_postgres_app(roles["context"],roles["document"],NativeHumanBindings(mappings),verifier,
                audit_store=audit,knowledge_database=roles["knowledge"],promotion_database=roles["promotion"])
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=human),base_url="https://human.example") as client:
                response=await client.get("/v1/projects/p/applications",headers=headers)
                self.assertEqual(response.status_code,200,response.text)
                entries={row["application_id"]:row for row in response.json()["items"]}
                self.assertEqual(entries["app"]["connection_state"],"disabled")
                self.assertEqual(entries["inventory-other"]["connection_state"],"unverified")
                response=await client.post(route,headers=headers,json=body)
                self.assertEqual(response.status_code,404)
        print("Native PostgreSQL discovery and consent-bound private ingestion verified")

    async def _native_workload_http_checks(self,database,roles,reviewer,worker):
        import json
        import tempfile
        import time
        from pathlib import Path
        import httpx
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_workload_api import NativeServiceBindings, create_postgres_workload_app
        from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier
        from platform_core.workload_identity import WorkloadRegistry, VerifiedPeer

        from platform_core.semantic_memory import EmbeddingUnavailable
        class Embedder:
            fingerprint="native-http-semantic-fixture-v1"
            calls=0
            unavailable=False
            def embed(self,texts):
                self.calls+=1
                if self.unavailable:
                    raise EmbeddingUnavailable("private runtime detail")
                return [[1.0,0.0] if "Workload" in text or "private revision" in text else [0.0,1.0]
                        for text in texts]
        embedder=Embedder()
        service=Principal("t","service")
        issuer="https://issuer.example"
        scopes="platform.access knowledge.read knowledge.write knowledge.share knowledge.approve"
        claims={"active":True,"iss":issuer,"sub":"service-sub","aud":"workload-api",
                "scope":scopes,"token_type":"Bearer","exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="workload-api",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        mappings={(issuer,"service-sub"):service,(issuer,"worker-sub"):worker,
                  (issuer,"reviewer-sub"):reviewer}
        bindings=NativeServiceBindings(mappings)
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            registry=WorkloadRegistry(audit)
            now=time.time()
            service_uri="spiffe://fixture.example/service"
            worker_uri="spiffe://fixture.example/worker"
            reviewer_uri="spiffe://fixture.example/reviewer"
            for fingerprint,uri,principal in (("a"*64,service_uri,service),
                    ("b"*64,worker_uri,worker),("c"*64,reviewer_uri,reviewer)):
                registry.provision(fingerprint,uri,principal.tenant_id,principal.user_id)
            peers={"service":VerifiedPeer("a"*64,(service_uri,),now-60,now+3600),
                   "worker":VerifiedPeer("b"*64,(worker_uri,),now-60,now+3600),
                   "reviewer":VerifiedPeer("c"*64,(reviewer_uri,),now-60,now+3600),
                   "expired":VerifiedPeer("a"*64,(service_uri,),now-120,now-60),
                   "wrong-uri":VerifiedPeer("a"*64,(worker_uri,),now-60,now+3600)}
            selected=[None]
            app=create_postgres_workload_app(roles["knowledge"],roles["promotion"],bindings,
                                             verifier,audit_store=audit,workloads=registry,
                                             semantic_database=roles["semantic"],embedder=embedder)
            # Only this trusted test adapter sets ASGI peer metadata. Production
            # uses the existing VerifiedH11Protocol mutual TLS adapter.
            async def adapter(scope,receive,send):
                peer=peers.get(selected[0])
                await app({**scope,"uaip.verified_peer":peer},receive,send)
            with self.assertRaises(ValueError):
                create_postgres_app(roles["context"],roles["document"],bindings,verifier,audit_store=audit)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=adapter),
                                         base_url="https://workload.example") as client:
                root="/v1/projects/p/knowledge"
                headers={"Authorization":"Bearer fixture-access","X-Client-Cert":"a"*64,
                         "X-Workload-URI":service_uri}
                async def call(method,path,status,body=None):
                    kwargs={} if body is None else {"json":body}
                    result=await client.request(method,root+path,headers=headers,**kwargs)
                    self.assertEqual(result.status_code,status,result.text)
                    self.assertEqual(result.headers.get("cache-control"),"no-store")
                    return result.json()
                await call("GET","",401)
                await call("POST","/private/semantic-search",401,{"query":"Workload"})
                self.assertEqual(embedder.calls,0)
                for invalid in ("expired","wrong-uri"):
                    selected[0]=invalid
                    await call("GET","",401)
                selected[0]="worker"
                await call("GET","",403)
                selected[0]="reviewer"
                claims["sub"]="reviewer-sub"
                await call("GET","",404)
                selected[0]="service"
                claims["sub"]="service-sub"
                self.assertEqual({row["namespace_id"] for row in (await call("GET","",200))["items"]},
                                 {"private","shared"})
                body={"title":"Workload fixture","content":"private revision one","request_key":"workload-http-first"}
                first=await call("POST","/private/items",201,body)
                self.assertEqual(await call("POST","/private/items",201,body),first)
                ident=first["knowledge_id"]
                path="/private/items/"+ident
                index="/private/semantic-index/"+ident
                search="/private/semantic-search"
                indexed=await call("POST",index,200)
                self.assertEqual(indexed["version"],1)
                self.assertEqual(await call("POST",index,200),indexed)
                hit=await call("POST",search,200,{"query":"Workload","mode":"hybrid"})
                self.assertEqual(hit["items"][0]["knowledge_id"],ident)
                self.assertNotIn("content",hit["items"][0])
                self.assertEqual(hit["mode"],"hybrid")
                await call("PUT",path,200,{"title":body["title"],"content":"private revision two",
                    "request_key":"workload-http-update","expected_version":1})
                self.assertEqual((await call("GET",path+"?version=1",200))["content"],"private revision one")
                self.assertEqual((await call("GET",path,200))["content"],"private revision two")
                stale=await call("POST",search,200,{"query":"Workload"})
                self.assertNotIn(ident,[row["knowledge_id"] for row in stale["items"]])
                self.assertEqual((await call("POST",index,200))["version"],2)
                self.assertIn(ident,[row["knowledge_id"] for row in (await call("POST",search,200,{"query":"Workload"}))["items"]])
                embedder.unavailable=True
                self.assertEqual((await call("POST",search,503,{"query":"Workload"}))["detail"],"Knowledge embedding unavailable")
                embedder.unavailable=False
                self.assertIn(ident,[row["knowledge_id"] for row in
                    (await call("POST","/private/search",200,{"query":"Workload fixture"}))["items"]])
                claims["sub"]="worker-sub"
                selected[0]="worker"
                await call("GET",path,404)
                before=embedder.calls
                await call("POST",search,404,{"query":"Workload"})
                self.assertEqual(embedder.calls,before)
                selected[0]="service"
                claims["sub"]="service-sub"
                request={"source_namespace":"private","knowledge_id":ident,"source_version":1,
                         "request_key":"workload-http-promote"}
                claims["scope"]="platform.access knowledge.read knowledge.write"
                await call("POST","/shared/promotions",403,request)
                claims["scope"]=scopes
                pending=await call("POST","/shared/promotions",201,request)
                self.assertEqual(pending["status"],"pending")
                self.assertEqual(await call("POST","/shared/promotions",201,request),pending)
                pid=pending["promotion_id"]
                await call("GET","/shared/items/"+pid,404)
                await call("GET","/shared/promotions/"+pid,404)
                await call("POST","/shared/promotions/"+pid+"/decision",404,
                    {"approved":True,"expected_revision":1,"binding_hash":pending["binding_hash"]})
                human=create_postgres_app(roles["context"],roles["document"],NativeHumanBindings(mappings),
                    verifier,audit_store=audit,knowledge_database=roles["knowledge"],
                    promotion_database=roles["promotion"],semantic_database=roles["semantic"],embedder=embedder)
                claims["sub"]="reviewer-sub"
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=human),
                                              base_url="https://human.example") as reviewer_client:
                    result=await reviewer_client.post(root+"/shared/promotions/"+pid+"/decision",
                        headers=headers,json={"approved":True,"expected_revision":1,
                                              "binding_hash":pending["binding_hash"]})
                    self.assertEqual(result.status_code,200,result.text)
                claims["sub"]="service-sub"
                self.assertEqual((await call("GET","/shared/items/"+pid,200))["content"],"private revision one")
                await call("POST","/shared/semantic-index/"+pid,200)
                self.assertIn(pid,[row["knowledge_id"] for row in (await call("POST","/shared/semantic-search",200,{"query":"Workload","mode":"hybrid"}))["items"]])
                claims["sub"]="reviewer-sub"
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=human),
                                              base_url="https://human.example") as reviewer_client:
                    result=await reviewer_client.post(root+"/shared/semantic-search",
                        headers=headers,json={"query":"Workload","mode":"hybrid"})
                    self.assertEqual(result.status_code,200,result.text)
                    self.assertIn(pid,[row["knowledge_id"] for row in result.json()["items"]])
                    before=embedder.calls
                    result=await reviewer_client.post(root+"/private/semantic-search",
                        headers=headers,json={"query":"Workload"})
                    self.assertEqual(result.status_code,404)
                    self.assertEqual(embedder.calls,before)
                claims["sub"]="service-sub"
                embedder.fingerprint="unexpected-model"
                await call("POST",search,503,{"query":"Workload"})
                embedder.fingerprint="native-http-semantic-fixture-v1"
                registry.set_enabled("a"*64,False)
                await call("GET",path,401)
                registry.set_enabled("a"*64,True)
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.applications SET status='disabled' WHERE tenant_id='t' AND project_id='p' AND application_id='app'")
                await call("GET",path,404)
                await call("GET","/shared/items/"+pid,404)
                self.assertNotIn(pid,[row["knowledge_id"] for row in (await call("POST","/shared/semantic-search",200,{"query":"Workload"}))["items"]])
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.applications SET status='enabled' WHERE tenant_id='t' AND project_id='p' AND application_id='app'")
                await call("GET",path,200)
                await call("POST","/shared/promotions/"+pid+"/revoke",200,{"expected_revision":2})
                await call("GET","/shared/items/"+pid,404)
                self.assertNotIn(pid,[row["knowledge_id"] for row in (await call("POST","/shared/semantic-search",200,{"query":"Workload"}))["items"]])
            with audit._connect() as conn:
                rows=[dict(row) for row in conn.execute("SELECT * FROM security_events")]
                self.assertNotIn("private revision one",json.dumps(rows))
                self.assertNotIn("fixture-access",json.dumps(rows))
        print("Native PostgreSQL workload knowledge: certificate/token matching, private isolation, independent promotion and revocation verified")

    async def _native_knowledge_http_checks(self,database,roles,writer,reviewer,worker):
        import json
        import tempfile
        import time
        from pathlib import Path
        import httpx
        import uvicorn
        from native_mcp_tls_fixture import _certificates, _listener, _serve
        from native_browser_fixture import enabled as browser_enabled, verify_knowledge_workspace_browser
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
        from platform_core.postgres_knowledge_authorization import KnowledgeNamespaceAdmin
        from platform_core.postgres_knowledge_store import PostgresKnowledgeStore
        from platform_core.postgres_knowledge_promotion import PromotionAdmin, PostgresKnowledgePromotion
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier

        service=Principal("t","service")
        other=Principal("http-other","other")
        with database.transaction() as conn:
            conn.execute("UPDATE uai_persistence.memberships SET role='writer' WHERE tenant_id='t' AND project_id='p' AND user_id=%s",(reviewer.user_id,))
        admin=KnowledgeNamespaceAdmin(database)
        for actor in (writer,reviewer,service):
            admin.set_grant("t","p","shared",actor.user_id,"writer",expected_revision=0)
        PromotionAdmin(database).set_approver("t","p","shared",reviewer.user_id,True,expected_revision=0)
        private=PostgresKnowledgeStore(roles["knowledge"]).publish(
            service,"p","private","Private promotion fixture","Reviewed private source","http-private")
        pending=PostgresKnowledgePromotion(roles["promotion"]).request_promotion(
            service,"p","private",private["knowledge_id"],1,"shared","http-promotion")
        pid=pending["promotion_id"]

        issuer="https://issuer.example"
        scopes="platform.access knowledge.read knowledge.write knowledge.approve knowledge.share"
        claims={"active":True,"iss":issuer,"sub":"writer-sub","aud":"native-api",
                "scope":scopes,"token_type":"Bearer","exp":time.time()+3600}
        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()
        verifier=TokenVerifier(IntrospectionConfig(endpoint=issuer+"/introspect",client_id="fixture",
            client_secret="fixture",issuer=issuer,audience="native-api",required_scope="platform.access"),
            transport=httpx.MockTransport(lambda request:httpx.Response(200,stream=Stream())))
        bindings=NativeHumanBindings({(issuer,"writer-sub"):writer,(issuer,"reviewer-sub"):reviewer,
            (issuer,"service-sub"):service,(issuer,"worker-sub"):worker,(issuer,"other-sub"):other})
        with tempfile.TemporaryDirectory() as tmp, _listener() as listener:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            app=create_postgres_app(roles["context"],roles["document"],bindings,verifier,audit_store=audit,
                                    knowledge_database=roles["knowledge"],promotion_database=roles["promotion"],
                                    browser_port=listener.getsockname()[1])
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="https://native.example") as client:
                root="/v1/projects/p/knowledge"
                headers={"Authorization":"Bearer fixture-access"}
                async def call(method,path,status,body=None):
                    kwargs={} if body is None else {"json":body}
                    response=await client.request(method,root+path,headers=headers,**kwargs)
                    self.assertEqual(response.status_code,status,response.text)
                    self.assertEqual(response.headers.get("cache-control"),"no-store")
                    return response.json()

                namespaces=await call("GET","",200)
                self.assertEqual([item["namespace_id"] for item in namespaces["items"]],["shared"])
                await call("GET","/private/items/"+private["knowledge_id"],404)
                claims["sub"]="service-sub"
                await call("GET","/private/items/"+private["knowledge_id"],404)
                claims["sub"]="writer-sub"
                body={"title":"HTTP knowledge fixture","content":"first revision","request_key":"http-knowledge"}
                item=await call("POST","/shared/items",201,body)
                self.assertEqual(await call("POST","/shared/items",201,body),item)
                kid=item["knowledge_id"]
                path="/shared/items/"+kid
                await call("PUT",path,200,{"title":body["title"],"content":"second revision",
                    "request_key":"http-update","expected_version":1})
                await call("PUT",path,409,{"title":body["title"],"content":"stale",
                    "request_key":"http-stale","expected_version":1})
                self.assertEqual((await call("GET",path+"?version=1",200))["content"],"first revision")
                self.assertEqual((await call("GET",path,200))["content"],"second revision")
                history=await call("GET",path+"/history",200)
                self.assertEqual([row["version"] for row in history["items"]],[1,2])
                self.assertTrue(all("content" not in row for row in history["items"]))
                search=await call("POST","/shared/search",200,{"query":"HTTP knowledge fixture"})
                self.assertIn(kid,[row["knowledge_id"] for row in search["items"]])
                await call("GET","/shared/items/"+pid,404)
                await call("GET","/shared/promotions/"+pid,404)
                claims["sub"]="reviewer-sub"
                queue=await call("GET","/shared/promotions",200)
                self.assertIn(pid,[row["promotion_id"] for row in queue["items"]])
                review=await call("GET","/shared/promotions/"+pid,200)
                self.assertEqual(review["content"],"Reviewed private source")
                decision={"approved":True,"expected_revision":1,"binding_hash":review["binding_hash"]}
                if browser_enabled():
                    _certificates(Path(tmp))
                    origin=f"https://127.0.0.1:{listener.getsockname()[1]}"
                    config=uvicorn.Config(app,host="127.0.0.1",port=listener.getsockname()[1],
                        http="h11",proxy_headers=False,access_log=False,log_level="warning",
                        ssl_certfile=str(Path(tmp)/"server.pem"),ssl_keyfile=str(Path(tmp)/"server.key"))
                    async with _serve(config,listener):
                        await verify_knowledge_workspace_browser(Path(tmp),origin,"p","shared",pid,
                            review["binding_hash"],kid)
                else:
                    await call("POST","/shared/promotions/"+pid+"/decision",200,decision)
                claims["sub"]="writer-sub"
                self.assertEqual((await call("GET","/shared/items/"+pid,200))["content"],"Reviewed private source")
                browse=await call("GET","/shared/items",200)
                self.assertIn(pid,[row["knowledge_id"] for row in browse["items"]])
                await call("GET","/private/items/"+private["knowledge_id"],404)
                claims["sub"]="other-sub"
                await call("GET",path,404)
                claims["sub"]="writer-sub"
                claims["scope"]="platform.access knowledge.read"
                await call("POST","/shared/items",403,body)
                claims["scope"]=scopes
                admin.set_grant("t","p","shared",writer.user_id,None,expected_revision=1)
                await call("GET",path,404)
                self.assertEqual((await call("GET","",200))["items"],[])
                claims["sub"]="reviewer-sub"
                await call("POST","/shared/promotions/"+pid+"/revoke",200,{"expected_revision":2})
                await call("GET","/shared/items/"+pid,404)
                self.assertNotIn(pid,[row["knowledge_id"] for row in
                    (await call("GET","/shared/items",200))["items"]])
            with audit._connect() as conn:
                rows=[dict(row) for row in conn.execute("SELECT * FROM security_events")]
                self.assertNotIn("Reviewed private source",json.dumps(rows))
        print("Native PostgreSQL shared knowledge HTTP, private isolation, pinned promotion review and revocation verified")

    async def _native_http_checks(self,database,roles,writer,reviewer,worker):
        import base64
        import json
        import sqlite3
        import tempfile
        import time
        from pathlib import Path
        from unittest.mock import patch
        import httpx
        from platform_core.context_store import ContextStore, Principal
        from platform_core.postgres_api import NativeHumanBindings, create_postgres_app
        from platform_core.token_verifier import IntrospectionConfig, TokenVerifier

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield json.dumps(claims).encode()

        issuer="https://issuer.example"
        scopes="platform.access context.read context.write artifact.read artifact.write handoff.read handoff.write"
        claims={"active":True,"iss":issuer,"sub":"writer-sub","aud":"native-api",
                "scope":scopes,"token_type":"Bearer","exp":time.time()+3600,
                "tenant_id":"untrusted-tenant"}
        calls=[]
        def introspect(request):
            calls.append(request.method)
            return httpx.Response(200,stream=Stream())
        verifier=TokenVerifier(IntrospectionConfig(
            endpoint=issuer+"/introspect",client_id="fixture",client_secret="fixture",
            issuer=issuer,audience="native-api",required_scope="platform.access"),
            transport=httpx.MockTransport(introspect))
        with database.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('http-other','p')")
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('http-other','p','other','writer')")
            conn.execute("INSERT INTO uai_persistence.principal_attributes VALUES ('http-other','other',2,'human')")
        other=Principal("http-other","other")
        bindings=NativeHumanBindings({(issuer,"writer-sub"):writer,(issuer,"reviewer-sub"):reviewer,
                                      (issuer,"worker-sub"):worker,(issuer,"other-sub"):other})
        with tempfile.TemporaryDirectory() as tmp:
            audit=ContextStore(Path(tmp)/"audit.sqlite")
            app=create_postgres_app(roles["context"],roles["document"],bindings,verifier,audit_store=audit)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                        base_url="https://native.example") as client:
                headers={"Authorization":"Bearer fixture-access"}
                root="/v1/projects/p"
                async def get(path,expected):
                    response=await client.get(root+path,headers=headers)
                    self.assertEqual(response.status_code,expected,response.text)
                    self.assertEqual(response.headers.get("cache-control"),"no-store")
                    return response.json()
                async def post(path,body,expected):
                    response=await client.post(root+path,headers=headers,json=body)
                    self.assertEqual(response.status_code,expected,response.text)
                    return response.json()

                self.assertEqual((await client.get(root+"/contexts")).status_code,401)
                self.assertEqual((await client.get(root+"/contexts",headers=[
                    ("Authorization","Bearer fixture-access"),("Authorization","Bearer second")])).status_code,401)
                claims["scope"]="platform.access"
                await get("/contexts",403)
                claims["scope"]=scopes
                claims["sub"]="unknown-sub"
                await get("/contexts",403)
                claims["sub"]="worker-sub"
                await get("/contexts",404)
                claims["sub"]="writer-sub"
                first=await post("/contexts",{"summary":"Native HTTP fixture","content":"original revision"},201)
                cid=first["context_id"]
                path="/contexts/"+cid
                self.assertEqual(first["tenant_id"],"t")
                self.assertEqual(first["author"],writer.user_id)
                await post("/contexts",{"summary":"Native HTTP fixture","content":"changed revision",
                    "context_id":cid,"expected_version":1},201)
                await post("/contexts",{"summary":"Native HTTP fixture","content":"stale",
                    "context_id":cid,"expected_version":1},409)
                self.assertEqual((await get(path+"?version=1",200))["content"],"original revision")
                self.assertEqual((await get(path,200))["content"],"changed revision")
                found=await get("/context-search?q=Native%20HTTP%20fixture",200)
                self.assertIn(cid,[item["context_id"] for item in found["items"]])
                self.assertNotIn("content",found["items"][0])
                artifact=await post("/artifacts",{"title":"Fixture bytes",
                    "content_base64":base64.b64encode(b"fixture bytes").decode()},201)
                self.assertNotIn("content",artifact)
                aid=artifact["artifact_id"]
                self.assertEqual(base64.b64decode((await get("/artifacts/"+aid,200))["content_base64"]),
                                 b"fixture bytes")
                handoff=await post("/handoffs",{"summary":"Fixture handoff","instructions":"reviewed",
                    "context_refs":[{"context_id":cid,"version":1}]},201)
                hid=handoff["handoff_id"]
                self.assertEqual((await get("/handoffs/"+hid,200))["context_refs"],
                                 [{"context_id":cid,"version":1}])
                self.assertIn(aid,[item["artifact_id"] for item in (await get("/artifacts",200))["items"]])
                self.assertIn(hid,[item["handoff_id"] for item in (await get("/handoffs",200))["items"]])
                claims["sub"]="other-sub"
                for denied in (path,"/artifacts/"+aid,"/handoffs/"+hid):
                    await get(denied,404)
                self.assertEqual((await get("/contexts",200))["items"],[])
                claims["sub"]="reviewer-sub"
                with database.transaction() as conn:
                    conn.execute("UPDATE uai_persistence.memberships SET role='viewer' WHERE tenant_id='t' AND project_id='p' AND user_id=%s",(reviewer.user_id,))
                await get(path,200)
                await post("/contexts",{"summary":"Denied","content":"viewer write"},404)
                with database.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.document_labels VALUES ('t','p','context',%s,3,1)",(cid,))
                await get(path,404)
                await get("/handoffs/"+hid,404)
                self.assertNotIn(cid,[item["context_id"] for item in
                    (await get("/context-search?q=Native%20HTTP%20fixture",200))["items"]])
                claims["sub"]="writer-sub"
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.document_labels WHERE tenant_id='t' AND project_id='p' AND resource_id=%s",(cid,))
                    conn.execute("INSERT INTO uai_persistence.principal_suspensions (tenant_id,user_id,event_id,created_at) VALUES ('t',%s,'http-fixture-suspension','2026-12-13T00:00:00+00:00')",(writer.user_id,))
                await get(path,404)
                with database.transaction() as conn:
                    conn.execute("DELETE FROM uai_persistence.principal_suspensions WHERE tenant_id='t' AND user_id=%s",(writer.user_id,))
                await get(path,200)
                before=len(calls)
                with patch("platform_core.http_audit.SecurityEvents.record",side_effect=sqlite3.OperationalError("fixture")):
                    await get(path,503)
                self.assertEqual(len(calls),before)
                invalid=await post("/contexts",{"summary":"Fixture","content":"fixture-private-value",
                                               "unexpected":"fixture-private-value"},422)
                self.assertNotIn("fixture-private-value",json.dumps(invalid))
                self.assertEqual((await client.get(root+"/tasks",headers=headers)).status_code,404)
                with audit._connect() as conn:
                    events=[dict(row) for row in conn.execute("SELECT * FROM security_events")]
                    self.assertEqual(conn.execute("SELECT count(*) FROM context_revisions").fetchone()[0],0)
                self.assertTrue(any(row["actor_id"]==writer.user_id for row in events))
                for forbidden in ("fixture-access","writer-sub","original revision",cid):
                    self.assertNotIn(forbidden,json.dumps(events))
        print("Native PostgreSQL authenticated HTTP context/artifact/handoff exchange, isolation and revocation verified")

    async def _live_vault_broker(self,database,runtime,writer,reviewer,worker):
        """Combined real Vault and restricted native PostgreSQL; HTTP effect mocked."""
        import httpx
        from unittest.mock import patch
        from vault_live_fixture import temporary_vault
        from platform_core.context_store import AccessDenied, Conflict
        from platform_core.postgres_approved_actions import ExternalActionUnavailable
        from platform_core.postgres_credential_broker import (
            ConnectorCredentialAdmin, PostgresBrokeredActions, brokered_binding)
        from platform_core.postgres_recovery_verification import _tables

        project="p"
        kind="github.vault"
        reference="uaip/github"
        first="fixture-connector-token-version-one"
        second="fixture-connector-token-version-two"
        effects=[]
        expected=[first]
        lose_response=[False]
        async def endpoint(request):
            # Mock transport is the only business endpoint; no SaaS is contacted.
            self.assertEqual((request.method,str(request.url)),
                             ("POST","https://api.github.com/repos/owner/repo/issues"))
            self.assertTrue(request.headers.get("authorization")=="Bearer "+expected[0],
                            "unexpected credential at fixture endpoint")
            effects.append(request.method)
            if lose_response[0]:
                raise httpx.ReadError("fixture lost acknowledgement",request=request)
            return httpx.Response(201,json={"number":len(effects)})

        async with temporary_vault(self,token_ttl="90s",token_max_ttl="180s",
                                   secret_id_ttl="300s") as (write,role,session,provider):
            providers={"live-vault":provider}
            admin=ConnectorCredentialAdmin(database,providers)
            descriptor=admin.provision("t",project,"vault-github",kind,"github","owner/repo",
                                       "live-vault",reference,material_version=1)

            def service(config):
                return PostgresBrokeredActions(runtime,{("t",project,kind):
                    brokered_binding(config,transport=httpx.MockTransport(endpoint))},providers)

            def request(broker,label,approve=True):
                action=broker.submit(writer,project,kind,
                    {"operation":"create_issue","title":"Vault fixture","body":"Reviewed"},
                    "vault-ci-"+label)["action_id"]
                binding=broker.preview(reviewer,project,action,worker.user_id)["approval_binding"]
                if approve:
                    broker.decide(reviewer,project,action,worker.user_id,
                                  approval_binding=binding,approved=True)
                return action,binding

            async def execute(broker,action,binding):
                return await broker.run(worker,project,action,approval_binding=binding)

            def use(action):
                with database.transaction(read_only=True) as conn:
                    return conn.execute("""SELECT binding_revision,material_version
                        FROM uai_persistence.connector_credential_uses
                        WHERE tenant_id='t' AND project_id='p' AND action_id=%s""",(action,)).fetchone()

            def unresolved(broker,action):
                state=broker.get(writer,project,action)
                self.assertIn(state["status"],("running","expired"))
                self.assertIsNone(state["result"])

            broker=service(descriptor)
            # Spy on the real provider: no mock secret or authentication result.
            with patch.object(provider,"read",wraps=provider.read) as reads:
                action,binding=request(broker,"unapproved",approve=False)
                with self.assertRaises(AccessDenied):
                    await execute(broker,action,binding)
                reads.assert_not_called()
                self.assertIsNone(session._grant)
                self.assertIsNone(use(action))
                self.assertEqual(effects,[])
                broker.decide(reviewer,project,action,worker.user_id,
                              approval_binding=binding,approved=True)
                result=await execute(broker,action,binding)
                self.assertEqual(result["status"],"completed")
                self.assertEqual(result["result"]["number"],1)
                self.assertEqual(use(action),(1,1))
                self.assertEqual(reads.call_count,1)
                self.assertIsNotNone(session._grant)
                with self.assertRaises(Conflict):
                    await execute(broker,action,binding)
                self.assertEqual(reads.call_count,1)

                # Vault has a newer version than the independently approved binding.
                stale,stale_binding=request(broker,"version-mismatch")
                pending,pending_binding=request(broker,"stale-approval")
                await write("secret/data/uaip/github",{"data":{"token":second}})
                with self.assertRaises(ExternalActionUnavailable):
                    await execute(broker,stale,stale_binding)
                self.assertIsNone(use(stale))
                unresolved(broker,stale)
                with self.assertRaises(Conflict):
                    await execute(broker,stale,stale_binding)
                self.assertEqual(len(effects),1)
                self.assertEqual(reads.call_count,2)

                descriptor=admin.rotate("t",project,"vault-github",reference=reference,
                                        material_version=2,enabled=True,expected_revision=1)
                with self.assertRaises((AccessDenied,Conflict)):
                    await execute(broker,pending,pending_binding)
                self.assertIsNone(use(pending))
                self.assertEqual(reads.call_count,2)

                expected[0]=second
                rotated=service(descriptor)
                action,binding=request(rotated,"rotated")
                self.assertEqual((await execute(rotated,action,binding))["status"],"completed")
                self.assertEqual(use(action),(2,2))
                self.assertEqual(len(effects),2)

                # Revoke the actual cached Vault token, not a simulated provider error.
                revoked_token=session._grant.token
                await write("auth/token/revoke",{"token":revoked_token})
                denied,denied_binding=request(rotated,"revoked")
                with self.assertRaises(ExternalActionUnavailable):
                    await execute(rotated,denied,denied_binding)
                self.assertIsNone(use(denied))
                unresolved(rotated,denied)
                self.assertEqual(len(effects),2)
                with self.assertRaises(Conflict):
                    await execute(rotated,denied,denied_binding)

                replacement=(await write("auth/approle/role/uaip/secret-id",{}))["data"]["secret_id"]
                session.replace_credentials(role,replacement)
                action,binding=request(rotated,"recovered")
                self.assertEqual((await execute(rotated,action,binding))["status"],"completed")
                self.assertEqual(use(action),(2,2))
                self.assertEqual(len(effects),3)

                # A request with a lost acknowledgement is never automatically replayed.
                lose_response[0]=True
                ambiguous,ambiguous_binding=request(rotated,"lost-response")
                with self.assertRaisesRegex(ExternalActionUnavailable,"outcome uncertain"):
                    await execute(rotated,ambiguous,ambiguous_binding)
                self.assertEqual(use(ambiguous),(2,2))
                unresolved(rotated,ambiguous)
                with self.assertRaises(Conflict):
                    await execute(rotated,ambiguous,ambiguous_binding)
                self.assertEqual(len(effects),4)

                # Check the entire native logical row inventory, not just payloads.
                secrets=(first,second,revoked_token,session._grant.token,replacement)
                with database.transaction(read_only=True) as conn:
                    for table in _tables(18):
                        rows=conn.execute("SELECT to_jsonb(t)::text FROM "+table+" AS t").fetchall()
                        self.assertFalse(any(secret in row[0] for row in rows for secret in secrets),
                                         "credential material persisted in native logical rows")
        print("Native PostgreSQL real Vault TLS/AppRole broker: approval, KV rotation, revoked token, no replay and no credential persistence verified")

    def _backup_roundtrip(self, database, dsn):
        import subprocess
        import tempfile
        from pathlib import Path
        import psycopg
        from psycopg.conninfo import make_conninfo
        from platform_core.postgres_backup import backup, restore
        from platform_core.recovery import RecoveryError

        self.assertEqual(database.target, PostgresTarget("uai_ci_test", "uai_ci_owner"))
        # Both databases are in the same disposable container. No runtime
        # role gets CONNECT to the restored database.
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE DATABASE uai_ci_recovery TEMPLATE template0")
            conn.execute("REVOKE CONNECT ON DATABASE uai_ci_recovery FROM PUBLIC")
        restored = PostgresDatabase(PostgresTarget("uai_ci_recovery", "uai_ci_owner"),
            lambda: psycopg.connect(make_conninfo(dsn, dbname="uai_ci_recovery"), autocommit=True))

        class ContainerTools:
            # Use the exact server image's PostgreSQL clients and Unix socket.
            # The archive is streamed through a private host file, not copied
            # into the container or emitted to CI logs.
            def dump(self, target, archive, version):
                assert version == 18
                with archive.open("wb") as output:
                    subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                        "--no-password", "--username="+target.role, "--dbname="+target.database,
                        "--format=custom", "--schema=uai_persistence", "--extension=vector",
                        "--no-owner", "--no-privileges", "--no-tablespaces"],
                        stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
            def dump_fenced(self, target, archive):
                with archive.open("wb") as output:
                    subprocess.run(["docker", "exec", "uai-postgres-ci", "pg_dump",
                        "--no-password", "--username="+target.role, "--dbname="+target.database,
                        "--format=custom", "--schema=uai_persistence",
                        "--schema=uai_recovery_fence", "--extension=vector",
                        "--no-owner", "--no-privileges", "--no-tablespaces"],
                        stdout=output, stderr=subprocess.DEVNULL, check=True, timeout=60)
            def restore(self, target, archive):
                with archive.open("rb") as source:
                    subprocess.run(["docker", "exec", "-i", "uai-postgres-ci", "pg_restore",
                        "--no-password", "--username="+target.role, "--dbname="+target.database,
                        "--single-transaction", "--exit-on-error", "--no-owner",
                        "--no-privileges", "--no-tablespaces"],
                        stdin=source, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        check=True, timeout=60)

        from platform_core.context_store import Principal, AccessDenied
        from platform_core.postgres_task_intents import PostgresTaskIntentStore
        from platform_core.postgres_context_store import PostgresContextStore
        from platform_core.postgres_recovery_quarantine import quarantine
        from platform_core.postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError
        pending = PostgresTaskIntentStore(database).submit(
            Principal("t","writer"),"p","dispatch-agent","Recovery fixture",
            "ci-quarantine-pending",["text.generate"],[])
        tools = ContainerTools()
        with tempfile.TemporaryDirectory() as tmp:
            sealed = Path(tmp)/"postgres.enc"
            key = os.urandom(32)
            manifest = backup(database, sealed, key, expected_version=18,
                              tools=tools, writers_fenced=True)
            with self.assertRaises(RecoveryError):
                restore(restored, sealed, b"x"*32, tools=tools, isolated=True)
            self.assertEqual(SchemaMigrator(restored).status()["version"], 0)
            self.assertEqual(restore(restored, sealed, key, tools=tools, isolated=True), manifest)
            self.assertEqual(SchemaMigrator(restored).status()["version"], 18)
            with restored.transaction(read_only=True) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0], 1)
                self.assertFalse(conn.execute(
                    "SELECT pg_catalog.has_database_privilege('uai_ci_context',current_database(),'CONNECT')"
                ).fetchone()[0])
            with self.assertRaises(RecoveryError):
                restore(restored, sealed, key, tools=tools, isolated=True)
            print("Native PostgreSQL encrypted dump/restore and logical manifest verified")
            with self.assertRaises(RecoveryError):
                quarantine(restored, manifest, b"x"*32, source_database=database.target.database,
                           isolated=True)
            report = quarantine(restored, manifest, key, source_database=database.target.database,
                                isolated=True)
            self.assertTrue(report["quarantined"])
            self.assertFalse(report["activation_allowed"])
            self.assertGreaterEqual(report["memberships_removed"], 1)
            self.assertGreaterEqual(report["task_intents_cancelled"], 1)
            with restored.transaction(read_only=True) as conn:
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone()[0],0)
                self.assertEqual(conn.execute(
                    "SELECT status FROM uai_persistence.task_intent_events WHERE task_id=%s ORDER BY revision DESC LIMIT 1",
                    (pending["task_id"],)).fetchone()[0],"cancelled")
                self.assertEqual(conn.execute(
                    "SELECT count(*) FROM uai_persistence.execution_outcomes WHERE status='completed'").fetchone()[0],
                    2)
                self.assertEqual(conn.execute(
                    "SELECT count(*) FROM uai_persistence.external_action_outcomes WHERE status='completed'").fetchone()[0],
                    2)
                self.assertEqual(conn.execute(
                    "SELECT count(*) FROM uai_persistence.audit_events WHERE operation='recovery.quarantined'").fetchone()[0],1)
            # Reinstating a membership alone cannot release the project fence.
            with restored.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','writer','writer')")
            with self.assertRaises(AccessDenied):
                PostgresContextStore(restored).publish(Principal("t","writer"),"p","denied","denied")
            with restored.transaction() as conn:
                conn.execute("DELETE FROM uai_persistence.memberships WHERE user_id='writer'")
            with self.assertRaisesRegex(RuntimeRoleError,"quarantined"):
                ContextRuntimeRole(restored,"uai_ci_context").configure(execute=True)
            with self.assertRaises(RecoveryError):
                quarantine(restored,manifest,key,source_database=database.target.database,isolated=True)
            self.assertEqual(PostgresTaskIntentStore(database).get(
                Principal("t","writer"),"p",pending["task_id"])["status"],"approval")
            print("Native PostgreSQL restored-state quarantine and execution fences verified")


        # Build an authentic older schema in another disposable CI database.
        # Rehearse the pending migration and verify that the old rows and
        # ledger survive rollback; then prove the normal commit still works.
        from unittest.mock import patch
        from platform_core.postgres_backup import _keys
        from platform_core.postgres_recovery_verification import capture_manifest
        from platform_core.postgres_migration_rehearsal import rehearse
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE DATABASE uai_ci_rehearsal TEMPLATE template0")
            conn.execute("REVOKE CONNECT ON DATABASE uai_ci_rehearsal FROM PUBLIC")
        clone = PostgresDatabase(PostgresTarget("uai_ci_rehearsal", "uai_ci_owner"),
            lambda: psycopg.connect(make_conninfo(dsn, dbname="uai_ci_rehearsal"), autocommit=True))
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:17]):
            SchemaMigrator(clone).migrate(expected_version=0, execute=True)
        with clone.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('rehearsal-ci','preserved')")
        key = os.urandom(32)
        baseline = capture_manifest(clone, expected_version=17, key=_keys(key)[1])
        report = rehearse(clone, baseline, key, source_database="uai_ci_test", isolated=True)
        self.assertEqual(report["rehearsed"], [18])
        self.assertTrue(report["rolled_back"])
        self.assertEqual(SchemaMigrator(clone).status()["version"], 17)
        with clone.transaction(read_only=True) as conn:
            self.assertIsNone(conn.execute(
                "SELECT pg_catalog.to_regclass('uai_persistence.knowledge_derived_sources')").fetchone()[0])
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0],1)
        self.assertEqual(SchemaMigrator(clone).migrate(expected_version=17, execute=True)["version"],18)
        print("Native PostgreSQL v17 to v18 rollback rehearsal and subsequent migration verified")

        # The independently migrated clone supplies the empty v18 reference.
        from platform_core.postgres_recovery_reconciliation import reconcile
        with clone.transaction() as conn:
            conn.execute("DELETE FROM uai_persistence.projects WHERE tenant_id='rehearsal-ci'")
        initial = reconcile(restored, clone, isolated=True)
        if initial["schema_drift"]:
            # Safe diagnostic: these are generated disposable fixture catalogs,
            # not production data or credentials. Keep the comparison strict.
            from platform_core.postgres_recovery_reconciliation import _SCHEMA
            from collections import Counter
            for category in initial["schema_drift"]:
                with clone.transaction(read_only=True) as conn:
                    expected = Counter(conn.execute(_SCHEMA[category]).fetchall())
                with restored.transaction(read_only=True) as conn:
                    observed = Counter(conn.execute(_SCHEMA[category]).fetchall())
                print("Reference-only",category,repr(expected-observed),flush=True)
                print("Restore-only",category,repr(observed-expected),flush=True)
        self.assertEqual(initial["schema_drift"], [])
        self.assertTrue(initial["sequence_safe"])
        self.assertFalse(initial["activation_allowed"])
        # The archive intentionally omitted privileges. Reconcile the known
        # trigger-function PUBLIC default using an explicit operator revoke.
        with restored.transaction() as conn:
            conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
        clean = reconcile(restored, clone, isolated=True)
        self.assertEqual(clean["schema_drift"], [])
        self.assertEqual(clean["privilege_drift"], [])
        self.assertTrue(clean["reconciled"])
        # A real semantic constraint change must still be flagged.
        with restored.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.knowledge_vectors DROP CONSTRAINT knowledge_vectors_embedding_check")
            conn.execute("""ALTER TABLE uai_persistence.knowledge_vectors
                ADD CONSTRAINT knowledge_vectors_embedding_check CHECK(
                uai_persistence.vector_dims(embedding) BETWEEN 1 AND 4097
                AND uai_persistence.vector_norm(embedding)>0)""")
        self.assertIn("constraints",reconcile(restored,clone,isolated=True)["schema_drift"])
        with restored.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.knowledge_vectors DROP CONSTRAINT knowledge_vectors_embedding_check")
            conn.execute("""ALTER TABLE uai_persistence.knowledge_vectors
                ADD CONSTRAINT knowledge_vectors_embedding_check CHECK(
                uai_persistence.vector_dims(embedding) BETWEEN 1 AND 4096
                AND uai_persistence.vector_norm(embedding)>0)""")
        self.assertTrue(reconcile(restored,clone,isolated=True)["reconciled"])

        # Inject independent schema, sequence and column privilege drift on
        # the disposable restore only. Reconciliation itself must not repair.
        with restored.transaction() as conn:
            conn.execute("CREATE INDEX ci_unexpected ON uai_persistence.projects(project_id)")
            conn.execute("GRANT SELECT(project_id) ON uai_persistence.projects TO uai_ci_context")
            conn.execute("SELECT pg_catalog.setval('uai_persistence.audit_events_seq_seq',1,false)")
        drift = reconcile(restored, clone, isolated=True)
        self.assertIn("indexes",drift["schema_drift"])
        self.assertIn("column",drift["privilege_drift"])
        self.assertGreater(drift["unexpected_nonowner_grants"],0)
        self.assertFalse(drift["sequence_safe"])
        self.assertFalse(drift["reconciled"])
        with restored.transaction(read_only=True) as conn:
            self.assertEqual(tuple(conn.execute(
                "SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()),(1,False))
        # Test-only explicit remediation; no automatic grants or setval.
        with restored.transaction() as conn:
            conn.execute("DROP INDEX uai_persistence.ci_unexpected")
            conn.execute("REVOKE SELECT(project_id) ON uai_persistence.projects FROM uai_ci_context")
            conn.execute("SELECT pg_catalog.setval('uai_persistence.audit_events_seq_seq',%s,false)",
                         (drift["sequence_minimum"],))
        self.assertTrue(reconcile(restored,clone,isolated=True)["reconciled"])
        print("Native PostgreSQL schema, privilege and sequence reconciliation verified")

        # Arm the release gate only after reconciliation and a fresh authenticated
        # post-quarantine manifest. Restored scopes must remain immutable.
        from platform_core.postgres_recovery_release import (
            ReleaseEvidence, arm_release, _verify_release_gate, _SCOPED)
        evidence=ReleaseEvidence("operator-ci","reviewer-ci","a"*64,"b"*64,"c"*64)
        baseline=capture_manifest(restored,expected_version=18,key=_keys(key)[1])
        with self.assertRaises(ValueError):
            arm_release(restored,clone,baseline,key,evidence,isolated=True)
        gate=arm_release(restored,clone,baseline,key,evidence,isolated=True,consent=True)
        self.assertTrue(gate["gate_armed"])
        self.assertFalse(gate["production_activated"])
        self.assertFalse(gate["historical_projects_released"])
        self.assertEqual(gate["guarded_tables"],len(_SCOPED))
        # Even the owner cannot accidentally restore old membership, overwrite
        # historical policy, delete history or insert a new historical task.
        for sql in (
            "INSERT INTO uai_persistence.memberships VALUES ('t','p','writer','writer')",
            "UPDATE uai_persistence.project_access_policies SET permissions='{}' WHERE tenant_id='t' AND project_id='p'",
            "DELETE FROM uai_persistence.audit_events WHERE tenant_id='t' AND project_id='p'",
            "UPDATE uai_persistence.task_intents SET requester='other' WHERE tenant_id='t' AND project_id='p'",
            "DELETE FROM uai_persistence.execution_outbox WHERE tenant_id='t' AND project_id='p'",
            "TRUNCATE uai_persistence.outbox_receipts",
        ):
            with self.assertRaises(psycopg.Error):
                with restored.transaction() as conn:
                    conn.execute(sql)
        # New scope is allowed; old scope remains blocked at authorization.
        with restored.transaction() as conn:
            conn.execute("INSERT INTO uai_persistence.projects VALUES ('t','fresh-ci')")
            conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','fresh-ci','fresh-user','writer')")
        with restored.transaction(read_only=True) as conn:
            self.assertEqual(_verify_release_gate(conn),len(_SCOPED))
            self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0],2)
        self.assertTrue(ContextRuntimeRole(restored,"uai_ci_context").configure(execute=True)["executed"])
        # A disabled trigger is detected before any further grants.
        with restored.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.memberships DISABLE TRIGGER recovery_guard_row")
        with self.assertRaisesRegex(RuntimeRoleError,"quarantined"):
            ContextRuntimeRole(restored,"uai_ci_context").configure(execute=True)
        with restored.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.memberships ENABLE ALWAYS TRIGGER recovery_guard_row")
        with restored.transaction(read_only=True) as conn:
            self.assertEqual(_verify_release_gate(conn),len(_SCOPED))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RecoveryError,"release-gated"):
                backup(restored,Path(tmp)/"blocked.enc",key,expected_version=18,
                       tools=tools,writers_fenced=True)
        print("Native PostgreSQL controlled release and historical replay fences verified")

        # Preserve the release fence across a second encrypted archive roundtrip.
        from platform_core.postgres_fence_backup import backup_fenced, restore_fenced
        with psycopg.connect(dsn, autocommit=True) as conn:
            conn.execute("CREATE DATABASE uai_ci_fenced_restore TEMPLATE template0")
            conn.execute("REVOKE CONNECT ON DATABASE uai_ci_fenced_restore FROM PUBLIC")
        held=PostgresDatabase(PostgresTarget("uai_ci_fenced_restore","uai_ci_owner"),
            lambda: psycopg.connect(make_conninfo(dsn,dbname="uai_ci_fenced_restore"),autocommit=True))
        with tempfile.TemporaryDirectory() as tmp:
            sealed=Path(tmp)/"fenced.enc"
            fenced=backup_fenced(restored,sealed,key,tools=tools,writers_fenced=True)
            # Measure the actual CI recovery stages, without pretending the
            # synthetic incident or database release is production service RTO.
            from datetime import datetime, timezone
            from hashlib import sha256
            from platform_core.postgres_recovery_readiness import (
                RecoveryObservation, RecoveryObjectives, EvidenceCheck, assess_recovery)
            incident_at=datetime.now(timezone.utc)

            with self.assertRaises(RecoveryError):
                restore_fenced(held,sealed,b"x"*32,tools=tools,isolated=True)
            with self.assertRaises(RecoveryError):
                restore(held,sealed,key,tools=tools,isolated=True)
            self.assertEqual(SchemaMigrator(held).status()["version"],0)
            restore_started_at=datetime.now(timezone.utc)
            result=restore_fenced(held,sealed,key,tools=tools,isolated=True)
            held_verified_at=datetime.now(timezone.utc)

            self.assertEqual(result["manifest"],fenced)
            self.assertTrue(result["verified"])
            self.assertTrue(result["held"])
            self.assertFalse(result["activation_allowed"])
            self.assertFalse(result["runtime_grants_allowed"])
            with held.transaction(read_only=True) as conn:
                self.assertEqual(_verify_release_gate(conn),len(_SCOPED))
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.projects").fetchone()[0],2)
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_recovery_fence.historical_projects").fetchone()[0],1)
                self.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_context',current_database(),'CONNECT')").fetchone()[0])
            with self.assertRaisesRegex(RuntimeRoleError,"offline restore hold"):
                ContextRuntimeRole(held,"uai_ci_context").configure(execute=True)
            with self.assertRaises(psycopg.Error):
                with held.transaction() as conn:
                    conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','writer','writer')")
            with self.assertRaises(RecoveryError):
                restore_fenced(held,sealed,key,tools=tools,isolated=True)
            with self.assertRaisesRegex(RecoveryError,"held restore"):
                backup_fenced(held,Path(tmp)/"held.enc",key,tools=tools,writers_fenced=True)
            # A fresh target-specific release is required even if the archive
            # carries a previously valid release receipt.
            from platform_core.postgres_held_recovery_release import release_held
            fresh_evidence=ReleaseEvidence("operator-ci","reviewer-ci","d"*64,"e"*64,"f"*64)
            kwargs={"source_database":restored.target.database,"isolated":True,"consent":True}
            with self.assertRaises(ValueError):
                release_held(held,clone,fenced,key,fresh_evidence,
                    source_database=restored.target.database,isolated=True)
            with self.assertRaises(RecoveryError):
                release_held(held,clone,fenced,b"x"*32,fresh_evidence,**kwargs)
            with self.assertRaisesRegex(RecoveryError,"fresh target-specific evidence"):
                release_held(held,clone,fenced,key,evidence,**kwargs)
            with held.transaction(read_only=True) as conn:
                self.assertIsNotNone(conn.execute(
                    "SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()[0])
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone()[0],1)
                old_receipt=conn.execute("SELECT manifest_digest FROM uai_recovery_fence.release_receipt").fetchone()[0]
                old_history=conn.execute("""SELECT event_id,operation,resource_id
                    FROM uai_persistence.audit_events WHERE tenant_id='t' AND project_id='p'
                    ORDER BY seq""").fetchall()
            released=release_held(held,clone,fenced,key,fresh_evidence,**kwargs)
            release_verified_at=datetime.now(timezone.utc)

            self.assertTrue(released["hold_removed"])
            self.assertEqual(released["newly_fenced_projects"],1)
            self.assertEqual(released["memberships_removed"],1)
            self.assertFalse(released["production_activated"])
            self.assertFalse(released["connect_granted"])
            self.assertFalse(released["historical_projects_released"])
            with held.transaction(read_only=True) as conn:
                self.assertIsNone(conn.execute(
                    "SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()[0])
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_recovery_fence.historical_projects").fetchone()[0],2)
                self.assertEqual(conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone()[0],0)
                self.assertNotEqual(conn.execute("SELECT manifest_digest FROM uai_recovery_fence.release_receipt").fetchone()[0],old_receipt)
                self.assertEqual(conn.execute("""SELECT event_id,operation,resource_id
                    FROM uai_persistence.audit_events WHERE tenant_id='t' AND project_id='p'
                    ORDER BY seq""").fetchall(),old_history)
                self.assertFalse(conn.execute("SELECT pg_catalog.has_database_privilege('uai_ci_context',current_database(),'CONNECT')").fetchone()[0])
                self.assertEqual(_verify_release_gate(conn),len(_SCOPED))
            for project in ("p","fresh-ci"):
                with self.assertRaises(psycopg.Error):
                    with held.transaction() as conn:
                        conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t',%s,'writer','writer')",(project,))
            with self.assertRaises(RecoveryError):
                release_held(held,clone,fenced,key,fresh_evidence,**kwargs)
            with held.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.projects VALUES ('t','third-ci')")
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','third-ci','fresh-user','writer')")
            self.assertTrue(ContextRuntimeRole(held,"uai_ci_context").configure(execute=True)["executed"])
            third=backup_fenced(held,Path(tmp)/"third.enc",key,tools=tools,writers_fenced=True)
            self.assertNotEqual(third.fence_digest,fenced.fence_digest)
            # No externally verified checkpoint or service health claim exists
            # in this offline fixture. Those objectives must remain unknown.
            observation=RecoveryObservation(
                environment="ci",archive_digest=sha256(sealed.read_bytes()).hexdigest(),
                manifest_digest=fenced.platform.digest,source_database=restored.target.database,
                target_database=held.target.database,operator="ci-operator",reviewer="ci-fixture-reviewer",
                incident_at=incident_at,restore_started_at=restore_started_at,
                held_verified_at=held_verified_at,release_verified_at=release_verified_at,
                evidence=(EvidenceCheck("archive_authentication",True,fenced.fence_digest),))
            readiness=assess_recovery(observation,RecoveryObjectives(300,60))
            metrics=readiness["metrics"]
            self.assertGreaterEqual(metrics["restore_to_verified_hold_seconds"],0)
            self.assertGreaterEqual(metrics["incident_to_verified_release_seconds"],0)
            self.assertIsNone(metrics["observed_rto_seconds"])
            self.assertIsNone(metrics["observed_rpo_seconds"])
            self.assertFalse(readiness["eligible_for_independent_acceptance_review"])
            self.assertFalse(readiness["activation_allowed"])
            print("Native PostgreSQL CI recovery stage observations:",metrics)
            print("Native PostgreSQL fresh-evidence held restore release and expanded replay fences verified")
            self._recovery_failure_drill(dsn,tools,sealed,fenced,key,clone,
                                         restored.target.database,fresh_evidence)

        print("Native PostgreSQL fence-aware encrypted backup/restore and durable offline hold verified")


    def _recovery_failure_drill(self, dsn, tools, sealed, manifest, key,
                                reference, source_name, evidence):
        """Exercise real PostgreSQL commit and rollback boundaries in disposable CI."""
        import tempfile
        from pathlib import Path
        from unittest.mock import patch
        import psycopg
        from psycopg.conninfo import make_conninfo
        from platform_core.postgres_fence_backup import restore_fenced, backup_fenced
        from platform_core.postgres_held_recovery_release import release_held
        from platform_core.postgres_recovery_verification import _capture_connection
        from platform_core.postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError
        from platform_core.postgres_recovery_release import _verify_release_gate
        from platform_core.recovery import RecoveryError

        def target(name):
            # Only fixed disposable database names, never a caller-supplied DB.
            self.assertIn(name,("uai_ci_interrupted_restore","uai_ci_failed_release"))
            with psycopg.connect(dsn,autocommit=True) as conn:
                conn.execute("CREATE DATABASE "+name+" TEMPLATE template0")
                conn.execute("REVOKE CONNECT ON DATABASE "+name+" FROM PUBLIC")
            return PostgresDatabase(PostgresTarget(name,"uai_ci_owner"),
                lambda: psycopg.connect(make_conninfo(dsn,dbname=name),autocommit=True))

        def assert_held(db):
            with db.transaction(read_only=True) as conn:
                self.assertIsNotNone(conn.execute(
                    "SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()[0])
                self.assertFalse(conn.execute("""SELECT pg_catalog.has_database_privilege(
                    'uai_ci_context',current_database(),'CONNECT')""").fetchone()[0])
            with self.assertRaisesRegex(RuntimeRoleError,"offline restore hold"):
                ContextRuntimeRole(db,"uai_ci_context").configure(execute=True)

        interrupted=target("uai_ci_interrupted_restore")
        # The real archive client commits, but the caller never sees success.
        # This models an unknown pg_restore outcome without killing CI processes.
        original_restore=tools.restore
        def committed_but_failed(db,archive):
            original_restore(db,archive)
            raise RuntimeError("fixture private restore error")
        with patch.object(tools,"restore",side_effect=committed_but_failed) as restore:
            with self.assertRaises(RecoveryError) as error:
                restore_fenced(interrupted,sealed,key,tools=tools,isolated=True)
            self.assertNotIn("fixture private",str(error.exception))
            restore.assert_called_once()
        self.assertEqual(SchemaMigrator(interrupted).status()["version"],18)
        assert_held(interrupted)
        with patch.object(tools,"restore",wraps=original_restore) as restore:
            with self.assertRaises(RecoveryError):
                restore_fenced(interrupted,sealed,key,tools=tools,isolated=True)
            restore.assert_not_called()

        failed=target("uai_ci_failed_release")
        self.assertEqual(restore_fenced(failed,sealed,key,tools=tools,isolated=True)["manifest"],manifest)

        def state():
            with failed.transaction(read_only=True) as conn:
                return {
                    "memberships":conn.execute("SELECT count(*) FROM uai_persistence.memberships").fetchone()[0],
                    "policies":conn.execute("""SELECT tenant_id,project_id,classification,permissions,revision
                        FROM uai_persistence.project_access_policies ORDER BY tenant_id,project_id""").fetchall(),
                    "history":conn.execute("""SELECT event_id,operation,resource_id
                        FROM uai_persistence.audit_events ORDER BY seq""").fetchall(),
                    "scopes":conn.execute("""SELECT tenant_id,project_id
                        FROM uai_recovery_fence.historical_projects ORDER BY tenant_id,project_id""").fetchall(),
                    "receipt":conn.execute("SELECT * FROM uai_recovery_fence.release_receipt").fetchall(),
                    "sequence":conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone(),
                }
        before=state()
        # Catalog/ACL changes after the authenticated archive was restored must
        # fail before quarantine or release writes. Repair the injected drift
        # only within this disposable fixture to continue the next drill.
        with failed.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.memberships DISABLE TRIGGER recovery_guard_row")
        with self.assertRaisesRegex(RecoveryError,"historical replay trigger inventory changed"):
            release_held(failed,reference,manifest,key,evidence,source_database=source_name,
                         isolated=True,consent=True)
        assert_held(failed)
        with failed.transaction() as conn:
            conn.execute("ALTER TABLE uai_persistence.memberships ENABLE ALWAYS TRIGGER recovery_guard_row")
            conn.execute("GRANT USAGE ON SCHEMA uai_persistence TO uai_ci_context")
        with self.assertRaisesRegex(RecoveryError,"unexpected nonowner grants"):
            release_held(failed,reference,manifest,key,evidence,source_database=source_name,
                         isolated=True,consent=True)
        assert_held(failed)
        with failed.transaction() as conn:
            conn.execute("REVOKE USAGE ON SCHEMA uai_persistence FROM uai_ci_context")
        self.assertEqual(state(),before)
        # Fail after the actual hold DROP and all fence writes, before commit.
        # The transaction must roll back DDL, memberships, policies and receipt.
        calls=0
        def fail_before_commit(conn,*args):
            nonlocal calls
            calls+=1
            if calls==2:
                self.assertIsNone(conn.execute(
                    "SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()[0])
                raise RuntimeError("fixture private release error")
            return _capture_connection(conn,*args)
        with patch("platform_core.postgres_held_recovery_release._capture_connection",
                   side_effect=fail_before_commit):
            with self.assertRaises(RecoveryError) as error:
                release_held(failed,reference,manifest,key,evidence,source_database=source_name,
                             isolated=True,consent=True)
            self.assertNotIn("fixture private",str(error.exception))
        self.assertEqual(calls,2)
        assert_held(failed)
        after=state()
        # PostgreSQL sequence consumption is intentionally not rolled back.
        # A sequence restored with is_called=false consumes last_value on its
        # first nextval(), so last_value need not increase on that invocation.
        # The fence manifest uses both fields; compare the actual next value.
        old_last,old_called=before.pop("sequence")
        new_last,new_called=after.pop("sequence")
        self.assertTrue(new_called)
        self.assertGreater(new_last+int(new_called),old_last+int(old_called))
        self.assertEqual(after,before)
        with failed.transaction(read_only=True) as conn:
            _verify_release_gate(conn)
        with self.assertRaises(psycopg.Error):
            with failed.transaction() as conn:
                conn.execute("INSERT INTO uai_persistence.memberships VALUES ('t','p','writer','writer')")
        # The old manifest no longer authenticates the sequence state. Never
        # reset the sequence or try to force the operation through.
        with self.assertRaisesRegex(RecoveryError,"fence manifest mismatch"):
            release_held(failed,reference,manifest,key,evidence,source_database=source_name,
                         isolated=True,consent=True)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RecoveryError,"held restore"):
                backup_fenced(failed,Path(tmp)/"blocked.enc",key,tools=tools,writers_fenced=True)
        assert_held(failed)
        print("Native PostgreSQL interrupted restore and precommit release rollback failure drills verified")



class RecoveryFixtureConnection(Connection):
    def execute(self, sql, params=()):
        if " AS row_digest FROM " in sql:
            self.s.calls.append((sql, params))
            if self.s.fail and self.s.fail in sql:
                raise RuntimeError("sensitive row data")
            table = sql.split(" AS row_digest FROM ")[1].split(" AS t")[0]
            rows = sorted(self.s.recovery_rows.get(table, []))
            return Rows([(row,) for row in rows[:params[0]]])
        return super().execute(sql, params)


class RecoveryManifestTests(unittest.TestCase):
    def setUp(self):
        from platform_core.postgres_recovery_verification import capture_manifest, verify_manifest
        self.capture = capture_manifest
        self.verify = verify_manifest
        self.f = Fixture()
        self.f.recovery_rows = {"uai_persistence.projects": [b"a"*32, b"b"*32]}
        self.db = PostgresDatabase(PostgresTarget("testdb", "uai"),
                                   lambda: RecoveryFixtureConnection(self.f))
        SchemaMigrator(self.db).migrate(expected_version=0, execute=True)
        self.f.calls.clear()
        self.key = b"k"*32

    def manifest(self, **kwargs):
        return self.capture(self.db, expected_version=18, key=self.key, **kwargs)

    def test_deterministic_read_only_and_complete_inventory(self):
        from platform_core.postgres_recovery_verification import _tables
        first = self.manifest()
        self.f.recovery_rows["uai_persistence.projects"].reverse()
        self.assertEqual(first, self.manifest())
        self.assertEqual(self.verify(self.db, first, key=self.key), first)
        queries = [sql for sql, _ in self.f.calls]
        self.assertIn("SET LOCAL row_security = off", queries)
        self.assertTrue(any("SERIALIZABLE READ ONLY" in sql for sql in queries))
        self.assertEqual(set(_tables(18)), self.f.tables)
        self.assertEqual(len([sql for sql in queries if " AS row_digest FROM " in sql]),
                         3*len(self.f.tables))

    def test_changed_rows_duplicates_wrong_key_and_version(self):
        from platform_core.postgres_recovery_verification import RecoveryVerificationError
        first = self.manifest()
        with self.assertRaises(RecoveryVerificationError):
            self.verify(self.db, first, key=b"x"*32)
        for changed in ([b"a"*32], [b"a"*32, b"c"*32], [b"a"*32, b"b"*32, b"b"*32]):
            self.f.recovery_rows["uai_persistence.projects"] = changed
            with self.assertRaises(RecoveryVerificationError):
                self.verify(self.db, first, key=self.key)
        with self.assertRaises(RecoveryVerificationError):
            self.capture(self.db, expected_version=17, key=self.key)

    def test_bounded_and_sanitized_failure(self):
        from platform_core.postgres_recovery_verification import RecoveryVerificationError
        with self.assertRaises(RecoveryVerificationError):
            self.manifest(max_rows=1)
        self.f.fail = " AS row_digest FROM "
        with self.assertRaises(RecoveryVerificationError) as caught:
            self.manifest()
        self.assertNotIn("sensitive", str(caught.exception))
        self.assertEqual(self.f.closed, self.f.commits+self.f.rollbacks)

    def test_ledger_and_missing_relation_failure(self):
        from platform_core.postgres_recovery_verification import RecoveryVerificationError
        self.f.tables.remove("uai_persistence.projects")
        with self.assertRaises(RecoveryVerificationError):
            self.manifest()
        self.f.tables.add("uai_persistence.projects")
        self.f.ledger[-1] = (18, "changed")
        with self.assertRaises(RecoveryVerificationError):
            self.manifest()

    def test_legacy_manifest_rejects_partial_candidate_table(self):
        from platform_core.postgres_recovery_verification import RecoveryVerificationError
        self.f.tables.add("uai_persistence.execution_token_usage")
        with self.assertRaisesRegex(RecoveryVerificationError, "unexpected token accounting relation"):
            self.manifest()

    def test_input_validation(self):
        from platform_core.postgres_recovery_verification import RecoveryManifest
        for value in (True, 0, 19):
            with self.assertRaises(ValueError):
                self.capture(self.db, expected_version=value, key=self.key)
        with self.assertRaises(ValueError):
            self.capture(self.db, expected_version=18, key=b"short")
        with self.assertRaises(ValueError):
            self.manifest(max_rows=1000001)
        with self.assertRaises(ValueError):
            self.verify(self.db, RecoveryManifest(18, 16, "invalid"), key=self.key)


class MigrationRehearsalTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import patch
        from platform_core.postgres_backup import _keys
        from platform_core.postgres_recovery_verification import capture_manifest
        from platform_core.postgres_migration_rehearsal import rehearse
        self.rehearse = rehearse
        self.f = Fixture()
        self.f.recovery_rows = {"uai_persistence.projects": [b"a"*32]}
        self.db = PostgresDatabase(PostgresTarget("testdb", "uai"),
                                   lambda: RecoveryFixtureConnection(self.f))
        with patch("platform_core.postgres_persistence.MIGRATIONS", MIGRATIONS[:17]):
            SchemaMigrator(self.db).migrate(expected_version=0, execute=True)
        self.key = b"k"*32
        self.manifest = capture_manifest(self.db, expected_version=17, key=_keys(self.key)[1])
        mock = patch("platform_core.postgres_migration_rehearsal._check_isolated_connection")
        self.isolation = mock.start()
        self.addCleanup(mock.stop)

    def run_rehearsal(self):
        return self.rehearse(self.db, self.manifest, self.key,
                             source_database="source", isolated=True)

    def test_rehearsal_rolls_back_shared_migration_path(self):
        original = list(self.f.ledger)
        tables = set(self.f.tables)
        rollbacks = self.f.rollbacks
        report = self.run_rehearsal()
        self.assertEqual(report, {"baseline_version":17,"target_version":18,
            "rehearsed":[18],"rolled_back":True,"baseline_verified":True})
        self.assertEqual(self.f.rollbacks,rollbacks+1)
        self.assertEqual(self.f.ledger,original)
        self.assertEqual(self.f.tables,tables)
        self.assertEqual(self.isolation.call_count,3)
        self.assertEqual(SchemaMigrator(self.db).migrate(expected_version=17,execute=True)["version"],18)

    def test_failed_migration_and_sanitized_error(self):
        from platform_core.recovery import RecoveryError
        self.f.fail = "CREATE TABLE uai_persistence.knowledge_derived_sources"
        with self.assertRaises(RecoveryError) as caught:
            self.run_rehearsal()
        self.assertNotIn("sensitive",str(caught.exception))
        self.assertEqual(len(self.f.ledger),17)

    def test_wrong_key_and_changed_baseline_fail_before_ddl(self):
        from platform_core.recovery import RecoveryError
        self.f.calls.clear()
        with self.assertRaises(RecoveryError):
            self.rehearse(self.db,self.manifest,b"x"*32,source_database="source",isolated=True)
        self.f.recovery_rows["uai_persistence.projects"] = [b"b"*32]
        with self.assertRaises(RecoveryError):
            self.run_rehearsal()
        self.assertFalse(any(sql.startswith("CREATE TABLE") for sql,_ in self.f.calls))

    def test_future_relation_or_open_target_rejected(self):
        from platform_core.recovery import RecoveryError
        self.f.tables.add("uai_persistence.knowledge_derived_sources")
        with self.assertRaises(RecoveryError):
            self.run_rehearsal()
        self.f.tables.remove("uai_persistence.knowledge_derived_sources")
        self.isolation.side_effect=RecoveryError("not isolated")
        with self.assertRaises(RecoveryError):
            self.run_rehearsal()
        self.assertEqual(len(self.f.ledger),17)

    def test_explicit_isolation_distinct_name_and_pending_version(self):
        from platform_core.postgres_recovery_verification import RecoveryManifest
        for kwargs in ({"source_database":"source"},{"source_database":"testdb","isolated":True}):
            with self.assertRaises(ValueError):
                self.rehearse(self.db,self.manifest,self.key,**kwargs)
        with self.assertRaises(ValueError):
            self.rehearse(self.db,RecoveryManifest(18,16,"a"*64),self.key,
                          source_database="source",isolated=True)
