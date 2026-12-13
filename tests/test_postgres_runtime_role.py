"""Fixture coverage for opt-in PostgreSQL context runtime role grants."""
from contextlib import contextmanager
import unittest
from unittest.mock import patch

from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget
from platform_core.postgres_runtime_role import (
    ContextRuntimeRole, KnowledgeRuntimeRole, PromotionRuntimeRole, IngestionRuntimeRole, OrganizationRuntimeRole, DocumentRuntimeRole, SemanticRuntimeRole, TaskIntentRuntimeRole, RegistryRuntimeRole, ExecutionAdmissionRuntimeRole, ExecutionAttemptRuntimeRole, OutboxRuntimeRole, LocalDispatchRuntimeRole, ExternalActionRuntimeRole, CredentialActionRuntimeRole, RuntimeRoleError,
    _TABLES, _SEQUENCE, _KNOWLEDGE_TABLES, _PROMOTION_TABLES, _RETENTION_TABLES, _ORG_TABLES, _DOCUMENT_TABLES, _TASK_INTENT_TABLES, _REGISTRY_TABLES, _EXECUTION_TABLES, _ATTEMPT_TABLES, _OUTBOX_TABLES, _EXTERNAL_ACTION_TABLES, _CREDENTIAL_TABLES,
)


class Result:
    def __init__(self, rows): self.rows = rows
    def fetchone(self): return self.rows[0] if self.rows else None
    def fetchall(self): return self.rows


class Fixture:
    def __init__(self):
        self.info = type("Info", (), {"server_version": 170000})()
        self.calls = []
        self.grants = set()
        self.role = (17, False, False, False, False, False, True)
        self.member = False
        self.owner = False
        self.extra = []
        self.fail = False
        self.flags = []
        self.quarantined = False
        self.held = False

    @contextmanager
    def transaction(self, **flags):
        self.flags.append(flags)
        saved = self.grants.copy()
        try:
            yield self
        except BaseException:
            self.grants = saved
            raise

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "to_regnamespace" in sql and params == ("uai_recovery_hold",):
            return Result([("uai_recovery_hold" if self.held else None,)])
        if "FROM uai_persistence.audit_events WHERE operation=" in sql:
            return Result([(1,)] if self.quarantined else [])
        if "FROM pg_catalog.pg_roles" in sql:
            return Result([self.role] if self.role else [])
        if "pg_auth_members" in sql:
            return Result([(self.member,)])
        if "pg_database" in sql:
            return Result([(self.owner,)])
        if "pg_catalog.pg_class" in sql:
            return Result([(n, "r", 99) for n in _TABLES] + [(_SEQUENCE, "S", 99)] + self.extra)
        if "has_" in sql:
            _, resource, privilege = params
            kind = ("SCHEMA" if "has_schema" in sql else
                    "SEQUENCE" if "has_sequence" in sql else "TABLE")
            return Result([((kind, resource, privilege) in self.grants,)])
        if sql.startswith("GRANT "):
            _, privilege, _, kind, resource, _, role = sql.split()
            if role != '"runtime"':
                raise AssertionError("incorrect role quoting")
            if not self.fail:
                self.grants.add((kind, resource, privilege))
        return Result([])


class RuntimeRoleTests(unittest.TestCase):
    def setUp(self):
        self.fixture = Fixture()
        self.db = PostgresDatabase(PostgresTarget("db", "owner"), lambda: None)
        self.db.transaction = self.fixture.transaction
        self.role = ContextRuntimeRole(self.db, "runtime")
        ledger = patch("platform_core.postgres_runtime_role.SchemaMigrator._ledger", return_value=2)
        self.ledger = ledger.start()
        self.addCleanup(ledger.stop)

    def test_dry_run_is_read_only_and_apply_is_idempotent(self):
        plan = self.role.configure()
        self.assertFalse(plan["verified"])
        self.assertEqual(self.fixture.flags[-1], {"read_only": True, "migration": False})
        self.assertFalse(self.fixture.grants)
        self.assertFalse(any(sql.startswith("GRANT ") for sql, _ in self.fixture.calls))
        result = self.role.configure(execute=True)
        self.assertTrue(result["verified"])
        self.assertEqual(result["grants"], plan["grants"])
        self.assertEqual(len(self.fixture.grants), 16)
        self.assertNotIn(("TABLE", "uai_persistence.schema_migrations", "SELECT"), self.fixture.grants)
        self.assertNotIn(("TABLE", "uai_persistence.memberships", "INSERT"), self.fixture.grants)
        self.assertEqual(self.role.configure(execute=True)["grants"], [])
        self.assertTrue(self.role.configure()["verified"])

    def test_quarantined_restore_cannot_receive_runtime_grants(self):
        self.fixture.quarantined = True
        self.assertFalse(self.role.configure()["verified"])
        with self.assertRaisesRegex(RuntimeRoleError,"quarantined"):
            self.role.configure(execute=True)
        self.assertFalse(self.fixture.grants)

    def test_restore_hold_refuses_grants_even_without_quarantine_marker(self):
        self.fixture.held = True
        with self.assertRaisesRegex(RuntimeRoleError,"offline restore hold"):
            self.role.configure(execute=True)
        self.assertFalse(self.fixture.grants)

    def test_rejects_privileged_roles_and_schema_drift(self):
        for role in (None, (17, True, False, False, False, False, True),
                     (17, False, False, False, False, True, True)):
            self.fixture.role = role
            with self.assertRaises(RuntimeRoleError): self.role.configure(execute=True)
        self.fixture.role = (17, False, False, False, False, False, True)
        self.fixture.member = True
        with self.assertRaises(RuntimeRoleError): self.role.configure()
        self.fixture.member = False
        self.fixture.owner = True
        with self.assertRaises(RuntimeRoleError): self.role.configure()
        self.fixture.owner = False
        self.fixture.extra = [("unexpected", "r", 99)]
        with self.assertRaises(RuntimeRoleError): self.role.configure()
        self.fixture.extra = []
        self.ledger.return_value = 1
        with self.assertRaises(RuntimeRoleError): self.role.configure()
        self.assertFalse(self.fixture.grants)

    def test_excess_privileges_and_grant_options_denied(self):
        for grant in (("SCHEMA", "uai_persistence", "CREATE"),
                      ("TABLE", "uai_persistence.contexts", "DELETE"),
                      ("TABLE", "uai_persistence.contexts", "SELECT WITH GRANT OPTION"),
                      ("TABLE", "uai_persistence.schema_migrations", "SELECT"),
                      ("SEQUENCE", "uai_persistence.audit_events_seq_seq", "UPDATE")):
            self.fixture.grants = {grant}
            with self.assertRaises(RuntimeRoleError): self.role.configure(execute=True)
            self.assertEqual(self.fixture.grants, {grant})

    def test_failed_postcheck_and_explicit_role_validation(self):
        self.fixture.fail = True
        with self.assertRaises(RuntimeRoleError): self.role.configure(execute=True)
        self.assertFalse(self.fixture.grants)
        with self.assertRaises(ValueError): self.role.configure(execute=1)
        for role in ("owner", "runtime; DROP TABLE x"):
            with self.assertRaises(ValueError): ContextRuntimeRole(self.db, role)

    def test_version_three_context_role_denies_knowledge_tables(self):
        self.ledger.return_value = 3
        self.fixture.extra = [(name, "r", 99) for name in _KNOWLEDGE_TABLES]
        self.assertTrue(self.role.configure(execute=True)["verified"])
        self.assertEqual(len(self.fixture.grants), 16)
        self.assertFalse(any("knowledge_" in resource for _,resource,_ in self.fixture.grants))
        self.fixture.grants.add(("TABLE", "uai_persistence.knowledge_revisions", "SELECT"))
        with self.assertRaises(RuntimeRoleError):
            self.role.configure()

    def test_knowledge_role_separation_and_idempotence(self):
        knowledge = KnowledgeRuntimeRole(self.db, "runtime")
        with self.assertRaises(RuntimeRoleError):
            knowledge.configure()
        self.ledger.return_value = 3
        self.fixture.extra = [(name, "r", 99) for name in _KNOWLEDGE_TABLES]
        plan = knowledge.configure()
        self.assertFalse(plan["verified"])
        self.assertEqual(len(plan["grants"]), 18)
        self.assertTrue(knowledge.configure(execute=True)["verified"])
        self.assertEqual(knowledge.configure(execute=True)["grants"], [])
        grants = self.fixture.grants
        self.assertIn(("TABLE", "uai_persistence.knowledge_revisions", "INSERT"), grants)
        self.assertNotIn(("TABLE", "uai_persistence.knowledge_grants", "INSERT"), grants)
        self.assertNotIn(("TABLE", "uai_persistence.contexts", "SELECT"), grants)
        self.assertNotIn(("SEQUENCE", "uai_persistence.audit_events_seq_seq", "USAGE"), grants)
        grants.add(("TABLE", "uai_persistence.knowledge_revisions", "UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            knowledge.configure()

    def test_version_four_profiles_separate_promotion_privileges(self):
        self.ledger.return_value = 4
        self.fixture.extra = [(name,"r",99) for name in _KNOWLEDGE_TABLES + _PROMOTION_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any("promotion" in resource or "approvers" in resource
                                 for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        promotion = PromotionRuntimeRole(self.db,"runtime")
        self.assertTrue(promotion.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.knowledge_promotion_events","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.knowledge_revisions","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.knowledge_approvers","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.knowledge_promotion_events","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            promotion.configure()

    def test_version_five_retention_read_only_profiles(self):
        self.ledger.return_value=5
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES]
        for role,read in ((self.role,False),(KnowledgeRuntimeRole(self.db,"runtime"),True),
                          (PromotionRuntimeRole(self.db,"runtime"),True)):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            for table in _RETENTION_TABLES:
                self.assertEqual(("TABLE","uai_persistence."+table,"SELECT") in self.fixture.grants,read)
                self.fixture.grants.add(("TABLE","uai_persistence."+table,"DELETE"))
                with self.assertRaises(RuntimeRoleError):
                    role.configure()
                self.fixture.grants.remove(("TABLE","uai_persistence."+table,"DELETE"))

    def test_v6_lineage_roles(self):
        self.ledger.return_value=6
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)]
        for role,read,write in ((self.role,False,False),(KnowledgeRuntimeRole(self.db,"runtime"),True,False),
                               (PromotionRuntimeRole(self.db,"runtime"),True,False),
                               (IngestionRuntimeRole(self.db,"runtime"),True,True)):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            for privilege,expected in (("SELECT",read),("INSERT",write)):
                self.assertEqual(("TABLE","uai_persistence.knowledge_sources",privilege) in self.fixture.grants,expected)
            if read:
                self.assertIn(("TABLE","uai_persistence.context_revisions","SELECT"),self.fixture.grants)
                self.assertNotIn(("TABLE","uai_persistence.context_revisions","INSERT"),self.fixture.grants)

    def test_v7_organization_read_only_profile(self):
        self.ledger.return_value=7
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any("organization_" in resource for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        reader=OrganizationRuntimeRole(self.db,"runtime")
        self.assertTrue(reader.configure(execute=True)["verified"])
        self.assertFalse(any(privilege!="USAGE" and privilege!="SELECT" for _,_,privilege in self.fixture.grants))
        self.assertNotIn(("TABLE","uai_persistence.context_revisions","SELECT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.organization_exports","INSERT"))
        with self.assertRaises(RuntimeRoleError):
            reader.configure()

    def test_v8_document_role(self):
        self.ledger.return_value=8
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _DOCUMENT_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=DocumentRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.context_revisions","SELECT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.context_revisions","INSERT"),self.fixture.grants)
        for table in _DOCUMENT_TABLES:
            self.assertIn(("TABLE","uai_persistence."+table,"INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.handoffs","DELETE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v9_semantic_role(self):
        self.ledger.return_value=9
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.endswith(".knowledge_vectors") for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=SemanticRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.knowledge_vectors","INSERT"),self.fixture.grants)
        for table in ("knowledge_revisions","knowledge_promotions","knowledge_promotion_events"):
            self.assertNotIn(("TABLE","uai_persistence."+table,"INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.knowledge_vectors","DELETE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v10_task_intent_role(self):
        self.ledger.return_value=10
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _TASK_INTENT_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=TaskIntentRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.context_revisions","SELECT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.context_revisions","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.task_intent_events","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v11_registry_role(self):
        self.ledger.return_value=11
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _REGISTRY_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=RegistryRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertFalse(any(privilege not in ("SELECT","USAGE") for _,_,privilege in self.fixture.grants))
        for name in _REGISTRY_TABLES:
            self.assertIn(("TABLE","uai_persistence."+name,"SELECT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.agents","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v12_execution_admission_role(self):
        self.ledger.return_value=12
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _EXECUTION_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=ExecutionAdmissionRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.execution_claims","INSERT"),self.fixture.grants)
        for name in ("execution_budgets","task_intent_events","agents","model_deployments","context_revisions"):
            self.assertNotIn(("TABLE","uai_persistence."+name,"INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.execution_claims","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v13_attempt_role(self):
        self.ledger.return_value=13
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime"),ExecutionAdmissionRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _ATTEMPT_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=ExecutionAttemptRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.execution_outcomes","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.execution_claims","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.execution_outcomes","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v14_outbox_role(self):
        self.ledger.return_value=14
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES+_OUTBOX_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _OUTBOX_TABLES for _,resource,_ in self.fixture.grants))
        for role in (TaskIntentRuntimeRole(self.db,"runtime"),ExecutionAdmissionRuntimeRole(self.db,"runtime"),ExecutionAttemptRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertIn(("TABLE","uai_persistence.execution_outbox","INSERT"),self.fixture.grants)
            self.assertNotIn(("TABLE","uai_persistence.execution_outbox","SELECT"),self.fixture.grants)
            self.assertFalse(any(resource.split(".")[-1] in ("outbox_leases","outbox_receipts") for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=OutboxRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.outbox_receipts","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.execution_outbox","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.task_intents","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.outbox_receipts","DELETE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v15_dispatch_role(self):
        self.ledger.return_value=15
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES+_OUTBOX_TABLES+("local_dispatch_consents",)]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime"),ExecutionAdmissionRuntimeRole(self.db,"runtime"),ExecutionAttemptRuntimeRole(self.db,"runtime"),OutboxRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.endswith(".local_dispatch_consents") for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=LocalDispatchRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.local_dispatch_consents","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.execution_claims","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.local_dispatch_consents","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v16_external_action_role(self):
        self.ledger.return_value=16
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES+_OUTBOX_TABLES+("local_dispatch_consents",)+_EXTERNAL_ACTION_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime"),ExecutionAdmissionRuntimeRole(self.db,"runtime"),ExecutionAttemptRuntimeRole(self.db,"runtime"),OutboxRuntimeRole(self.db,"runtime"),LocalDispatchRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _EXTERNAL_ACTION_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=ExternalActionRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.external_action_claims","INSERT"),self.fixture.grants)
        self.assertFalse(any(resource.endswith(".context_revisions") for _,resource,_ in self.fixture.grants))
        self.fixture.grants.add(("TABLE","uai_persistence.external_action_claims","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v17_credential_role(self):
        self.ledger.return_value=17
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES+_OUTBOX_TABLES+("local_dispatch_consents",)+_EXTERNAL_ACTION_TABLES+_CREDENTIAL_TABLES]
        for role in (self.role,KnowledgeRuntimeRole(self.db,"runtime"),PromotionRuntimeRole(self.db,"runtime"),IngestionRuntimeRole(self.db,"runtime"),OrganizationRuntimeRole(self.db,"runtime"),DocumentRuntimeRole(self.db,"runtime"),SemanticRuntimeRole(self.db,"runtime"),TaskIntentRuntimeRole(self.db,"runtime"),RegistryRuntimeRole(self.db,"runtime"),ExecutionAdmissionRuntimeRole(self.db,"runtime"),ExecutionAttemptRuntimeRole(self.db,"runtime"),OutboxRuntimeRole(self.db,"runtime"),LocalDispatchRuntimeRole(self.db,"runtime"),ExternalActionRuntimeRole(self.db,"runtime")):
            self.fixture.grants.clear()
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertFalse(any(resource.split(".")[-1] in _CREDENTIAL_TABLES for _,resource,_ in self.fixture.grants))
        self.fixture.grants.clear()
        role=CredentialActionRuntimeRole(self.db,"runtime")
        self.assertTrue(role.configure(execute=True)["verified"])
        self.assertIn(("TABLE","uai_persistence.connector_credential_uses","INSERT"),self.fixture.grants)
        self.assertNotIn(("TABLE","uai_persistence.connector_credentials","INSERT"),self.fixture.grants)
        self.fixture.grants.add(("TABLE","uai_persistence.connector_credentials","UPDATE"))
        with self.assertRaises(RuntimeRoleError):
            role.configure()

    def test_v18_derived_source_privileges(self):
        self.ledger.return_value=18
        self.fixture.extra=[(name,"r",99) for name in _KNOWLEDGE_TABLES+_PROMOTION_TABLES+_RETENTION_TABLES+("knowledge_sources",)+_ORG_TABLES+_DOCUMENT_TABLES+("knowledge_vectors",)+_TASK_INTENT_TABLES+_REGISTRY_TABLES+_EXECUTION_TABLES+_ATTEMPT_TABLES+_OUTBOX_TABLES+("local_dispatch_consents",)+_EXTERNAL_ACTION_TABLES+_CREDENTIAL_TABLES+("knowledge_derived_sources",)]
        for profile in (KnowledgeRuntimeRole,PromotionRuntimeRole,IngestionRuntimeRole,SemanticRuntimeRole,OrganizationRuntimeRole):
            self.fixture.grants.clear()
            role=profile(self.db,"runtime")
            self.assertTrue(role.configure(execute=True)["verified"])
            self.assertIn(("TABLE","uai_persistence.knowledge_derived_sources","SELECT"),self.fixture.grants)
            self.assertEqual(("TABLE","uai_persistence.knowledge_derived_sources","INSERT") in self.fixture.grants,profile is IngestionRuntimeRole)
            self.assertEqual(("TABLE","uai_persistence.handoffs","SELECT") in self.fixture.grants,profile is not OrganizationRuntimeRole)
            self.assertNotIn(("TABLE","uai_persistence.execution_outcomes","INSERT"),self.fixture.grants)
        self.fixture.grants.clear()
        self.assertTrue(self.role.configure(execute=True)["verified"])
        self.assertFalse(any(resource.endswith(".knowledge_derived_sources") for _,resource,_ in self.fixture.grants))
