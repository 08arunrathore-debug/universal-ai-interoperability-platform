"""Explicit operator-only grants for a dedicated trusted context runtime role.

This is NOT tenant isolation, a user-facing authorization API or backend enablement.
Existing roles are provisioned by the database operator, not by the application.
"""
from .postgres_persistence import (
    LOCK_KEY, SCHEMA, PersistenceError, PostgresDatabase, PostgresTarget, SchemaMigrator,
)

# No policy mutation, ledger access, destructive writes or grant options.
_READ = (
    "projects", "memberships", "principal_suspensions", "principal_attributes",
    "project_access_policies", "document_labels", "project_dlp_policies",
    "project_retention",
)
_APPEND = ("contexts", "context_revisions", "audit_events")
_TABLES = {name: ("SELECT",) for name in _READ} | {
    name: ("SELECT", "INSERT") for name in _APPEND
} | {"schema_migrations": ()}
_SEQUENCE = "audit_events_seq_seq"
_KNOWLEDGE_READ = ("applications", "knowledge_namespaces", "knowledge_grants")
_KNOWLEDGE_APPEND = ("knowledge_items", "knowledge_revisions", "knowledge_audit")
_KNOWLEDGE_TABLES = _KNOWLEDGE_READ + _KNOWLEDGE_APPEND
_PROMOTION_TABLES = ("knowledge_approvers", "knowledge_promotions", "knowledge_promotion_events")
_RETENTION_TABLES = ("knowledge_retention", "knowledge_erased_keys")
_ORG_TABLES = ("organization_collections", "organization_grants", "organization_exports")
_DOCUMENT_TABLES = ("artifacts", "handoffs", "handoff_context_refs")
_TASK_INTENT_TABLES = ("task_intents", "task_intent_refs", "task_intent_events")
_REGISTRY_TABLES = ("model_deployments", "agents")
_EXECUTION_TABLES = ("execution_budgets", "execution_admissions", "execution_claims")
_ATTEMPT_TABLES = ("execution_attempts", "execution_outcomes")
_OUTBOX_TABLES = ("execution_outbox", "outbox_leases", "outbox_receipts")
_EXTERNAL_ACTION_TABLES = ("external_action_requests", "external_action_decisions", "external_action_claims",
    "external_action_outcomes", "external_action_reconciliations")
_CREDENTIAL_TABLES = ("connector_credentials", "connector_credential_uses")


class RuntimeRoleError(PersistenceError):
    pass


class ContextRuntimeRole:
    """Active v2-v18 grants and explicitly selected v19 inventory."""

    def __init__(self, database, role, *, runtime_only=False):
        if not isinstance(database, PostgresDatabase):
            raise TypeError("PostgresDatabase required")
        PostgresTarget(database.target.database, role)
        if type(runtime_only) is not bool or (role == database.target.role) != runtime_only:
            raise ValueError("explicit separate owner or self-inspection runtime role required")
        self.database, self.role = database, role
        self._runtime_only = runtime_only

    def _privilege(self, conn, function, resource, privilege):
        # All function names and resources are internal constants.
        row = conn.execute(
            f"SELECT pg_catalog.{function}(%s::name, %s::text, %s::text)",
            (self.role, resource, privilege),
        ).fetchone()
        if row is None or type(row[0]) is not bool:
            raise RuntimeRoleError("privilege inspection unavailable")
        return row[0]

    def _profile(self, version):
        if version not in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-2 through version-19 migration ledger required")
        tables = dict(_TABLES)
        if version >= 3:
            tables.update({name: () for name in _KNOWLEDGE_TABLES})
        if version >= 4:
            tables.update({name: () for name in _PROMOTION_TABLES})
        if version >= 5:
            tables.update({name: () for name in _RETENTION_TABLES})
        if version >= 6:
            tables["knowledge_sources"] = ()
        if version >= 7:
            tables.update({name: () for name in _ORG_TABLES})
        if version >= 8:
            tables.update({name: () for name in _DOCUMENT_TABLES})
        if version >= 9:
            tables["knowledge_vectors"] = ()
        if version >= 10:
            tables.update({name: () for name in _TASK_INTENT_TABLES})
        if version >= 11:
            tables.update({name: () for name in _REGISTRY_TABLES})
        if version >= 12:
            tables.update({name: () for name in _EXECUTION_TABLES})
        if version >= 13:
            tables.update({name: () for name in _ATTEMPT_TABLES})
        if version >= 14:
            tables.update({name: () for name in _OUTBOX_TABLES})
        if version >= 15:
            tables["local_dispatch_consents"] = ()
        if version >= 16:
            tables.update({name: () for name in _EXTERNAL_ACTION_TABLES})
        if version >= 17:
            tables.update({name: () for name in _CREDENTIAL_TABLES})
        if version >= 18:
            tables["knowledge_derived_sources"] = ()
        if version == 19:
            tables["execution_token_usage"] = ()
        return tables, ("USAGE",)

    def _inspect(self, conn, *, version=None):
        tables, sequence_allowed = self._profile(SchemaMigrator._ledger(conn) if version is None else version)
        row = conn.execute(
            """SELECT oid, rolsuper, rolcreaterole, rolcreatedb, rolreplication,
                      rolbypassrls, rolcanlogin
               FROM pg_catalog.pg_roles WHERE rolname = %s""",
            (self.role,),
        ).fetchone()
        if not row or any(row[1:6]) or not row[6]:
            raise RuntimeRoleError("dedicated unprivileged login role required")
        oid = row[0]
        if conn.execute(
            """SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members
               WHERE member = %s OR roleid = %s)""", (oid, oid)
        ).fetchone()[0]:
            raise RuntimeRoleError("runtime role must not have role memberships")
        if conn.execute(
            """SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_database
               WHERE datname = pg_catalog.current_database() AND datdba = %s)""",
            (oid,),
        ).fetchone()[0]:
            raise RuntimeRoleError("runtime role must not own database")
        relations = conn.execute(
            """SELECT c.relname, c.relkind, c.relowner
               FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n
                 ON n.oid = c.relnamespace
               WHERE n.nspname = %s AND c.relkind IN ('r','p','v','m','f','S')
               ORDER BY c.relname""",
            (SCHEMA,),
        ).fetchall()
        actual = {name: kind for name, kind, owner in relations}
        expected = {name: "r" for name in tables} | {_SEQUENCE: "S"}
        if actual != expected or any(owner == oid for _, _, owner in relations):
            raise RuntimeRoleError("unexpected schema relations or runtime ownership")
        missing = []
        p = self._privilege
        if p(conn, "has_schema_privilege", SCHEMA, "CREATE") or p(
            conn, "has_schema_privilege", SCHEMA, "USAGE WITH GRANT OPTION"
        ):
            raise RuntimeRoleError("excessive schema privileges")
        if not p(conn, "has_schema_privilege", SCHEMA, "USAGE"):
            missing.append(("SCHEMA", SCHEMA, "USAGE"))
        table_privileges = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE",
                            "REFERENCES", "TRIGGER"]
        if conn.info.server_version >= 170000:
            table_privileges.append("MAINTAIN")
        for name, allowed in tables.items():
            resource = f"{SCHEMA}.{name}"
            for privilege in table_privileges:
                present = p(conn, "has_table_privilege", resource, privilege)
                grantable = p(conn, "has_table_privilege", resource,
                              privilege + " WITH GRANT OPTION")
                # Also reject column-level grants that could evade table inspection.
                if privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
                    column_present = p(conn, "has_any_column_privilege", resource, privilege)
                    grantable = grantable or p(conn, "has_any_column_privilege", resource,
                                               privilege + " WITH GRANT OPTION")
                else:
                    column_present = False
                if grantable or (privilege not in allowed and (present or column_present)):
                    raise RuntimeRoleError("excessive table or column privileges")
                if privilege in allowed and not present:
                    missing.append(("TABLE", resource, privilege))
        resource = f"{SCHEMA}.{_SEQUENCE}"
        for privilege in ("USAGE", "SELECT", "UPDATE"):
            present = p(conn, "has_sequence_privilege", resource, privilege)
            if p(conn, "has_sequence_privilege", resource, privilege + " WITH GRANT OPTION") or (
                privilege not in sequence_allowed and present
            ):
                raise RuntimeRoleError("excessive sequence privileges")
            if privilege in sequence_allowed and not present:
                missing.append(("SEQUENCE", resource, privilege))
        return missing

    def verify_runtime(self, *, connection_check=None, schema_version=18, recovery_activation=None, profile_name=None):
        """Inspect explicitly selected v18/v19 runtime grants without owner credentials or ledger reads.

        The separate owner preflight checks migration digests and recovery release.
        The optional trusted connection check validates transport in the same
        transaction. This method never grants privileges.
        """
        if not self._runtime_only:
            raise RuntimeRoleError("self-inspection requires runtime-only profile")
        if type(schema_version) is not int or schema_version not in (18,19):
            raise ValueError("reviewed runtime schema version required")
        try:
            with self.database.transaction(read_only=True) as conn:
                if conn.execute("SELECT session_user, current_user").fetchone() != (self.role, self.role):
                    raise RuntimeRoleError("runtime session identity mismatch")
                if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_hold",)).fetchone() != (None,):
                    raise RuntimeRoleError("offline recovery hold")
                if connection_check is not None:
                    connection_check(conn)
                if recovery_activation is not None:
                    if schema_version!=19:
                        raise RuntimeRoleError("recovered runtime requires v19")
                    from .postgres_v19_runtime_activation import verify_recovered_runtime
                    verify_recovered_runtime(conn,profile_name,self.role,recovery_activation)
                elif schema_version==19 and conn.execute(
                        "SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_fence",)).fetchone()!=(None,):
                    raise RuntimeRoleError("v19 recovery activation not authorized")
                if self._inspect(conn,version=schema_version):
                    raise RuntimeRoleError("runtime privileges incomplete")
            return {"verified":True,"schema_inventory_version":schema_version}
        except PersistenceError:
            raise
        except Exception:
            raise RuntimeRoleError("runtime self-inspection failed") from None

    def configure(self, *, execute=False, schema_version=None):
        """Inspect by default; explicit grants commit atomically or fail closed.

        No role creation, revocation, credential management or automatic retry.
        Cooperating migration/grant operations share the migration lock.
        """
        if self._runtime_only:
            raise RuntimeRoleError("runtime-only profile cannot configure grants")
        if type(execute) is not bool:
            raise ValueError("explicit execute flag required")
        if schema_version is not None and (type(schema_version) is not int or schema_version!=19):
            raise ValueError("only explicit v19 grant inventory supported")
        try:
            with self.database.transaction(read_only=not execute, migration=execute) as conn:
                if execute:
                    conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                if execute:
                    hold = conn.execute("SELECT pg_catalog.to_regnamespace(%s)", ("uai_recovery_hold",)).fetchone()
                    if not hold or hold[0] is not None:
                        raise RuntimeRoleError("offline restore hold prevents runtime grants")
                if execute and conn.execute(
                        "SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                        ("recovery.quarantined",)).fetchone():
                    from .postgres_recovery_release import _verify_release_gate
                    try:
                        _verify_release_gate(conn, self.role)
                    except Exception:
                        raise RuntimeRoleError("quarantined restore cannot receive runtime grants without a verified release gate") from None
                if schema_version==19:
                    from .postgres_v19_recovery_candidate import _verify_candidate_schema
                    _verify_candidate_schema(conn)
                    conn.execute("SET LOCAL row_security = off")
                    for sidecar in ("uai_recovery_hold","uai_recovery_fence"):
                        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone()!=(None,):
                            raise RuntimeRoleError("v19 recovery activation not authorized")
                    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                            ("recovery.quarantined",)).fetchone():
                        raise RuntimeRoleError("v19 recovery activation not authorized")
                missing = self._inspect(conn,version=19) if schema_version==19 else self._inspect(conn)
                if execute:
                    # PostgresTarget validates the role against a strict identifier grammar.
                    role = '"' + self.role + '"'
                    for kind, resource, privilege in missing:
                        conn.execute(f"GRANT {privilege} ON {kind} {resource} TO {role}")
                    if (self._inspect(conn,version=19) if schema_version==19 else self._inspect(conn)):
                        raise RuntimeRoleError("runtime grants incomplete")
            return {"role": self.role, "executed": execute, "grants": missing,
                    "verified": execute or not missing}
        except PersistenceError:
            raise
        except Exception:
            raise RuntimeRoleError("runtime grant inspection or commit failed; inspect status") from None


class KnowledgeRuntimeRole(ContextRuntimeRole):
    """Version-3 through 18 authored knowledge-only service role; never a tenant-specific credential."""

    def _profile(self, version):
        if version not in (3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-3 through version-19 migration ledger required")
        tables = {name: ("SELECT",) for name in _READ + _KNOWLEDGE_READ}
        tables.update({name: ("SELECT", "INSERT") for name in _KNOWLEDGE_APPEND})
        tables.update({name: () for name in _APPEND + ("schema_migrations",)})
        if version >= 4:
            tables.update({name: () for name in _PROMOTION_TABLES})
        if version >= 5:
            tables.update({name: ("SELECT",) for name in _RETENTION_TABLES})
        if version >= 6:
            tables.update({name: ("SELECT",) for name in ("knowledge_sources", "context_revisions")})
        if version >= 7:
            tables.update({name: () for name in _ORG_TABLES})
        if version >= 8:
            tables.update({name: () for name in _DOCUMENT_TABLES})
        if version >= 9:
            tables["knowledge_vectors"] = ()
        if version >= 10:
            tables.update({name: () for name in _TASK_INTENT_TABLES})
        if version >= 11:
            tables.update({name: () for name in _REGISTRY_TABLES})
        if version >= 12:
            tables.update({name: () for name in _EXECUTION_TABLES})
        if version >= 13:
            tables.update({name: () for name in _ATTEMPT_TABLES})
        if version >= 14:
            tables.update({name: () for name in _OUTBOX_TABLES})
        if version >= 15:
            tables["local_dispatch_consents"] = ()
        if version >= 16:
            tables.update({name: () for name in _EXTERNAL_ACTION_TABLES})
        if version >= 17:
            tables.update({name: () for name in _CREDENTIAL_TABLES})
        if version >= 18:
            tables.update({name: ("SELECT",) for name in ("knowledge_derived_sources","handoffs","handoff_context_refs",
                "execution_admissions","execution_claims") + _TASK_INTENT_TABLES + _ATTEMPT_TABLES})
        if version == 19:
            tables["execution_token_usage"] = ()
        return tables, ()


class PromotionRuntimeRole(ContextRuntimeRole):
    """Dedicated version-4 through 18 promotion service; no authored-content mutation."""

    def _profile(self, version):
        if version not in (4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-4 through version-19 migration ledger required")
        tables, sequence = KnowledgeRuntimeRole._profile(self, version)
        tables.update({name: ("SELECT",) for name in ("knowledge_items", "knowledge_revisions", "knowledge_approvers")})
        tables.update({name: ("SELECT", "INSERT") for name in ("knowledge_promotions", "knowledge_promotion_events")})
        return tables, sequence


class IngestionRuntimeRole(KnowledgeRuntimeRole):
    """Version-6 trusted ingestion service; append lineage, never mutate context."""

    def _profile(self, version):
        if version not in (6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-6 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables["knowledge_sources"] = ("SELECT", "INSERT")
        if version >= 18:
            tables["knowledge_derived_sources"] = ("SELECT", "INSERT")
        return tables, sequence


class OrganizationRuntimeRole(ContextRuntimeRole):
    """Version-7 read-only organization service; no context or promotion access."""

    def _profile(self, version):
        if version not in (7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-7 through version-19 migration ledger required")
        tables, sequence = KnowledgeRuntimeRole._profile(self, version)
        tables.update({name: ("SELECT",) for name in _ORG_TABLES})
        tables.update({name: ("SELECT",) for name in ("knowledge_items","knowledge_revisions")})
        tables.update({name: () for name in ("knowledge_audit","knowledge_erased_keys","context_revisions")})
        if version >= 18:
            tables.update({name: () for name in ("handoffs","handoff_context_refs","execution_admissions","execution_claims") + _TASK_INTENT_TABLES + _ATTEMPT_TABLES})
        return tables, sequence


class DocumentRuntimeRole(ContextRuntimeRole):
    """Version-8 document service; append-only artifacts/handoffs, read-only context."""

    def _profile(self, version):
        if version not in (8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-8 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables.update({name: ("SELECT", "INSERT") for name in _DOCUMENT_TABLES})
        tables["contexts"] = ()
        tables["context_revisions"] = ("SELECT",)
        return tables, sequence


class SemanticRuntimeRole(ContextRuntimeRole):
    """Version-9 append-only vector indexer; read-only knowledge and promotions."""

    def _profile(self, version):
        if version not in (9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-9 through version-19 migration ledger required")
        tables, sequence = PromotionRuntimeRole._profile(self, version)
        tables.update({name: ("SELECT",) for name in ("knowledge_promotions","knowledge_promotion_events")})
        tables["knowledge_vectors"] = ("SELECT", "INSERT")
        return tables, sequence


class TaskIntentRuntimeRole(ContextRuntimeRole):
    """Version-10 non-executable task intent service; append-only lifecycle."""

    def _profile(self, version):
        if version not in (10, 11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-10 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables.update({name: ("SELECT", "INSERT") for name in _TASK_INTENT_TABLES})
        if version >= 14:
            tables["execution_outbox"] = ("INSERT",)
        tables["contexts"] = ()
        tables["context_revisions"] = ("SELECT",)
        return tables, sequence


class RegistryRuntimeRole(ContextRuntimeRole):
    """Version-11 deployment reader; no model execution or registry mutation."""

    def _profile(self, version):
        if version not in (11, 12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-11 through version-19 migration ledger required")
        tables, _ = super()._profile(version)
        tables.update({name: () for name in _APPEND})
        tables.update({name: ("SELECT",) for name in _REGISTRY_TABLES})
        return tables, ()


class ExecutionAdmissionRuntimeRole(ContextRuntimeRole):
    """Version-12 bounded admission/claim service, no task or registry mutation."""

    def _profile(self, version):
        if version not in (12, 13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-12 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables.update({name: ("SELECT",) for name in _TASK_INTENT_TABLES + _REGISTRY_TABLES})
        tables["contexts"] = ()
        tables["context_revisions"] = ("SELECT",)
        tables["execution_budgets"] = ("SELECT",)
        tables["execution_admissions"] = ("SELECT", "INSERT")
        tables["execution_claims"] = ("SELECT", "INSERT")
        # Native dependency authorization verifies durable predecessor outcomes.
        # The opt-in v19 candidate inventory must preserve all v18 privileges.
        if version in (18, 19):
            tables.update({name: ("SELECT",) for name in _ATTEMPT_TABLES})
        if version >= 14:
            tables["execution_outbox"] = ("INSERT",)
        return tables, sequence


class ExecutionAttemptRuntimeRole(ExecutionAdmissionRuntimeRole):
    """Version-13 attempt/outcome service; never issues admissions or claims."""

    def _profile(self, version):
        if version not in (13, 14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-13 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables.update({name: ("SELECT",) for name in _EXECUTION_TABLES})
        tables.update({name: ("SELECT", "INSERT") for name in _ATTEMPT_TABLES})
        if version == 19:
            tables["execution_token_usage"] = ("SELECT",)
        return tables, sequence


class OutboxRuntimeRole(ContextRuntimeRole):
    """Version-14 service; metadata delivery only, not a task producer."""

    def _profile(self, version):
        if version not in (14, 15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-14 through version-19 migration ledger required")
        tables, _ = super()._profile(version)
        tables.update({name: () for name in _APPEND})
        tables["context_revisions"] = ("SELECT",)
        tables.update({name: ("SELECT",) for name in _TASK_INTENT_TABLES})
        tables["execution_outbox"] = ("SELECT",)
        tables["outbox_leases"] = ("SELECT", "INSERT")
        tables["outbox_receipts"] = ("SELECT", "INSERT")
        return tables, ()


class LocalDispatchRuntimeRole(ExecutionAttemptRuntimeRole):
    """Version-15 trusted local dispatch service; append consent, attempts and outcomes."""

    def _profile(self, version):
        if version not in (15, 16, 17, 18, 19):
            raise RuntimeRoleError("version-15 through version-19 migration ledger required")
        tables, sequence = super()._profile(version)
        tables["local_dispatch_consents"] = ("SELECT", "INSERT")
        if version == 19:
            tables["execution_token_usage"] = ("SELECT", "INSERT")
        return tables, sequence


class ExternalActionRuntimeRole(ContextRuntimeRole):
    """Version-16 action service. No task, context, model or policy mutations."""

    def _profile(self, version):
        if version not in (16, 17, 18, 19):
            raise RuntimeRoleError("version-16 migration ledger required")
        tables, sequence = super()._profile(version)
        tables["contexts"] = ()
        tables["context_revisions"] = ()
        tables.update({name: ("SELECT", "INSERT") for name in _EXTERNAL_ACTION_TABLES})
        return tables, sequence


class CredentialActionRuntimeRole(ExternalActionRuntimeRole):
    """Version-17 brokered connector service; no credential configuration writes."""

    def _profile(self, version):
        if version not in (17, 18, 19):
            raise RuntimeRoleError("version-17 migration ledger required")
        tables, sequence = super()._profile(version)
        tables["connector_credentials"] = ("SELECT",)
        tables["connector_credential_uses"] = ("SELECT", "INSERT")
        return tables, sequence


class ProjectAdminRuntimeRole(ContextRuntimeRole):
    """Version-18 project creation only; no existing membership edits or grants."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 project administration inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("principal_attributes","principal_suspensions","project_retention")})
        tables.update({name:("SELECT","INSERT") for name in ("projects","memberships","project_access_policies")})
        tables["audit_events"]=("INSERT",)
        return tables,sequence


class MembershipAdminRuntimeRole(ContextRuntimeRole):
    """Version-18 membership lifecycle; no project, policy or identity writes."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 membership administration inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","principal_attributes",
            "principal_suspensions","project_retention","project_access_policies")})
        tables["memberships"]=("SELECT","INSERT","UPDATE","DELETE")
        tables["audit_events"]=("SELECT","INSERT")
        return tables,sequence


class ApplicationAdminRuntimeRole(ContextRuntimeRole):
    """Reviewed v18 application inventory only, no identity or namespace mutation."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 application administration inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","memberships","principal_attributes",
            "principal_suspensions","project_retention","project_access_policies","project_dlp_policies")})
        tables["applications"]=("SELECT","INSERT","UPDATE")
        tables["audit_events"]=("SELECT","INSERT")
        return tables,sequence


class IdentityAdminRuntimeRole(ContextRuntimeRole):
    """Reviewed v18 one-way principal suspension and membership removal."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 identity administration inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","principal_attributes",
            "project_retention","project_access_policies")})
        tables["principal_suspensions"]=("SELECT","INSERT")
        tables["memberships"]=("SELECT","DELETE")
        tables["audit_events"]=("INSERT",)
        return tables,sequence


class PolicyAdminRuntimeRole(ContextRuntimeRole):
    """Reviewed v18 project policy administration, no identity or content writes."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 policy administration inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","memberships","principal_attributes",
            "principal_suspensions","project_retention")})
        tables["project_access_policies"]=("SELECT","INSERT","UPDATE")
        tables["audit_events"]=("INSERT",)
        return tables,sequence


class PolicyExpansionRuntimeRole(PolicyAdminRuntimeRole):
    """Reviewed v18 policy expansion and append-only proposal evidence."""

    def _profile(self, version):
        tables,sequence=super()._profile(version)
        tables["audit_events"]=("SELECT","INSERT")
        # Only existing configured policies may be expanded.
        tables["project_access_policies"]=("SELECT","UPDATE")
        return tables,sequence


class DocumentGovernanceRuntimeRole(ContextRuntimeRole):
    """Reviewed v18 document classification and restrictive DLP administration."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 document governance inventory required")
        tables,sequence=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","memberships","principal_attributes",
            "principal_suspensions","project_retention","project_access_policies","contexts",
            "artifacts","handoffs","handoff_context_refs")})
        tables["document_labels"]=("SELECT","INSERT","UPDATE")
        tables["project_dlp_policies"]=("SELECT","INSERT","UPDATE")
        tables["audit_events"]=("INSERT",)
        return tables,sequence


class ManagementDashboardRuntimeRole(ContextRuntimeRole):
    """Read-only native administration inventory; no content or sequence grants."""

    def _profile(self, version):
        if version not in (18, 19):
            raise RuntimeRoleError("reviewed version-18 or candidate version-19 management dashboard inventory required")
        tables,_=super()._profile(version)
        tables={name:() for name in tables}
        tables.update({name:("SELECT",) for name in ("projects","memberships","principal_attributes",
            "principal_suspensions","project_retention","project_access_policies",
            "project_dlp_policies","applications","audit_events")})
        return tables,()
