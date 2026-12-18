"""Rollback-only v20 project-scoped metadata grant probe.

This tests a bounded, constant-scope SQL projection under a disposable role.
It is NOT a runtime API, persistent view, production authorization or grant.
"""
from .context_store import AccessDenied, IntegrityError, Principal, _identifier
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_authorization import authorize_project
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _bounded, _fingerprint
from .postgres_recovery_verification import _capture_rows
from .postgres_runtime_role import ContextRuntimeRole
from .postgres_v20_offline_archive import _isolate, _snapshot, _verify_upgrade_receipt
from .recovery import RecoveryError


_SCHEMA = "uai_billing_scope_probe"
_VIEW = _SCHEMA + ".invoice_metadata"
_COLUMNS = ("import_id", "currency", "invoice_micro", "period_start", "period_end",
            "imported_at", "disposition")
_PROJECTION = """SELECT i.import_id,i.currency,i.invoice_micro,i.period_start,i.period_end,
    i.imported_at,coalesce(d.disposition,'unsettled') AS disposition
    FROM uai_persistence.billing_invoice_imports i
    LEFT JOIN uai_persistence.billing_settlement_decisions d
      ON (d.tenant_id,d.project_id,d.import_id)=(i.tenant_id,i.project_id,i.import_id)
    WHERE (i.tenant_id,i.project_id)=({}, {})"""


class _InertRole(ContextRuntimeRole):
    def _profile(self, version):
        if version != 20:
            raise RecoveryError("explicit candidate inventory required")
        return {name.split(".")[1]: () for name in _TABLES}, ()

    def configure(self, **kwargs):
        raise RecoveryError("probe role cannot configure runtime grants")

    def verify_runtime(self, **kwargs):
        raise RecoveryError("probe role cannot activate runtime")


class _Rollback(Exception):
    pass


def _inert(conn, profile):
    if conn.execute("SELECT pg_catalog.to_regnamespace(%s)", (_SCHEMA,)).fetchone() != (None,):
        raise RecoveryError("probe schema must not already exist")
    if conn.execute("""SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT'),
        pg_catalog.has_database_privilege(%s,current_database(),'CREATE')""",
        (profile.role, profile.role)).fetchone() != (False, False):
        raise AccessDenied("probe role requires no CONNECT or database CREATE")
    if profile._inspect(conn, version=20) != [("SCHEMA", "uai_persistence", "USAGE")]:
        raise AccessDenied("probe role must have no existing platform access")
    return conn.execute("SELECT oid::bigint FROM pg_catalog.pg_roles WHERE rolname=%s",
                        (profile.role,)).fetchone()[0]


def _authorize(conn, actor, reviewer, project):
    for person in (actor, reviewer):
        authorize_project(conn, person, project, operation="task.read")
        authorize_project(conn, person, project, operation="audit.read")
        if _subject(conn, person.tenant_id, project, person.user_id)[1] != "human":
            raise AccessDenied("independent current human billing review required")


def _grant_inventory(conn, role):
    # Check the actual scoped schema/view ACL, including default ACL effects.
    acl = _bounded(conn, _ACL.replace("'uai_persistence'", "'" + _SCHEMA + "'"))
    granted = set()
    for kind, name, owned, grantee, grantor, privilege, grantable in acl:
        if kind not in ("schema", "relation", "column"):
            continue
        if not owned or grantor != "owner":
            raise RecoveryError("unexpected projection object owner or grantor")
        if grantee == "owner":
            continue
        if grantee != "role:" + role or grantable:
            raise RecoveryError("unexpected projection ACL")
        granted.add((kind, name, privilege))
    if granted != {("schema", _SCHEMA, "USAGE"), ("relation", "invoice_metadata", "SELECT")}:
        raise RecoveryError("projection grants differ from reviewed inventory")


def rehearse_scoped_billing_metadata(database, *, policy, manifest_key, role, actor, reviewer,
        project, consent=False, disposable=False, max_rows=100000, max_results=1000):
    """Test a fixed scope under SET LOCAL ROLE and unconditionally roll back.

    Accepts only the original immutable ordinary committed source. The
    disposable owner must be able to assume the inert role without a role
    membership. Never use this as authentication or as a runtime connection.
    """
    from psycopg import sql, errors

    if (not isinstance(database, PostgresDatabase) or type(policy) is not BillingUpgradePolicy
            or database.target != policy.target or type(manifest_key) is not bytes
            or len(manifest_key) != 32 or type(max_rows) is not int or not 1 <= max_rows <= 1000000
            or type(max_results) is not int or not 1 <= max_results <= 1000):
        raise ValueError("explicit pinned and bounded ordinary v20 source required")
    if (consent is not True or disposable is not True or type(actor) is not Principal
            or type(reviewer) is not Principal or actor.tenant_id != reviewer.tenant_id
            or actor.user_id.casefold() == reviewer.user_id.casefold()):
        raise AccessDenied("explicit disposable consent and independent scoped reviewers required")
    _identifier(project, "project")
    profile = _InertRole(database, role)
    before = _snapshot(database, policy.endpoint, policy, manifest_key, max_rows)
    try:
        with database.transaction() as conn:
            _isolate(conn, policy.endpoint, before["major"])
            if conn.execute("SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user").fetchone() != (True,):
                raise AccessDenied("disposable owner must support isolated role assumption")
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (LOCK_KEY,))
            conn.execute("LOCK TABLE " + ", ".join(_TABLES) + " IN SHARE MODE NOWAIT")
            manifest = capture_candidate_connection(conn, manifest_key, max_rows)
            receipt, copied = _verify_upgrade_receipt(conn, policy, manifest)
            if (manifest.digest != before["digest"] or receipt != before["receipt_digest"]
                    or _capture_rows(conn,20,manifest_key,max_rows,tuple(
                        t for t in _TABLES if t != "uai_persistence.billing_upgrade_receipts")).digest != copied):
                raise IntegrityError("committed v20 source changed")
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
                raise AccessDenied("historical billing scope unavailable")
            _authorize(conn, actor, reviewer, project)
            role_oid = _inert(conn, profile)
            acl = _fingerprint(_bounded(conn, _ACL))
            projection = sql.SQL(_PROJECTION).format(sql.Literal(actor.tenant_id), sql.Literal(project))
            bounded = sql.SQL("SELECT * FROM ({}) AS scoped ORDER BY import_id LIMIT %s").format(projection)
            expected = conn.execute(bounded, (max_results + 1,)).fetchall()
            if len(expected) > max_results:
                raise RecoveryError("scoped metadata result exceeds bound")
            # Probe a known out-of-scope invoice without returning its identifier.
            foreign = conn.execute("""SELECT import_id FROM uai_persistence.billing_invoice_imports
                WHERE (tenant_id,project_id)<>(%s,%s) ORDER BY import_id LIMIT 1""",
                (actor.tenant_id, project)).fetchone()
            conn.execute("CREATE SCHEMA " + _SCHEMA)
            conn.execute("REVOKE ALL ON SCHEMA " + _SCHEMA + " FROM PUBLIC")
            conn.execute(sql.SQL("CREATE VIEW " + _VIEW + " WITH (security_barrier=true) AS {}").format(projection))
            conn.execute("REVOKE ALL ON " + _VIEW + " FROM PUBLIC")
            conn.execute(sql.SQL("GRANT USAGE ON SCHEMA " + _SCHEMA + " TO {}").format(sql.Identifier(role)))
            conn.execute(sql.SQL("GRANT SELECT ON " + _VIEW + " TO {}").format(sql.Identifier(role)))
            _grant_inventory(conn, role)
            conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(role)))
            if conn.execute("SELECT current_user,session_user").fetchone() != (role,database.target.role):
                raise RecoveryError("probe role assumption failed")
            cursor = conn.execute("SELECT * FROM " + _VIEW + " ORDER BY import_id LIMIT %s", (max_results + 1,))
            if tuple(c.name for c in cursor.description) != _COLUMNS or cursor.fetchall() != expected:
                raise IntegrityError("restricted projection differs from authorized scope")
            if foreign is not None and conn.execute("SELECT import_id FROM " + _VIEW + " WHERE import_id=%s",
                    foreign).fetchone() is not None:
                raise IntegrityError("out-of-scope invoice visible")
            # A join view is intrinsically non-updatable. PostgreSQL may
            # reject DELETE during query rewriting (55000), before checking
            # the caller's DML ACL (42501). Prove both invariants explicitly;
            # only the view mutation probe may accept the rewrite rejection.
            if conn.execute("SELECT pg_catalog.pg_relation_is_updatable(%s::regclass,true)",
                            (_VIEW,)).fetchone() != (0,):
                raise RecoveryError("projection view is unexpectedly updatable")
            for privilege in ("INSERT","UPDATE","DELETE","TRUNCATE","REFERENCES","TRIGGER",
                              "SELECT WITH GRANT OPTION"):
                if conn.execute("SELECT pg_catalog.has_table_privilege(current_user,%s::text,%s)",
                                (_VIEW,privilege)).fetchone() != (False,):
                    raise RecoveryError("unexpected effective projection privilege")
            def denied(statement, *, expected_errors=(errors.InsufficientPrivilege,)):
                try:
                    with conn.transaction():
                        conn.execute(statement)
                except expected_errors:
                    return
                raise RecoveryError("unexpected probe privilege")
            for table in _TABLES:
                denied("SELECT 1 FROM " + table + " LIMIT 0")
            denied("DELETE FROM " + _VIEW + " WHERE false", expected_errors=(
                errors.InsufficientPrivilege, errors.ObjectNotInPrerequisiteState))
            conn.execute("RESET ROLE")
            # Report only bounded commitments, not invoice rows or secrets.
            rows = [[v.isoformat() if hasattr(v,"isoformat") else v for v in row] for row in expected]
            report = dict(schema_version=20, scope_sha256=_sha(_canonical([actor.tenant_id,project])),
                projection_sha256=_sha(_canonical(rows)), metadata_rows=len(rows),
                cross_scope_probe_performed=foreign is not None,
                direct_base_reads_denied=True, view_read_only_verified=True, mutation_denied=True)
            raise _Rollback()
    except _Rollback:
        pass
    if _snapshot(database, policy.endpoint, policy, manifest_key, max_rows) != before:
        raise RecoveryError("source changed after scoped probe rollback")
    with database.transaction(read_only=True) as conn:
        _isolate(conn, policy.endpoint, before["major"])
        if _inert(conn, profile) != role_oid or _fingerprint(_bounded(conn, _ACL)) != acl:
            raise RecoveryError("probe role or ACL changed after rollback")
    return dict(report, rolled_back=True, grants_persisted=False, connect_granted=False,
                runtime_activated=False, deployment_authorized=False, payment_performed=False)
