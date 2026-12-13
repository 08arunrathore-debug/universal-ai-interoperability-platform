"""Offline quarantine of a verified restored PostgreSQL database.

No release, replay, reauthorization, external calls or production activation.
The original encrypted backup remains the record of pre-quarantine policies.
"""
from uuid import uuid4

from .postgres_backup import _check_isolated_connection, _keys
from .postgres_migrations import MIGRATIONS
from .postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator, LOCK_KEY
from .postgres_recovery_verification import RecoveryManifest, verify_manifest
from .postgres_task_intents import _event, _events
from .recovery import RecoveryError

_OPERATION = "recovery.quarantined"
_ACTOR = "recovery-operator"
_DENY = '{"*":[]}'
_SUBJECTS = '["human","service"]'


def _counts(conn):
    # Fixed queries. These are unresolved historical records, not assertions
    # that an upstream effect occurred or that a delivery was acknowledged.
    queries = {
        "unresolved_execution_claims": """SELECT count(*) FROM uai_persistence.execution_claims c
            WHERE NOT EXISTS (SELECT 1 FROM uai_persistence.execution_outcomes o
                WHERE (o.tenant_id,o.project_id,o.task_id)=(c.tenant_id,c.project_id,c.task_id))""",
        "unresolved_external_actions": """SELECT count(*) FROM uai_persistence.external_action_requests r
            WHERE NOT EXISTS (SELECT 1 FROM uai_persistence.external_action_outcomes o
                WHERE (o.tenant_id,o.project_id,o.action_id)=(r.tenant_id,r.project_id,r.action_id))
            AND NOT EXISTS (SELECT 1 FROM uai_persistence.external_action_decisions d
                WHERE (d.tenant_id,d.project_id,d.action_id)=(r.tenant_id,r.project_id,r.action_id)
                AND d.approved=0)""",
        "unacknowledged_outbox_events": """SELECT count(*) FROM uai_persistence.execution_outbox e
            WHERE NOT EXISTS (SELECT 1 FROM uai_persistence.outbox_receipts r
                WHERE (r.tenant_id,r.project_id,r.event_id)=(e.tenant_id,e.project_id,e.event_id)
                AND r.status='acknowledged')""",
    }
    return {name: conn.execute(sql).fetchone()[0] for name, sql in queries.items()}


def _quarantine(conn, manifest):
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                    (_OPERATION,)).fetchone():
        raise RecoveryError("database already quarantined; inspect offline")
    projects = conn.execute("SELECT tenant_id,project_id FROM uai_persistence.projects ORDER BY tenant_id,project_id").fetchall()
    if not projects:
        raise RecoveryError("quarantine requires at least one restored project")
    cancelled = 0
    # Preserve completed task results and existing terminal states. For unfinished
    # tasks, append genuine operator cancellations, never fabricated outcomes.
    tasks = conn.execute("""SELECT i.tenant_id,i.project_id,i.task_id,i.requester
        FROM uai_persistence.task_intents i WHERE NOT EXISTS (
            SELECT 1 FROM uai_persistence.execution_outcomes o
            WHERE (o.tenant_id,o.project_id,o.task_id)=(i.tenant_id,i.project_id,i.task_id)
            AND o.status='completed')
        ORDER BY i.tenant_id,i.project_id,i.task_id""").fetchall()
    for tenant, project, task, requester in tasks:
        key = (tenant, project)
        history = _events(conn, key, task, requester)
        latest = history[-1]
        if latest["status"] in ("approval", "approved"):
            _event(conn, key, task, _ACTOR, latest["revision"] + 1, "cancelled")
            cancelled += 1
    removed = conn.execute("DELETE FROM uai_persistence.memberships").rowcount
    disabled = {}
    for name in ("agents", "model_deployments", "connector_credentials"):
        disabled[name] = conn.execute("UPDATE uai_persistence." + name +
            " SET enabled=0, revision=revision+1 WHERE enabled=1").rowcount
    disabled["applications"] = conn.execute(
        "UPDATE uai_persistence.applications SET status='disabled' WHERE status='enabled'").rowcount
    for tenant, project in projects:
        # Existing project authorization denies every operation for every role.
        # Preserve the original policies in the encrypted source backup.
        conn.execute("""INSERT INTO uai_persistence.project_access_policies
            (tenant_id,project_id,classification,permissions,subject_types,revision)
            VALUES (%s,%s,3,%s,%s,1)
            ON CONFLICT (tenant_id,project_id) DO UPDATE SET
            classification=3,permissions=EXCLUDED.permissions,
            subject_types=EXCLUDED.subject_types,
            revision=project_access_policies.revision+1""",
            (tenant,project,_DENY,_SUBJECTS))
        conn.execute("""INSERT INTO uai_persistence.audit_events
            (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,'success',pg_catalog.clock_timestamp()::text)""",
            (str(uuid4()),tenant,project,_ACTOR,_OPERATION,manifest.digest,manifest.version))
    return {"projects":len(projects),"memberships_removed":removed,"disabled":disabled,
            "task_intents_cancelled":cancelled,**_counts(conn)}


def _verify_fence(conn):
    if conn.execute("SELECT 1 FROM uai_persistence.memberships LIMIT 1").fetchone():
        raise RecoveryError("restored membership fence failed")
    if conn.execute("""SELECT 1 FROM uai_persistence.projects p
        LEFT JOIN uai_persistence.project_access_policies a
        ON (p.tenant_id,p.project_id)=(a.tenant_id,a.project_id)
        WHERE a.revision IS NULL OR a.classification<>3 OR a.permissions<>%s
            OR a.subject_types<>%s OR NOT EXISTS (
            SELECT 1 FROM uai_persistence.audit_events e
            WHERE (e.tenant_id,e.project_id)=(p.tenant_id,p.project_id) AND e.operation=%s)
        LIMIT 1""",(_DENY,_SUBJECTS,_OPERATION)).fetchone():
        raise RecoveryError("restored project fence failed")
    for name in ("agents","model_deployments","connector_credentials"):
        if conn.execute("SELECT 1 FROM uai_persistence."+name+" WHERE enabled=1 LIMIT 1").fetchone():
            raise RecoveryError("restored execution configuration fence failed")
    if conn.execute("SELECT 1 FROM uai_persistence.applications WHERE status='enabled' LIMIT 1").fetchone():
        raise RecoveryError("restored application fence failed")


def quarantine(database, manifest, backup_key, *, source_database, isolated=False,
               max_rows=100000):
    """Apply one atomic operator quarantine after authenticating a v18 restore.

    Requires independently fenced old hosts and an owner-only isolated target.
    Retain the encrypted backup. Historical claims, approvals, deliveries,
    credentials and outcomes are preserved for reconciliation, not replayed.
    """
    if not isinstance(database, PostgresDatabase) or isolated is not True:
        raise ValueError("trusted isolated restore and explicit isolation required")
    PostgresTarget(source_database,database.target.role)
    if database.target.database == source_database:
        raise ValueError("quarantine requires a distinct database name")
    if (not isinstance(manifest,RecoveryManifest) or type(manifest.version) is not int
            or manifest.version != len(MIGRATIONS) or manifest.version != 18):
        raise ValueError("authenticated version-18 restore required")
    _, key = _keys(backup_key)
    try:
        with database.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,manifest.server_major,require_empty=False)
        verify_manifest(database,manifest,key=key,max_rows=max_rows)
        with database.transaction() as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _check_isolated_connection(conn,manifest.server_major,require_empty=False)
            if SchemaMigrator._ledger(conn)!=manifest.version:
                raise RecoveryError("quarantine schema version changed")
            conn.execute("SET LOCAL row_security = off")
            report=_quarantine(conn,manifest)
            _verify_fence(conn)
        # Verify the committed fence independently. A failed postcheck is not
        # permission to retry or release a potentially committed quarantine.
        with database.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,manifest.server_major,require_empty=False)
            _verify_fence(conn)
        return {**report,"quarantined":True,"activation_allowed":False,
                "reconciliation_required":True}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("PostgreSQL quarantine failed or outcome unknown; keep restore isolated") from None
