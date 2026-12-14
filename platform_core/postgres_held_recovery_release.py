"""Authorize fresh scopes on a held v2 restore, never reopen restored scopes.

An isolated owner must supply the authenticated archive manifest and fresh
independently reviewed evidence. External evidence is an attestation, not
verified fact. No external calls, CONNECT grants or automatic activation.
"""
import hashlib
import hmac
import json
import re
from uuid import uuid4

from .postgres_backup import _check_isolated_connection
from .postgres_fence_backup import (
    FenceManifest, _v2_keys, _verify_hold, _hold_present, _fence_digest_connection,
)
from .postgres_persistence import PostgresDatabase, PostgresTarget, LOCK_KEY
from .postgres_recovery_verification import RecoveryManifest, _capture_connection
from .postgres_recovery_release import ReleaseEvidence, _verify_release_gate
from .postgres_recovery_quarantine import _ACTOR, _OPERATION, _DENY, _SUBJECTS, _verify_fence, _counts
from .postgres_recovery_reconciliation import _SCHEMA, _ACL, _bounded, _schema_fingerprint, _fingerprint, _snapshot
from .postgres_task_intents import _event, _events
from .recovery import RecoveryError


def _inputs(restored,reference,manifest,evidence,source_database,isolated,consent,max_rows):
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or not isinstance(manifest,FenceManifest) or not isinstance(manifest.platform,RecoveryManifest)
            or manifest.platform.version!=18 or type(manifest.platform.server_major) is not int
            or not isinstance(evidence,ReleaseEvidence) or isolated is not True or consent is not True):
        raise ValueError("isolated v2 restore, independent evidence and explicit consent required")
    PostgresTarget(source_database,restored.target.role)
    if len({restored.target.database,reference.target.database,source_database})!=3:
        raise ValueError("distinct source, restored and reference database names required")
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    for digest in (manifest.platform.digest,manifest.fence_digest):
        if not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest):
            raise ValueError("valid authenticated manifest digests required")


def _verify_restored(conn,manifest,platform_key,fence_key,max_rows):
    observed=_capture_connection(conn,18,platform_key,max_rows)
    if (observed.server_major!=manifest.platform.server_major
            or not hmac.compare_digest(observed.digest,manifest.platform.digest)):
        raise RecoveryError("held restore platform manifest mismatch")
    actual=_fence_digest_connection(conn,key=fence_key,held=True,max_rows=max_rows)
    if not hmac.compare_digest(actual,manifest.fence_digest):
        raise RecoveryError("held restore fence manifest mismatch")


def _verify_reference(conn,expected,major):
    if expected["major"]!=major or expected["nonowner_grants"] or not expected["sequence_safe"]:
        raise RecoveryError("invalid independent recovery reference")
    for category,sql in _SCHEMA.items():
        rows=_bounded(conn,sql)
        if category=="triggers":
            # These exact barriers are separately verified by _verify_release_gate.
            rows=[row for row in rows if row[1] not in (
                "recovery_guard_row","recovery_guard_truncate")]
        if _schema_fingerprint(category,rows)!=expected["schema"][category]:
            raise RecoveryError("held restore schema differs from reference")
    acl=_bounded(conn,_ACL)
    if any(r[3].startswith("role:") or r[4].startswith("role:") or not r[2] for r in acl):
        raise RecoveryError("held restore has unexpected nonowner grants")
    for kind,digest in expected["privileges"].items():
        if _fingerprint([row for row in acl if row[0]==kind])!=digest:
            raise RecoveryError("held restore privileges differ from reference")


def _fresh_receipt(conn,evidence,manifest,source,target,key):
    prior=conn.execute("""SELECT manifest_digest,operator,reviewer,hosts_digest,
        effects_digest,credentials_digest FROM uai_recovery_fence.release_receipt
        WHERE singleton=1""").fetchone()
    if not prior:
        raise RecoveryError("previous release receipt missing")
    fresh=(evidence.old_hosts_fenced,evidence.external_effects_reconciled,
           evidence.identity_and_credentials_rotated)
    if any(a==b for a,b in zip(fresh,prior[3:])):
        raise RecoveryError("fresh target-specific evidence required; prior release evidence cannot be reused")
    # Bind the new receipt to the prior authenticated receipt, source, target,
    # restored row and fence manifests and all new attestations. The original
    # receipt and its records remain available in the original encrypted archive.
    body=json.dumps([source,target,manifest.platform.digest,manifest.fence_digest,
        list(prior),evidence.operator,evidence.reviewer,*fresh],
        ensure_ascii=True,separators=(",",":")).encode("ascii")
    return hmac.new(key,b"uai-held-release-v1\0"+body,hashlib.sha256).hexdigest()


def _fresh_projects(conn,max_rows):
    rows=conn.execute("""SELECT p.tenant_id,p.project_id FROM uai_persistence.projects p
        WHERE NOT EXISTS (SELECT 1 FROM uai_recovery_fence.historical_projects h
        WHERE (h.tenant_id,h.project_id)=(p.tenant_id,p.project_id))
        ORDER BY p.tenant_id,p.project_id LIMIT %s""",(max_rows+1,)).fetchall()
    if len(rows)>max_rows:
        raise RecoveryError("restored project inventory exceeds bound")
    return rows


def _cancel_tasks(conn,scope):
    tasks=conn.execute("""SELECT i.task_id,i.requester
        FROM uai_persistence.task_intents i
        WHERE (i.tenant_id,i.project_id)=(%s,%s) AND NOT EXISTS (
            SELECT 1 FROM uai_persistence.execution_outcomes o
            WHERE (o.tenant_id,o.project_id,o.task_id)=(i.tenant_id,i.project_id,i.task_id)
            AND o.status='completed') ORDER BY i.task_id""",scope).fetchall()
    count=0
    for task,requester in tasks:
        latest=_events(conn,scope,task,requester)[-1]
        if latest["status"] in ("approval","approved"):
            _event(conn,scope,task,_ACTOR,latest["revision"]+1,"cancelled")
            count+=1
    return count


def _freeze_scope(conn,scope,manifest):
    # The existing ALWAYS triggers stay enabled. Only previously unfenced
    # project rows are changed, then the scope is added to the permanent fence.
    cancelled=_cancel_tasks(conn,scope)
    removed=conn.execute("""DELETE FROM uai_persistence.memberships
        WHERE (tenant_id,project_id)=(%s,%s)""",scope).rowcount
    disabled={}
    for name in ("agents","model_deployments","connector_credentials"):
        disabled[name]=conn.execute("UPDATE uai_persistence."+name+
            " SET enabled=0,revision=revision+1 WHERE enabled=1"
            " AND (tenant_id,project_id)=(%s,%s)",scope).rowcount
    disabled["applications"]=conn.execute("""UPDATE uai_persistence.applications
        SET status='disabled' WHERE status='enabled' AND (tenant_id,project_id)=(%s,%s)""",scope).rowcount
    conn.execute("""INSERT INTO uai_persistence.project_access_policies
        (tenant_id,project_id,classification,permissions,subject_types,revision)
        VALUES (%s,%s,3,%s,%s,1)
        ON CONFLICT (tenant_id,project_id) DO UPDATE SET
        classification=3,permissions=EXCLUDED.permissions,
        subject_types=EXCLUDED.subject_types,revision=project_access_policies.revision+1""",
        (*scope,_DENY,_SUBJECTS))
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,%s,'success',pg_catalog.clock_timestamp()::text)""",
        (str(uuid4()),*scope,_ACTOR,_OPERATION,manifest.platform.digest,manifest.platform.version))
    conn.execute("INSERT INTO uai_recovery_fence.historical_projects VALUES (%s,%s)",scope)
    return cancelled,removed,disabled


def _freeze_all(conn,manifest,max_rows):
    projects=_fresh_projects(conn,max_rows)
    cancelled=removed=0
    disabled=dict.fromkeys(("agents","model_deployments","connector_credentials","applications"),0)
    for scope in projects:
        c,r,d=_freeze_scope(conn,tuple(scope),manifest)
        cancelled+=c
        removed+=r
        for name,count in d.items():
            disabled[name]+=count
    return {"newly_fenced_projects":len(projects),"memberships_removed":removed,
            "task_intents_cancelled":cancelled,"disabled":disabled}


def _verify_complete(conn,max_rows):
    _verify_fence(conn)
    count=_verify_release_gate(conn)
    _verify_all_scopes_fenced(conn,max_rows)
    return count


def _verify_all_scopes_fenced(conn,max_rows):
    if _fresh_projects(conn,max_rows):
        raise RecoveryError("restored project remains outside permanent fence")
    # Also reject historical inventory entries without a corresponding project.
    if conn.execute("""SELECT 1 FROM uai_recovery_fence.historical_projects h
        WHERE NOT EXISTS (SELECT 1 FROM uai_persistence.projects p
        WHERE (p.tenant_id,p.project_id)=(h.tenant_id,h.project_id)) LIMIT 1""").fetchone():
        raise RecoveryError("historical project inventory mismatch")


def release_held(restored,reference,manifest,backup_key,evidence,*,source_database,
                 isolated=False,consent=False,max_rows=100000):
    """Remove the hold atomically only after every restored scope is fenced.

    Requires externally enforced isolation throughout, a trusted original v2
    manifest, independently migrated reference, fresh operator/reviewer
    attestations, and retained original encrypted archive. No role grants.
    """
    _inputs(restored,reference,manifest,evidence,source_database,isolated,consent,max_rows)
    _,platform_key,fence_key=_v2_keys(backup_key)
    try:
        expected=_snapshot(reference,reference=True)
        major=manifest.platform.server_major
        with restored.transaction() as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _check_isolated_connection(conn,major,require_empty=False)
            _verify_hold(conn)
            _verify_restored(conn,manifest,platform_key,fence_key,max_rows)
            _verify_reference(conn,expected,major)
            receipt=_fresh_receipt(conn,evidence,manifest,source_database,restored.target.database,fence_key)
            report=_freeze_all(conn,manifest,max_rows)
            conn.execute("""UPDATE uai_recovery_fence.release_receipt SET
                manifest_digest=%s,operator=%s,reviewer=%s,hosts_digest=%s,
                effects_digest=%s,credentials_digest=%s WHERE singleton=1""",
                (receipt,evidence.operator,evidence.reviewer,evidence.old_hosts_fenced,
                 evidence.external_effects_reconciled,evidence.identity_and_credentials_rotated))
            count=_verify_complete(conn,max_rows)
            report.update(_counts(conn))
            # DROP RESTRICT refuses an unexpected object in the hold schema.
            # All fences, the receipt and hold removal commit together.
            conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
            committed_platform=_capture_connection(conn,18,platform_key,max_rows)
            committed_fence=_fence_digest_connection(conn,key=fence_key,max_rows=max_rows)
        with restored.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,major,require_empty=False)
            conn.execute("SET LOCAL row_security = off")
            if _hold_present(conn) or _verify_complete(conn,max_rows)!=count:
                raise RecoveryError("held recovery release postcommit verification failed")
            post_platform=_capture_connection(conn,18,platform_key,max_rows)
            post_fence=_fence_digest_connection(conn,key=fence_key,max_rows=max_rows)
            if (post_platform.server_major!=committed_platform.server_major
                    or not hmac.compare_digest(post_platform.digest,committed_platform.digest)
                    or not hmac.compare_digest(post_fence,committed_fence)):
                raise RecoveryError("held recovery postcommit manifest mismatch")
            actual=conn.execute("SELECT manifest_digest FROM uai_recovery_fence.release_receipt WHERE singleton=1").fetchone()
            if not actual or not hmac.compare_digest(actual[0],receipt):
                raise RecoveryError("held recovery receipt postcommit mismatch")
        return {**report,"hold_removed":True,"guarded_tables":count,
                "historical_projects_released":False,"new_project_grants_eligible":True,
                "connect_granted":False,"production_activated":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("held recovery release failed or outcome unknown; keep target isolated") from None
