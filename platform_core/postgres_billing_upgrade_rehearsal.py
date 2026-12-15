"""Locked rollback-only copy of verified legacy billing into staged v20.

This is a rehearsal, not a supported migration or a production activation.
No durable authorization receipt, committed upgrade or privilege expansion.
"""
import hashlib
import json

from .context_store import AccessDenied, IntegrityError
from .postgres_backup import _check_isolated_connection
from .postgres_billing_evidence import _event_id, _unb64
from .postgres_billing_schema_candidate import CANDIDATE, _NEW_TABLES, capture_candidate_connection
from .postgres_billing_settlement import _settlement_id, _usage_id
from .postgres_billing_transition_candidate import _verify_import, verify_transition_evidence
from .postgres_billing_upgrade_approval import BillingUpgradePolicy, verify_billing_upgrade_approval
from .postgres_persistence import LOCK_KEY
from .postgres_recovery_verification import _capture_rows
from .postgres_v19_fresh_scope import verify_v19_owner_activation
from .postgres_v19_recovery_candidate import _TABLES, _capture_candidate_connection


class _RollbackRehearsal(Exception):
    pass


def _copy_verified(conn,pins):
    counts=dict(imports=0,evidence=0,approved=0,disputed=0,unsettled=0,settled_usage=0)
    for tenant,project,ident in sorted(pins):
        issuer,key,policy=pins[(tenant,project,ident)]
        if policy is None:
            report,envelope,retained,*_=_verify_import(conn,issuer=issuer,key=key,import_id=ident)
            raw,recorded,bindings=None,None,()
        else:
            report,envelope,retained,raw,recorded,bindings=verify_transition_evidence(
                conn,issuer=issuer,key=key,policy=policy,import_id=ident)
        scope=(tenant,project,ident,report["import_receipt_sha256"])
        conn.execute("""INSERT INTO uai_persistence.billing_invoice_imports
            (tenant_id,project_id,import_id,receipt_sha256,provider,account,source_id,currency,
            issuer_policy_sha256,tariff_sha256,invoice_sha256,comparison_sha256,
            period_start,period_end,imported_at,invoice_micro)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            scope+(report["provider"],report["account"],report["invoice_source_id"],
            report["currency"],report["issuer_policy_sha256"],report["tariff_sha256"],
            report["invoice_sha256"],report["comparison_sha256"],report["period_start"],
            report["period_end"],report["imported_at"],int(report["invoice_evidence_micro"])))
        encrypted=json.loads(envelope)
        cipher=_unb64(encrypted["ciphertext"])
        conn.execute("""INSERT INTO uai_persistence.billing_evidence_bundles
            (tenant_id,project_id,import_id,receipt_sha256,evidence_id,key_id,nonce,ciphertext,
            ciphertext_sha256,retained_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            scope+(_event_id(ident),encrypted["key_id"],_unb64(encrypted["nonce"]),
            cipher,hashlib.sha256(cipher).hexdigest(),retained))
        counts["imports"]+=1
        counts["evidence"]+=1
        if raw is None:
            counts["unsettled"]+=1
            continue
        signed=json.loads(raw)
        decision=signed["decision"]
        settlement=_settlement_id(ident)
        disposition=decision["disposition"]
        conn.execute("""INSERT INTO uai_persistence.billing_settlement_decisions
            (tenant_id,project_id,import_id,receipt_sha256,settlement_id,disposition,currency,
            invoice_micro,approved_micro,held_micro,policy_sha256,decision_json,
            operator_signature,reviewer_signature,recorded_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            scope+(settlement,disposition,decision["currency"],int(decision["invoice_micro"]),
            int(decision["approved_micro"]),int(decision["held_micro"]),
            decision["settlement_policy_sha256"],raw,bytes.fromhex(signed["operator_signature"]),
            bytes.fromhex(signed["reviewer_signature"]),recorded))
        counts[disposition]+=1
        for binding in bindings:
            conn.execute("""INSERT INTO uai_persistence.billing_settled_usage
                (tenant_id,project_id,settlement_id,usage_binding,marker_id)
                VALUES (%s,%s,%s,%s,%s)""",(tenant,project,settlement,binding,_usage_id(binding)))
        counts["settled_usage"]+=len(bindings)
    return counts


def rehearse_billing_upgrade(conn, *, policy, pins, manifest_key, plan,
        operator_signature, reviewer_signature, consent=False):
    """Copy in an isolated, locked savepoint that always rolls back.

    Caller supplies a fresh serializable owner transaction on a disposable
    offline database. Direct CONNECT isolation is checked, but operator
    fencing of privileged/inherited access remains required. No commit API.
    """
    if consent is not True or type(policy) is not BillingUpgradePolicy:
        raise AccessDenied("explicit isolated billing rehearsal approval required")
    policy.endpoint.check(conn)
    if conn.execute("SELECT pg_catalog.current_setting('transaction_read_only')").fetchone()!=("off",):
        raise AccessDenied("write-capable rehearsal transaction required")
    _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
    verify_v19_owner_activation(conn,None)
    for schema in ("uai_recovery_promotion","uai_recovery_activation"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise AccessDenied("billing rehearsal refuses recovery sidecars")
    conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
    # Fixed reviewed relation names, never caller-supplied SQL. NOWAIT fails
    # closed rather than racing an existing writer. Owner must fence new sessions.
    conn.execute("LOCK TABLE "+", ".join(_TABLES)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
    _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
    before=_capture_candidate_connection(conn,manifest_key)
    approved=verify_billing_upgrade_approval(conn,policy=policy,pins=pins,
        manifest_key=manifest_key,plan=plan,operator_signature=operator_signature,
        reviewer_signature=reviewer_signature,consent=True)
    old_tables=tuple(t for t in _TABLES if t!="uai_persistence.schema_migrations")
    old_rows=_capture_rows(conn,19,manifest_key,100000,old_tables)
    result=None
    try:
        with conn.transaction():
            for statement in CANDIDATE.statements:
                conn.execute(statement)
            conn.execute("INSERT INTO uai_persistence.schema_migrations(version,digest) VALUES (%s,%s)",
                (CANDIDATE.version,CANDIDATE.digest))
            counts=_copy_verified(conn,pins)
            if counts!=approved["counts"]:
                raise IntegrityError("staged billing copy counts changed")
            for table,expected in (("billing_invoice_imports",counts["imports"]),
                    ("billing_evidence_bundles",counts["evidence"]),
                    ("billing_settlement_decisions",counts["approved"]+counts["disputed"]),
                    ("billing_settled_usage",counts["settled_usage"])):
                if conn.execute("SELECT count(*) FROM uai_persistence."+table).fetchone()!=(expected,):
                    raise IntegrityError("staged billing row inventory mismatch")
            if _capture_rows(conn,19,manifest_key,100000,old_tables)!=old_rows:
                raise IntegrityError("legacy rows changed during billing rehearsal")
            # Refuse even default-ACL grants to non-owner roles.
            for table in _NEW_TABLES:
                granted=conn.execute("""SELECT 1 FROM pg_catalog.pg_class c,
                    LATERAL pg_catalog.aclexplode(coalesce(c.relacl,
                    pg_catalog.acldefault('r',c.relowner))) a
                    WHERE c.oid=pg_catalog.to_regclass(%s) AND a.grantee<>c.relowner LIMIT 1""",
                    (table,)).fetchone()
                if granted:
                    raise IntegrityError("unexpected staged billing table privileges")
            staged=capture_candidate_connection(conn,manifest_key)
            result=dict(counts=counts,source_manifest_sha256=before.digest,
                staged_manifest_sha256=staged.digest,rolled_back=True)
            raise _RollbackRehearsal()
    except _RollbackRehearsal:
        pass
    if _capture_candidate_connection(conn,manifest_key)!=before:
        raise IntegrityError("billing rehearsal failed to restore source manifest")
    for table in _NEW_TABLES:
        if conn.execute("SELECT pg_catalog.to_regclass(%s)",(table,)).fetchone()!=(None,):
            raise IntegrityError("staged billing relation survived rollback")
    return result
