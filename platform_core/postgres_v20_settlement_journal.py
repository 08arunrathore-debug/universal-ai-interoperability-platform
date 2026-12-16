"""Append a scoped settlement to the independently checkpointed offline journal.

A journal import is required, and its exact receipt and original human
reviewers are pinned. Existing approved usage cannot be consumed again.
No live grants, payment, recovery authority or automatic retry.
"""
import hashlib
import hmac
import json

from .context_store import AccessDenied, Conflict, IntegrityError, Principal
from .postgres_authenticated_invoice import BillingIssuerPolicy, _canonical, _sha
from .postgres_billing_evidence import BillingEvidenceKey
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_settlement import SettlementPolicy, _verify_approvals, _usage_id
from .postgres_billing_transition_candidate import _verify_import
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_billing_write_rehearsal import _Session
from .postgres_v20_durable_import import _sequence, _signatures as _root_import_signatures
from .postgres_v20_durable_settlement import _isolate, _window, _signatures as _root_settlement_signatures
from .postgres_v20_import_journal import (
    _MAX_OPERATIONS, _append, _check_checkpoint, _payload, _read_receipts,
    _receipt_digest, _verify_checkpoint, _verify_signatures,
)


def _validate(database,policy,import_policy,root_import_policy,root_settlement_policy,
        upgrade_policy,manifest_key,issuer,key,actor,reviewer,checkpoint,isolated,max_rows):
    _check_checkpoint(checkpoint)
    if (not isinstance(database,PostgresDatabase) or type(policy) is not SettlementPolicy
            or type(root_settlement_policy) is not SettlementPolicy
            or any(type(p) is not BillingUpgradePolicy for p in
                (import_policy,root_import_policy,upgrade_policy))
            or any(p.target!=database.target or p.endpoint!=upgrade_policy.endpoint
                for p in (import_policy,root_import_policy,upgrade_policy))
            or policy.database!=database.target.database or root_settlement_policy.database!=database.target.database
            or type(issuer) is not BillingIssuerPolicy or type(key) is not BillingEvidenceKey
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("pinned journal settlement and original approval policies required")
    if (isolated is not True or type(actor) is not Principal or type(reviewer) is not Principal
            or (actor.tenant_id,reviewer.tenant_id)!=(issuer.tenant_id,issuer.tenant_id)
            or (policy.tenant_id,policy.project_id)!=(issuer.tenant_id,issuer.project_id)
            or (actor.user_id,reviewer.user_id)!=(policy.operator,policy.reviewer)
            or (policy.operator,policy.reviewer)!=(import_policy.operator,import_policy.reviewer)):
        raise AccessDenied("original scoped independent human reviewers required")
    keys={policy.operator_key,policy.reviewer_key}
    forbidden={issuer.public_key}
    for p in (import_policy,root_import_policy,root_settlement_policy,upgrade_policy):
        forbidden.update((p.operator_key,p.reviewer_key))
    if keys&forbidden:
        raise AccessDenied("fresh settlement keys independent of root and import required")


def _plan(conn,cp,policy,import_policy,root_import_policy,root_settlement_policy,upgrade_policy,
        manifest_key,issuer,key,actor,reviewer,import_id,disposition,max_rows):
    manifest,used_keys,initial=_verify_checkpoint(conn,cp,upgrade_policy,manifest_key,max_rows)
    if cp["ordinal"]==0 or cp["ordinal"]>=_MAX_OPERATIONS:
        raise Conflict("journal settlement requires an existing import and available capacity")
    if {policy.operator_key.hex(),policy.reviewer_key.hex()}&used_keys:
        raise AccessDenied("journal requires unused independent approval keys")
    roots=(_read_receipts(conn,"receipt",2,"singleton")[0],
        _read_receipts(conn,"settlement_receipt",2,"singleton")[0])
    for root,p,verify in zip(roots,(root_import_policy,root_settlement_policy),
            (_root_import_signatures,_root_settlement_signatures)):
        plan=json.loads(root[2])
        if plan["policy_sha256"]!=p.fingerprint():
            raise IntegrityError("root approval policy mismatch")
        verify(p,plan,bytes(root[3]),bytes(root[4]))
    _window(conn,policy)
    rows=_read_receipts(conn,"operation_journal",_MAX_OPERATIONS+1,"ordinal")
    matches=[(row,json.loads(row[2])) for row in rows if json.loads(row[2])["import_id"]==import_id]
    if len(matches)!=1 or matches[0][1]["operation"]!="journal_invoice_import":
        raise Conflict("journal import missing or already settled")
    row,origin=matches[0]
    commitment=hmac.new(manifest_key,b"uai-v20-journal-evidence-key-v1"+bytes(1)+key.key,
        hashlib.sha256).hexdigest()
    if (origin["policy_sha256"]!=import_policy.fingerprint()
            or (origin["operator_key"],origin["reviewer_key"])!=(import_policy.operator_key.hex(),import_policy.reviewer_key.hex())
            or (origin["tenant_id"],origin["project_id"],origin["issuer_policy_sha256"],origin["key_id"],origin["key_commitment"])!=
                (issuer.tenant_id,issuer.project_id,issuer.fingerprint(),key.key_id,commitment)):
        raise IntegrityError("journal import trust mismatch")
    report,_,_,tariff,invoice,_,operator=_verify_import(conn,issuer=issuer,key=key,import_id=import_id)
    if (operator!=actor.user_id or report["reviewer"]!=reviewer.user_id
            or (tariff.digest(),invoice.digest(),_sha(tariff.signature),_sha(invoice.signature),
                tariff.signed_at,invoice.signed_at)!=(origin["tariff_sha256"],origin["invoice_sha256"],
                origin["tariff_signature_sha256"],origin["invoice_signature_sha256"],
                origin["tariff_signed_at"],origin["invoice_signed_at"])
            or verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=import_id)!=json.loads(row[6])):
        raise IntegrityError("journal import evidence changed")
    session=_Session(conn,policy.database,issuer,key,actor,reviewer)
    session._imports.add(import_id)
    try:
        _,_,decision,bindings=session._review(policy,import_id,disposition)
    finally:
        session._active=False
    if bindings:
        markers=[_usage_id(b) for b in bindings]
        if (conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=ANY(%s) LIMIT 1",(markers,)).fetchone()
                or conn.execute("SELECT 1 FROM uai_persistence.billing_settled_usage WHERE usage_binding=ANY(%s) LIMIT 1",
                    (list(bindings),)).fetchone()):
            raise Conflict("execution usage already settled")
    return dict(version=1,operation="journal_settlement",ordinal=cp["ordinal"]+1,
        checkpoint_sha256=_sha(_canonical(cp)),root_receipt_sha256=cp["root_receipt_sha256"],
        parent_receipt_sha256=cp["tip_sha256"],source_manifest_sha256=manifest.digest,
        catalog_sha256=cp["catalog_sha256"],schema_sha256=initial["schema_sha256"],
        acl_sha256=initial["acl_sha256"],upgrade_policy_sha256=upgrade_policy.fingerprint(),
        policy_sha256=policy.fingerprint(),operator_key=policy.operator_key.hex(),
        reviewer_key=policy.reviewer_key.hex(),valid_from=policy.valid_from,valid_until=policy.valid_until,
        sequence_next=_sequence(conn),tenant_id=issuer.tenant_id,project_id=issuer.project_id,
        issuer_policy_sha256=issuer.fingerprint(),key_id=key.key_id,key_commitment=commitment,
        import_id=import_id,import_receipt_sha256=_receipt_digest(row),decision=decision,usage_bindings=list(bindings))


def journal_settlement_payload(policy,plan,role):
    if (type(policy) is not SettlementPolicy or type(plan) is not dict
            or plan.get("operation")!="journal_settlement" or role not in ("operator","reviewer")):
        raise ValueError("explicit journal settlement plan, policy and role required")
    return _payload(policy.fingerprint(),plan,role)


def preview_journal_settlement(database,*,checkpoint,policy,import_policy,root_import_policy,
        root_settlement_policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        import_id,disposition,isolated=False,max_rows=100000):
    _validate(database,policy,import_policy,root_import_policy,root_settlement_policy,
        upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,checkpoint,isolated,max_rows)
    with database.transaction(read_only=True) as conn:
        return _plan(conn,checkpoint,policy,import_policy,root_import_policy,root_settlement_policy,
            upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,import_id,disposition,max_rows)


def commit_journal_settlement(database,*,checkpoint,policy,import_policy,root_import_policy,
        root_settlement_policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        import_id,plan,operator_signature,reviewer_signature,decision_operator_signature,
        decision_reviewer_signature,isolated=False,consent=False,max_rows=100000):
    _validate(database,policy,import_policy,root_import_policy,root_settlement_policy,
        upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,checkpoint,isolated,max_rows)
    if consent is not True or type(plan) is not dict or type(plan.get("decision")) is not dict:
        raise AccessDenied("explicit journal settlement consent required")
    with database.transaction() as conn:
        _isolate(conn,upgrade_policy)
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        tables=(*_TABLES,"uai_billing_v20_write.receipt","uai_billing_v20_write.settlement_receipt",
            "uai_billing_v20_write.operation_journal")
        conn.execute("LOCK TABLE "+", ".join(tables)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
        approved=_plan(conn,checkpoint,policy,import_policy,root_import_policy,root_settlement_policy,
            upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,import_id,
            plan["decision"].get("disposition"),max_rows)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved journal settlement snapshot changed")
        _verify_signatures(approved,operator_signature,reviewer_signature)
        decision=approved["decision"]
        _verify_approvals(policy,decision,decision_operator_signature,decision_reviewer_signature)
        session=_Session(conn,policy.database,issuer,evidence_key,actor,reviewer)
        session._imports.add(import_id)
        try:
            result=session.record_settlement(policy=policy,import_id=import_id,decision=decision,
                operator_signature=decision_operator_signature,reviewer_signature=decision_reviewer_signature,
                consent=True)
        finally:
            session._active=False
        post=capture_candidate_connection(conn,manifest_key,max_rows)
        row=_append(conn,policy,approved,operator_signature,reviewer_signature,post,result)
        next_cp=dict(checkpoint,ordinal=approved["ordinal"],tip_sha256=_receipt_digest(row),
            manifest_sha256=post.digest)
        _verify_checkpoint(conn,next_cp,upgrade_policy,manifest_key,max_rows)
        if verify_dedicated_invoice(conn,issuer=issuer,key=evidence_key,import_id=import_id,
                settlement_policy=policy)!=result:
            raise IntegrityError("journal settlement readback mismatch")
    with database.transaction(read_only=True) as conn:
        _verify_checkpoint(conn,next_cp,upgrade_policy,manifest_key,max_rows)
        if verify_dedicated_invoice(conn,issuer=issuer,key=evidence_key,import_id=import_id,
                settlement_policy=policy)!=result:
            raise IntegrityError("journal settlement postcommit mismatch")
    return dict(result,checkpoint=next_cp,approval_sha256=_sha(_canonical(approved)),
        committed=True,postcommit_verified=True,runtime_activated=False)
