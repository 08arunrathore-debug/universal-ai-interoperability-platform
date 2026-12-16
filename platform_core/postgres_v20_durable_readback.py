"""Read-only restart verification of the bounded v20 durable billing chain.

Trust comes from independently retained policies and approval/manifest
checkpoints, not from reading those values out of the database. Historical
signature windows are checked at recorded completion, never as live authority.
"""
import json
import re

from .context_store import AccessDenied, IntegrityError, Principal
from .postgres_authenticated_invoice import BillingIssuerPolicy, _canonical, _sha
from .postgres_authorization import authorize_project
from .postgres_billing_evidence import BillingEvidenceKey
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import CANDIDATE, capture_candidate_connection
from .postgres_billing_settlement import SettlementPolicy
from .postgres_billing_transition_candidate import _verify_import, verify_transition_evidence
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_reconciliation import _SCHEMA, _bounded, _schema_fingerprint
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_durable_import import _catalog, _sequence
from .postgres_v20_durable_settlement import (
    _isolate, _prior_row, _sidecar, _signatures, _validate as _validate_settlement,
)
from .postgres_v20_offline_archive import _verify_upgrade_receipt


def _hash(value):
    return isinstance(value,str) and re.fullmatch(r"[a-f0-9]{64}",value) is not None


def _receipt_catalog(conn):
    inventory={category:_bounded(conn,query.replace("'uai_persistence'","'uai_billing_v20_write'"))
        for category,query in _SCHEMA.items()}
    for category in ("triggers","routines","extensions","policies","sequences","sequence_ownership"):
        if inventory[category]:
            raise IntegrityError("unexpected durable receipt catalog object")
    return _sha(_canonical({k:_schema_fingerprint(k,v) for k,v in inventory.items()}))


def _read_connection(conn,*,prior,upgrade_policy,manifest_key,issuer,key,actor,reviewer,
        prior_approval,prior_manifest,settlement_policy,settlement_approval,settlement_manifest,max_rows):
    _isolate(conn,prior)
    settled=settlement_policy is not None
    _sidecar(conn,settled)
    catalog_digest=_receipt_catalog(conn)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    row,old_plan,old_result,chain=_prior_row(conn,prior,upgrade_policy,issuer,key,manifest_key,
        prior_approval,prior_manifest)
    upgrade_digest,_=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    if (old_plan["version"]!=1 or old_plan["migration_sha256"]!=CANDIDATE.digest
            or old_plan["server_major"]!=manifest.server_major
            or upgrade_digest!=old_plan["upgrade_receipt_sha256"]
            or _catalog(conn)!=(old_plan["schema_sha256"],old_plan["acl_sha256"])
            or _sequence(conn)<=old_plan["sequence_next"]):
        raise IntegrityError("historical import catalog or receipt changed")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
        raise AccessDenied("historical v20 billing scopes are not available")
    for person in (actor,reviewer):
        authorize_project(conn,person,issuer.project_id,operation="task.read")
        authorize_project(conn,person,issuer.project_id,operation="audit.read")
        if _subject(conn,issuer.tenant_id,issuer.project_id,person.user_id)[1]!="human":
            raise AccessDenied("human billing review required")
    ident=old_plan["import_id"]
    report,_,_,tariff,invoice,imported,operator=_verify_import(conn,issuer=issuer,key=key,import_id=ident)
    if (operator!=actor.user_id or report["reviewer"]!=reviewer.user_id
            or not _utc(prior.valid_from)<=_utc(imported)<=row[7]
            or (tariff.digest(),invoice.digest(),_sha(tariff.signature),_sha(invoice.signature),
                tariff.signed_at,invoice.signed_at,report["currency"])!=(
                old_plan["tariff_sha256"],old_plan["invoice_sha256"],
                old_plan["tariff_signature_sha256"],old_plan["invoice_signature_sha256"],
                old_plan["tariff_signed_at"],old_plan["invoice_signed_at"],old_plan["currency"])):
        raise IntegrityError("signed import evidence differs from historical plan")
    result=verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,
        settlement_policy=settlement_policy)
    if dict(result,disposition="unsettled",approved_micro=0,held_micro=0,settled_usage_count=0)!=old_result:
        raise IntegrityError("original import summary differs from independently verified evidence")
    if not settled:
        if manifest.digest!=prior_manifest or result!=old_result:
            raise IntegrityError("durable import checkpoint changed")
        return dict(result,chain_length=1,approval_sha256=prior_approval,
            post_manifest_sha256=manifest.digest,receipt_sha256=chain,
            receipt_catalog_sha256=catalog_digest,runtime_activated=False)
    if manifest.digest!=settlement_manifest:
        raise IntegrityError("durable settlement checkpoint changed")
    rows=conn.execute("""SELECT singleton,approval_sha256,
        CASE WHEN octet_length(approval_json)<=131072 THEN approval_json END,
        operator_signature,reviewer_signature,post_manifest_sha256,
        CASE WHEN octet_length(result_json)<=8192 THEN result_json END,completed_at
        FROM uai_billing_v20_write.settlement_receipt LIMIT 2""").fetchall()
    if len(rows)!=1:
        raise IntegrityError("exact settlement receipt required")
    latest=rows[0]
    _,digest,raw,op,rev,post,summary,completed=latest
    plan=json.loads(raw)
    stored_result=json.loads(summary)
    _,_,_,signed,recorded,bindings=verify_transition_evidence(conn,issuer=issuer,
        policy=settlement_policy,key=key,import_id=ident)
    decision=json.loads(signed)["decision"]
    expected=dict(version=1,operation="commit_v20_settlement",policy_sha256=settlement_policy.fingerprint(),
        prior_policy_sha256=prior.fingerprint(),upgrade_policy_sha256=upgrade_policy.fingerprint(),
        prior_approval_sha256=prior_approval,prior_receipt_sha256=chain,
        source_manifest_sha256=prior_manifest,server_major=manifest.server_major,
        schema_sha256=old_plan["schema_sha256"],acl_sha256=old_plan["acl_sha256"],
        sequence_next=plan["sequence_next"],decision=decision,usage_bindings=list(bindings))
    if (latest[0]!=1 or digest!=settlement_approval or post!=settlement_manifest
            or _sha(_canonical(plan))!=digest or _canonical(plan).decode("ascii")!=raw
            or _canonical(expected)!=_canonical(plan)
            or _canonical(stored_result).decode("ascii")!=summary or stored_result!=result
            or type(plan["sequence_next"]) is not int
            or not old_plan["sequence_next"]<plan["sequence_next"]<_sequence(conn)
            or not _utc(settlement_policy.valid_from)<=_utc(recorded)<=completed<=_utc(settlement_policy.valid_until)
            or row[7]>_utc(recorded)):
        raise IntegrityError("durable settlement receipt or chain mismatch")
    _signatures(settlement_policy,plan,bytes(op),bytes(rev))
    latest_chain=_sha(_canonical([latest[0],digest,raw,bytes(op).hex(),bytes(rev).hex(),
        post,summary,completed.isoformat()]))
    return dict(result,chain_length=2,approval_sha256=digest,prior_approval_sha256=prior_approval,
        post_manifest_sha256=manifest.digest,receipt_sha256=latest_chain,
        prior_receipt_sha256=chain,receipt_catalog_sha256=catalog_digest,runtime_activated=False)


def read_durable_billing_chain(database,*,prior,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,prior_approval,prior_manifest,settlement_policy=None,
        settlement_approval=None,settlement_manifest=None,isolated=False,consent=False,max_rows=100000):
    """Reconstruct the verified summary in a fresh read-only connection.

    Both current reviewers need project access; expired historical policies
    are allowed for verification only. No raw evidence or signatures returned.
    """
    if (not isinstance(database,PostgresDatabase) or type(prior) is not BillingUpgradePolicy
            or type(upgrade_policy) is not BillingUpgradePolicy or database.target!=prior.target
            or database.target!=upgrade_policy.target or prior.endpoint!=upgrade_policy.endpoint
            or type(issuer) is not BillingIssuerPolicy or type(evidence_key) is not BillingEvidenceKey
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or not _hash(prior_approval) or not _hash(prior_manifest)
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("independent durable billing checkpoint and policy pins required")
    if (isolated is not True or consent is not True or type(actor) is not Principal
            or type(reviewer) is not Principal
            or (actor.tenant_id,reviewer.tenant_id)!=(issuer.tenant_id,issuer.tenant_id)
            or (actor.user_id,reviewer.user_id)!=(prior.operator,prior.reviewer)
            or {prior.operator_key,prior.reviewer_key}&{upgrade_policy.operator_key,
                upgrade_policy.reviewer_key,issuer.public_key}):
        raise AccessDenied("explicit independent scoped readback consent and trust required")
    if settlement_policy is None:
        if settlement_approval is not None or settlement_manifest is not None:
            raise ValueError("complete settlement policy and checkpoint required")
    else:
        if type(settlement_policy) is not SettlementPolicy or not _hash(settlement_approval) or not _hash(settlement_manifest):
            raise ValueError("complete independent settlement checkpoint required")
        _validate_settlement(database,settlement_policy,prior,upgrade_policy,manifest_key,issuer,
            evidence_key,actor,reviewer,prior_approval,prior_manifest,isolated,max_rows)
    with database.transaction(read_only=True) as conn:
        try:
            return _read_connection(conn,prior=prior,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
                issuer=issuer,key=evidence_key,actor=actor,reviewer=reviewer,
                prior_approval=prior_approval,prior_manifest=prior_manifest,
                settlement_policy=settlement_policy,settlement_approval=settlement_approval,
                settlement_manifest=settlement_manifest,max_rows=max_rows)
        except (KeyError,TypeError,ValueError,RecursionError,AttributeError):
            raise IntegrityError("invalid durable billing chain evidence") from None
