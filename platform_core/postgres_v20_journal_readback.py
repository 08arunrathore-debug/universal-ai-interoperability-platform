"""Independent offline readback of the settled root and every journal entry.

All trust pins and the checkpoint must be retained outside the database.
Only current authorized human reviewers may retrieve bounded summaries.
No mutation, runtime activation, payment, or recovery authorization.
"""
import hashlib
import hmac
import json

from .context_store import AccessDenied, IntegrityError, Principal
from .postgres_authenticated_invoice import BillingIssuerPolicy, _canonical, _sha
from .postgres_authorization import authorize_project
from .postgres_billing_evidence import BillingEvidenceKey
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import CANDIDATE
from .postgres_billing_settlement import SettlementPolicy
from .postgres_billing_transition_candidate import _verify_import, verify_transition_evidence
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase
from .postgres_v20_billing_read import _verify_dedicated_invoice
from .postgres_v20_durable_import import _sequence
from .postgres_v20_durable_settlement import _prior_row
from .postgres_v20_import_journal import (
    _check_checkpoint, _read_receipts, _verify_checkpoint,
)


def _scope(conn,issuer,policy,actor,reviewer):
    if (type(issuer) is not BillingIssuerPolicy or type(actor) is not Principal
            or type(reviewer) is not Principal
            or (actor.tenant_id,reviewer.tenant_id)!=(issuer.tenant_id,issuer.tenant_id)
            or (actor.user_id,reviewer.user_id)!=(policy.operator,policy.reviewer)):
        raise AccessDenied("pinned independent human reviewers required")
    for person in (actor,reviewer):
        authorize_project(conn,person,issuer.project_id,operation="task.read")
        authorize_project(conn,person,issuer.project_id,operation="audit.read")
        if _subject(conn,issuer.tenant_id,issuer.project_id,person.user_id)[1]!="human":
            raise AccessDenied("human journal review required")


def _import_evidence(conn,row,plan,policy,issuer,key,actor,reviewer,settlement,manifest_key,*,root=False,source_database=None):
    _scope(conn,issuer,policy,actor,reviewer)
    if type(key) is not BillingEvidenceKey:
        raise ValueError("independently pinned evidence key required")
    if settlement is not None:
        if (type(settlement) is not SettlementPolicy
                or (settlement.tenant_id,settlement.project_id)!=(issuer.tenant_id,issuer.project_id)
                or (settlement.operator,settlement.reviewer)!=(actor.user_id,reviewer.user_id)):
            raise AccessDenied("pinned settlement scope and reviewers required")
    domain=b"uai-v20-import-key-v1" if root else b"uai-v20-journal-evidence-key-v1"
    commitment=hmac.new(manifest_key,domain+bytes(1)+key.key,hashlib.sha256).hexdigest()
    if (plan["policy_sha256"]!=policy.fingerprint()
            or (plan["tenant_id"],plan["project_id"],plan["issuer_policy_sha256"],plan["key_id"],plan["key_commitment"])!=
                (issuer.tenant_id,issuer.project_id,issuer.fingerprint(),key.key_id,commitment)):
        raise IntegrityError("historical import trust pins mismatch")
    ident=plan["import_id"]
    report,_,_,tariff,invoice,imported,operator=_verify_import(conn,issuer=issuer,key=key,import_id=ident)
    if (operator!=actor.user_id or report["reviewer"]!=reviewer.user_id
            or not _utc(policy.valid_from)<=_utc(imported)<=row[7]<=_utc(policy.valid_until)
            or (tariff.digest(),invoice.digest(),_sha(tariff.signature),_sha(invoice.signature),
                tariff.signed_at,invoice.signed_at,report["currency"])!=(
                plan["tariff_sha256"],plan["invoice_sha256"],plan["tariff_signature_sha256"],
                plan["invoice_signature_sha256"],plan["tariff_signed_at"],plan["invoice_signed_at"],plan["currency"])):
        raise IntegrityError("historical signed invoice evidence mismatch")
    result=_verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=ident,settlement_policy=settlement,
        source_database=source_database)
    if dict(result,disposition="unsettled",approved_micro=0,held_micro=0,settled_usage_count=0)!=json.loads(row[6]):
        raise IntegrityError("historical import summary mismatch")
    return result


def _settlement_evidence(conn,row,plan,origin,issuer,key,policy,result,*,source_database=None):
    args=dict(issuer=issuer,key=key,policy=policy,import_id=result["import_receipt_id"])
    if source_database is None:
        _,_,_,raw,recorded,bindings=verify_transition_evidence(conn,**args)
    else:
        from .postgres_billing_transition_candidate import _verify_held_transition_evidence
        _,_,_,raw,recorded,bindings=_verify_held_transition_evidence(conn,**args,source_database=source_database)
    if (json.loads(raw)["decision"]!=plan["decision"] or list(bindings)!=plan["usage_bindings"]
            or result!=json.loads(row[6])
            or not origin[7]<=_utc(recorded)<=row[7]<=_utc(policy.valid_until)
            or not _utc(policy.valid_from)<=_utc(recorded)):
        raise IntegrityError("historical settlement evidence mismatch")


def _read(conn,checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows):
    manifest,approval_keys,initial=_verify_checkpoint(conn,checkpoint,upgrade_policy,manifest_key,
        max_rows,root_import_policy,root_settlement_policy)
    return _read_evidence(conn,checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,manifest,approval_keys,initial)


def _read_evidence(conn,checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,manifest,approval_keys,initial,
        *,source_database=None):
    old=_read_receipts(conn,"receipt",2,"singleton")[0]
    root=_read_receipts(conn,"settlement_receipt",2,"singleton")[0]
    old_row,old_plan,_,chain=_prior_row(conn,root_import_policy,upgrade_policy,root_issuer,
        root_evidence_key,manifest_key,old[1],old[5])
    settled=json.loads(root[2])
    if (old_row!=old or old_plan["migration_sha256"]!=CANDIDATE.digest
            or root[0]!=1 or settled["version"]!=1 or settled["operation"]!="commit_v20_settlement"
            or settled["prior_policy_sha256"]!=root_import_policy.fingerprint()
            or settled["upgrade_policy_sha256"]!=upgrade_policy.fingerprint()
            or settled["prior_approval_sha256"]!=old[1] or settled["prior_receipt_sha256"]!=chain
            or settled["server_major"]!=manifest.server_major
            or (settled["schema_sha256"],settled["acl_sha256"])!=(initial["schema_sha256"],initial["acl_sha256"])
            or _sha(_canonical(settled))!=root[1] or _canonical(settled).decode("ascii")!=root[2]
            or not old_plan["sequence_next"]<settled["sequence_next"]<_sequence(conn)
            or root_issuer.public_key.hex() in approval_keys):
        raise IntegrityError("historical root binding or key independence mismatch")
    root_result=_import_evidence(conn,old,old_plan,root_import_policy,root_issuer,
        root_evidence_key,actor,reviewer,root_settlement_policy,manifest_key,root=True,source_database=source_database)
    _settlement_evidence(conn,root,settled,old,root_issuer,root_evidence_key,root_settlement_policy,root_result,source_database=source_database)
    rows=_read_receipts(conn,"operation_journal",129,"ordinal") if checkpoint["ordinal"] else []
    imports={}
    settlements={}
    expected_imports=set()
    expected_settlements=set()
    for row in rows:
        plan=json.loads(row[2])
        ordinal=row[0]
        ident=plan["import_id"]
        if plan["operation"]=="journal_invoice_import":
            expected_imports.add(ordinal)
            imports[ident]=(row,plan)
        else:
            expected_settlements.add(ordinal)
            settlements[ident]=(row,plan)
    if set(import_pins)!=expected_imports or set(settlement_pins)!=expected_settlements:
        raise IntegrityError("exact historical journal trust inventory required")
    results=[]
    for ident,(row,plan) in imports.items():
        policy,issuer,key,operator,checker=import_pins[row[0]]
        if (type(policy) is not BillingUpgradePolicy or policy.target!=upgrade_policy.target
                or policy.endpoint!=upgrade_policy.endpoint or type(issuer) is not BillingIssuerPolicy
                or issuer.public_key.hex() in approval_keys
                or (plan["operator_key"],plan["reviewer_key"])!=(policy.operator_key.hex(),policy.reviewer_key.hex())
                or (plan["valid_from"],plan["valid_until"])!=(policy.valid_from,policy.valid_until)):
            raise IntegrityError("historical journal import policy or issuer key mismatch")
        decision_row,decision_plan=settlements.get(ident,(None,None))
        settlement=None
        if decision_row is not None:
            settlement=settlement_pins[decision_row[0]]
            if (type(settlement) is not SettlementPolicy or settlement.database!=upgrade_policy.target.database
                    or decision_plan["policy_sha256"]!=settlement.fingerprint()
                    or (decision_plan["operator_key"],decision_plan["reviewer_key"])!=
                        (settlement.operator_key.hex(),settlement.reviewer_key.hex())
                    or (decision_plan["valid_from"],decision_plan["valid_until"])!=
                        (settlement.valid_from,settlement.valid_until)):
                raise IntegrityError("historical journal settlement policy mismatch")
        result=_import_evidence(conn,row,plan,policy,issuer,key,operator,checker,settlement,manifest_key,source_database=source_database)
        if decision_row is not None:
            _settlement_evidence(conn,decision_row,decision_plan,row,issuer,key,settlement,result,source_database=source_database)
        results.append(dict(import_ordinal=row[0],settlement_ordinal=decision_row[0] if decision_row else None,
            **result))
    return dict(checkpoint=dict(checkpoint),root=root_result,imports=results,
        verified_operations=checkpoint["ordinal"],verified=True,runtime_activated=False,payment_performed=False)


def _validate_pins(*,checkpoint,upgrade_policy,manifest_key,root_import_policy,
        root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,isolated=False,consent=False,max_rows=100000):
    _check_checkpoint(checkpoint)
    if (type(upgrade_policy) is not BillingUpgradePolicy
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000
            or type(root_issuer) is not BillingIssuerPolicy or type(root_evidence_key) is not BillingEvidenceKey
            or type(import_pins) is not dict or type(settlement_pins) is not dict
            or len(import_pins)+len(settlement_pins)!=checkpoint["ordinal"]
            or any(type(i) is not int or not 1<=i<=checkpoint["ordinal"]
                for i in (*import_pins,*settlement_pins))):
        raise ValueError("explicit bounded journal checkpoint and external trust pins required")
    if (type(root_import_policy) is not BillingUpgradePolicy
            or root_import_policy.target!=upgrade_policy.target
            or root_import_policy.endpoint!=upgrade_policy.endpoint
            or type(root_settlement_policy) is not SettlementPolicy
            or root_settlement_policy.database!=upgrade_policy.target.database):
        raise ValueError("independently pinned original root policies required")
    if isolated is not True or consent is not True:
        raise AccessDenied("explicit offline journal read consent required")


def _validate_readback(database,*,checkpoint,upgrade_policy,manifest_key,root_import_policy,
        root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,isolated=False,consent=False,max_rows=100000):
    _validate_pins(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,isolated=isolated,consent=consent,max_rows=max_rows)
    if not isinstance(database,PostgresDatabase) or database.target!=upgrade_policy.target:
        raise ValueError("original journal readback target required")


def read_billing_journal(database,*,checkpoint,upgrade_policy,manifest_key,root_import_policy,
        root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,isolated=False,consent=False,max_rows=100000):
    """Verify the exact bounded journal in one fresh read-only transaction.

    import_pins maps import ordinals to (policy, issuer, key, actor, reviewer).
    settlement_pins maps settlement ordinals to original settlement policies.
    The independently retained checkpoint anchors the entire receipt chain.
    Historical issuer keys must be disjoint from all approval keys; repeated
    issuer keys across invoices are allowed. Pre-migration invoices outside
    the root and journal are not independently decrypted by this operation.
    """
    _validate_readback(database,checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,isolated=isolated,consent=consent,max_rows=max_rows)
    with database.transaction(read_only=True) as conn:
        try:
            return _read(conn,checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
                root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows)
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError,IndexError):
            raise IntegrityError("invalid historical journal readback evidence") from None
