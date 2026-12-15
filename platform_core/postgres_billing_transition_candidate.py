"""Verify explicitly selected legacy billing evidence before staged v20 copying.

Internal helper only. The caller owns the authorized, isolated serializable
owner transaction and verifies the exact v19 schema and recovery fences.
No database writes, migration registration, runtime grants or payments.
"""
import json

from .context_store import IntegrityError
from .postgres_authenticated_invoice import BillingIssuerPolicy, _canonical, _verify_signature
from .postgres_billing_evidence import BillingEvidenceKey, _event_id, _open, _verify_bundle, _MAX_ENVELOPE
from .postgres_billing_reconciliation import _utc
from .postgres_billing_settlement import SettlementPolicy, _decision, _settlement_id, _usage_id, _verify_approvals


def _audit(conn, tenant, project, ident, operation, limit):
    row = conn.execute("""SELECT CASE WHEN octet_length(resource_id)<=%s THEN resource_id END,
        created_at,actor_id,resource_version,outcome FROM uai_persistence.audit_events
        WHERE tenant_id=%s AND project_id=%s AND event_id=%s AND operation=%s""",
        (limit,tenant,project,ident,operation)).fetchone()
    if row is None or row[3:] != (1,"success") or not isinstance(row[0],str):
        raise IntegrityError("missing or invalid legacy billing audit event")
    return row[:3]


def verify_transition_evidence(conn, *, issuer, policy, key, import_id):
    """Return verified historical records for one explicitly pinned settlement.

    Reject absent evidence, mismatched external trust, invalid historical
    signatures and incomplete or conflicting usage markers. This does not
    authorize a durable migration or certify database-wide completeness.
    """
    if (type(issuer) is not BillingIssuerPolicy or type(policy) is not SettlementPolicy
            or type(key) is not BillingEvidenceKey
            or (issuer.tenant_id,issuer.project_id)!=(policy.tenant_id,policy.project_id)):
        raise ValueError("explicit scoped historical trust and evidence key required")
    tenant,project=policy.tenant_id,policy.project_id
    if conn.execute("SELECT pg_catalog.current_database()").fetchone()!=(policy.database,):
        raise IntegrityError("legacy settlement database mismatch")
    evidence_id,settlement_id=_event_id(import_id),_settlement_id(import_id)
    digest,imported,operator=_audit(conn,tenant,project,import_id,"billing.invoice_import",64)
    envelope,retained,_=_audit(conn,tenant,project,evidence_id,"billing.evidence_retained",_MAX_ENVELOPE)
    stored_issuer,tariff,invoice,report=_open(key,tenant,project,import_id,digest,envelope)
    if stored_issuer!=issuer:
        raise IntegrityError("legacy billing issuer does not match pinned trust")
    _verify_bundle(issuer,tariff,invoice,report,tenant,project,import_id,digest,imported,operator)
    raw,recorded,settlement_actor=_audit(conn,tenant,project,settlement_id,"billing.settlement_decision",8192)
    try:
        when=_utc(recorded)
        if (operator!=policy.operator or settlement_actor!=policy.operator
                or report["reviewer"]!=policy.reviewer
                or not _utc(imported)<=when
                or not _utc(imported)<=_utc(retained)
                or not _utc(policy.valid_from)<=when<=_utc(policy.valid_until)):
            raise ValueError("historical scope or timestamp mismatch")
        _verify_signature(issuer,"tariff",tariff,when)
        _verify_signature(issuer,"invoice",invoice,when)
        signed=json.loads(raw)
        if (type(signed) is not dict
                or set(signed)!={"decision","operator_signature","reviewer_signature"}
                or _canonical(signed).decode("ascii")!=raw):
            raise ValueError("invalid canonical decision")
        decision=signed["decision"]
        expected=_decision(policy,report,decision["disposition"],when)
        if _canonical(expected)!=_canonical(decision):
            raise ValueError("legacy decision commitment mismatch")
        _verify_approvals(policy,decision,bytes.fromhex(signed["operator_signature"]),
            bytes.fromhex(signed["reviewer_signature"]))
        matched=[r for r in report["records"] if r["status"]=="matched"]
        bindings=tuple(sorted(r["usage_binding"] for r in matched)) if decision["disposition"]=="approved" else ()
        if len(bindings)!=len(set(bindings)) or len(bindings)>1000:
            raise ValueError("invalid settlement usage inventory")
        marker_ids=tuple(_usage_id(b) for b in bindings)
        markers=conn.execute("""SELECT event_id,actor_id,resource_version,outcome,created_at
            FROM uai_persistence.audit_events WHERE tenant_id=%s AND project_id=%s
            AND operation='billing.settled_usage' AND resource_id=%s LIMIT 1001""",
            (tenant,project,settlement_id)).fetchall()
        if (len(markers)!=len(marker_ids) or {r[0] for r in markers}!=set(marker_ids)
                or any(tuple(r[1:])!=(policy.operator,1,"success",recorded) for r in markers)):
            raise ValueError("legacy settlement marker inventory mismatch")
        if bindings:
            rows=conn.execute("""SELECT usage_binding,model,model_digest,prompt_tokens,completion_tokens
                FROM uai_persistence.execution_token_usage WHERE tenant_id=%s AND project_id=%s
                AND usage_binding=ANY(%s)""",(tenant,project,list(bindings))).fetchall()
            expected_rows={(r["usage_binding"],r["model"],r["model_digest"],r["prompt_tokens"],
                r["completion_tokens"]) for r in matched}
            if len(rows)!=len(bindings) or {tuple(r) for r in rows}!=expected_rows:
                raise ValueError("legacy measured usage mismatch")
    except (ValueError,TypeError,KeyError,RecursionError) as exc:
        raise IntegrityError("legacy billing transition evidence mismatch") from exc
    return report,envelope,retained,raw,recorded,bindings
