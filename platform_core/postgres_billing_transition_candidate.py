"""Verify explicitly selected legacy billing evidence before staged v20 copying.

Internal helper only. The caller owns the authorized, isolated serializable
owner transaction and verifies the exact v19 schema and recovery fences.
No database writes, migration registration, runtime grants or payments.
"""
import json
import hashlib

from .context_store import IntegrityError, _identifier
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


def _verify_import(conn, *, issuer, key, import_id):
    if type(issuer) is not BillingIssuerPolicy or type(key) is not BillingEvidenceKey:
        raise ValueError("pinned issuer and evidence key required")
    tenant,project=issuer.tenant_id,issuer.project_id
    digest,imported,operator=_audit(conn,tenant,project,import_id,"billing.invoice_import",64)
    envelope,retained,_=_audit(conn,tenant,project,_event_id(import_id),"billing.evidence_retained",_MAX_ENVELOPE)
    stored_issuer,tariff,invoice,report=_open(key,tenant,project,import_id,digest,envelope)
    if stored_issuer!=issuer:
        raise IntegrityError("legacy billing issuer does not match pinned trust")
    _verify_bundle(issuer,tariff,invoice,report,tenant,project,import_id,digest,imported,operator)
    try:
        if _utc(retained)<_utc(imported):
            raise ValueError("evidence precedes receipt")
        _identifier(report["reviewer"],"reviewer")
        if report["reviewer"].casefold()==operator.casefold():
            raise ValueError("independent import reviewer required")
    except (ValueError,TypeError,KeyError,AttributeError):
        raise IntegrityError("invalid historical import metadata") from None
    return report,envelope,retained,tariff,invoice,imported,operator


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
    return _verify_transition_records(conn,issuer=issuer,policy=policy,key=key,import_id=import_id)


def _verify_transition_records(conn,*,issuer,policy,key,import_id):
    """Private evidence-only verifier; caller must enforce database identity."""
    tenant,project=policy.tenant_id,policy.project_id
    settlement_id=_settlement_id(import_id)
    report,envelope,retained,tariff,invoice,imported,operator=_verify_import(
        conn,issuer=issuer,key=key,import_id=import_id)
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


_OPERATIONS=("billing.invoice_import","billing.evidence_retained",
    "billing.settlement_decision","billing.settled_usage")


def verify_transition_inventory(conn, *, pins, scope=None, max_events=10000):
    """Read-only exact inventory verification in an isolated owner snapshot.

    pins maps (tenant, project, import_id) to (issuer, evidence key,
    historical settlement policy or None for explicitly unsettled imports).
    None scope verifies all four legacy billing operations database-wide;
    a (tenant, project) scope is only a diagnostic, never a global approval.
    Every receipt requires authenticated retained evidence; unavailable
    evidence must be independently retained before a transition.
    Returns only a deterministic commitment and counts, not evidence or keys.
    """
    if type(pins) is not dict or type(max_events) is not int or not 1<=max_events<=10000:
        raise ValueError("explicit bounded transition inventory required")
    if len(pins)>min(1000,max_events):
        raise ValueError("too many pinned imports")
    if scope is not None:
        if type(scope) is not tuple or len(scope)!=2:
            raise ValueError("exact diagnostic scope required")
        for value in scope:
            _identifier(value,"scope")
    database=conn.execute("SELECT pg_catalog.current_database()").fetchone()[0]
    query="""SELECT tenant_id,project_id,event_id,operation
        FROM uai_persistence.audit_events WHERE operation=ANY(%s)"""
    params=[list(_OPERATIONS)]
    if scope is not None:
        query+=" AND tenant_id=%s AND project_id=%s"
        params.extend(scope)
    rows=conn.execute(query+" LIMIT %s",tuple(params+[max_events+1])).fetchall()
    if len(rows)>max_events:
        raise IntegrityError("legacy billing inventory exceeds event bound")
    actual={tuple(row) for row in rows}
    if len(actual)!=len(rows):
        raise IntegrityError("duplicate legacy billing event inventory")
    imports={(t,p,i) for t,p,i,op in actual if op==_OPERATIONS[0]}
    if imports!=set(pins):
        raise IntegrityError("legacy billing import inventory differs from explicit pins")
    expected=set()
    commitments=[]
    nonces=set()
    counts={"imports":0,"evidence":0,"approved":0,"disputed":0,"unsettled":0,"settled_usage":0}
    for tenant,project,ident in sorted(imports):
        pin=pins[(tenant,project,ident)]
        if type(pin) is not tuple or len(pin)!=3:
            raise ValueError("exact issuer, key and optional settlement policy required")
        issuer,key,policy=pin
        if (type(issuer) is not BillingIssuerPolicy or type(key) is not BillingEvidenceKey
                or (issuer.tenant_id,issuer.project_id)!=(tenant,project)):
            raise IntegrityError("legacy inventory pin scope mismatch")
        expected.update(((tenant,project,ident,_OPERATIONS[0]),
            (tenant,project,_event_id(ident),_OPERATIONS[1])))
        if policy is None:
            report,envelope,retained,*_=_verify_import(conn,issuer=issuer,key=key,import_id=ident)
            raw,recorded,bindings=None,None,()
            counts["unsettled"]+=1
        else:
            if type(policy) is not SettlementPolicy or policy.database!=database:
                raise IntegrityError("legacy inventory settlement target mismatch")
            report,envelope,retained,raw,recorded,bindings=verify_transition_evidence(
                conn,issuer=issuer,policy=policy,key=key,import_id=ident)
            expected.add((tenant,project,_settlement_id(ident),_OPERATIONS[2]))
            expected.update((tenant,project,_usage_id(b),_OPERATIONS[3]) for b in bindings)
            counts[json.loads(raw)["decision"]["disposition"]]+=1
        encrypted=json.loads(envelope)
        nonce=(encrypted["key_id"],encrypted["nonce"])
        if nonce in nonces:
            raise IntegrityError("duplicate legacy evidence key and nonce")
        nonces.add(nonce)
        counts["imports"]+=1
        counts["evidence"]+=1
        counts["settled_usage"]+=len(bindings)
        commitments.append([tenant,project,ident,report["import_receipt_sha256"],
            hashlib.sha256(envelope.encode("ascii")).hexdigest(),_utc(retained).isoformat(),
            hashlib.sha256(raw.encode("ascii")).hexdigest() if raw is not None else None,
            _utc(recorded).isoformat() if recorded is not None else None,list(bindings)])
    if actual!=expected:
        raise IntegrityError("legacy billing inventory has unexpected or missing events")
    payload={"version":1,"database":database,"scope":scope,"counts":counts,"records":commitments}
    return {"database":database,"scope":scope,"counts":counts,
        "sha256":hashlib.sha256(b"uai-billing-transition-inventory-v1\0"+_canonical(payload)).hexdigest()}


def _verify_held_transition_evidence(conn,*,issuer,policy,key,import_id,source_database):
    """Historical evidence only, on an isolated distinct held owner snapshot."""
    from .postgres_backup import _check_isolated_connection
    from .postgres_fence_backup import _verify_hold
    if (type(issuer) is not BillingIssuerPolicy or type(policy) is not SettlementPolicy
            or type(key) is not BillingEvidenceKey
            or (issuer.tenant_id,issuer.project_id)!=(policy.tenant_id,policy.project_id)
            or policy.database!=source_database
            or conn.execute("SELECT pg_catalog.current_database()").fetchone()==(source_database,)
            or conn.execute("SHOW transaction_read_only").fetchone()!=("on",)
            or conn.execute("SELECT session_user=current_user").fetchone()!=(True,)):
        raise IntegrityError("distinct held historical settlement identity required")
    _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
    _verify_hold(conn)
    return _verify_transition_records(conn,issuer=issuer,policy=policy,key=key,import_id=import_id)
