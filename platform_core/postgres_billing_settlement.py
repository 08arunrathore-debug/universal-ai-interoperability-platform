"""Owner-only v19 reconciliation decisions, never payment execution."""
from dataclasses import dataclass
from datetime import timedelta
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal, _identifier
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import (
    BillingIssuerPolicy, SignedBillingEvidence, _bind_import_report, _canonical,
    _receipt_id, _sha, _verify_signature,
)
from .postgres_authorization import authorize_project
from .postgres_billing_reconciliation import _compare_connection, _evidence, _utc, _digest
from .postgres_context_store import PostgresContextStore
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase, PostgresTarget, PersistenceError
from .postgres_v19_fresh_scope import validate_recovery_activation, verify_v19_owner_scope


@dataclass(frozen=True)
class SettlementPolicy:
    database: str
    tenant_id: str
    project_id: str
    operator: str
    reviewer: str
    operator_key: bytes
    reviewer_key: bytes
    valid_from: str
    valid_until: str

    def __post_init__(self):
        PostgresTarget(self.database,"settlement_owner")
        for name in ("tenant_id","project_id","operator","reviewer"):
            _identifier(getattr(self,name),name)
        if self.operator.casefold()==self.reviewer.casefold() or self.operator_key==self.reviewer_key:
            raise ValueError("independent settlement identities and signing keys required")
        for key in (self.operator_key,self.reviewer_key):
            if type(key) is not bytes or len(key)!=32:
                raise ValueError("pinned Ed25519 reviewer keys required")
            Ed25519PublicKey.from_public_bytes(key)
        start,end=_utc(self.valid_from),_utc(self.valid_until)
        if not timedelta(0)<end-start<=timedelta(days=1):
            raise ValueError("bounded settlement approval window required")
        object.__setattr__(self,"valid_from",start.isoformat())
        object.__setattr__(self,"valid_until",end.isoformat())

    def fingerprint(self):
        return _sha(_canonical({"database":self.database,"tenant":self.tenant_id,
            "project":self.project_id,"operator":self.operator,"reviewer":self.reviewer,
            "operator_key":self.operator_key.hex(),"reviewer_key":self.reviewer_key.hex(),
            "valid_from":self.valid_from,"valid_until":self.valid_until}))


def settlement_payload(policy,decision,role):
    if type(policy) is not SettlementPolicy or role not in ("operator","reviewer"):
        raise ValueError("trusted settlement policy and signer role required")
    return b"uai-billing-settlement-v1\0"+_canonical({
        "policy":policy.fingerprint(),"role":role,"decision":decision})


def _verify_approvals(policy,decision,operator_signature,reviewer_signature):
    for role,key,sig in (("operator",policy.operator_key,operator_signature),
                         ("reviewer",policy.reviewer_key,reviewer_signature)):
        if type(sig) is not bytes or len(sig)!=64:
            raise ValueError("two explicit settlement signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig,settlement_payload(policy,decision,role))
        except InvalidSignature:
            raise IntegrityError("settlement approval signature invalid") from None


def _settlement_id(import_id):
    if not isinstance(import_id,str) or not re.fullmatch(r"billing-invoice-[a-f0-9]{64}",import_id):
        raise ValueError("exact invoice import receipt identifier required")
    return "billing-settlement-"+import_id[len("billing-invoice-"):]


def _usage_id(binding):
    return "billing-settled-usage-"+_digest(binding)


def _decision(policy,report,disposition,now):
    if disposition not in ("approved","disputed"):
        raise ValueError("explicit approved or disputed disposition required")
    # Approval requires a closed period and full match of observed terminal
    # records. Unknown/record-only usage cannot be silently written off.
    complete=(report["comparison_status"]=="matched_observed_records"
        and report["measured_completed"]>0
        and report["matched_records"]==report["measured_completed"]
        and not (report["unmeasured_completed"] or report["unknown_outcomes"]
                 or report["unmatched_invoice_lines"])
        and report["matched_micro"]==report["invoice_evidence_micro"]==report["calculated_priced_micro"]
        and _utc(report["period_end"])<=now)
    if disposition=="approved" and not complete:
        raise Conflict("invoice comparison incomplete, disputed or period still open")
    total=report["invoice_evidence_micro"]
    return {"version":1,"tenant_id":policy.tenant_id,"project_id":policy.project_id,
        "database":policy.database,"operator":policy.operator,"reviewer":policy.reviewer,
        "settlement_policy_sha256":policy.fingerprint(),
        "import_receipt_id":report["import_receipt_id"],
        "import_receipt_sha256":report["import_receipt_sha256"],
        "comparison_sha256":report["comparison_sha256"],"currency":report["currency"],
        "disposition":disposition,"invoice_micro":total,
        "approved_micro":total if disposition=="approved" else "0",
        "held_micro":total if disposition=="disputed" else "0",
        "payment_performed":False}


class PostgresBillingSettlement:
    """Record an independently signed decision in the existing audit inventory.

    The trusted operator supplies retained signed evidence and the original
    authenticated import report; current reconciliation must still match.
    No mutable balances, provider payments, or new runtime grants are used.
    """
    def __init__(self,database,*,endpoint,issuer,policy,recovery_activation=None):
        if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
                or type(issuer) is not BillingIssuerPolicy or type(policy) is not SettlementPolicy
                or database.target.database!=policy.database
                or (issuer.tenant_id,issuer.project_id)!=(policy.tenant_id,policy.project_id)):
            raise ValueError("trusted scoped issuer, settlement policy and TLS target required")
        validate_recovery_activation(19,recovery_activation)
        self._tx=PostgresContextStore(database)._transaction
        self._endpoint,self._issuer,self._policy=endpoint,issuer,policy
        self._activation=recovery_activation

    def _scope(self,conn,actor,reviewer):
        p=self._policy
        if (type(actor) is not Principal or type(reviewer) is not Principal
                or (actor.tenant_id,actor.user_id)!=(p.tenant_id,p.operator)
                or (reviewer.tenant_id,reviewer.user_id)!=(p.tenant_id,p.reviewer)):
            raise AccessDenied("independent pinned settlement reviewers required")
        self._endpoint.check(conn)
        if conn.execute("""SELECT session_user=current_user,
            d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
            FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()""").fetchone()!=(True,True):
            raise PersistenceError("direct settlement owner required")
        verify_v19_owner_scope(conn,p.tenant_id,p.project_id,self._activation)
        for person in (actor,reviewer):
            authorize_project(conn,person,p.project_id,operation="task.read")
            authorize_project(conn,person,p.project_id,operation="audit.read")
            if _subject(conn,p.tenant_id,p.project_id,person.user_id)[1]!="human":
                raise AccessDenied("human settlement review required")
        return conn.execute("SELECT pg_catalog.transaction_timestamp()").fetchone()[0]

    def _review(self,conn,actor,reviewer,tariff,invoice,import_report,disposition):
        now=self._scope(conn,actor,reviewer)
        p,issuer=self._policy,self._issuer
        if not _utc(p.valid_from)<=now<=_utc(p.valid_until):
            raise AccessDenied("settlement approval window expired")
        if type(import_report) is not dict or type(tariff) is not SignedBillingEvidence or type(invoice) is not SignedBillingEvidence:
            raise ValueError("retained signed evidence and authenticated import report required")
        imported_at=import_report.get("imported_at")
        imported=_utc(imported_at)
        if imported>now:
            raise IntegrityError("invalid import timestamp")
        for kind,evidence in (("tariff",tariff),("invoice",invoice)):
            _verify_signature(issuer,kind,evidence,now)
            _verify_signature(issuer,kind,evidence,imported)
        td,idd=tariff.digest(),invoice.digest()
        evidence=_evidence(tariff.raw,invoice.raw,td,idd,p.tenant_id,p.project_id)
        if any(evidence[1][k]!=getattr(issuer,k) for k in ("provider","account","currency")):
            raise AccessDenied("billing issuer scope mismatch")
        ident=_receipt_id(evidence[1])
        # Reconstruct exactly the import report. Any usage/authorization drift
        # must be reconciled explicitly, never silently settled.
        current=_compare_connection(conn,actor,p.project_id,reviewer,evidence,td,idd)
        retained=import_report.get("raw_evidence_stored")
        if type(retained) is not bool:
            raise IntegrityError("invalid import retention flag")
        digest=_bind_import_report(current,issuer,tariff,invoice,ident,imported_at,
            raw_evidence_stored=retained)
        current["import_receipt_sha256"]=digest
        if current!=import_report or _canonical(current)!=_canonical(import_report):
            raise IntegrityError("authenticated import report changed; reconciliation required")
        row=conn.execute("""SELECT actor_id,resource_id,resource_version,created_at
            FROM uai_persistence.audit_events WHERE event_id=%s AND tenant_id=%s
            AND project_id=%s AND operation='billing.invoice_import'""",
            (ident,p.tenant_id,p.project_id)).fetchone()
        if row!=(actor.user_id,digest,1,imported_at):
            raise IntegrityError("durable invoice import receipt mismatch")
        decision=_decision(p,current,disposition,now)
        bindings=tuple(sorted(r["usage_binding"] for r in current["records"] if r["status"]=="matched"))
        return now,decision,bindings

    def preview(self,actor,*,reviewer,tariff,invoice,import_report,disposition):
        with self._tx(read_only=True) as conn:
            _,decision,_=self._review(conn,actor,reviewer,tariff,invoice,import_report,disposition)
        return decision

    def record(self,actor,*,reviewer,tariff,invoice,import_report,decision,
               operator_signature,reviewer_signature,consent):
        if consent is not True or type(decision) is not dict:
            raise ValueError("explicit settlement decision consent required")
        with self._tx(read_only=False) as conn:
            now,current,bindings=self._review(conn,actor,reviewer,tariff,invoice,import_report,
                decision.get("disposition"))
            if current!=decision or _canonical(current)!=_canonical(decision):
                raise Conflict("settlement preview changed")
            _verify_approvals(self._policy,current,operator_signature,reviewer_signature)
            ident=_settlement_id(current["import_receipt_id"])
            ids=[ident]+([_usage_id(b) for b in bindings] if current["disposition"]=="approved" else [])
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=ANY(%s) LIMIT 1",
                    (ids,)).fetchone():
                raise Conflict("invoice decision or execution usage already recorded")
            record={"decision":current,"operator_signature":operator_signature.hex(),
                "reviewer_signature":reviewer_signature.hex()}
            raw=_canonical(record).decode("ascii")
            if len(raw)>8192:
                raise ValueError("settlement record exceeds bound")
            for event,operation,resource in [(ident,"billing.settlement_decision",raw)]+[
                    (i,"billing.settled_usage",ident) for i in ids[1:]]:
                conn.execute("""INSERT INTO uai_persistence.audit_events
                    (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                    VALUES (%s,%s,%s,%s,%s,%s,1,'success',%s)""",
                    (event,self._policy.tenant_id,self._policy.project_id,actor.user_id,
                     operation,resource,now.isoformat()))
        return record|{"settlement_id":ident,"recorded_at":now.isoformat()}

    def get(self,actor,*,reviewer,import_receipt_id):
        ident=_settlement_id(import_receipt_id)
        p=self._policy
        with self._tx(read_only=True) as conn:
            self._scope(conn,actor,reviewer)
            row=conn.execute("""SELECT resource_id,created_at,actor_id,resource_version
                FROM uai_persistence.audit_events WHERE event_id=%s AND tenant_id=%s
                AND project_id=%s AND operation='billing.settlement_decision'""",
                (ident,p.tenant_id,p.project_id)).fetchone()
            if row is None:
                raise NotFound("settlement decision unavailable")
            raw,recorded,operator,revision=row
            try:
                if not isinstance(raw,str) or len(raw)>8192 or operator!=p.operator or revision!=1:
                    raise ValueError("invalid stored decision")
                record=json.loads(raw)
                if set(record)!={"decision","operator_signature","reviewer_signature"} or _canonical(record).decode("ascii")!=raw:
                    raise ValueError("invalid stored decision")
                d=record["decision"]
                if (d["import_receipt_id"],d["settlement_policy_sha256"],d["tenant_id"],d["project_id"],
                    d["database"],d["operator"],d["reviewer"],d["payment_performed"])!=(
                    import_receipt_id,p.fingerprint(),p.tenant_id,p.project_id,p.database,p.operator,p.reviewer,False):
                    raise ValueError("invalid stored decision scope")
                if not _utc(p.valid_from)<=_utc(recorded)<=_utc(p.valid_until):
                    raise ValueError("invalid stored decision time")
                _verify_approvals(p,d,bytes.fromhex(record["operator_signature"]),bytes.fromhex(record["reviewer_signature"]))
            except (KeyError,TypeError,ValueError):
                raise IntegrityError("invalid stored settlement record") from None
        return record|{"settlement_id":ident,"recorded_at":recorded}
