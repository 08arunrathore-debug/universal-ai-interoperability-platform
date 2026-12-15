"""Rollback-only v20 transactional billing write rehearsal.

Not a live writer: all audit and dedicated-table mutations are rolled back.
The caller must fence the original committed migration source throughout.
"""
from contextlib import contextmanager

from .context_store import AccessDenied, Conflict, IntegrityError, Principal
from .postgres_authenticated_invoice import (
    BillingIssuerPolicy, SignedBillingEvidence, _bind_import_report, _canonical,
    _receipt_id, _verify_signature,
)
from .postgres_billing_evidence import BillingEvidenceKey, _insert
from .postgres_billing_reconciliation import _compare_connection, _evidence, _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_settlement import (
    SettlementPolicy, _decision, _settlement_id, _usage_id, _verify_approvals,
)
from .postgres_billing_transition_candidate import _verify_import
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_billing_upgrade_rehearsal import _insert_import_projection, _insert_settlement_projection
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_verification import _capture_rows
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_offline_archive import _isolate, _verify_upgrade_receipt


class _Rollback(Exception):
    pass


class _Session:
    def __init__(self,conn,database,issuer,key,actor,reviewer):
        self._conn,self._database=conn,database
        self._issuer,self._key,self._actor,self._reviewer=issuer,key,actor,reviewer
        self._active=True
        self._imports=set()

    def _check(self):
        if not self._active:
            raise AccessDenied("billing rehearsal session closed")
        return self._conn

    def _audit(self,event,operation,resource,now):
        self._check().execute("""INSERT INTO uai_persistence.audit_events
            (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
            VALUES (%s,%s,%s,%s,%s,%s,1,'success',%s)""",
            (event,self._issuer.tenant_id,self._issuer.project_id,self._actor.user_id,
             operation,resource,now))

    def import_invoice(self,*,tariff,invoice,consent=False):
        conn=self._check()
        if consent is not True:
            raise AccessDenied("explicit invoice import consent required")
        if type(tariff) is not SignedBillingEvidence or type(invoice) is not SignedBillingEvidence:
            raise ValueError("two signed billing documents required")
        p=self._issuer
        now=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
        _verify_signature(p,"tariff",tariff,now)
        _verify_signature(p,"invoice",invoice,now)
        td,idd=tariff.digest(),invoice.digest()
        evidence=_evidence(tariff.raw,invoice.raw,td,idd,p.tenant_id,p.project_id)
        if any(evidence[1][k]!=getattr(p,k) for k in ("provider","account","currency")):
            raise AccessDenied("billing issuer scope mismatch")
        ident=_receipt_id(evidence[1])
        with conn.transaction():
            report=_compare_connection(conn,self._actor,p.project_id,self._reviewer,evidence,td,idd)
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(ident,)).fetchone() or conn.execute(
                    "SELECT 1 FROM uai_persistence.billing_invoice_imports WHERE import_id=%s OR (provider,account,source_id)=(%s,%s,%s)",
                    (ident,p.provider,p.account,evidence[1]["source_id"])).fetchone():
                raise Conflict("invoice import identifier already recorded")
            stamp=now.isoformat()
            digest=_bind_import_report(report,p,tariff,invoice,ident,stamp,raw_evidence_stored=True)
            self._audit(ident,"billing.invoice_import",digest,stamp)
            report["import_receipt_sha256"]=digest
            _insert(conn,self._key,self._actor,p.project_id,p,tariff,invoice,report,stamp)
            verified,envelope,retained,*_=_verify_import(conn,issuer=p,key=self._key,import_id=ident)
            _insert_import_projection(conn,verified,envelope,retained)
            result=verify_dedicated_invoice(conn,issuer=p,key=self._key,import_id=ident)
        self._imports.add(ident)
        return result

    def _review(self,policy,import_id,disposition):
        conn=self._check()
        p=self._issuer
        if (type(policy) is not SettlementPolicy or policy.database!=self._database
                or (policy.tenant_id,policy.project_id)!=(p.tenant_id,p.project_id)
                or (policy.operator,policy.reviewer)!=(self._actor.user_id,self._reviewer.user_id)):
            raise AccessDenied("pinned settlement scope and reviewers required")
        if import_id not in self._imports:
            raise AccessDenied("only newly rehearsed imports can be settled")
        now=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
        if not _utc(policy.valid_from)<=now<=_utc(policy.valid_until):
            raise AccessDenied("settlement approval window expired")
        ident=_settlement_id(import_id)
        if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(ident,)).fetchone() or conn.execute(
                "SELECT 1 FROM uai_persistence.billing_settlement_decisions WHERE settlement_id=%s",(ident,)).fetchone():
            raise Conflict("invoice decision already recorded")
        verify_dedicated_invoice(conn,issuer=p,key=self._key,import_id=import_id)
        report,_,_,tariff,invoice,imported,_=_verify_import(conn,issuer=p,key=self._key,import_id=import_id)
        for kind,doc in (("tariff",tariff),("invoice",invoice)):
            _verify_signature(p,kind,doc,now)
        td,idd=tariff.digest(),invoice.digest()
        evidence=_evidence(tariff.raw,invoice.raw,td,idd,p.tenant_id,p.project_id)
        current=_compare_connection(conn,self._actor,p.project_id,self._reviewer,evidence,td,idd)
        digest=_bind_import_report(current,p,tariff,invoice,import_id,imported,raw_evidence_stored=True)
        current["import_receipt_sha256"]=digest
        if _canonical(current)!=_canonical(report):
            raise IntegrityError("authenticated import report changed")
        decision=_decision(policy,current,disposition,now)
        bindings=tuple(sorted(r["usage_binding"] for r in current["records"] if r["status"]=="matched")) if disposition=="approved" else ()
        if len(bindings)>1000 or len(set(bindings))!=len(bindings):
            raise IntegrityError("invalid settlement usage inventory")
        return now,report,decision,bindings

    def preview_settlement(self,*,policy,import_id,disposition):
        return self._review(policy,import_id,disposition)[2]

    def record_settlement(self,*,policy,import_id,decision,operator_signature,reviewer_signature,consent=False):
        conn=self._check()
        if consent is not True or type(decision) is not dict:
            raise AccessDenied("explicit settlement consent required")
        with conn.transaction():
            now,report,current,bindings=self._review(policy,import_id,decision.get("disposition"))
            if _canonical(current)!=_canonical(decision):
                raise Conflict("settlement preview changed")
            _verify_approvals(policy,current,operator_signature,reviewer_signature)
            ident=_settlement_id(import_id)
            markers=[_usage_id(b) for b in bindings]
            if markers and (conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=ANY(%s) LIMIT 1",(markers,)).fetchone()
                    or conn.execute("SELECT 1 FROM uai_persistence.billing_settled_usage WHERE usage_binding=ANY(%s) LIMIT 1",(list(bindings),)).fetchone()):
                raise Conflict("execution usage already settled")
            raw=_canonical(dict(decision=current,operator_signature=operator_signature.hex(),
                reviewer_signature=reviewer_signature.hex())).decode("ascii")
            if len(raw)>8192:
                raise ValueError("settlement record exceeds bound")
            stamp=now.isoformat()
            self._audit(ident,"billing.settlement_decision",raw,stamp)
            for marker in markers:
                self._audit(marker,"billing.settled_usage",ident,stamp)
            _insert_settlement_projection(conn,report,raw,stamp,bindings)
            return verify_dedicated_invoice(conn,issuer=self._issuer,key=self._key,
                import_id=import_id,settlement_policy=policy)


@contextmanager
def rehearse_v20_billing_writes(database,*,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,isolated=False,consent=False,max_rows=100000):
    """Yield a scoped writer inside a savepoint that always rolls back.

    This is a trusted operator rehearsal, not a sandbox for untrusted code.
    Sequence advances are nontransactional; do not reset or reuse sequences.
    No production write API, grants or activation are exposed.
    """
    if (not isinstance(database,PostgresDatabase) or type(upgrade_policy) is not BillingUpgradePolicy
            or database.target!=upgrade_policy.target or type(issuer) is not BillingIssuerPolicy
            or type(evidence_key) is not BillingEvidenceKey or type(manifest_key) is not bytes
            or len(manifest_key)!=32 or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("pinned ordinary v20 source and scoped evidence trust required")
    if (isolated is not True or consent is not True or type(actor) is not Principal
            or type(reviewer) is not Principal or actor.tenant_id!=issuer.tenant_id
            or reviewer.tenant_id!=issuer.tenant_id or actor.user_id.casefold()==reviewer.user_id.casefold()):
        raise AccessDenied("explicit offline rehearsal and independent human reviewers required")
    with database.transaction() as conn:
        _isolate(conn,upgrade_policy.endpoint,conn.info.server_version//10000)
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        conn.execute("LOCK TABLE "+", ".join(_TABLES)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
        _isolate(conn,upgrade_policy.endpoint,conn.info.server_version//10000)
        before=capture_candidate_connection(conn,manifest_key,max_rows)
        _,copied=_verify_upgrade_receipt(conn,upgrade_policy,before)
        tables=tuple(t for t in _TABLES if t!="uai_persistence.billing_upgrade_receipts")
        if _capture_rows(conn,20,manifest_key,max_rows,tables).digest!=copied:
            raise IntegrityError("committed v20 copy manifest changed")
        if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
            raise AccessDenied("historical v20 billing scopes are not available")
        session=_Session(conn,database.target.database,issuer,evidence_key,actor,reviewer)
        try:
            with conn.transaction():
                try:
                    yield session
                finally:
                    session._active=False
                raise _Rollback()
        except _Rollback:
            pass
        if capture_candidate_connection(conn,manifest_key,max_rows)!=before:
            raise IntegrityError("v20 billing rehearsal rollback manifest mismatch")
