"""Verified owner-only v20 billing read persistence, before runtime activation.

The committed ordinary migration source must remain unchanged and offline.
Dedicated records must agree with independently pinned signed documents,
legacy audit commitments and measured usage. This is not a recovery bypass
or permission to mutate a committed billing ledger.
"""
import json

from .context_store import AccessDenied, IntegrityError, Principal
from .postgres_authenticated_invoice import BillingIssuerPolicy, _sha
from .postgres_authorization import authorize_project
from .postgres_billing_evidence import BillingEvidenceKey, _event_id, _unb64
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_settlement import SettlementPolicy, _settlement_id, _usage_id
from .postgres_billing_transition_candidate import _verify_import, verify_transition_evidence
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_verification import _capture_rows
from .postgres_v20_offline_archive import _isolate, _verify_upgrade_receipt


def _match(conn,sql,params,expected,label):
    rows=conn.execute(sql,params).fetchall()
    if rows!=expected:
        raise IntegrityError("dedicated v20 "+label+" differs from verified evidence")


def verify_dedicated_invoice(conn,*,issuer,key,import_id,settlement_policy=None):
    return _verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=import_id,
        settlement_policy=settlement_policy)


def _verify_dedicated_invoice(conn,*,issuer,key,import_id,settlement_policy=None,source_database=None):
    """Internal scoped projection verifier in the caller's authorized snapshot."""
    if type(issuer) is not BillingIssuerPolicy or type(key) is not BillingEvidenceKey:
        raise ValueError("explicit pinned issuer and evidence key required")
    _event_id(import_id)
    tenant,project=issuer.tenant_id,issuer.project_id
    scope=(tenant,project,import_id)
    if settlement_policy is None:
        report,envelope,retained,*_=_verify_import(conn,issuer=issuer,key=key,import_id=import_id)
        raw,recorded,bindings=None,None,()
    else:
        if type(settlement_policy) is not SettlementPolicy:
            raise ValueError("explicit pinned settlement policy required")
        if source_database is None:
            report,envelope,retained,raw,recorded,bindings=verify_transition_evidence(
                conn,issuer=issuer,key=key,policy=settlement_policy,import_id=import_id)
        else:
            from .postgres_billing_transition_candidate import _verify_held_transition_evidence
            report,envelope,retained,raw,recorded,bindings=_verify_held_transition_evidence(
                conn,issuer=issuer,key=key,policy=settlement_policy,import_id=import_id,
                source_database=source_database)
    digest=report["import_receipt_sha256"]
    _match(conn,"""SELECT receipt_sha256,provider,account,source_id,currency,
        issuer_policy_sha256,tariff_sha256,invoice_sha256,comparison_sha256,
        period_start,period_end,imported_at,invoice_micro,audit_operation
        FROM uai_persistence.billing_invoice_imports
        WHERE (tenant_id,project_id,import_id)=(%s,%s,%s)""",scope,
        [(digest,report["provider"],report["account"],report["invoice_source_id"],
          report["currency"],report["issuer_policy_sha256"],report["tariff_sha256"],
          report["invoice_sha256"],report["comparison_sha256"],_utc(report["period_start"]),
          _utc(report["period_end"]),_utc(report["imported_at"]),
          int(report["invoice_evidence_micro"]),"billing.invoice_import")],"invoice")
    encrypted=json.loads(envelope)
    cipher=_unb64(encrypted["ciphertext"])
    _match(conn,"""SELECT receipt_sha256,evidence_id,key_id,nonce,ciphertext,
        ciphertext_sha256,retained_at,audit_operation
        FROM uai_persistence.billing_evidence_bundles
        WHERE (tenant_id,project_id,import_id)=(%s,%s,%s)""",scope,
        [(digest,_event_id(import_id),encrypted["key_id"],_unb64(encrypted["nonce"]),
          cipher,_sha(cipher),_utc(retained),"billing.evidence_retained")],"encrypted evidence")
    settlement_id=_settlement_id(import_id)
    decision=None
    expected=[]
    if raw is not None:
        signed=json.loads(raw)
        decision=signed["decision"]
        expected=[(digest,settlement_id,decision["disposition"],decision["currency"],
            int(decision["invoice_micro"]),int(decision["approved_micro"]),int(decision["held_micro"]),
            decision["settlement_policy_sha256"],raw,bytes.fromhex(signed["operator_signature"]),
            bytes.fromhex(signed["reviewer_signature"]),_utc(recorded),"billing.settlement_decision")]
    else:
        # An absent pin is not permission to ignore an existing settlement.
        _match(conn,"""SELECT event_id FROM uai_persistence.audit_events
            WHERE tenant_id=%s AND project_id=%s AND
            ((event_id=%s AND operation='billing.settlement_decision')
             OR (resource_id=%s AND operation='billing.settled_usage')) LIMIT 1""",
            (tenant,project,settlement_id,settlement_id),[],"unsettled audit inventory")
    _match(conn,"""SELECT receipt_sha256,settlement_id,disposition,currency,invoice_micro,
        approved_micro,held_micro,policy_sha256,decision_json,operator_signature,
        reviewer_signature,recorded_at,audit_operation
        FROM uai_persistence.billing_settlement_decisions
        WHERE (tenant_id,project_id,import_id)=(%s,%s,%s)""",scope,expected,"settlement")
    _match(conn,"""SELECT usage_binding,marker_id,disposition,audit_operation
        FROM uai_persistence.billing_settled_usage
        WHERE tenant_id=%s AND project_id=%s AND settlement_id=%s
        ORDER BY usage_binding COLLATE "C" LIMIT 1001""",
        (tenant,project,settlement_id),
        [(b,_usage_id(b),"approved","billing.settled_usage") for b in sorted(bindings)],"settled usage")
    return dict(import_receipt_id=import_id,import_receipt_sha256=digest,
        tenant_id=tenant,project_id=project,provider=report["provider"],
        account=report["account"],currency=report["currency"],
        invoice_micro=int(report["invoice_evidence_micro"]),
        comparison_sha256=report["comparison_sha256"],
        period_start=report["period_start"],period_end=report["period_end"],
        imported_at=report["imported_at"],evidence_retained=True,
        evidence_ciphertext_sha256=_sha(cipher),
        disposition=decision["disposition"] if decision else "unsettled",
        approved_micro=int(decision["approved_micro"]) if decision else 0,
        held_micro=int(decision["held_micro"]) if decision else 0,
        settled_usage_count=len(bindings),verified=True,payment_performed=False)


class PostgresV20BillingReadStore:
    """Read-only, human-reviewed billing persistence on the ordinary offline source.

    This intentionally refuses restored/held/fenced/activated databases and
    requires an independently pinned original migration receipt. No raw
    evidence, ciphertext, signing material or runtime permissions are returned.
    """
    def __init__(self,database,*,upgrade_policy,manifest_key,issuer,evidence_key,max_rows=100000):
        if (not isinstance(database,PostgresDatabase) or type(upgrade_policy) is not BillingUpgradePolicy
                or database.target!=upgrade_policy.target or type(issuer) is not BillingIssuerPolicy
                or type(evidence_key) is not BillingEvidenceKey or type(manifest_key) is not bytes
                or len(manifest_key)!=32 or type(max_rows) is not int or not 1<=max_rows<=1000000):
            raise ValueError("pinned ordinary offline v20 source and scoped trust required")
        self._database=database
        self._upgrade_policy=upgrade_policy
        self._manifest_key=manifest_key
        self._issuer=issuer
        self._key=evidence_key
        self._max_rows=max_rows

    def get(self,actor,project,*,reviewer,import_receipt_id,settlement_policy=None,consent=False):
        tenant=self._issuer.tenant_id
        if (consent is not True or type(actor) is not Principal or type(reviewer) is not Principal
                or actor.tenant_id!=tenant or reviewer.tenant_id!=tenant
                or actor.user_id.casefold()==reviewer.user_id.casefold()
                or project!=self._issuer.project_id):
            raise AccessDenied("independent scoped human billing review and explicit consent required")
        if settlement_policy is not None and (type(settlement_policy) is not SettlementPolicy
                or (settlement_policy.operator,settlement_policy.reviewer)!=(actor.user_id,reviewer.user_id)):
            raise AccessDenied("pinned settlement reviewers required")
        with self._database.transaction(read_only=True) as conn:
            _isolate(conn,self._upgrade_policy.endpoint,conn.info.server_version//10000)
            manifest=capture_candidate_connection(conn,self._manifest_key,self._max_rows)
            _,copied=_verify_upgrade_receipt(conn,self._upgrade_policy,manifest)
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
                raise AccessDenied("historical v20 billing scopes are not available")
            for person in (actor,reviewer):
                authorize_project(conn,person,project,operation="task.read")
                authorize_project(conn,person,project,operation="audit.read")
                if _subject(conn,tenant,project,person.user_id)[1]!="human":
                    raise AccessDenied("human billing review required")
            # The ordinary offline source is immutable until a later reviewed
            # activation. Do not accept drift in unrelated rows as a live ledger.
            tables=tuple(t for t in _TABLES if t!="uai_persistence.billing_upgrade_receipts")
            if _capture_rows(conn,20,self._manifest_key,self._max_rows,tables).digest!=copied:
                raise IntegrityError("committed v20 copy manifest changed")
            return verify_dedicated_invoice(conn,issuer=self._issuer,key=self._key,
                import_id=import_receipt_id,settlement_policy=settlement_policy)
