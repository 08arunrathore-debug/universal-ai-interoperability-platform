"""Trusted offline invoice import; no provider network calls or settlement.

A configured issuer signs the normalized tariff/invoice evidence. Trust in
that issuer and in the two human reviewer identities is established outside
this API. Optional encrypted evidence retention is atomic with the import receipt.
"""
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, Conflict, IntegrityError, Principal, _identifier
from .native_deployment import NativeEndpoint
from .postgres_billing_reconciliation import (
    _CURRENCIES, _MAX_BYTES, _compare_connection, _digest, _evidence, _utc,
)
from .postgres_context_store import PostgresContextStore
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_v19_fresh_scope import validate_recovery_activation, verify_v19_owner_scope


def _canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode("ascii")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class BillingIssuerPolicy:
    """Pinned out-of-band authorization for one normalized billing scope."""
    tenant_id: str
    project_id: str
    provider: str
    account: str
    currency: str
    issuer: str
    issuer_kind: str
    public_key: bytes
    valid_from: str
    valid_until: str

    def __post_init__(self):
        for name in ("tenant_id","project_id","provider","account","issuer"):
            _identifier(getattr(self,name),name)
        if self.currency not in _CURRENCIES or self.issuer_kind not in ("provider","trusted_adapter"):
            raise ValueError("explicit issuer kind and currency required")
        if type(self.public_key) is not bytes or len(self.public_key)!=32:
            raise ValueError("pinned Ed25519 public key required")
        Ed25519PublicKey.from_public_bytes(self.public_key)
        start,end=_utc(self.valid_from),_utc(self.valid_until)
        if not timedelta(0)<end-start<=timedelta(days=366):
            raise ValueError("bounded issuer trust window required")
        object.__setattr__(self,"valid_from",start.isoformat())
        object.__setattr__(self,"valid_until",end.isoformat())

    def fingerprint(self):
        return _sha(_canonical({"tenant":self.tenant_id,"project":self.project_id,
            "provider":self.provider,"account":self.account,"currency":self.currency,
            "issuer":self.issuer,"issuer_kind":self.issuer_kind,"public_key":self.public_key.hex(),
            "valid_from":self.valid_from,"valid_until":self.valid_until}))


def billing_evidence_payload(policy,kind,raw_digest,*,signed_at):
    """Domain-separated signature payload for exact normalized evidence bytes."""
    if type(policy) is not BillingIssuerPolicy or kind not in ("tariff","invoice"):
        raise ValueError("pinned billing issuer and explicit evidence kind required")
    signed=_utc(signed_at)
    if not _utc(policy.valid_from)<=signed<=_utc(policy.valid_until):
        raise ValueError("signature outside issuer trust window")
    return b"uai-billing-evidence-v1\0"+_canonical({"policy":policy.fingerprint(),
        "kind":kind,"sha256":_digest(raw_digest),"signed_at":signed.isoformat()})


@dataclass(frozen=True)
class SignedBillingEvidence:
    raw: bytes
    signed_at: str
    signature: bytes

    def __post_init__(self):
        if type(self.raw) is not bytes or not 1<=len(self.raw)<=_MAX_BYTES:
            raise ValueError("bounded raw signed billing evidence required")
        if type(self.signature) is not bytes or len(self.signature)!=64:
            raise ValueError("Ed25519 signature required")
        object.__setattr__(self,"signed_at",_utc(self.signed_at).isoformat())

    def digest(self):
        return _sha(self.raw)


def _verify_signature(policy,kind,evidence,now):
    if type(evidence) is not SignedBillingEvidence:
        raise ValueError("explicit signed evidence required")
    signed=_utc(evidence.signed_at)
    if not _utc(policy.valid_from)<=signed<=now<=_utc(policy.valid_until):
        raise IntegrityError("billing issuer trust window invalid")
    try:
        Ed25519PublicKey.from_public_bytes(policy.public_key).verify(evidence.signature,
            billing_evidence_payload(policy,kind,evidence.digest(),signed_at=evidence.signed_at))
    except (InvalidSignature,ValueError):
        raise IntegrityError("billing evidence signature invalid") from None


def _receipt_id(invoice):
    # The provider/account invoice identifier is unique across this database,
    # including other projects/tenants and later signing-key rotation.
    return "billing-invoice-"+_sha(b"uai-billing-invoice-id-v1\0"+_canonical(
        [invoice["provider"],invoice["account"],invoice["source_id"]]))


class PostgresAuthenticatedInvoiceImport:
    """Trusted owner-only v19 import with one atomic audit commitment.

    Without the optional encryption key the caller retains the signed
    documents, pinned policy and returned report externally. An audit
    commitment is not a financial ledger or provider
    receipt; no budget, usage record or payment state is modified.
    """
    def __init__(self,database,*,endpoint,policy,recovery_activation=None,evidence_key=None):
        if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
                or type(policy) is not BillingIssuerPolicy):
            raise ValueError("trusted database, verified TLS endpoint and pinned issuer required")
        validate_recovery_activation(19,recovery_activation)
        if evidence_key is not None:
            from .postgres_billing_evidence import BillingEvidenceKey
            if type(evidence_key) is not BillingEvidenceKey:
                raise ValueError("explicit billing evidence encryption key required")
        self._evidence_key=evidence_key
        self._database=database
        self._endpoint=endpoint
        self._policy=policy
        self._recovery_activation=recovery_activation
        self._tx=PostgresContextStore(database)._transaction

    def import_invoice(self,actor,project,*,reviewer,tariff,invoice,consent):
        policy=self._policy
        if (type(actor) is not Principal or type(reviewer) is not Principal
                or actor.tenant_id!=reviewer.tenant_id or actor.user_id==reviewer.user_id
                or (actor.tenant_id,project)!=(policy.tenant_id,policy.project_id)
                or consent is not True):
            raise AccessDenied("independent trusted billing import review required")
        if type(tariff) is not SignedBillingEvidence or type(invoice) is not SignedBillingEvidence:
            raise ValueError("two signed billing documents required")
        td,idd=tariff.digest(),invoice.digest()
        evidence=_evidence(tariff.raw,invoice.raw,td,idd,actor.tenant_id,project)
        if any(evidence[1][k]!=getattr(policy,k) for k in ("provider","account","currency")):
            raise AccessDenied("billing issuer scope mismatch")
        receipt_id=_receipt_id(evidence[1])
        with self._tx(read_only=False) as conn:
            self._endpoint.check(conn)
            if conn.execute("""SELECT session_user=current_user,
                d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
                FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()""").fetchone()!=(True,True):
                raise PersistenceError("direct billing import owner required")
            verify_v19_owner_scope(conn,actor.tenant_id,project,self._recovery_activation)
            now=conn.execute("SELECT pg_catalog.transaction_timestamp()").fetchone()[0]
            _verify_signature(policy,"tariff",tariff,now)
            _verify_signature(policy,"invoice",invoice,now)
            # Compare in the same serializable snapshot as the audit insert.
            report=_compare_connection(conn,actor,project,reviewer,evidence,td,idd)
            if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",
                    (receipt_id,)).fetchone():
                raise Conflict("invoice import identifier already recorded")
            commitment=_bind_import_report(report,policy,tariff,invoice,receipt_id,now.isoformat(),
                raw_evidence_stored=self._evidence_key is not None)
            conn.execute("""INSERT INTO uai_persistence.audit_events
                (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
                VALUES (%s,%s,%s,%s,'billing.invoice_import',%s,1,'success',%s)""",
                (receipt_id,actor.tenant_id,project,actor.user_id,commitment,now.isoformat()))
            report["import_receipt_sha256"]=commitment
            if self._evidence_key is not None:
                from .postgres_billing_evidence import _insert
                _insert(conn,self._evidence_key,actor,project,policy,tariff,invoice,report,now.isoformat())
        return report


def _bind_import_report(report,policy,tariff,invoice,receipt_id,imported_at,*,raw_evidence_stored=False):
    """Bind the exact prior comparison to signed evidence and import metadata."""
    report.update(evidence_authentication="pinned_ed25519_normalized_evidence",
        issuer=policy.issuer,issuer_kind=policy.issuer_kind,
        issuer_policy_sha256=policy.fingerprint(),
        tariff_signature_sha256=_sha(tariff.signature),invoice_signature_sha256=_sha(invoice.signature),
        tariff_signed_at=tariff.signed_at,invoice_signed_at=invoice.signed_at,
        import_receipt_id=receipt_id,imported_at=imported_at,
        import_status="recorded",raw_evidence_stored=raw_evidence_stored)
    return _sha(b"uai-billing-import-receipt-v1\0"+_canonical(report))
