"""Explicit v19 billing evidence retention; no provider credentials or payments.

Ciphertext is stored in one scoped audit event under the existing reviewed
inventory. Operators supply and retain a separate encryption key outside
the database and backups. No raw documents are stored in plaintext.
"""
import base64
from dataclasses import asdict, dataclass, field
import hmac
import json
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .context_store import AccessDenied, Conflict, IntegrityError, NotFound, Principal
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import (
    BillingIssuerPolicy, SignedBillingEvidence, _bind_import_report, _canonical,
    _receipt_id, _sha, _verify_signature,
)
from .postgres_authorization import authorize_project
from .postgres_billing_reconciliation import _digest, _evidence, _utc, _unique_pairs, _reject_constant
from .postgres_context_store import PostgresContextStore
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase, PersistenceError
from .postgres_v19_fresh_scope import validate_recovery_activation, verify_v19_owner_scope

_OPERATION="billing.evidence_retained"
# Two base64-encoded 1 MiB documents, bounded comparison and policy metadata.
_MAX_BUNDLE=4*1024*1024
_MAX_ENVELOPE=6*1024*1024


@dataclass(frozen=True)
class BillingEvidenceKey:
    key_id: str
    key: bytes=field(repr=False)

    def __post_init__(self):
        if not isinstance(self.key_id,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",self.key_id):
            raise ValueError("explicit billing evidence key identifier required")
        if type(self.key) is not bytes or len(self.key)!=32:
            raise ValueError("external 32-byte billing evidence encryption key required")


def _event_id(import_id):
    if not isinstance(import_id,str) or not re.fullmatch(r"billing-invoice-[a-f0-9]{64}",import_id):
        raise ValueError("exact billing import receipt identifier required")
    return "billing-evidence-"+import_id[len("billing-invoice-"):]


def _aad(tenant,project,import_id,digest,key_id):
    _event_id(import_id)
    return b"uai-billing-evidence-v1\0"+_canonical(
        [tenant,project,import_id,_digest(digest),key_id])


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(value):
    if type(value) is not str:
        raise ValueError("invalid evidence encoding")
    raw=base64.b64decode(value,validate=True)
    if _b64(raw)!=value:
        raise ValueError("noncanonical evidence encoding")
    return raw


def _doc(evidence):
    if type(evidence) is not SignedBillingEvidence:
        raise ValueError("signed billing evidence required")
    return {"raw":_b64(evidence.raw),"signed_at":evidence.signed_at,
        "signature":evidence.signature.hex()}


def _bundle(policy,tariff,invoice,report):
    if type(policy) is not BillingIssuerPolicy or type(report) is not dict:
        raise ValueError("exact retained issuer policy and import report required")
    issuer=asdict(policy)
    issuer["public_key"]=policy.public_key.hex()
    raw=_canonical({"version":1,"policy":issuer,"tariff":_doc(tariff),
        "invoice":_doc(invoice),"report":report})
    if len(raw)>_MAX_BUNDLE:
        raise ValueError("billing evidence bundle exceeds bound")
    return raw


def _seal(key,tenant,project,import_id,digest,raw):
    if type(key) is not BillingEvidenceKey or type(raw) is not bytes or not 1<=len(raw)<=_MAX_BUNDLE:
        raise ValueError("bounded billing evidence and configured encryption key required")
    nonce=os.urandom(12)
    cipher=AESGCM(key.key).encrypt(nonce,raw,_aad(tenant,project,import_id,digest,key.key_id))
    return _canonical({"version":1,"key_id":key.key_id,"nonce":_b64(nonce),
        "ciphertext":_b64(cipher)}).decode("ascii")


def _open(key,tenant,project,import_id,digest,envelope):
    try:
        if type(key) is not BillingEvidenceKey or type(envelope) is not str or not 1<=len(envelope)<=_MAX_ENVELOPE:
            raise ValueError("invalid billing evidence envelope")
        obj=json.loads(envelope,object_pairs_hook=_unique_pairs,parse_constant=_reject_constant)
        if (type(obj) is not dict or set(obj)!={"version","key_id","nonce","ciphertext"}
                or type(obj["version"]) is not int or obj["version"]!=1 or obj["key_id"]!=key.key_id
                or _canonical(obj).decode("ascii")!=envelope):
            raise ValueError("invalid billing evidence envelope")
        nonce,cipher=_unb64(obj["nonce"]),_unb64(obj["ciphertext"])
        if len(nonce)!=12 or not 17<=len(cipher)<=_MAX_BUNDLE+16:
            raise ValueError("invalid billing evidence ciphertext")
        raw=AESGCM(key.key).decrypt(nonce,cipher,_aad(tenant,project,import_id,digest,key.key_id))
        bundle=json.loads(raw,object_pairs_hook=_unique_pairs,parse_constant=_reject_constant)
        if (type(bundle) is not dict or set(bundle)!={"version","policy","tariff","invoice","report"}
                or type(bundle["version"]) is not int or bundle["version"]!=1 or _canonical(bundle)!=raw):
            raise ValueError("invalid billing evidence bundle")
        issuer=dict(bundle["policy"])
        issuer["public_key"]=bytes.fromhex(issuer["public_key"])
        policy=BillingIssuerPolicy(**issuer)
        def doc(value):
            if type(value) is not dict or set(value)!={"raw","signed_at","signature"}:
                raise ValueError("invalid retained signed document")
            return SignedBillingEvidence(_unb64(value["raw"]),value["signed_at"],bytes.fromhex(value["signature"]))
        return policy,doc(bundle["tariff"]),doc(bundle["invoice"]),bundle["report"]
    except (InvalidTag,ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        raise IntegrityError("billing evidence authentication failed") from None


def _verify_bundle(policy,tariff,invoice,report,tenant,project,import_id,digest,created,actor_id):
    """Verify archived evidence against the committed receipt, not current usage."""
    if type(report) is not dict or type(policy) is not BillingIssuerPolicy:
        raise IntegrityError("invalid retained billing evidence")
    try:
        if (policy.tenant_id,policy.project_id)!=(tenant,project):
            raise ValueError("policy scope mismatch")
        if (report["tenant_id"],report["project_id"],report["operator"],
                report["import_receipt_id"],report["import_receipt_sha256"],report["imported_at"])!=(
                tenant,project,actor_id,import_id,digest,created):
            raise ValueError("receipt binding mismatch")
        imported=_utc(created)
        _verify_signature(policy,"tariff",tariff,imported)
        _verify_signature(policy,"invoice",invoice,imported)
        td,idd=tariff.digest(),invoice.digest()
        t,i,period,_,_=_evidence(tariff.raw,invoice.raw,td,idd,tenant,project)
        if (_receipt_id(i)!=import_id or any(i[k]!=getattr(policy,k) for k in ("provider","account","currency"))
                or any(report[k]!=i[k] for k in ("provider","account","currency"))
                or (report["tariff_sha256"],report["invoice_sha256"],report["tariff_source_id"],
                    report["invoice_source_id"],report["period_start"],report["period_end"])!=(
                    td,idd,t["source_id"],i["source_id"],period[0].isoformat(),period[1].isoformat())):
            raise ValueError("retained document binding mismatch")
        expected=dict(report)
        expected.pop("import_receipt_sha256")
        stored=expected.get("raw_evidence_stored")
        if type(stored) is not bool:
            raise ValueError("invalid retention flag")
        computed=_bind_import_report(expected,policy,tariff,invoice,import_id,created,
            raw_evidence_stored=stored)
        if not hmac.compare_digest(computed,_digest(digest)) or _canonical(expected)!=_canonical(
                {k:v for k,v in report.items() if k!="import_receipt_sha256"}):
            raise ValueError("import report commitment mismatch")
    except (ValueError,TypeError,KeyError,RecursionError):
        raise IntegrityError("retained billing evidence receipt mismatch") from None


def _insert(conn,key,actor,project,policy,tariff,invoice,report,created):
    """Caller owns the authorized serializable transaction and import receipt."""
    import_id,digest=report["import_receipt_id"],report["import_receipt_sha256"]
    ident=_event_id(import_id)
    raw=_bundle(policy,tariff,invoice,report)
    envelope=_seal(key,actor.tenant_id,project,import_id,digest,raw)
    if len(envelope)>_MAX_ENVELOPE:
        raise ValueError("encrypted evidence exceeds bound")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(ident,)).fetchone():
        raise Conflict("billing evidence already retained")
    conn.execute("""INSERT INTO uai_persistence.audit_events
        (event_id,tenant_id,project_id,actor_id,operation,resource_id,resource_version,outcome,created_at)
        VALUES (%s,%s,%s,%s,%s,%s,1,'success',%s)""",
        (ident,actor.tenant_id,project,actor.user_id,_OPERATION,envelope,created))
    return {"evidence_id":ident,"key_id":key.key_id,"ciphertext_sha256":_sha(envelope.encode("ascii"))}


class PostgresBillingEvidenceVault:
    """Owner-only archive retention and retrieval, with independent human access.

    Historical projects stay permanently fenced; this is not a recovery bypass.
    For legacy imports, append evidence without changing the original receipt.
    """
    def __init__(self,database,*,endpoint,key,recovery_activation=None):
        if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
                or type(key) is not BillingEvidenceKey):
            raise ValueError("trusted database, TLS endpoint and explicit evidence key required")
        validate_recovery_activation(19,recovery_activation)
        self._tx=PostgresContextStore(database)._transaction
        self._endpoint,self._key,self._activation=endpoint,key,recovery_activation

    def _scope(self,conn,actor,reviewer,project):
        if (type(actor) is not Principal or type(reviewer) is not Principal
                or actor.tenant_id!=reviewer.tenant_id or actor.user_id.casefold()==reviewer.user_id.casefold()):
            raise AccessDenied("independent human billing evidence review required")
        self._endpoint.check(conn)
        if conn.execute("""SELECT session_user=current_user,
            d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
            FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()""").fetchone()!=(True,True):
            raise PersistenceError("direct billing evidence owner required")
        verify_v19_owner_scope(conn,actor.tenant_id,project,self._activation)
        for person in (actor,reviewer):
            for operation in ("task.read","audit.read"):
                authorize_project(conn,person,project,operation=operation)
            if _subject(conn,actor.tenant_id,project,person.user_id)[1]!="human":
                raise AccessDenied("human billing evidence review required")

    @staticmethod
    def _receipt(conn,tenant,project,ident):
        _event_id(ident)
        row=conn.execute("""SELECT CASE WHEN octet_length(resource_id)=64 THEN resource_id END,
            created_at,actor_id,resource_version FROM uai_persistence.audit_events WHERE event_id=%s AND tenant_id=%s
            AND project_id=%s AND operation='billing.invoice_import'""",(ident,tenant,project)).fetchone()
        if row is None:
            raise NotFound("billing import receipt unavailable")
        digest,created,operator,version=row
        if version!=1 or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
            raise IntegrityError("invalid billing import receipt")
        return digest,created,operator

    def retain(self,actor,project,*,reviewer,policy,tariff,invoice,report,consent=False):
        if consent is not True or type(report) is not dict:
            raise ValueError("explicit evidence retention consent and import report required")
        ident=report.get("import_receipt_id")
        with self._tx(read_only=False) as conn:
            self._scope(conn,actor,reviewer,project)
            digest,created,operator=self._receipt(conn,actor.tenant_id,project,ident)
            _verify_bundle(policy,tariff,invoice,report,actor.tenant_id,project,ident,digest,created,operator)
            now=conn.execute("SELECT pg_catalog.transaction_timestamp()").fetchone()[0].isoformat()
            return _insert(conn,self._key,actor,project,policy,tariff,invoice,report,now)

    def get(self,actor,project,*,reviewer,import_receipt_id,consent=False):
        if consent is not True:
            raise ValueError("explicit evidence retrieval consent required")
        ident=_event_id(import_receipt_id)
        with self._tx(read_only=True) as conn:
            self._scope(conn,actor,reviewer,project)
            digest,created,operator=self._receipt(conn,actor.tenant_id,project,import_receipt_id)
            # Limit bytes before fetching a potentially corrupted stored value.
            row=conn.execute("""SELECT CASE WHEN octet_length(resource_id)<=%s THEN resource_id END,
                resource_version FROM uai_persistence.audit_events WHERE event_id=%s
                AND tenant_id=%s AND project_id=%s AND operation=%s""",
                (_MAX_ENVELOPE,ident,actor.tenant_id,project,_OPERATION)).fetchone()
            if row is None:
                raise NotFound("retained billing evidence unavailable")
            if row[1]!=1:
                raise IntegrityError("invalid retained billing evidence version")
            policy,tariff,invoice,report=_open(self._key,actor.tenant_id,project,import_receipt_id,digest,row[0])
            _verify_bundle(policy,tariff,invoice,report,actor.tenant_id,project,import_receipt_id,
                digest,created,operator)
            return {"policy":policy,"tariff":tariff,"invoice":invoice,"report":report}
