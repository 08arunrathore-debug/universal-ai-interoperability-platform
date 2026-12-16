"""One-shot, dual-approved durable v20 invoice import on the offline source.

No runtime grant, settlement commit, activation, payment or retry. The
new state is intentionally rejected by earlier archive and read paths.
The owner must preserve independent trust inputs and keep the target offline.
"""
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, Conflict, IntegrityError, Principal
from .postgres_authenticated_invoice import (
    BillingIssuerPolicy, SignedBillingEvidence, _canonical, _receipt_id, _sha, _verify_signature,
)
from .postgres_backup import _check_isolated_connection
from .postgres_billing_evidence import BillingEvidenceKey
from .postgres_billing_reconciliation import _compare_connection, _evidence, _utc
from .postgres_billing_schema_candidate import CANDIDATE, _NEW_TABLES, _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded, _fingerprint, _schema_fingerprint
from .postgres_recovery_verification import _capture_rows
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_billing_write_rehearsal import _Session
from .postgres_v20_offline_archive import _isolate, _verify_upgrade_receipt

_SCHEMA_NAME="uai_billing_v20_write"


def _validate(database,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        tariff,invoice,isolated,max_rows):
    if (not isinstance(database,PostgresDatabase) or type(policy) is not BillingUpgradePolicy
            or type(upgrade_policy) is not BillingUpgradePolicy
            or database.target!=policy.target or database.target!=upgrade_policy.target
            or policy.endpoint!=upgrade_policy.endpoint
            or type(issuer) is not BillingIssuerPolicy or type(evidence_key) is not BillingEvidenceKey
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(tariff) is not SignedBillingEvidence or type(invoice) is not SignedBillingEvidence
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("explicit trusted ordinary v20 import target and evidence required")
    if (isolated is not True or type(actor) is not Principal or type(reviewer) is not Principal
            or (actor.tenant_id,reviewer.tenant_id)!=(issuer.tenant_id,issuer.tenant_id)
            or (actor.user_id,reviewer.user_id)!=(policy.operator,policy.reviewer)
            or {policy.operator_key,policy.reviewer_key}&{
                upgrade_policy.operator_key,upgrade_policy.reviewer_key,issuer.public_key}):
        raise AccessDenied("fresh independent import approval identities, keys and isolation required")


def _window(conn,policy):
    now=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
    if not _utc(policy.valid_from)<=now<=_utc(policy.valid_until):
        raise AccessDenied("durable billing import approval expired")
    return now


def _catalog(conn):
    schema={name:_schema_fingerprint(name,_bounded(conn,query)) for name,query in _SCHEMA.items()}
    acl=_bounded(conn,_ACL)
    new_names={t.split(".")[1] for t in _NEW_TABLES}
    for kind,name,owned,grantee,grantor,privilege,grantable in acl:
        if not owned or (kind in ("relation","column") and name.split(".")[0] in new_names
                and (grantee!="owner" or grantor!="owner")):
            raise IntegrityError("unexpected v20 billing catalog privilege")
    return _sha(_canonical(schema)),_fingerprint(acl)


def _sequence(conn):
    last,called=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
    greatest=conn.execute("SELECT coalesce(max(seq),0) FROM uai_persistence.audit_events").fetchone()[0]
    value=last+int(called)
    if not 1<=value<=2**63-1 or value<=greatest:
        raise IntegrityError("unsafe billing audit sequence")
    return value


def _plan(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,tariff,invoice,max_rows):
    _isolate(conn,policy.endpoint,conn.info.server_version//10000)
    now=_window(conn,policy)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    upgrade_digest,copied=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    tables=tuple(t for t in _TABLES if t!="uai_persistence.billing_upgrade_receipts")
    if _capture_rows(conn,20,manifest_key,max_rows,tables).digest!=copied:
        raise IntegrityError("committed v20 source changed")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
        raise AccessDenied("historical v20 billing scopes are not available")
    schema,acl=_catalog(conn)
    for kind,doc in (("tariff",tariff),("invoice",invoice)):
        _verify_signature(issuer,kind,doc,now)
    td,idd=tariff.digest(),invoice.digest()
    evidence=_evidence(tariff.raw,invoice.raw,td,idd,issuer.tenant_id,issuer.project_id)
    if any(evidence[1][k]!=getattr(issuer,k) for k in ("provider","account","currency")):
        raise AccessDenied("billing issuer scope mismatch")
    ident=_receipt_id(evidence[1])
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(ident,)).fetchone() or conn.execute(
            "SELECT 1 FROM uai_persistence.billing_invoice_imports WHERE import_id=%s OR (provider,account,source_id)=(%s,%s,%s)",
            (ident,issuer.provider,issuer.account,evidence[1]["source_id"])).fetchone():
        raise Conflict("invoice import identifier already recorded")
    report=_compare_connection(conn,actor,issuer.project_id,reviewer,evidence,td,idd)
    key_commitment=hmac.new(manifest_key,b"uai-v20-import-key-v1"+bytes(1)+evidence_key.key,
        hashlib.sha256).hexdigest()
    return dict(version=1,operation="commit_v20_invoice_import",policy_sha256=policy.fingerprint(),
        upgrade_policy_sha256=upgrade_policy.fingerprint(),upgrade_receipt_sha256=upgrade_digest,
        database=policy.target.database,role=policy.target.role,host=policy.endpoint.host,
        port=policy.endpoint.port,server_major=manifest.server_major,migration_sha256=CANDIDATE.digest,
        source_manifest_sha256=manifest.digest,schema_sha256=schema,acl_sha256=acl,
        sequence_next=_sequence(conn),tenant_id=issuer.tenant_id,project_id=issuer.project_id,
        issuer_policy_sha256=issuer.fingerprint(),import_id=ident,tariff_sha256=td,invoice_sha256=idd,
        tariff_signature_sha256=_sha(tariff.signature),invoice_signature_sha256=_sha(invoice.signature),
        tariff_signed_at=tariff.signed_at,invoice_signed_at=invoice.signed_at,
        key_id=evidence_key.key_id,key_commitment=key_commitment,
        comparison_sha256=report["comparison_sha256"],currency=report["currency"],
        invoice_micro=int(report["invoice_evidence_micro"]))


def preview_durable_import(database,*,policy,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,tariff,invoice,isolated=False,max_rows=100000):
    """Read-only preview; the executor repeats the complete check under locks."""
    _validate(database,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        tariff,invoice,isolated,max_rows)
    with database.transaction(read_only=True) as conn:
        return _plan(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
            tariff,invoice,max_rows)


def durable_import_payload(policy,plan,role):
    if type(policy) is not BillingUpgradePolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit durable import policy, plan and signer role required")
    return b"uai-v20-durable-import-approval-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _signatures(policy,plan,operator_signature,reviewer_signature):
    for role,key,sig in (("operator",policy.operator_key,operator_signature),
            ("reviewer",policy.reviewer_key,reviewer_signature)):
        if type(sig) is not bytes or len(sig)!=64:
            raise ValueError("two explicit import signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig,durable_import_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("durable billing import signature invalid") from None


def _persist_receipt(conn,policy,plan,operator_signature,reviewer_signature,post_digest,result):
    raw=_canonical(plan)
    summary=_canonical(result)
    if len(raw)>8192 or len(summary)>8192:
        raise IntegrityError("durable import receipt exceeds bound")
    conn.execute("CREATE SCHEMA uai_billing_v20_write")
    conn.execute("REVOKE ALL ON SCHEMA uai_billing_v20_write FROM PUBLIC")
    conn.execute("""CREATE TABLE uai_billing_v20_write.receipt (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        approval_sha256 TEXT NOT NULL,
        approval_json TEXT NOT NULL CHECK(octet_length(approval_json) BETWEEN 2 AND 8192),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        post_manifest_sha256 TEXT NOT NULL CHECK(post_manifest_sha256 ~ '^[a-f0-9]{64}$'),
        result_json TEXT NOT NULL CHECK(octet_length(result_json) BETWEEN 2 AND 8192),
        completed_at TIMESTAMPTZ NOT NULL,
        CHECK(operator_signature<>reviewer_signature),
        CHECK(approval_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(approval_json,'UTF8')),'hex')))""")
    conn.execute("REVOKE ALL ON TABLE uai_billing_v20_write.receipt FROM PUBLIC")
    conn.execute("INSERT INTO uai_billing_v20_write.receipt VALUES (1,%s,%s,%s,%s,%s,%s,%s)",
        (_sha(raw),raw.decode("ascii"),operator_signature,reviewer_signature,post_digest,
         summary.decode("ascii"),_window(conn,policy)))


def _verify_post(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,plan,operator_signature,
        reviewer_signature,post,result,max_rows):
    policy.endpoint.check(conn)
    _check_isolated_connection(conn,plan["server_major"],require_empty=False)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise IntegrityError("direct durable import owner required")
    for schema in ("uai_recovery_hold","uai_recovery_fence","uai_recovery_promotion",
            "uai_recovery_activation","uai_recovery_v20_release"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise IntegrityError("unexpected recovery sidecar")
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    upgrade_digest,_=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    if (manifest!=post or upgrade_digest!=plan["upgrade_receipt_sha256"]
            or _catalog(conn)!=(plan["schema_sha256"],plan["acl_sha256"])
            or _sequence(conn)<=plan["sequence_next"]):
        raise IntegrityError("durable billing post-write snapshot mismatch")
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+_SCHEMA_NAME+"'"))
    if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
            or (r[3]=="public" and r[0] in ("schema","relation","column","routine")) for r in acl):
        raise IntegrityError("durable import receipt privileges changed")
    rows=conn.execute("""SELECT singleton,approval_sha256,approval_json,operator_signature,
        reviewer_signature,post_manifest_sha256,result_json,completed_at
        FROM uai_billing_v20_write.receipt LIMIT 2""").fetchall()
    raw=_canonical(plan)
    if (len(rows)!=1 or tuple(rows[0][:7])!=(1,_sha(raw),raw.decode("ascii"),operator_signature,
            reviewer_signature,post.digest,_canonical(result).decode("ascii"))
            or not _utc(policy.valid_from)<=rows[0][7]<=_utc(policy.valid_until)):
        raise IntegrityError("durable import receipt mismatch")
    _signatures(policy,plan,bytes(rows[0][3]),bytes(rows[0][4]))
    if verify_dedicated_invoice(conn,issuer=issuer,key=evidence_key,import_id=plan["import_id"])!=result:
        raise IntegrityError("durable invoice verification changed")


def commit_durable_import(database,*,policy,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,tariff,invoice,plan,operator_signature,reviewer_signature,
        isolated=False,consent=False,max_rows=100000):
    """Commit one approved import and receipt atomically; keep all runtime offline.

    A failed postcommit check is an ambiguous outcome. Inspect offline;
    never replay a receipt or automatically retry the write.
    """
    _validate(database,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        tariff,invoice,isolated,max_rows)
    if consent is not True or type(plan) is not dict:
        raise AccessDenied("explicit durable billing import consent required")
    with database.transaction() as conn:
        _isolate(conn,policy.endpoint,conn.info.server_version//10000)
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        conn.execute("LOCK TABLE "+", ".join(_TABLES)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
        approved=_plan(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
            tariff,invoice,max_rows)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved durable billing import snapshot changed")
        _signatures(policy,approved,operator_signature,reviewer_signature)
        session=_Session(conn,database.target.database,issuer,evidence_key,actor,reviewer)
        try:
            result=session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        finally:
            session._active=False
        if (result["import_receipt_id"],result["comparison_sha256"],result["invoice_micro"],
                result["disposition"])!=(approved["import_id"],approved["comparison_sha256"],
                approved["invoice_micro"],"unsettled"):
            raise IntegrityError("durable import result differs from approved plan")
        post=capture_candidate_connection(conn,manifest_key,max_rows)
        _persist_receipt(conn,policy,approved,operator_signature,reviewer_signature,post.digest,result)
        _verify_post(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,approved,
            operator_signature,reviewer_signature,post,result,max_rows)
    with database.transaction(read_only=True) as conn:
        _verify_post(conn,policy,upgrade_policy,manifest_key,issuer,evidence_key,approved,
            operator_signature,reviewer_signature,post,result,max_rows)
    return dict(result,approval_sha256=_sha(_canonical(approved)),post_manifest_sha256=post.digest,
        committed=True,postcommit_verified=True,runtime_activated=False)
