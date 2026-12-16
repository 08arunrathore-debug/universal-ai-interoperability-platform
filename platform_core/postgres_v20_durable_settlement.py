"""One durable settlement of the separately authorized v20 invoice.

Only the original offline target is supported. Independent caller-pinned
import receipt and post-import manifest are mandatory. No grant, payment,
further import, automatic retry or runtime activation.
"""
import hashlib
import hmac
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError, Principal
from .postgres_authenticated_invoice import BillingIssuerPolicy, _canonical, _sha
from .postgres_backup import _check_isolated_connection
from .postgres_billing_evidence import BillingEvidenceKey
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_settlement import SettlementPolicy, _verify_approvals
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_billing_write_rehearsal import _Session
from .postgres_v20_durable_import import _catalog, _sequence, _signatures as _import_signatures, _verify_post
from .postgres_v20_offline_archive import _verify_upgrade_receipt

_NAMESPACE="uai_billing_v20_write"


def _validate(database,policy,prior,upgrade_policy,manifest_key,issuer,key,actor,reviewer,
        prior_approval,prior_manifest,isolated,max_rows):
    if (not isinstance(database,PostgresDatabase) or type(policy) is not SettlementPolicy
            or type(prior) is not BillingUpgradePolicy or type(upgrade_policy) is not BillingUpgradePolicy
            or database.target!=prior.target or database.target!=upgrade_policy.target
            or prior.endpoint!=upgrade_policy.endpoint or policy.database!=database.target.database
            or type(issuer) is not BillingIssuerPolicy or type(key) is not BillingEvidenceKey
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or not all(isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v)
                for v in (prior_approval,prior_manifest))
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("pinned import receipt, manifest and offline settlement trust required")
    if (isolated is not True or type(actor) is not Principal or type(reviewer) is not Principal
            or (actor.tenant_id,reviewer.tenant_id)!=(issuer.tenant_id,issuer.tenant_id)
            or (policy.tenant_id,policy.project_id)!=(issuer.tenant_id,issuer.project_id)
            or (actor.user_id,reviewer.user_id)!=(policy.operator,policy.reviewer)
            or (policy.operator,policy.reviewer)!=(prior.operator,prior.reviewer)
            or {policy.operator_key,policy.reviewer_key}&{prior.operator_key,prior.reviewer_key,
                upgrade_policy.operator_key,upgrade_policy.reviewer_key,issuer.public_key}):
        raise AccessDenied("fresh independent settlement keys and original scoped human reviewers required")


def _window(conn,policy):
    now=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
    if not _utc(policy.valid_from)<=now<=_utc(policy.valid_until):
        raise AccessDenied("durable settlement approval expired")
    return now


def _isolate(conn,prior):
    prior.endpoint.check(conn)
    _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise AccessDenied("direct offline settlement owner required")
    for schema in ("uai_recovery_hold","uai_recovery_fence","uai_recovery_promotion",
            "uai_recovery_activation","uai_recovery_v20_release"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise AccessDenied("settlement refuses recovery sidecars")


def _sidecar(conn,settled):
    rows=_bounded(conn,_SCHEMA["relations"].replace("'uai_persistence'","'"+_NAMESPACE+"'"))
    names={"receipt","settlement_receipt"} if settled else {"receipt"}
    if {r[0] for r in rows}!=names or any(r[1]!="r" or r[6] is not True for r in rows):
        raise IntegrityError("unexpected durable write receipt inventory")
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+_NAMESPACE+"'"))
    if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
            or (r[3]=="public" and r[0] in ("schema","relation","column","routine")) for r in acl):
        raise IntegrityError("durable write receipt privileges changed")


def _prior_row(conn,prior,upgrade_policy,issuer,key,manifest_key,prior_approval,prior_manifest):
    rows=conn.execute("""SELECT singleton,approval_sha256,approval_json,operator_signature,
        reviewer_signature,post_manifest_sha256,result_json,completed_at
        FROM uai_billing_v20_write.receipt LIMIT 2""").fetchall()
    if len(rows)!=1:
        raise IntegrityError("exact prior durable import receipt required")
    row=rows[0]
    try:
        _,digest,raw,op,rev,post,result_raw,completed=row
        plan,result=json.loads(raw),json.loads(result_raw)
        expected_key=hmac.new(manifest_key,b"uai-v20-import-key-v1"+bytes(1)+key.key,
            hashlib.sha256).hexdigest()
        if (row[0]!=1 or digest!=prior_approval or post!=prior_manifest
                or _sha(_canonical(plan))!=digest or _canonical(plan).decode("ascii")!=raw
                or _canonical(result).decode("ascii")!=result_raw
                or plan["operation"]!="commit_v20_invoice_import"
                or plan["policy_sha256"]!=prior.fingerprint()
                or plan["upgrade_policy_sha256"]!=upgrade_policy.fingerprint()
                or (plan["database"],plan["role"],plan["host"],plan["port"])!=(
                    prior.target.database,prior.target.role,prior.endpoint.host,prior.endpoint.port)
                or (plan["tenant_id"],plan["project_id"],plan["issuer_policy_sha256"])!=(
                    issuer.tenant_id,issuer.project_id,issuer.fingerprint())
                or plan["key_id"]!=key.key_id or not hmac.compare_digest(plan["key_commitment"],expected_key)
                or (result["import_receipt_id"],result["comparison_sha256"],result["invoice_micro"],
                    result["disposition"])!=(plan["import_id"],plan["comparison_sha256"],plan["invoice_micro"],"unsettled")
                or not _utc(prior.valid_from)<=completed<=_utc(prior.valid_until)):
            raise ValueError("prior import binding mismatch")
        _import_signatures(prior,plan,bytes(op),bytes(rev))
    except (KeyError,TypeError,ValueError,RecursionError):
        raise IntegrityError("invalid prior durable import receipt") from None
    chain=_sha(_canonical([row[0],digest,raw,bytes(op).hex(),bytes(rev).hex(),
        post,result_raw,completed.isoformat()]))
    return row,plan,result,chain


def _prepare(conn,policy,prior,upgrade_policy,manifest_key,issuer,key,actor,reviewer,
        prior_approval,prior_manifest,disposition,max_rows):
    _isolate(conn,prior)
    _window(conn,policy)
    if conn.execute("SELECT pg_catalog.to_regclass('uai_billing_v20_write.settlement_receipt')").fetchone()!=(None,):
        raise IntegrityError("durable settlement already consumed")
    _sidecar(conn,False)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    row,old_plan,old_result,chain=_prior_row(conn,prior,upgrade_policy,issuer,key,
        manifest_key,prior_approval,prior_manifest)
    if manifest.digest!=prior_manifest:
        raise IntegrityError("prior committed import manifest changed")
    _verify_post(conn,prior,upgrade_policy,manifest_key,issuer,key,old_plan,
        bytes(row[3]),bytes(row[4]),manifest,old_result,max_rows)
    session=_Session(conn,prior.target.database,issuer,key,actor,reviewer)
    session._imports.add(old_plan["import_id"])
    try:
        _,_,decision,bindings=session._review(policy,old_plan["import_id"],disposition)
    finally:
        session._active=False
    return dict(version=1,operation="commit_v20_settlement",policy_sha256=policy.fingerprint(),
        prior_policy_sha256=prior.fingerprint(),upgrade_policy_sha256=upgrade_policy.fingerprint(),
        prior_approval_sha256=prior_approval,prior_receipt_sha256=chain,
        source_manifest_sha256=prior_manifest,server_major=manifest.server_major,
        schema_sha256=old_plan["schema_sha256"],acl_sha256=old_plan["acl_sha256"],
        sequence_next=_sequence(conn),decision=decision,usage_bindings=list(bindings)),row


def preview_durable_settlement(database,*,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,prior_approval,prior_manifest,disposition,isolated=False,max_rows=100000):
    _validate(database,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        prior_approval,prior_manifest,isolated,max_rows)
    with database.transaction(read_only=True) as conn:
        return _prepare(conn,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
            prior_approval,prior_manifest,disposition,max_rows)[0]


def durable_settlement_payload(policy,plan,role):
    if type(policy) is not SettlementPolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit durable settlement policy, plan and role required")
    return b"uai-v20-durable-settlement-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _signatures(policy,plan,operator_signature,reviewer_signature):
    for role,key,sig in (("operator",policy.operator_key,operator_signature),
            ("reviewer",policy.reviewer_key,reviewer_signature)):
        if type(sig) is not bytes or len(sig)!=64:
            raise ValueError("two durable settlement signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig,durable_settlement_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("invalid durable settlement signature") from None


def _persist_receipt(conn,policy,plan,operator_signature,reviewer_signature,post,result):
    raw,summary=_canonical(plan),_canonical(result)
    # Up to 1000 usage bindings, plus the bounded decision and metadata.
    if len(raw)>131072 or len(summary)>8192:
        raise IntegrityError("durable settlement receipt exceeds bound")
    conn.execute("""CREATE TABLE uai_billing_v20_write.settlement_receipt (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        approval_sha256 TEXT NOT NULL,
        approval_json TEXT NOT NULL CHECK(octet_length(approval_json) BETWEEN 2 AND 131072),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        post_manifest_sha256 TEXT NOT NULL CHECK(post_manifest_sha256 ~ '^[a-f0-9]{64}$'),
        result_json TEXT NOT NULL CHECK(octet_length(result_json) BETWEEN 2 AND 8192),
        completed_at TIMESTAMPTZ NOT NULL,
        CHECK(operator_signature<>reviewer_signature),
        CHECK(approval_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(approval_json,'UTF8')),'hex')))""")
    conn.execute("REVOKE ALL ON TABLE uai_billing_v20_write.settlement_receipt FROM PUBLIC")
    conn.execute("INSERT INTO uai_billing_v20_write.settlement_receipt VALUES (1,%s,%s,%s,%s,%s,%s,%s)",
        (_sha(raw),raw.decode("ascii"),operator_signature,reviewer_signature,post.digest,
         summary.decode("ascii"),_window(conn,policy)))


def _verify_committed(conn,policy,prior,upgrade_policy,manifest_key,issuer,key,plan,
        operator_signature,reviewer_signature,post,result,old_row,max_rows):
    _isolate(conn,prior)
    _sidecar(conn,True)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    row,old_plan,_,chain=_prior_row(conn,prior,upgrade_policy,issuer,key,manifest_key,
        plan["prior_approval_sha256"],plan["source_manifest_sha256"])
    upgrade_digest,_=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    if (row!=old_row or chain!=plan["prior_receipt_sha256"] or manifest!=post
            or upgrade_digest!=old_plan["upgrade_receipt_sha256"]
            or _catalog(conn)!=(plan["schema_sha256"],plan["acl_sha256"])
            or _sequence(conn)<=plan["sequence_next"]):
        raise IntegrityError("durable settlement committed snapshot changed")
    rows=conn.execute("""SELECT singleton,approval_sha256,approval_json,operator_signature,
        reviewer_signature,post_manifest_sha256,result_json,completed_at
        FROM uai_billing_v20_write.settlement_receipt LIMIT 2""").fetchall()
    raw=_canonical(plan)
    if (len(rows)!=1 or tuple(rows[0][:7])!=(1,_sha(raw),raw.decode("ascii"),operator_signature,
            reviewer_signature,post.digest,_canonical(result).decode("ascii"))
            or not _utc(policy.valid_from)<=rows[0][7]<=_utc(policy.valid_until)):
        raise IntegrityError("durable settlement receipt mismatch")
    _signatures(policy,plan,bytes(rows[0][3]),bytes(rows[0][4]))
    if verify_dedicated_invoice(conn,issuer=issuer,key=key,import_id=old_plan["import_id"],
            settlement_policy=policy)!=result:
        raise IntegrityError("durable settlement projection changed")


def commit_durable_settlement(database,*,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,
        actor,reviewer,prior_approval,prior_manifest,plan,operator_signature,reviewer_signature,
        decision_operator_signature,decision_reviewer_signature,isolated=False,consent=False,max_rows=100000):
    """Commit once, with both state-transition and decision signatures.

    Inspect ambiguous outcomes offline; never automatically retry.
    """
    _validate(database,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        prior_approval,prior_manifest,isolated,max_rows)
    if consent is not True or type(plan) is not dict or type(plan.get("decision")) is not dict:
        raise AccessDenied("explicit durable settlement consent required")
    with database.transaction() as conn:
        _isolate(conn,prior)
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        conn.execute("LOCK TABLE "+", ".join((*_TABLES,"uai_billing_v20_write.receipt"))+
            " IN ACCESS EXCLUSIVE MODE NOWAIT")
        approved,old_row=_prepare(conn,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,
            actor,reviewer,prior_approval,prior_manifest,plan["decision"].get("disposition"),max_rows)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved durable settlement snapshot changed")
        _signatures(policy,approved,operator_signature,reviewer_signature)
        decision=approved["decision"]
        _verify_approvals(policy,decision,decision_operator_signature,decision_reviewer_signature)
        session=_Session(conn,database.target.database,issuer,evidence_key,actor,reviewer)
        session._imports.add(decision["import_receipt_id"])
        try:
            result=session.record_settlement(policy=policy,import_id=decision["import_receipt_id"],
                decision=decision,operator_signature=decision_operator_signature,
                reviewer_signature=decision_reviewer_signature,consent=True)
        finally:
            session._active=False
        if (result["disposition"],result["approved_micro"],result["held_micro"],result["settled_usage_count"])!=(
                decision["disposition"],int(decision["approved_micro"]),int(decision["held_micro"]),
                len(approved["usage_bindings"])):
            raise IntegrityError("durable settlement result differs from plan")
        post=capture_candidate_connection(conn,manifest_key,max_rows)
        _persist_receipt(conn,policy,approved,operator_signature,reviewer_signature,post,result)
        _verify_committed(conn,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,approved,
            operator_signature,reviewer_signature,post,result,old_row,max_rows)
    with database.transaction(read_only=True) as conn:
        _verify_committed(conn,policy,prior,upgrade_policy,manifest_key,issuer,evidence_key,approved,
            operator_signature,reviewer_signature,post,result,old_row,max_rows)
    return dict(result,approval_sha256=_sha(_canonical(approved)),post_manifest_sha256=post.digest,
        prior_approval_sha256=prior_approval,committed=True,postcommit_verified=True,runtime_activated=False)
