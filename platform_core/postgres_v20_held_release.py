"""Second v20 recovery: independent reconciliation and signed hold removal.

The old signed fence stays immutable. A new owner-only receipt records
target-specific release evidence, never runtime or historical authority.
"""
import json
from pathlib import Path
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError
from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V7, _check_isolated_connection, _open_archive, _private_file
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_fence_backup import _hold_present
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded, _fingerprint, _schema_fingerprint
from .postgres_v20_fenced_archive import _archive_keys, _capture_connection, _isolate
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy, _SCOPED_V20, _window
from .postgres_v20_recovery_reconciliation import _reference
from .recovery import RecoveryError

_RELEASE = "uai_recovery_v20_release"


def _validate(restored,reference,policy,prior,upgrade_policy,reference_endpoint,manifest_key,isolated,max_rows):
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or type(policy) is not RecoveryApprovalPolicy or type(prior) is not RecoveryApprovalPolicy
            or type(upgrade_policy) is not BillingUpgradePolicy or type(reference_endpoint) is not NativeEndpoint
            or restored.target!=policy.approval.target or isolated is not True
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000
            or len({restored.target.database,reference.target.database,prior.approval.target.database,
                    upgrade_policy.target.database})!=4):
        raise ValueError("four distinct trusted database identities and explicit offline recovery required")
    if {policy.approval.operator_key,policy.approval.reviewer_key}&{
            prior.approval.operator_key,prior.approval.reviewer_key,
            upgrade_policy.operator_key,upgrade_policy.reviewer_key}:
        raise AccessDenied("fresh independent second-recovery signing keys required")
    for field in ("old_hosts_fenced","external_effects_reconciled","identity_and_credentials_rotated"):
        if getattr(policy.evidence,field)==getattr(prior.evidence,field):
            raise AccessDenied("fresh target-specific recovery evidence required")


def _decode(source,key,prior):
    enc,fence_key=_archive_keys(key)
    path=_existing_private_path(source)
    with tempfile.TemporaryDirectory(prefix="uai-v20-second-release-",dir=path.parent) as tmp:
        meta=_open_archive(path,_private_file(Path(tmp)/"plain"),
            _private_file(Path(tmp)/"archive"),enc,magic=_MAGIC_V7)
    if meta["source"]!=prior.approval.target.database:
        raise RecoveryError("second-recovery archive source policy mismatch")
    return meta,fence_key


def _verify_catalog(conn,expected):
    # The fixed historical guard inventory is verified independently by
    # _capture_connection. Exclude only those exact reviewed guard names
    # on those exact reviewed project-scoped relations from the base schema.
    names={table.split(".")[1] for table in _SCOPED_V20}
    schema={}
    for category,query in _SCHEMA.items():
        rows=_bounded(conn,query)
        if category=="triggers":
            rows=[r for r in rows if not (r[0] in names and r[1] in
                ("recovery_guard_row","recovery_guard_truncate"))]
        schema[category]=_schema_fingerprint(category,rows)
    acl=_fingerprint(_bounded(conn,_ACL))
    if (schema,acl)!=expected:
        raise RecoveryError("second-recovery base schema or ACL differs from independent reference")
    old_plan=json.loads(conn.execute("SELECT approval_json FROM uai_recovery_fence.release_receipt WHERE singleton=1").fetchone()[0])
    if (_sha(_canonical(schema))!=old_plan["reconciliation"]["schema_sha256"]
            or acl!=old_plan["reconciliation"]["acl_sha256"]):
        raise RecoveryError("independent reference differs from original signed catalog")


def _check_snapshot(conn,meta,fence_key,prior,upgrade_policy,manifest_key,max_rows,expected):
    actual=_capture_connection(conn,prior,upgrade_policy,manifest_key,fence_key,max_rows)
    if actual!={k:v for k,v in meta.items() if k!="source"}:
        raise RecoveryError("held second-recovery archive mismatch")
    _verify_catalog(conn,expected)


def preview_held_v20_release(restored,reference,source,key,*,policy,prior,upgrade_policy,
        reference_endpoint,manifest_key,isolated=False,max_rows=100000):
    """Read-only comparison of held archive, permanent guards and independent reference."""
    _validate(restored,reference,policy,prior,upgrade_policy,reference_endpoint,manifest_key,isolated,max_rows)
    try:
        meta,fence_key=_decode(source,key,prior)
        expected=_reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)
        with restored.transaction(read_only=True) as conn:
            _isolate(conn,policy.approval.endpoint,meta["major"],held=True)
            _window(conn,policy)
            _check_snapshot(conn,meta,fence_key,prior,upgrade_policy,manifest_key,max_rows,expected)
        if _reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)!=expected:
            raise RecoveryError("second-recovery reference changed")
        return dict(version=1,operation="release_v20_offline_hold",policy_sha256=policy.fingerprint(),
            prior_policy_sha256=prior.fingerprint(),upgrade_policy_sha256=upgrade_policy.fingerprint(),
            target=dict(database=restored.target.database,role=restored.target.role,
                host=policy.approval.endpoint.host,port=policy.approval.endpoint.port),
            reference=dict(database=reference.target.database,role=reference.target.role,
                host=reference_endpoint.host,port=reference_endpoint.port),
            archive=meta,base_schema_sha256=_sha(_canonical(expected[0])),base_acl_sha256=expected[1])
    except (AccessDenied,IntegrityError,RecoveryError):
        raise
    except Exception:
        raise RecoveryError("held v20 reconciliation rejected") from None


def held_release_payload(policy,plan,role):
    if type(policy) is not RecoveryApprovalPolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit second-recovery policy, plan and signer role required")
    return b"uai-v20-held-release-approval-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _signatures(policy,plan,operator_signature,reviewer_signature):
    for role,key,signature in (("operator",policy.approval.operator_key,operator_signature),
            ("reviewer",policy.approval.reviewer_key,reviewer_signature)):
        if type(signature) is not bytes or len(signature)!=64:
            raise ValueError("two explicit second-recovery signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature,held_release_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("invalid second-recovery approval signature") from None


def _persist_receipt(conn,policy,plan,operator_signature,reviewer_signature):
    raw=_canonical(plan)
    if len(raw)>8192:
        raise RecoveryError("second-recovery plan exceeds receipt bound")
    conn.execute("CREATE SCHEMA uai_recovery_v20_release")
    conn.execute("REVOKE ALL ON SCHEMA uai_recovery_v20_release FROM PUBLIC")
    conn.execute("""CREATE TABLE uai_recovery_v20_release.receipt (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        schema_version INTEGER NOT NULL CHECK(schema_version=20),
        approval_sha256 TEXT NOT NULL,
        approval_json TEXT NOT NULL CHECK(octet_length(approval_json) BETWEEN 2 AND 8192),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        completed_at TIMESTAMPTZ NOT NULL,
        CHECK(operator_signature<>reviewer_signature),
        CHECK(approval_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(approval_json,'UTF8')),'hex')))""")
    conn.execute("REVOKE ALL ON TABLE uai_recovery_v20_release.receipt FROM PUBLIC")
    now=_window(conn,policy)
    conn.execute("""INSERT INTO uai_recovery_v20_release.receipt VALUES (1,20,%s,%s,%s,%s,%s)""",
        (_sha(raw),raw.decode("ascii"),operator_signature,reviewer_signature,now))


def _verify_receipt(conn,policy,plan,operator_signature,reviewer_signature):
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+_RELEASE+"'"))
    if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
            or (r[3]=="public" and r[0] in ("schema","relation","column","routine")) for r in acl):
        raise RecoveryError("second-recovery receipt privileges changed")
    relations=_bounded(conn,_SCHEMA["relations"].replace("'uai_persistence'","'"+_RELEASE+"'"))
    if len(relations)!=1 or tuple(relations[0][:2])!=("receipt","r") or relations[0][6] is not True:
        raise RecoveryError("second-recovery receipt catalog changed")
    raw=_canonical(plan)
    rows=conn.execute("""SELECT singleton,schema_version,approval_sha256,approval_json,
        operator_signature,reviewer_signature,completed_at FROM uai_recovery_v20_release.receipt LIMIT 2""").fetchall()
    if (len(rows)!=1 or tuple(rows[0][:6])!=(1,20,_sha(raw),raw.decode("ascii"),
            operator_signature,reviewer_signature)
            or not _utc(policy.approval.valid_from)<=rows[0][6]<=_utc(policy.approval.valid_until)):
        raise RecoveryError("committed second-recovery receipt mismatch")
    _signatures(policy,plan,bytes(rows[0][4]),bytes(rows[0][5]))
    return _sha(raw)


def release_held_v20(restored,reference,source,key,*,policy,prior,upgrade_policy,
        reference_endpoint,manifest_key,plan,operator_signature,reviewer_signature,
        isolated=False,consent=False,max_rows=100000):
    """Remove only the offline hold, with an atomic fresh signed receipt.

    No historical projects are released. No runtime or CONNECT privileges
    are granted. Any uncertain commit must be inspected offline, not retried.
    """
    if consent is not True or type(plan) is not dict:
        raise AccessDenied("explicit signed hold-release consent required")
    try:
        approved=preview_held_v20_release(restored,reference,source,key,policy=policy,prior=prior,
            upgrade_policy=upgrade_policy,reference_endpoint=reference_endpoint,manifest_key=manifest_key,
            isolated=isolated,max_rows=max_rows)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved second-recovery snapshot changed")
        _signatures(policy,approved,operator_signature,reviewer_signature)
        meta,fence_key=_decode(source,key,prior)
        if meta!=approved["archive"]:
            raise IntegrityError("second-recovery archive changed")
        expected=_reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)
        if (_sha(_canonical(expected[0])),expected[1])!=(approved["base_schema_sha256"],approved["base_acl_sha256"]):
            raise IntegrityError("second-recovery reference changed")
        with restored.transaction() as conn:
            _isolate(conn,policy.approval.endpoint,meta["major"],held=True)
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            conn.execute("LOCK TABLE "+", ".join((*_TABLES,"uai_recovery_fence.historical_projects",
                "uai_recovery_fence.release_receipt"))+" IN ACCESS EXCLUSIVE MODE NOWAIT")
            _isolate(conn,policy.approval.endpoint,meta["major"],held=True)
            _window(conn,policy)
            _check_snapshot(conn,meta,fence_key,prior,upgrade_policy,manifest_key,max_rows,expected)
            _persist_receipt(conn,policy,approved,operator_signature,reviewer_signature)
            conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
            digest=_verify_receipt(conn,policy,approved,operator_signature,reviewer_signature)
            _check_snapshot(conn,meta,fence_key,prior,upgrade_policy,manifest_key,max_rows,expected)
        with restored.transaction(read_only=True) as conn:
            policy.approval.endpoint.check(conn)
            _check_isolated_connection(conn,meta["major"],require_empty=False)
            if (conn.execute("SELECT session_user=current_user").fetchone()!=(True,) or _hold_present(conn)
                    or any(conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(name,)).fetchone()!=(None,)
                        for name in ("uai_recovery_activation","uai_recovery_promotion"))):
                raise RecoveryError("second-recovery postcommit isolation changed")
            if _verify_receipt(conn,policy,approved,operator_signature,reviewer_signature)!=digest:
                raise RecoveryError("second-recovery postcommit receipt changed")
            _check_snapshot(conn,meta,fence_key,prior,upgrade_policy,manifest_key,max_rows,expected)
        return dict(approval_sha256=digest,postcommit_verified=True,hold_removed=True,
            historical_projects_released=False,runtime_activated=False,connect_granted=False)
    except (AccessDenied,IntegrityError,RecoveryError,ValueError):
        raise
    except Exception:
        raise RecoveryError("second-recovery hold release failed or outcome unknown; keep isolated") from None
