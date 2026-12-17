"""Separate, single-use signed offline hold release of a second journal restore.

Only the hold is removed; the historical fence remains permanent. No
CONNECT, role grants, runtime activation, historical access or payment.
"""
import json
import re
from datetime import timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded, _fingerprint, _schema_fingerprint
from .postgres_v20_fenced_journal_archive import authenticate_fenced_journal_archive
from .postgres_v20_fenced_journal_readback import _read_connection
from .postgres_v20_fenced_journal_restore import _validate as _validate_restore, _capture
from .postgres_v20_import_journal import _read_receipts
from .postgres_v20_journal_archive import authenticate_journal_archive
from .postgres_v20_journal_readback import _validate_pins
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy, _SCOPED_V20, _window
from .postgres_v20_recovery_reconciliation import _reference
from .recovery import RecoveryError


def _validate(database,reference,policy,prior,reference_endpoint,trust,isolated,consent):
    _validate_pins(**trust,isolated=isolated,consent=consent)
    if (type(policy) is not RecoveryApprovalPolicy or type(prior) is not RecoveryApprovalPolicy
            or not isinstance(database,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or type(reference_endpoint) is not NativeEndpoint or database.target!=policy.approval.target
            or len({database.target.database,reference.target.database,prior.approval.target.database,
                    trust["upgrade_policy"].target.database})!=4):
        raise ValueError("four distinct pinned offline recovery identities required")
    historical=[prior.approval,trust["upgrade_policy"],trust["root_import_policy"],
        trust["root_settlement_policy"],*(p[0] for p in trust["import_pins"].values()),
        *trust["settlement_pins"].values()]
    keys={k for p in historical for k in (p.operator_key,p.reviewer_key)}
    keys.add(trust["root_issuer"].public_key)
    keys.update(p[1].public_key for p in trust["import_pins"].values())
    if {policy.approval.operator_key,policy.approval.reviewer_key}&keys:
        raise AccessDenied("fresh second recovery signing keys required")
    for field in ("old_hosts_fenced","external_effects_reconciled","identity_and_credentials_rotated"):
        if getattr(policy.evidence,field)==getattr(prior.evidence,field):
            raise AccessDenied("fresh target-specific external recovery evidence required")


def _pins(conn,trust):
    # The checkpoint already authenticates all original receipt bytes.
    # Check externally supplied policy/issuer fingerprints against those
    # bytes before accepting their keys as the historical key inventory.
    def imported(plan,policy,issuer):
        if (plan["policy_sha256"]!=policy.fingerprint()
                or plan["issuer_policy_sha256"]!=issuer.fingerprint()):
            raise IntegrityError("historical import trust pins changed")
    old=json.loads(_read_receipts(conn,"receipt",2,"singleton")[0][2])
    root=json.loads(_read_receipts(conn,"settlement_receipt",2,"singleton")[0][2])
    imported(old,trust["root_import_policy"],trust["root_issuer"])
    if root["policy_sha256"]!=trust["root_settlement_policy"].fingerprint():
        raise IntegrityError("historical root settlement policy changed")
    imports=set()
    settlements=set()
    if trust["checkpoint"]["ordinal"]:
        for row in _read_receipts(conn,"operation_journal",129,"ordinal"):
            plan=json.loads(row[2])
            if plan["operation"]=="journal_invoice_import":
                p,issuer,*_ = trust["import_pins"][row[0]]
                imported(plan,p,issuer)
                imports.add(row[0])
            elif plan["operation"]=="journal_settlement":
                if plan["policy_sha256"]!=trust["settlement_pins"][row[0]].fingerprint():
                    raise IntegrityError("historical settlement policy changed")
                settlements.add(row[0])
            else:
                raise IntegrityError("unexpected historical operation")
    if imports!=set(trust["import_pins"]) or settlements!=set(trust["settlement_pins"]):
        raise IntegrityError("exact historical key inventory required")


def _catalog(conn,expected):
    names={t.split(".")[1] for t in _SCOPED_V20}
    schema={}
    for category,query in _SCHEMA.items():
        rows=_bounded(conn,query)
        if category=="triggers":
            rows=[r for r in rows if not (r[0] in names and r[1] in
                ("recovery_guard_row","recovery_guard_truncate"))]
        schema[category]=_schema_fingerprint(category,rows)
    acl=_fingerprint(_bounded(conn,_ACL))
    plan=json.loads(conn.execute("SELECT approval_json FROM uai_recovery_fence.release_receipt").fetchone()[0])
    original=plan["reconciliation"]
    if ((schema,acl)!=expected or _sha(_canonical(schema))!=original["schema_sha256"]
            or acl!=original["reference_acl_sha256"]):
        raise RecoveryError("independent reference differs from signed base catalog")


def _archives(source,key,original_source,original_key,prior,trust,fence_checkpoint):
    original=authenticate_journal_archive(original_source,original_key,
        checkpoint=trust["checkpoint"],upgrade_policy=trust["upgrade_policy"])
    metadata=authenticate_fenced_journal_archive(source,key,original_source=original_source,
        original_key=original_key,policy=prior,checkpoint=trust["checkpoint"],
        fence_checkpoint=fence_checkpoint,upgrade_policy=trust["upgrade_policy"])
    return original,metadata


def _snapshot(conn,policy,prior,original,metadata,trust,fence_checkpoint,expected,*,released=False):
    if released:
        report=_read_connection(conn,prior,original,trust["checkpoint"],fence_checkpoint,
            trust["upgrade_policy"],trust["manifest_key"],trust["max_rows"],
            restored_endpoint=policy.approval.endpoint,released=True)
        if _sha(_canonical(report))!=metadata["readback_digest"]:
            raise RecoveryError("historical readback changed after release")
    else:
        _capture(conn,policy.approval.endpoint,original,metadata,prior,trust["checkpoint"],
            fence_checkpoint,trust["upgrade_policy"],trust["manifest_key"],trust["max_rows"])
    _pins(conn,trust)
    _catalog(conn,expected)


def second_journal_release_payload(policy,plan,role):
    if type(policy) is not RecoveryApprovalPolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit second journal recovery signer required")
    return b"uai-v20-second-journal-release-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _signatures(policy,plan,op,rev):
    for role,key,sig in (("operator",policy.approval.operator_key,op),
            ("reviewer",policy.approval.reviewer_key,rev)):
        if type(sig) is not bytes or len(sig)!=64:
            raise ValueError("two explicit second recovery signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig,second_journal_release_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("invalid second journal recovery signature") from None


def _plan(database,reference,policy,prior,reference_endpoint,trust,fence_checkpoint,metadata,expected):
    return dict(version=1,operation="release_second_v20_journal_hold",policy_sha256=policy.fingerprint(),
        prior_policy_sha256=prior.fingerprint(),upgrade_policy_sha256=trust["upgrade_policy"].fingerprint(),
        target=dict(database=database.target.database,role=database.target.role,
            host=policy.approval.endpoint.host,port=policy.approval.endpoint.port),
        reference=dict(database=reference.target.database,role=reference.target.role,
            host=reference_endpoint.host,port=reference_endpoint.port),
        journal_checkpoint_sha256=_sha(_canonical(trust["checkpoint"])),
        fence_checkpoint_sha256=_sha(_canonical(fence_checkpoint)),
        archive_sha256=_sha(_canonical(metadata)),base_schema_sha256=_sha(_canonical(expected[0])),
        base_acl_sha256=expected[1])


def _trust(checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows):
    return dict(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,max_rows=max_rows)


def _prepare(database,reference,source,key,original_source,original_key,policy,prior,reference_endpoint,
        trust,fence_checkpoint,isolated,consent):
    _validate(database,reference,policy,prior,reference_endpoint,trust,isolated,consent)
    _validate_restore(database,policy.approval.endpoint,prior,trust["upgrade_policy"],trust["checkpoint"],
        fence_checkpoint,trust["manifest_key"],trust["max_rows"],isolated,consent)
    original,metadata=_archives(source,key,original_source,original_key,prior,trust,fence_checkpoint)
    expected=_reference(reference,reference_endpoint,metadata["major"],trust["manifest_key"],trust["max_rows"])
    return original,metadata,expected


def preview_second_journal_release(database,reference,source,key,*,original_source,original_key,
        policy,prior,reference_endpoint,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,
        root_import_policy,root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,isolated=False,consent=False,max_rows=100000):
    trust=_trust(checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows)
    try:
        original,meta,expected=_prepare(database,reference,source,key,original_source,original_key,
            policy,prior,reference_endpoint,trust,fence_checkpoint,isolated,consent)
        with database.transaction(read_only=True) as conn:
            _window(conn,policy)
            _snapshot(conn,policy,prior,original,meta,trust,fence_checkpoint,expected)
        if _reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)!=expected:
            raise RecoveryError("second journal reference changed")
        return _plan(database,reference,policy,prior,reference_endpoint,trust,fence_checkpoint,meta,expected)
    except (AccessDenied,IntegrityError,RecoveryError,ValueError):
        raise
    except Exception:
        raise RecoveryError("second journal recovery preview rejected") from None


def _receipt(conn,policy,plan,op,rev):
    # Reuse the reviewed receipt table and constraints, but NOT the older
    # signature domain. The new plan operation is disjoint from V7 release.
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'uai_recovery_v20_release'"))
    if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
            or (r[3]=="public" and r[0] in ("schema","relation","column","routine")) for r in acl):
        raise RecoveryError("second journal receipt privileges changed")
    relations=_bounded(conn,_SCHEMA["relations"].replace("'uai_persistence'","'uai_recovery_v20_release'"))
    if len(relations)!=1 or tuple(relations[0][:2])!=("receipt","r") or relations[0][6] is not True:
        raise RecoveryError("second journal receipt catalog changed")
    raw=_canonical(plan)
    rows=conn.execute("""SELECT singleton,schema_version,approval_sha256,approval_json,
        operator_signature,reviewer_signature,completed_at FROM uai_recovery_v20_release.receipt LIMIT 2""").fetchall()
    if (len(rows)!=1 or tuple(rows[0][:6])!=(1,20,_sha(raw),raw.decode("ascii"),op,rev)
            or not _utc(policy.approval.valid_from)<=rows[0][6]<=_utc(policy.approval.valid_until)):
        raise RecoveryError("second journal receipt mismatch")
    _signatures(policy,plan,bytes(rows[0][4]),bytes(rows[0][5]))
    return _sha(raw)


_RELEASE_CHECKPOINT_FIELDS=frozenset(("version","approval_sha256","fence_checkpoint_sha256",
    "receipt_sha256","receipt_catalog_sha256","receipt_acl_sha256"))


def _check_release_checkpoint(checkpoint):
    if (type(checkpoint) is not dict or set(checkpoint)!=_RELEASE_CHECKPOINT_FIELDS
            or type(checkpoint["version"]) is not int or checkpoint["version"]!=1
            or any(type(checkpoint[field]) is not str or not re.fullmatch(r"[0-9a-f]{64}",checkpoint[field])
                for field in _RELEASE_CHECKPOINT_FIELDS-{"version"})):
        raise ValueError("independently retained second journal release checkpoint required")


def _release_checkpoint(conn,policy,plan,op,rev):
    """Commit to complete receipt bytes and reviewed catalog/ACL, not just its plan."""
    digest=_receipt(conn,policy,plan,op,rev)
    catalog={category:_bounded(conn,query.replace("'uai_persistence'","'uai_recovery_v20_release'"))
        for category,query in _SCHEMA.items()}
    for category in ("triggers","routines","extensions","policies","sequences","sequence_ownership"):
        if catalog[category]:
            raise RecoveryError("unexpected second journal release receipt object")
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'uai_recovery_v20_release'"))
    completed=conn.execute("SELECT completed_at FROM uai_recovery_v20_release.receipt").fetchone()[0]
    return dict(version=1,approval_sha256=digest,fence_checkpoint_sha256=plan["fence_checkpoint_sha256"],
        receipt_sha256=_sha(_canonical([1,20,digest,_canonical(plan).decode("ascii"),
            op.hex(),rev.hex(),completed.astimezone(timezone.utc).isoformat()])),
        receipt_catalog_sha256=_sha(_canonical({k:_schema_fingerprint(k,v) for k,v in catalog.items()})),
        receipt_acl_sha256=_fingerprint(acl))


def release_second_journal_hold(database,reference,source,key,*,original_source,original_key,
        policy,prior,reference_endpoint,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,
        root_import_policy,root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,plan,operator_signature,reviewer_signature,
        isolated=False,consent=False,max_rows=100000):
    trust=_trust(checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows)
    try:
        original,meta,expected=_prepare(database,reference,source,key,original_source,original_key,
            policy,prior,reference_endpoint,trust,fence_checkpoint,isolated,consent)
        approved=_plan(database,reference,policy,prior,reference_endpoint,trust,fence_checkpoint,meta,expected)
        if type(plan) is not dict or _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved second journal recovery snapshot changed")
        _signatures(policy,approved,operator_signature,reviewer_signature)
        with database.transaction() as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            tables=(*_TABLES,"uai_recovery_fence.historical_projects","uai_recovery_fence.release_receipt",
                "uai_billing_v20_write.receipt","uai_billing_v20_write.settlement_receipt")
            if checkpoint["ordinal"]:
                tables+=("uai_billing_v20_write.operation_journal",)
            conn.execute("LOCK TABLE "+", ".join(tables)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
            _window(conn,policy)
            _snapshot(conn,policy,prior,original,meta,trust,fence_checkpoint,expected)
            from .postgres_v20_held_release import _persist_receipt
            _persist_receipt(conn,policy,approved,operator_signature,reviewer_signature)
            conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
            release_checkpoint=_release_checkpoint(conn,policy,approved,operator_signature,reviewer_signature)
            _snapshot(conn,policy,prior,original,meta,trust,fence_checkpoint,expected,released=True)
        with database.transaction(read_only=True) as conn:
            _snapshot(conn,policy,prior,original,meta,trust,fence_checkpoint,expected,released=True)
            if _release_checkpoint(conn,policy,approved,operator_signature,reviewer_signature)!=release_checkpoint:
                raise RecoveryError("second journal postcommit receipt changed")
        return dict(approval_sha256=release_checkpoint["approval_sha256"],
            release_checkpoint=release_checkpoint,postcommit_verified=True,hold_removed=True,
            historical_projects_released=False,runtime_activated=False,connect_granted=False,
            payment_performed=False)
    except (AccessDenied,IntegrityError,RecoveryError,ValueError):
        raise
    except Exception:
        raise RecoveryError("second journal hold release failed or outcome unknown; keep target isolated") from None


def _read_released_connection(conn,policy,prior,original,meta,trust,fence_checkpoint,expected,approved,release_checkpoint):
    _snapshot(conn,policy,prior,original,meta,trust,fence_checkpoint,expected,released=True)
    rows=conn.execute("""SELECT CASE WHEN octet_length(operator_signature)=64 THEN operator_signature END,
        CASE WHEN octet_length(reviewer_signature)=64 THEN reviewer_signature END
        FROM uai_recovery_v20_release.receipt LIMIT 2""").fetchall()
    if len(rows)!=1 or any(type(sig) is not bytes for sig in rows[0]):
        raise RecoveryError("invalid second journal release signatures")
    actual=_release_checkpoint(conn,policy,approved,*rows[0])
    if actual!=release_checkpoint:
        raise IntegrityError("independent second journal release checkpoint mismatch")
    return actual


def read_released_billing_journal(database,reference,source,key,*,original_source,original_key,
        policy,prior,reference_endpoint,checkpoint,fence_checkpoint,release_checkpoint,
        upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,root_issuer,
        root_evidence_key,actor,reviewer,import_pins,settlement_pins,
        isolated=False,consent=False,max_rows=100000):
    """Verify a committed offline release against externally retained checkpoints.

    The release policy is historical: no fresh approval window or write
    authority is granted. The target and independent reference must still
    be isolated. Return commitments only, never signatures or evidence.
    """
    _check_release_checkpoint(release_checkpoint)
    trust=_trust(checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows)
    try:
        original,meta,expected=_prepare(database,reference,source,key,original_source,original_key,
            policy,prior,reference_endpoint,trust,fence_checkpoint,isolated,consent)
        approved=_plan(database,reference,policy,prior,reference_endpoint,trust,fence_checkpoint,meta,expected)
        if (release_checkpoint["approval_sha256"]!=_sha(_canonical(approved))
                or release_checkpoint["fence_checkpoint_sha256"]!=approved["fence_checkpoint_sha256"]):
            raise IntegrityError("independent second journal release approval changed")

        def read():
            with database.transaction(read_only=True) as conn:
                return _read_released_connection(conn,policy,prior,original,meta,trust,
                    fence_checkpoint,expected,approved,release_checkpoint)

        result=read()
        if read()!=result or _reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)!=expected:
            raise RecoveryError("released journal or independent reference changed")
        return dict(release_checkpoint=result,verified=True,hold_removed=True,
            historical_projects_released=False,runtime_activated=False,connect_granted=False,
            payment_performed=False)
    except (AccessDenied,IntegrityError,RecoveryError,ValueError):
        raise
    except Exception:
        raise RecoveryError("released journal verification rejected; keep target isolated") from None
