"""Authenticated v20 fenced archive; restored receipts are historical evidence.

The held target cannot use the old recovery approval as fresh authority.
No release, hold removal, runtime grants or automatic retry.
"""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical
from .postgres_backup import _MAGIC_V7, _check_isolated_connection, _keys, _open_archive, _private_file, _seal
from .postgres_billing_schema_candidate import capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_fence_backup import _hash_fence_inventory, _hold_present, _install_hold, _verify_hold
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _bounded, _fingerprint
from .postgres_v20_offline_archive import _verify_upgrade_receipt
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy, _verify_committed
from .recovery import RecoveryError, _destination, _publish


def _archive_keys(key):
    encryption,manifest=_keys(key)
    return (hmac.new(encryption,b"uai-pg-v20-fenced-archive-v7",hashlib.sha256).digest(),
        hmac.new(manifest,b"uai-pg-v20-fence-manifest-v7",hashlib.sha256).digest())


def _validate(database,endpoint,policy,upgrade_policy,manifest_key,max_rows,flag):
    if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
            or type(policy) is not RecoveryApprovalPolicy or type(upgrade_policy) is not BillingUpgradePolicy
            or policy.approval.target.database==upgrade_policy.target.database
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000 or flag is not True):
        raise ValueError("trusted offline v20 recovery target, policies and explicit fencing required")


def _isolate(conn,endpoint,major,*,held,empty=False):
    endpoint.check(conn)
    _check_isolated_connection(conn,major,require_empty=empty)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise RecoveryError("direct v20 fenced archive owner required")
    for schema in ("uai_recovery_promotion","uai_recovery_activation","uai_recovery_v20_release","uai_billing_v20_write"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise RecoveryError("v20 fenced archive refuses activation authority")
    if held:
        _verify_hold(conn)
    elif _hold_present(conn):
        raise RecoveryError("held v20 restore is not a released archive source")


def _acl_digest(conn):
    # Compare effective ACLs on both namespaces, including database/default ACLs.
    # The exact historical guard function and fence schema have separate checks.
    inventories=[]
    for query in (_ACL,_ACL.replace("'uai_persistence'","'uai_recovery_fence'")):
        rows=_bounded(conn,query)
        if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
                or (r[3]=="public" and r[0] in ("schema","relation","column")) for r in rows):
            raise RecoveryError("unexpected v20 fenced archive privilege")
        inventories.append(_fingerprint(rows))
    return hashlib.sha256(_canonical(inventories)).hexdigest()


def _capture_connection(conn,policy,upgrade_policy,manifest_key,fence_key,max_rows):
    """Capture verified fence evidence inside the caller's isolated transaction."""
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    upgrade_digest,_=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    rows=conn.execute("""SELECT approval_sha256,approval_json,operator_signature,reviewer_signature
        FROM uai_recovery_fence.release_receipt LIMIT 2""").fetchall()
    if len(rows)!=1:
        raise RecoveryError("exact historical recovery approval required")
    digest,raw,operator,reviewer=rows[0]
    if not isinstance(raw,str) or not 2<=len(raw)<=8192:
        raise RecoveryError("invalid historical recovery plan")
    plan=json.loads(raw)
    report=plan["reconciliation"]
    if (plan["version"]!=1 or plan["operation"]!="fence_v20_recovery"
            or plan["policy_sha256"]!=policy.fingerprint()
            or plan["upgrade_policy_sha256"]!=upgrade_policy.fingerprint()
            or report["source"]!=upgrade_policy.target.database
            or report["target"]!=policy.approval.target.database
            or report["receipt_sha256"]!=upgrade_digest
            or report["server_major"]!=manifest.server_major
            or report["reconciled"] is not True
            or report["runtime_activated"] is not False or report["release_authorized"] is not False):
        raise RecoveryError("historical v20 recovery approval binding mismatch")
    # Validate historical signatures at their committed timestamp; never
    # require the expired approval to authorize a new restoration.
    _verify_committed(conn,policy,plan,bytes(operator),bytes(reviewer),manifest,manifest_key,max_rows)
    fence=_hash_fence_inventory(conn,key=fence_key,max_rows=max_rows,
        domain=b"uai-pg-v20-fence-inventory-v7"+bytes(1))
    return dict(version=20,major=manifest.server_major,digest=manifest.digest,
        fence_digest=fence,acl_digest=_acl_digest(conn),approval_digest=digest)


def _capture(database,endpoint,policy,upgrade_policy,manifest_key,fence_key,max_rows,*,held):
    with database.transaction(read_only=True) as conn:
        _isolate(conn,endpoint,conn.info.server_version//10000,held=held)
        return _capture_connection(conn,policy,upgrade_policy,manifest_key,fence_key,max_rows)


def backup_fenced_v20(database,destination,key,*,policy,upgrade_policy,manifest_key,tools,
        writers_fenced=False,max_rows=100000):
    """Seal the original quarantined source and its exact signed fence."""
    endpoint=policy.approval.endpoint if type(policy) is RecoveryApprovalPolicy else None
    _validate(database,endpoint,policy,upgrade_policy,manifest_key,max_rows,writers_fenced)
    if database.target!=policy.approval.target:
        raise ValueError("original fenced v20 source required")
    try:
        destination=_destination(destination)
        encryption,fence_key=_archive_keys(key)
        before=_capture(database,endpoint,policy,upgrade_policy,manifest_key,fence_key,max_rows,held=False)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-fenced-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_fenced(database.target,archive)
            if _capture(database,endpoint,policy,upgrade_policy,manifest_key,fence_key,max_rows,held=False)!=before:
                raise RecoveryError("v20 fenced source changed during backup")
            _seal(archive,sealed,dict(source=database.target.database,**before),encryption,magic=_MAGIC_V7)
            _publish(sealed,destination)
        return dict(source=database.target.database,**before)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 fenced backup rejected or publication outcome unknown") from None


def restore_fenced_v20(database,source,key,*,endpoint,policy,upgrade_policy,manifest_key,tools,
        isolated=False,max_rows=100000):
    """Authenticate before tool use; commit offline hold before restoring."""
    _validate(database,endpoint,policy,upgrade_policy,manifest_key,max_rows,isolated)
    if database.target.database in (policy.approval.target.database,upgrade_policy.target.database):
        raise ValueError("distinct fenced recovery destination required")
    try:
        encryption,fence_key=_archive_keys(key)
        path=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-held-",dir=path.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(path,plain,archive,encryption,magic=_MAGIC_V7)
            if meta["source"]!=policy.approval.target.database:
                raise RecoveryError("v20 fenced archive source policy mismatch")
            with database.transaction(read_only=True) as conn:
                _isolate(conn,endpoint,meta["major"],held=False,empty=True)
            _install_hold(database,meta["source"],meta["major"])
            tools.restore(database.target,archive)
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"],held=True)
                capture_candidate_connection(conn,manifest_key,max_rows)
                # Restore intentionally omits privileges. Reapply only fixed
                # reviewed PUBLIC denials; never transfer old grants.
                conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
                conn.execute("REVOKE ALL ON FUNCTION uai_recovery_fence.guard_historical() FROM PUBLIC")
            actual=_capture(database,endpoint,policy,upgrade_policy,manifest_key,fence_key,max_rows,held=True)
            if actual!={k:v for k,v in meta.items() if k!="source"}:
                raise RecoveryError("restored v20 fence manifest or ACL mismatch")
        return dict(meta,restored=True,held=True,release_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 fenced restore rejected or outcome unknown; keep target held and isolated") from None
