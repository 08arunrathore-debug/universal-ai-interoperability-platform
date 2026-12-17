"""Standalone verification of a committed held journal recovery fence.

The checkpoint must be independently retained from the successful commit,
not reconstructed from the database being verified. This operation returns
commitments only and never restores historical access.
"""
import json
import re

from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_schema_candidate import CANDIDATE
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v20_journal_archive import authenticate_journal_archive
from .context_store import AccessDenied
from .postgres_v20_import_journal import _check_checkpoint
from .postgres_v20_journal_fence import _postcheck
from .postgres_v20_recovery_fence import _SCOPED_V20, _check_policy
from .recovery import RecoveryError


_FIELDS=frozenset(("version","approval_sha256","journal_checkpoint_sha256","manifest_sha256",
    "sequence_next","preserved_sha256","fence_sha256","fence_acl_sha256","hold_acl_sha256"))


def _check_fence_checkpoint(value):
    if (type(value) is not dict or set(value)!=_FIELDS or type(value["version"]) is not int
            or value["version"]!=1 or type(value["sequence_next"]) is not int
            or not 1<=value["sequence_next"]<=2**63-1
            or any(not isinstance(value[f],str) or not re.fullmatch(r"[0-9a-f]{64}",value[f])
                for f in _FIELDS-{"version","sequence_next"})):
        raise ValueError("independently retained fenced journal checkpoint required")


def _read_connection(conn,policy,meta,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,max_rows,*,restored_endpoint=None,released=False):
    rows=conn.execute("""SELECT approval_json,operator_signature,reviewer_signature
        FROM uai_recovery_fence.release_receipt LIMIT 2""").fetchall()
    if len(rows)!=1 or not isinstance(rows[0][0],str) or not 2<=len(rows[0][0])<=131072:
        raise RecoveryError("invalid historical journal recovery receipt")
    raw,op,rev=rows[0]
    plan=json.loads(raw)
    report=plan["reconciliation"]
    if (raw!=_canonical(plan).decode("ascii") or _sha(raw.encode("ascii"))!=fence_checkpoint["approval_sha256"]
            or plan["version"]!=1 or plan["operation"]!="fence_held_v20_journal"
            or plan["policy_sha256"]!=policy.fingerprint()
            or plan["upgrade_policy_sha256"]!=upgrade_policy.fingerprint()
            or plan["checkpoint"]!=checkpoint
            or report["source"]!=upgrade_policy.target.database
            or report["target"]!=policy.approval.target.database
            or report["version"]!=20 or report["migration_sha256"]!=CANDIDATE.digest
            or report["server_major"]!=meta["major"]
            or report["manifest_sha256"]!=meta["digest"]
            or report["checkpoint_sha256"]!=meta["checkpoint_digest"]
            or report["readback_digest"]!=meta["readback_digest"]
            or report["schema_sha256"]!=meta["schema_digest"]
            or report["sequence_next"]!=meta["sequence_next"]
            or report["receipt_catalog_sha256"]!=checkpoint["catalog_sha256"]
            or report["verified_operations"]!=checkpoint["ordinal"]
            or report["held"] is not True or report["reconciled"] is not True
            or report["release_authorized"] is not False or report["runtime_activated"] is not False
            or report["payment_performed"] is not False
            or fence_checkpoint["sequence_next"]<=meta["sequence_next"]):
        raise RecoveryError("historical recovery plan or archive binding mismatch")
    post=RecoveryManifest(20,meta["major"],fence_checkpoint["manifest_sha256"])
    preserved=RecoveryManifest(20,meta["major"],fence_checkpoint["preserved_sha256"])
    actual=_postcheck(conn,policy,plan,bytes(op),bytes(rev),post,
        fence_checkpoint["sequence_next"],preserved,manifest_key,max_rows,restored_endpoint=restored_endpoint,released=released)
    # The new signed release separately verifies removal of the hold. All
    # other historical commitments must remain exactly unchanged.
    if released:
        actual=dict(actual,hold_acl_sha256=fence_checkpoint["hold_acl_sha256"])
    if actual!=fence_checkpoint:
        raise RecoveryError("independent fenced journal checkpoint mismatch")
    return dict(checkpoint=dict(actual),source=report["source"],target=report["target"],
        verified_operations=checkpoint["ordinal"],guarded_tables=len(_SCOPED_V20),
        verified=True,held=True,release_authorized=False,runtime_activated=False,payment_performed=False)


def read_fenced_billing_journal(database,source,key,*,policy,checkpoint,fence_checkpoint,
        upgrade_policy,manifest_key,isolated=False,consent=False,max_rows=100000):
    """Verify exact historical approval and committed state in fresh read-only transactions.

    Historical membership was removed by fencing. This is an isolated owner
    verification of commitments, not a project-authorized invoice retrieval.
    Original evidence is authenticated by the signed reconciliation and exact
    preserved-row commitments; it is not decrypted again on this fenced target.
    """
    _check_policy(database,policy,upgrade_policy)
    _check_checkpoint(checkpoint)
    if (type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("independent manifest key and bounded verification required")
    if isolated is not True or consent is not True:
        raise AccessDenied("explicit isolated fenced journal verification consent required")
    _check_fence_checkpoint(fence_checkpoint)
    if fence_checkpoint["journal_checkpoint_sha256"]!=_sha(_canonical(checkpoint)):
        raise RecoveryError("fenced checkpoint does not bind original journal")
    try:
        meta=authenticate_journal_archive(source,key,checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        def read():
            with database.transaction(read_only=True) as conn:
                # Pin the held owner before reading any stored receipt.
                from .postgres_backup import _check_isolated_connection
                from .postgres_fence_backup import _verify_hold
                policy.approval.endpoint.check(conn)
                _check_isolated_connection(conn,meta["major"],require_empty=False)
                _verify_hold(conn)
                if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
                    raise RecoveryError("direct held journal owner required")
                return _read_connection(conn,policy,meta,checkpoint,fence_checkpoint,
                    upgrade_policy,manifest_key,max_rows)
        result=read()
        if read()!=result:
            raise RecoveryError("fenced journal changed during independent readback")
        return result
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fenced journal verification rejected; keep target isolated") from None
