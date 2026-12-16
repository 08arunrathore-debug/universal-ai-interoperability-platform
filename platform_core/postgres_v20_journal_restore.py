"""Authenticated v20 journal restore into a distinct owner-only held database.

Historical approvals and source ACL commitments are evidence, not new
authority. This verifies physical restoration against the trusted archive
and checkpoint; independent historical evidence and catalog reconciliation
is a separate operation. The hold survives all uncertain restore outcomes.
"""
import json
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V8, _check_isolated_connection, _open_archive, _private_file
from .postgres_billing_schema_candidate import capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_fence_backup import _verify_hold
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _bounded, _fingerprint
from .postgres_v20_durable_import import _catalog, _sequence
from .postgres_v20_durable_readback import _receipt_catalog
from .postgres_v20_import_journal import _check_checkpoint, _read_receipts, _receipt_digest
from .postgres_v20_journal_archive import _archive_key, _verify_metadata
from .postgres_v20_offline_archive import _verify_upgrade_receipt
from .recovery import RecoveryError


def _isolate(conn,endpoint,major,*,held):
    endpoint.check(conn)
    _check_isolated_connection(conn,major,require_empty=not held)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise RecoveryError("direct journal restore owner required")
    for schema in ("uai_recovery_fence","uai_recovery_promotion",
            "uai_recovery_activation","uai_recovery_v20_release"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise RecoveryError("unexpected journal recovery authority")
    if held:
        _verify_hold(conn)


def _receipts(conn,checkpoint):
    old=_read_receipts(conn,"receipt",2,"singleton")
    root=_read_receipts(conn,"settlement_receipt",2,"singleton")
    if (len(old)!=1 or len(root)!=1 or old[0][0]!=1 or root[0][0]!=1
            or _receipt_digest(old[0])!=checkpoint["root_import_sha256"]
            or _receipt_digest(root[0])!=checkpoint["root_receipt_sha256"]):
        raise RecoveryError("restored journal root receipts mismatch")
    root_plan=json.loads(root[0][2])
    if (root_plan["prior_receipt_sha256"]!=checkpoint["root_import_sha256"]
            or root_plan["source_manifest_sha256"]!=old[0][5]):
        raise RecoveryError("restored journal root link mismatch")
    present=conn.execute("SELECT pg_catalog.to_regclass('uai_billing_v20_write.operation_journal')").fetchone()[0]
    if bool(present)!=bool(checkpoint["ordinal"]):
        raise RecoveryError("restored journal inventory mismatch")
    rows=_read_receipts(conn,"operation_journal",129,"ordinal") if present else []
    if len(rows)!=checkpoint["ordinal"]:
        raise RecoveryError("restored journal length mismatch")
    parent,manifest=_receipt_digest(root[0]),root[0][5]
    for index,row in enumerate(rows,1):
        plan=json.loads(row[2])
        if (row[0]!=index or plan["ordinal"]!=index
                or plan["parent_receipt_sha256"]!=parent
                or plan["root_receipt_sha256"]!=checkpoint["root_receipt_sha256"]
                or plan["source_manifest_sha256"]!=manifest):
            raise RecoveryError("restored journal receipt link mismatch")
        parent,manifest=_receipt_digest(row),row[5]
    if (parent!=checkpoint["tip_sha256"] or manifest!=checkpoint["manifest_sha256"]
            or _receipt_catalog(conn)!=checkpoint["catalog_sha256"]):
        raise RecoveryError("restored journal tip or catalog mismatch")


def _restored_snapshot(conn,endpoint,meta,checkpoint,upgrade_policy,manifest_key,max_rows):
    _isolate(conn,endpoint,meta["major"],held=True)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    _verify_upgrade_receipt(conn,upgrade_policy,manifest)
    _receipts(conn,checkpoint)
    schema,_=_catalog(conn)
    if (manifest.digest!=meta["digest"] or schema!=meta["schema_digest"]
            or _sequence(conn)!=meta["sequence_next"]):
        raise RecoveryError("restored journal platform snapshot mismatch")
    inventories=[]
    for namespace in ("uai_persistence","uai_billing_v20_write"):
        acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+namespace+"'"))
        if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
                or (r[3]=="public" and r[0] in ("schema","relation","column"))
                or (namespace=="uai_billing_v20_write" and r[3]=="public" and r[0]=="routine")
                for r in acl):
            raise RecoveryError("restored journal contains unexpected privileges")
        inventories.append(_fingerprint(acl))
    # Source ACLs include intentionally inert role grants. Do not restore
    # those grants to force the digest to match. Report the held ACL instead.
    return _sha(_canonical(inventories))


def restore_billing_journal(database,source,key,*,endpoint,checkpoint,upgrade_policy,manifest_key,tools,
        isolated=False,consent=False,max_rows=100000):
    """Restore once; verify committed physical state, never remove the hold."""
    _check_checkpoint(checkpoint)
    if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
            or type(upgrade_policy) is not BillingUpgradePolicy
            or database.target.database==upgrade_policy.target.database
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000
            or isolated is not True or consent is not True):
        raise ValueError("distinct trusted offline target and explicit restore consent required")
    try:
        path=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-v20-journal-restore-",dir=path.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(path,plain,archive,_archive_key(key),magic=_MAGIC_V8)
            _verify_metadata(meta,checkpoint,upgrade_policy)
            # Install and commit the hold in the pinned target transaction
            # BEFORE any CLI tool invocation. Never clear it on error.
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"],held=False)
                conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
                _isolate(conn,endpoint,meta["major"],held=False)
                conn.execute("CREATE SCHEMA uai_recovery_hold")
                conn.execute("REVOKE ALL ON SCHEMA uai_recovery_hold FROM PUBLIC")
                _verify_hold(conn)
            tools.restore(database.target,archive)
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"],held=True)
                # Restore omits ACLs. Reapply only the reviewed PUBLIC
                # denial, never source runtime or recovery grants.
                conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
                acl=_restored_snapshot(conn,endpoint,meta,checkpoint,upgrade_policy,manifest_key,max_rows)
            with database.transaction(read_only=True) as conn:
                if _restored_snapshot(conn,endpoint,meta,checkpoint,upgrade_policy,manifest_key,max_rows)!=acl:
                    raise RecoveryError("restored journal changed after commit")
        return dict(meta,target=database.target.database,restored_acl_digest=acl,restored=True,held=True,
            physical_verified=True,reconciled=False,release_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 journal restore rejected or outcome unknown; keep target held and isolated") from None
