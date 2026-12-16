"""Restore a fenced journal into a fresh, isolated, permanently held target.

Historical recovery signatures retain their original source and target
identities. They never authorize the destination to connect or execute.
"""
from pathlib import Path
import tempfile

from .context_store import AccessDenied
from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V9, _check_isolated_connection, _open_archive, _private_file
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_fence_backup import _verify_hold
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_v20_fenced_journal_archive import _archive_key, _verify_metadata, authenticate_fenced_journal_archive
from .postgres_v20_fenced_journal_readback import _check_fence_checkpoint, _read_connection
from .postgres_v20_import_journal import _check_checkpoint
from .postgres_v20_journal_archive import authenticate_journal_archive
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy
from .recovery import RecoveryError


def _validate(database,endpoint,policy,upgrade_policy,checkpoint,fence_checkpoint,manifest_key,max_rows,isolated,consent):
    _check_checkpoint(checkpoint)
    _check_fence_checkpoint(fence_checkpoint)
    if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
            or type(policy) is not RecoveryApprovalPolicy or type(upgrade_policy) is not BillingUpgradePolicy
            or len({database.target.database,policy.approval.target.database,upgrade_policy.target.database})!=3
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("distinct trusted offline fenced journal destination required")
    if isolated is not True or consent is not True:
        raise AccessDenied("explicit isolated fenced journal restore consent required")
    if fence_checkpoint["journal_checkpoint_sha256"]!=_sha(_canonical(checkpoint)):
        raise RecoveryError("fenced checkpoint does not bind original journal")


def _isolate(conn,endpoint,major,*,empty):
    endpoint.check(conn)
    _check_isolated_connection(conn,major,require_empty=empty)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise RecoveryError("direct fenced journal restore owner required")
    if not empty:
        _verify_hold(conn)
        for schema in ("uai_recovery_promotion","uai_recovery_activation","uai_recovery_v20_release"):
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
                raise RecoveryError("unexpected restored activation authority")


def _capture(conn,endpoint,original,metadata,policy,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,max_rows):
    _isolate(conn,endpoint,metadata["major"],empty=False)
    report=_read_connection(conn,policy,original,checkpoint,fence_checkpoint,upgrade_policy,
        manifest_key,max_rows,restored_endpoint=endpoint)
    if _sha(_canonical(report))!=metadata["readback_digest"]:
        raise RecoveryError("restored fenced journal readback differs from authenticated archive")
    return report


def restore_fenced_billing_journal(database,source,key,*,original_source,original_key,endpoint,
        policy,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,tools,
        isolated=False,consent=False,max_rows=100000):
    """Authenticate, establish a durable fresh hold, restore once and verify."""
    _validate(database,endpoint,policy,upgrade_policy,checkpoint,fence_checkpoint,manifest_key,max_rows,isolated,consent)
    try:
        original=authenticate_journal_archive(original_source,original_key,
            checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        path=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-v20-fenced-journal-restore-",dir=path.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(path,plain,archive,_archive_key(key),magic=_MAGIC_V9)
            _verify_metadata(meta,original,policy,upgrade_policy,checkpoint,fence_checkpoint)
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"],empty=True)
                conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
                _isolate(conn,endpoint,meta["major"],empty=True)
                conn.execute("CREATE SCHEMA uai_recovery_hold")
                conn.execute("REVOKE ALL ON SCHEMA uai_recovery_hold FROM PUBLIC")
                _verify_hold(conn)
            # The new hold is committed before invoking the physical tool.
            # Never remove it, even on failure or uncertain outcome.
            tools.restore(database.target,archive)
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"],empty=False)
                conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
                conn.execute("REVOKE ALL ON FUNCTION uai_recovery_fence.guard_historical() FROM PUBLIC")
                before=_capture(conn,endpoint,original,meta,policy,checkpoint,fence_checkpoint,
                    upgrade_policy,manifest_key,max_rows)
            with database.transaction(read_only=True) as conn:
                if _capture(conn,endpoint,original,meta,policy,checkpoint,fence_checkpoint,
                        upgrade_policy,manifest_key,max_rows)!=before:
                    raise RecoveryError("restored fenced journal changed after commit")
        return dict(meta,target=database.target.database,restored=True,held=True,
            physical_verified=True,historical_fence_verified=True,release_authorized=False,
            runtime_activated=False,payment_performed=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fenced journal restore rejected or outcome unknown; keep target held and isolated") from None


def verify_restored_fenced_journal(database,source,key,*,original_source,original_key,endpoint,
        policy,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,
        isolated=False,consent=False,max_rows=100000):
    """Independently verify the fresh held copy; never grant recovery authority."""
    _validate(database,endpoint,policy,upgrade_policy,checkpoint,fence_checkpoint,manifest_key,max_rows,isolated,consent)
    try:
        original=authenticate_journal_archive(original_source,original_key,
            checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        meta=authenticate_fenced_journal_archive(source,key,original_source=original_source,
            original_key=original_key,policy=policy,checkpoint=checkpoint,
            fence_checkpoint=fence_checkpoint,upgrade_policy=upgrade_policy)
        def read():
            with database.transaction(read_only=True) as conn:
                return _capture(conn,endpoint,original,meta,policy,checkpoint,fence_checkpoint,
                    upgrade_policy,manifest_key,max_rows)
        first=read()
        if read()!=first:
            raise RecoveryError("restored fenced journal changed during verification")
        return dict(source=meta["source"],target=database.target.database,version=20,
            checkpoint=dict(fence_checkpoint),readback_digest=meta["readback_digest"],
            verified_operations=first["verified_operations"],guarded_tables=first["guarded_tables"],
            verified=True,held=True,release_authorized=False,runtime_activated=False,payment_performed=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("restored fenced journal verification rejected; keep target held and isolated") from None
