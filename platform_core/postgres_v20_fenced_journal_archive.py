"""Authenticated archive of a permanently fenced, still-held v20 journal.

The original archive and independently retained checkpoints remain required.
A physical backup includes historical fence and receipt schemas, not the
hold schema or runtime privileges. Future restores must install their own
hold before invoking pg_restore. No recovery release is authorized.
"""
import hashlib
import hmac
from pathlib import Path
import tempfile

from .context_store import AccessDenied
from .identity_cli import _existing_private_path
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V9, _keys, _open_archive, _private_file, _seal
from .postgres_v20_fenced_journal_readback import _check_fence_checkpoint, read_fenced_billing_journal
from .postgres_v20_import_journal import _check_checkpoint
from .postgres_v20_journal_archive import authenticate_journal_archive
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .recovery import RecoveryError, _destination, _publish


def _archive_key(key):
    return hmac.new(_keys(key)[0],b"uai-pg-v20-fenced-journal-archive-v9",hashlib.sha256).digest()


def _metadata(original,policy,upgrade_policy,checkpoint,fence_checkpoint,verified):
    return dict(source=policy.approval.target.database,version=20,major=original["major"],
        digest=fence_checkpoint["manifest_sha256"],
        journal_checkpoint_digest=_sha(_canonical(checkpoint)),
        fence_checkpoint_digest=_sha(_canonical(fence_checkpoint)),
        approval_digest=fence_checkpoint["approval_sha256"],
        original_archive_digest=_sha(_canonical(original)),
        readback_digest=_sha(_canonical(verified)),
        recovery_policy_digest=policy.fingerprint(),
        upgrade_policy_digest=upgrade_policy.fingerprint(),
        sequence_next=fence_checkpoint["sequence_next"])


def backup_fenced_billing_journal(database,destination,key,*,original_source,original_key,
        policy,checkpoint,fence_checkpoint,upgrade_policy,manifest_key,tools,
        writers_fenced=False,consent=False,max_rows=100000):
    """Verify complete snapshots before and after an atomic encrypted archive."""
    if writers_fenced is not True or consent is not True:
        raise AccessDenied("explicit fenced journal backup consent required")
    trust=dict(policy=policy,checkpoint=checkpoint,fence_checkpoint=fence_checkpoint,
        upgrade_policy=upgrade_policy,manifest_key=manifest_key,isolated=True,consent=True,max_rows=max_rows)
    try:
        destination=_destination(destination)
        encryption=_archive_key(key)
        original=authenticate_journal_archive(original_source,original_key,
            checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        before=read_fenced_billing_journal(database,original_source,original_key,**trust)
        metadata=_metadata(original,policy,upgrade_policy,checkpoint,fence_checkpoint,before)
        with tempfile.TemporaryDirectory(prefix="uai-v20-fenced-journal-backup-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_fenced_journal(database.target,archive)
            after=read_fenced_billing_journal(database,original_source,original_key,**trust)
            original_after=authenticate_journal_archive(original_source,original_key,
                checkpoint=checkpoint,upgrade_policy=upgrade_policy)
            if after!=before or original_after!=original:
                raise RecoveryError("fenced journal changed during backup")
            _seal(archive,sealed,metadata,encryption,magic=_MAGIC_V9)
            _publish(sealed,destination)
        return dict(metadata,backed_up=True,held=True,restore_authorized=False,
            release_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fenced journal archive rejected or publication outcome unknown") from None


def _verify_metadata(meta,original,policy,upgrade_policy,checkpoint,fence_checkpoint):
    # All values come from authenticated original metadata and independently
    # retained trust, not from the candidate fenced archive.
    from .postgres_v20_recovery_fence import _SCOPED_V20
    verified=dict(checkpoint=dict(fence_checkpoint),source=upgrade_policy.target.database,
        target=policy.approval.target.database,verified_operations=checkpoint["ordinal"],
        guarded_tables=len(_SCOPED_V20),verified=True,held=True,release_authorized=False,
        runtime_activated=False,payment_performed=False)
    if meta!=_metadata(original,policy,upgrade_policy,checkpoint,fence_checkpoint,verified):
        raise RecoveryError("fenced journal archive commitment mismatch")


def authenticate_fenced_journal_archive(source,key,*,original_source,original_key,
        policy,checkpoint,fence_checkpoint,upgrade_policy):
    """Authenticate both archives and external trust without exposing plaintext."""
    _check_checkpoint(checkpoint)
    _check_fence_checkpoint(fence_checkpoint)
    if (type(policy) is not RecoveryApprovalPolicy or type(upgrade_policy) is not BillingUpgradePolicy
            or policy.approval.target.database==upgrade_policy.target.database
            or fence_checkpoint["journal_checkpoint_sha256"]!=_sha(_canonical(checkpoint))):
        raise ValueError("independent original and fenced recovery trust required")
    try:
        original=authenticate_journal_archive(original_source,original_key,
            checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        path=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-v20-fenced-journal-auth-",dir=path.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(path,plain,archive,_archive_key(key),magic=_MAGIC_V9)
        _verify_metadata(meta,original,policy,upgrade_policy,checkpoint,fence_checkpoint)
        return dict(meta,authenticated=True,held=True,restore_authorized=False,
            release_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fenced journal archive authentication rejected") from None
