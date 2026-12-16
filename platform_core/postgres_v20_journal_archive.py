"""Authenticated physical backup of an independently verified offline v20 journal.

The archive includes historical receipts but transfers no authority. Restore,
independent target reconciliation and any recovery release are separate
operations. The caller must keep writers fenced throughout the physical dump
and independently retain the checkpoint, trust pins and keys.
"""
import hashlib
import hmac
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V8, _keys, _open_archive, _private_file, _seal
from .postgres_recovery_reconciliation import _ACL, _bounded, _fingerprint
from .postgres_v20_durable_import import _catalog, _sequence
from .postgres_v20_journal_readback import _read, _validate_readback
from .recovery import RecoveryError, _destination, _publish


def _archive_key(key):
    return hmac.new(_keys(key)[0],b"uai-pg-v20-journal-archive-v8",hashlib.sha256).digest()


def _capture(database,*,checkpoint,upgrade_policy,manifest_key,root_import_policy,
        root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,max_rows):
    with database.transaction(read_only=True) as conn:
        report=_read(conn,checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
            root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,max_rows)
        schema,platform_acl=_catalog(conn)
        receipt_acl=_fingerprint(_bounded(conn,_ACL.replace("'uai_persistence'","'uai_billing_v20_write'")))
        return dict(source=database.target.database,version=20,major=conn.info.server_version//10000,
            digest=checkpoint["manifest_sha256"],checkpoint_digest=_sha(_canonical(checkpoint)),
            readback_digest=_sha(_canonical(report)),schema_digest=schema,
            upgrade_policy_digest=upgrade_policy.fingerprint(),
            acl_digest=_sha(_canonical([platform_acl,receipt_acl])),sequence_next=_sequence(conn))


def backup_billing_journal(database,destination,key,*,checkpoint,upgrade_policy,manifest_key,
        root_import_policy,root_settlement_policy,root_issuer,root_evidence_key,actor,reviewer,
        import_pins,settlement_pins,tools,writers_fenced=False,consent=False,max_rows=100000):
    """Verify both snapshots and atomically publish a private encrypted archive.

    The trusted CLI must target the same database as the independently
    configured TLS connection. No old ACLs are copied into the dump.
    """
    trust=dict(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,max_rows=max_rows)
    _validate_readback(database,**trust,isolated=writers_fenced,consent=consent)
    try:
        destination=_destination(destination)
        encryption=_archive_key(key)
        before=_capture(database,**trust)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-journal-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_journal(database.target,archive)
            if _capture(database,**trust)!=before:
                raise RecoveryError("v20 journal source changed during backup")
            _seal(archive,sealed,before,encryption,magic=_MAGIC_V8)
            _publish(sealed,destination)
        return dict(before,backed_up=True,restore_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 journal backup rejected or publication outcome unknown") from None


def _verify_metadata(meta,checkpoint,upgrade_policy):
    if (meta["source"]!=upgrade_policy.target.database or meta["digest"]!=checkpoint["manifest_sha256"]
            or meta["checkpoint_digest"]!=_sha(_canonical(checkpoint))
            or meta["upgrade_policy_digest"]!=upgrade_policy.fingerprint()):
        raise RecoveryError("v20 journal archive checkpoint mismatch")


def authenticate_journal_archive(source,key,*,checkpoint,upgrade_policy):
    """Authenticate archive bytes and external checkpoint without invoking tools.

    This is archive inspection, not proof that a restore or a recovery
    release will succeed. No plaintext archive is returned.
    """
    from .postgres_billing_upgrade_approval import BillingUpgradePolicy
    from .postgres_v20_import_journal import _check_checkpoint
    _check_checkpoint(checkpoint)
    if type(upgrade_policy) is not BillingUpgradePolicy:
        raise ValueError("independent original migration policy required")
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-journal-auth-",dir=source.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(source,plain,archive,_archive_key(key),magic=_MAGIC_V8)
        _verify_metadata(meta,checkpoint,upgrade_policy)
        return dict(meta,authenticated=True,restore_authorized=False,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 journal archive authentication rejected") from None
