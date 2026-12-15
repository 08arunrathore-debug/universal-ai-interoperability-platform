"""Read-only independent v20 offline recovery reconciliation.

A clean reference must be built independently from reviewed migrations,
not from the archived source. Success is evidence only; it never releases
historical scopes, grants CONNECT or authorizes runtime activation.
"""
import tempfile
from pathlib import Path

from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import _MAGIC_V6, _open_archive, _private_file
from .postgres_billing_schema_candidate import CANDIDATE, _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_reconciliation import _SCHEMA, _ACL, _bounded, _fingerprint, _schema_fingerprint
from .postgres_v20_offline_archive import _archive_key, _isolate, _snapshot
from .recovery import RecoveryError


def _catalog(conn):
    schema={name:_schema_fingerprint(name,_bounded(conn,query)) for name,query in _SCHEMA.items()}
    acl=_bounded(conn,_ACL)
    if any(not row[2] or row[3].startswith("role:") or row[4].startswith("role:") for row in acl):
        raise RecoveryError("v20 recovery catalog contains nonowner grants")
    return schema,_fingerprint(acl)


def _reference(database,endpoint,major,key,max_rows):
    with database.transaction(read_only=True) as conn:
        _isolate(conn,endpoint,major)
        capture_candidate_connection(conn,key,max_rows)
        # Exact empty inventory, not just an empty projects table.
        for table in _TABLES:
            if table!="uai_persistence.schema_migrations" and conn.execute(
                    "SELECT 1 FROM "+table+" LIMIT 1").fetchone():
                raise RecoveryError("v20 reference must contain no operational or approval rows")
        return _catalog(conn)


def reconcile_offline_v20(restored,reference,source,key,*,endpoint,reference_endpoint,
        policy,manifest_key,isolated=False,max_rows=100000):
    """Reauthenticate the archive and compare exact independently built catalogs.

    Both targets must remain owner-only and externally fenced. No mutation,
    repair, release receipt, credential grant, or migration is performed.
    """
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or type(endpoint) is not NativeEndpoint or type(reference_endpoint) is not NativeEndpoint
            or type(policy) is not BillingUpgradePolicy or isolated is not True
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000
            or len({restored.target.database,reference.target.database,policy.target.database})!=3):
        raise ValueError("three distinct trusted offline v20 targets required")
    try:
        path=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-v20-reconcile-",dir=path.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(path,plain,archive,_archive_key(key),magic=_MAGIC_V6)
        if meta["source"]!=policy.target.database:
            raise RecoveryError("v20 reconciliation archive source mismatch")
        expected_schema,expected_acl=_reference(reference,reference_endpoint,meta["major"],
            manifest_key,max_rows)
        actual=_snapshot(restored,endpoint,policy,manifest_key,max_rows,restored=True)
        if actual!={k:v for k,v in meta.items() if k!="source"}:
            raise RecoveryError("v20 reconciliation archive snapshot mismatch")
        with restored.transaction(read_only=True) as conn:
            _isolate(conn,endpoint,meta["major"])
            capture_candidate_connection(conn,manifest_key,max_rows)
            actual_schema,actual_acl=_catalog(conn)
        if actual_schema!=expected_schema:
            raise RecoveryError("v20 restored schema differs from independent reference")
        if actual_acl!=expected_acl:
            raise RecoveryError("v20 restored ACL differs from independent reference")
        # Repeat both snapshots across independent transactions. Continuous
        # external isolation remains a prerequisite, not something this proves.
        if _reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)!=(expected_schema,expected_acl):
            raise RecoveryError("v20 reference changed during reconciliation")
        if _snapshot(restored,endpoint,policy,manifest_key,max_rows,restored=True)!=actual:
            raise RecoveryError("v20 restored snapshot changed during reconciliation")
        with restored.transaction(read_only=True) as conn:
            _isolate(conn,endpoint,meta["major"])
            # Match the initial snapshot's transaction-local canonical
            # settings (including interval and date formatting). A fresh
            # connection otherwise deparses identical catalog expressions
            # differently. Revalidate the logical manifest in this same
            # transaction as well, rather than relaxing the comparison.
            if capture_candidate_connection(conn,manifest_key,max_rows).digest!=actual["digest"]:
                raise RecoveryError("v20 restored manifest changed during final reconciliation")
            if _catalog(conn)!=(actual_schema,actual_acl):
                raise RecoveryError("v20 restored catalog changed during reconciliation")
        return dict(version=20,source=meta["source"],target=restored.target.database,
            reference=reference.target.database,archive_manifest_sha256=meta["digest"],
            schema_sha256=_sha(_canonical(expected_schema)),acl_sha256=expected_acl,
            receipt_sha256=meta["receipt_digest"],target_migration_sha256=CANDIDATE.digest,
            server_major=meta["major"],sequence_next=meta["sequence_next"],
            reconciled=True,runtime_activated=False,release_authorized=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 offline reconciliation rejected; keep target isolated") from None
