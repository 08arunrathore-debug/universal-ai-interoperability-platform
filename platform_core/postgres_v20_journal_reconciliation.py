"""Independently reconcile an authenticated journal archive on a held target.

The original database identity remains part of historical signed evidence.
The separate clean reference must be built from reviewed migrations, not
from a dump. No mutations, grants, hold removal or release authority.
"""
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_schema_candidate import CANDIDATE, capture_candidate_connection
from .postgres_persistence import PostgresDatabase
from .postgres_v20_import_journal import _inventory_rows
from .postgres_v20_journal_archive import authenticate_journal_archive
from .postgres_v20_journal_readback import _read_evidence, _validate_pins
from .postgres_v20_journal_restore import _restored_snapshot
from .postgres_v20_recovery_reconciliation import _catalog, _reference
from .recovery import RecoveryError


def _capture(database,endpoint,meta,trust,expected_catalog):
    cp=trust["checkpoint"]
    upgrade=trust["upgrade_policy"]
    key=trust["manifest_key"]
    limit=trust["max_rows"]
    with database.transaction(read_only=True) as conn:
        acl=_restored_snapshot(conn,endpoint,meta,cp,upgrade,key,limit)
        manifest=capture_candidate_connection(conn,key,limit)
        if _catalog(conn)!=expected_catalog:
            raise RecoveryError("held journal platform catalog differs from independent reference")
        manifest,approval_keys,initial=_inventory_rows(conn,cp,upgrade,manifest,
            trust["root_import_policy"],trust["root_settlement_policy"],held=True)
        report=_read_evidence(conn,cp,upgrade,key,trust["root_import_policy"],
            trust["root_settlement_policy"],trust["root_issuer"],trust["root_evidence_key"],
            trust["actor"],trust["reviewer"],trust["import_pins"],trust["settlement_pins"],
            manifest,approval_keys,initial,source_database=upgrade.target.database)
        digest=_sha(_canonical(report))
        if digest!=meta["readback_digest"]:
            raise RecoveryError("held journal historical evidence differs from archive")
        return dict(restored_acl_digest=acl,readback_digest=digest,
            verified_operations=report["verified_operations"])


def reconcile_billing_journal(restored,reference,source,key,*,endpoint,reference_endpoint,
        checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,
        isolated=False,consent=False,max_rows=100000):
    """Return verification commitments only; historical billing cannot be activated."""
    trust=dict(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,max_rows=max_rows)
    _validate_pins(**trust,isolated=isolated,consent=consent)
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or type(endpoint) is not NativeEndpoint or type(reference_endpoint) is not NativeEndpoint
            or len({restored.target.database,reference.target.database,upgrade_policy.target.database})!=3):
        raise ValueError("three distinct pinned journal recovery database identities required")
    try:
        meta=authenticate_journal_archive(source,key,checkpoint=checkpoint,upgrade_policy=upgrade_policy)
        expected=_reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)
        actual=_capture(restored,endpoint,meta,trust,expected)
        if _reference(reference,reference_endpoint,meta["major"],manifest_key,max_rows)!=expected:
            raise RecoveryError("journal reference changed during reconciliation")
        if _capture(restored,endpoint,meta,trust,expected)!=actual:
            raise RecoveryError("held journal changed during reconciliation")
        return dict(source=upgrade_policy.target.database,target=restored.target.database,
            reference=reference.target.database,version=20,server_major=meta["major"],
            manifest_sha256=meta["digest"],checkpoint_sha256=meta["checkpoint_digest"],
            schema_sha256=meta["schema_digest"],receipt_catalog_sha256=checkpoint["catalog_sha256"],
            reference_acl_sha256=expected[1],migration_sha256=CANDIDATE.digest,
            sequence_next=meta["sequence_next"],**actual,held=True,reconciled=True,
            release_authorized=False,runtime_activated=False,payment_performed=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("journal reconciliation rejected; keep target held and isolated") from None
