"""Owner-only reviewed release rehearsal for archived supervisor lease scopes.

No runtime role, CONNECT grant, production activation or historical replay.
The ordinary v18/v19 release and deployment inventory do not accept this profile.
"""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .postgres_backup import _check_isolated_connection, _private_file
from .postgres_fence_backup import _hold_present, _verify_hold
from .postgres_persistence import LOCK_KEY, PostgresDatabase, SchemaMigrator
from .postgres_recovery_quarantine import _quarantine, _verify_fence
from .postgres_recovery_release import (
    ReleaseEvidence, _SCOPED, _create_release_sidecar, _install_guards, _verify_release_inventory,
)
from .postgres_recovery_verification import RecoveryManifest, _capture_rows
from .postgres_supervisor_lease_archive import (
    _archive_keys, _assert_checkpoint, _check_held_acl, _decode, _schema_digest,
    _sequence_next, _snapshot_connection, _validate,
)
from .postgres_supervisor_lease_candidate import CANDIDATE, _TABLE
from .postgres_supervisor_lease_profile import _TABLES, _inventory
from .recovery import RecoveryError

_LEASE_SCOPED = tuple(sorted((*_SCOPED, _TABLE)))


def _receipt(key, source, target, reference, expected, evidence):
    payload = [source,target,reference,expected.logical.candidate_digest,
               expected.logical.server_major,expected.logical.digest,expected.schema_digest,
               expected.sequence_next,evidence.operator,evidence.reviewer,
               evidence.old_hosts_fenced,evidence.external_effects_reconciled,
               evidence.identity_and_credentials_rotated]
    return hmac.new(key,b"uai-lease-release-v1\0"+json.dumps(payload,separators=(",",":"),
        ensure_ascii=True).encode("ascii"),hashlib.sha256).hexdigest()


def _reference(reference, key, expected, max_rows):
    """Require an independently created EMPTY candidate; no archived data."""
    with reference.transaction(read_only=True) as conn:
        observed = _snapshot_connection(conn,key,max_rows)
        if (observed.logical.server_major != expected.logical.server_major
                or not hmac.compare_digest(observed.schema_digest,expected.schema_digest)
                or observed.sequence_next != 1):
            raise RecoveryError("independent lease reference schema mismatch")
        for table in _TABLES:
            if table != "uai_persistence.schema_migrations" and conn.execute(
                    "SELECT 1 FROM "+table+" LIMIT 1").fetchone():
                raise RecoveryError("independent lease reference must be empty")


def _lease_rows(conn,key,max_rows):
    return _capture_rows(conn,18,key,max_rows,(_TABLE,)).digest


def _postcheck(conn, *, expected, key, receipt, lease_rows, evidence, max_rows, held):
    _check_isolated_connection(conn,expected.logical.server_major,require_empty=False)
    if held:
        _verify_hold(conn)
    elif _hold_present(conn):
        raise RecoveryError("lease release hold still present")
    if SchemaMigrator._ledger(conn)!=18:
        raise RecoveryError("lease release ledger changed")
    _inventory(conn,True)
    _check_held_acl(conn)
    _verify_fence(conn)
    count=_verify_release_inventory(conn,_LEASE_SCOPED)
    row=conn.execute("""SELECT manifest_digest,operator,reviewer,hosts_digest,effects_digest,
        credentials_digest,lease_candidate_digest FROM uai_recovery_fence.release_receipt
        WHERE singleton=1""").fetchone()
    if row != (receipt,evidence.operator,evidence.reviewer,evidence.old_hosts_fenced,
               evidence.external_effects_reconciled,evidence.identity_and_credentials_rotated,
               CANDIDATE.digest):
        raise RecoveryError("lease-specific release receipt mismatch")
    if not hmac.compare_digest(_lease_rows(conn,key,max_rows),lease_rows):
        raise RecoveryError("historical lease history changed during release")
    logical=_capture_rows(conn,18,key,max_rows,_TABLES)
    return (count,logical.digest,_schema_digest(conn,key),_sequence_next(conn))


def release_lease_rehearsal(restored,reference,source,key,evidence,*,isolated=False,
                            consent=False,max_rows=100000):
    """Authenticate, reconcile, quarantine and fence in one owner transaction.

    Evidence digests attest to independently reviewed external records, not
    proof of their contents. The hold is removed only after every historical
    scope (including the lease table) is denied and guarded. No connection or
    grant authority is returned; the candidate remains unsupported at runtime.
    """
    _validate(restored,isolated,max_rows)
    if (not isinstance(reference,PostgresDatabase) or type(evidence) is not ReleaseEvidence
            or consent is not True or restored.target.database==reference.target.database):
        raise ValueError("distinct clean reference, independent release evidence and consent required")
    encryption,manifest_key=_archive_keys(key)
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-lease-release-",dir=source.parent) as tmp:
            name,expected=_decode(source,_private_file(Path(tmp)/"plain"),
                                  _private_file(Path(tmp)/"archive"),encryption)
        if len({name,restored.target.database,reference.target.database})!=3:
            raise RecoveryError("release requires distinct source, target and reference")
        _reference(reference,manifest_key,expected,max_rows)
        receipt=_receipt(manifest_key,name,restored.target.database,reference.target.database,
                         expected,evidence)
        with restored.transaction() as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _assert_checkpoint(_snapshot_connection(conn,manifest_key,max_rows,held=True),expected)
            original_leases=_lease_rows(conn,manifest_key,max_rows)
            report=_quarantine(conn,RecoveryManifest(18,expected.logical.server_major,
                                                     expected.logical.digest))
            _verify_fence(conn)
            _create_release_sidecar(conn,RecoveryManifest(18,expected.logical.server_major,receipt),evidence)
            # Mark the distinct inventory so this cannot masquerade as an ordinary v18 release.
            conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt
                ADD COLUMN lease_candidate_digest text""")
            conn.execute("""UPDATE uai_recovery_fence.release_receipt
                SET lease_candidate_digest=%s WHERE singleton=1""",(CANDIDATE.digest,))
            conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt
                ALTER COLUMN lease_candidate_digest SET NOT NULL""")
            _install_guards(conn,_LEASE_SCOPED)
            checked=_postcheck(conn,expected=expected,key=manifest_key,receipt=receipt,
                lease_rows=original_leases,evidence=evidence,max_rows=max_rows,held=True)
            conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
            final=_postcheck(conn,expected=expected,key=manifest_key,receipt=receipt,
                lease_rows=original_leases,evidence=evidence,max_rows=max_rows,held=False)
            if checked!=final:
                raise RecoveryError("lease release changed while removing hold")
        with restored.transaction(read_only=True) as conn:
            committed=_postcheck(conn,expected=expected,key=manifest_key,receipt=receipt,
                lease_rows=original_leases,evidence=evidence,max_rows=max_rows,held=False)
            if committed!=final:
                raise RecoveryError("lease release postcommit checkpoint changed")
        return {**report,"receipt":receipt,"guarded_tables":committed[0],
            "hold_removed":True,"postcommit_verified":True,"historical_projects_released":False,
            "runtime_grants_allowed":False,"connect_granted":False,"activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("lease recovery release failed or outcome unknown; keep target isolated") from None
