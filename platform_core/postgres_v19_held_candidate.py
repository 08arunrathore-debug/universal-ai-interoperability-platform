"""Staged v19 held recovery transaction; not a public release API.

The caller owns isolation, transaction rollback/commit and independently
verified external evidence. No production deployment or runtime grants.
"""
import hashlib
import hmac
import json
import re

from .postgres_backup import _check_isolated_connection
from .postgres_fence_backup import (
    FenceManifest, _hash_fence_inventory, _verify_hold, _hold_present,
)
from .postgres_held_recovery_release import (
    _verify_reference, _freeze_all, _verify_all_scopes_fenced,
)
from .postgres_persistence import PostgresDatabase, PostgresTarget, LOCK_KEY
from .postgres_recovery_quarantine import _verify_fence, _counts
from .postgres_recovery_reconciliation import _snapshot_connection
from .postgres_recovery_release import ReleaseEvidence
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_recovery_candidate import (
    _verify_candidate_schema, _capture_candidate_connection,
)
from .postgres_v19_fence_candidate import _verify_candidate_gate
from .recovery import RecoveryError


def _candidate_fence_digest(conn, *, key, held, max_rows):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("32-byte candidate fence key required")
    conn.execute("SET LOCAL row_security = off")
    if held:
        _verify_hold(conn)
    elif _hold_present(conn):
        raise RecoveryError("candidate recovery hold present")
    _verify_candidate_gate(conn)
    return _hash_fence_inventory(conn, key=key, max_rows=max_rows,
                                 domain=b"uai-pg-fence-manifest-v19\0")


def _candidate_reference(reference):
    """Snapshot an independently migrated, empty, owner-only candidate."""
    if not isinstance(reference, PostgresDatabase):
        raise TypeError("candidate reference database required")
    with reference.transaction(read_only=True) as conn:
        major = conn.info.server_version // 10000
        _check_isolated_connection(conn, major, require_empty=False)
        _verify_candidate_schema(conn)
        if _hold_present(conn) or conn.execute(
                "SELECT pg_catalog.to_regnamespace('uai_recovery_fence')").fetchone() != (None,):
            raise RecoveryError("candidate reference must not have recovery sidecars")
        return {**_snapshot_connection(conn, reference=True, major=major),
                "reference_database":reference.target.database}


def _candidate_receipt(conn, evidence, manifest, source, target, key):
    prior = conn.execute("""SELECT manifest_digest,operator,reviewer,hosts_digest,
        effects_digest,credentials_digest,schema_version
        FROM uai_recovery_fence.release_receipt WHERE singleton=1""").fetchone()
    if not prior or prior[-1] != 19:
        raise RecoveryError("previous v19 release receipt missing")
    fresh = (evidence.old_hosts_fenced, evidence.external_effects_reconciled,
             evidence.identity_and_credentials_rotated)
    if any(a == b for a,b in zip(fresh, prior[3:6])):
        raise RecoveryError("fresh target-specific evidence required")
    body = json.dumps([19,source,target,manifest.platform.digest,
        manifest.fence_digest,list(prior),evidence.operator,evidence.reviewer,*fresh],
        ensure_ascii=True,separators=(",",":")).encode("ascii")
    return hmac.new(key,b"uai-held-release-v19\0"+body,hashlib.sha256).hexdigest()


def _release_candidate_transaction(conn, *, manifest, platform_key, fence_key,
                                   evidence, expected, source, target,
                                   max_rows=100000):
    """Rehearse one held release inside an isolated caller-owned transaction.

    The current production v18 entry points cannot invoke this helper.
    Return verification evidence, not authorization to connect runtime roles.
    """
    if (type(manifest) is not FenceManifest
            or type(manifest.platform) is not RecoveryManifest
            or type(manifest.platform.version) is not int
            or manifest.platform.version != 19
            or type(manifest.platform.server_major) is not int
            or type(evidence) is not ReleaseEvidence
            or type(expected) is not dict
            or not isinstance(expected.get("reference_database"), str)
            or len({source,target,expected["reference_database"]}) != 3
            or type(max_rows) is not int or not 1 <= max_rows <= 1000000
            or any(type(k) is not bytes or len(k) != 32 for k in (platform_key,fence_key))
            or any(not isinstance(d,str) or not re.fullmatch(r"[0-9a-f]{64}",d)
                   for d in (manifest.platform.digest,manifest.fence_digest))):
        raise ValueError("authenticated isolated v19 recovery inputs required")
    PostgresTarget(source,"owner")
    PostgresTarget(target,"owner")
    PostgresTarget(expected["reference_database"],"owner")
    if conn.execute("SELECT pg_catalog.current_database()").fetchone() != (target,):
        raise RecoveryError("candidate recovery target identity mismatch")
    conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (LOCK_KEY,))
    _check_isolated_connection(conn, manifest.platform.server_major, require_empty=False)
    _verify_hold(conn)
    observed = _capture_candidate_connection(conn, platform_key, max_rows)
    if (observed.server_major != manifest.platform.server_major
            or not hmac.compare_digest(observed.digest,manifest.platform.digest)):
        raise RecoveryError("candidate held platform manifest mismatch")
    actual = _candidate_fence_digest(conn,key=fence_key,held=True,max_rows=max_rows)
    if not hmac.compare_digest(actual,manifest.fence_digest):
        raise RecoveryError("candidate held fence manifest mismatch")
    _verify_reference(conn,expected,manifest.platform.server_major)
    receipt = _candidate_receipt(conn,evidence,manifest,source,target,fence_key)
    report = _freeze_all(conn,manifest,max_rows)
    conn.execute("""UPDATE uai_recovery_fence.release_receipt SET
        manifest_digest=%s,operator=%s,reviewer=%s,hosts_digest=%s,
        effects_digest=%s,credentials_digest=%s WHERE singleton=1 AND schema_version=19""",
        (receipt,evidence.operator,evidence.reviewer,evidence.old_hosts_fenced,
         evidence.external_effects_reconciled,evidence.identity_and_credentials_rotated))
    _verify_fence(conn)
    count = _verify_candidate_gate(conn)
    _verify_all_scopes_fenced(conn,max_rows)
    report.update(_counts(conn))
    conn.execute("DROP SCHEMA uai_recovery_hold RESTRICT")
    if _hold_present(conn):
        raise RecoveryError("candidate hold removal failed")
    committed = _capture_candidate_connection(conn,platform_key,max_rows)
    fence = _candidate_fence_digest(conn,key=fence_key,held=False,max_rows=max_rows)
    return {**report,"guarded_tables":count,"receipt":receipt,
            "manifest":FenceManifest(committed,fence),
            "historical_projects_released":False,"runtime_grants_allowed":False,
            "connect_granted":False,"production_activated":False}
