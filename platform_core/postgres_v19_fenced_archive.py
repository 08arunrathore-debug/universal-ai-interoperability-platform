"""Staged v19 fence-aware archive workflow, not wired to production entry points.

Operator must maintain independent source fencing, target isolation and
trusted archive tools. No runtime grants, deployment or automatic retry.
"""
import hashlib
import hmac
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .postgres_backup import (
    _keys, _MAGIC_V3, _seal, _open_archive, _private_file, _check_isolated_connection,
)
from .postgres_fence_backup import FenceManifest, _install_hold, _verify_hold, _hold_present
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_quarantine import _verify_fence
from .postgres_recovery_reconciliation import _ACL, _bounded
from .postgres_recovery_release import ReleaseEvidence
from .postgres_held_recovery_release import _verify_all_scopes_fenced
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_fence_candidate import _verify_candidate_gate
from .postgres_v19_held_candidate import (
    _candidate_fence_digest, _candidate_reference, _release_candidate_transaction,
)
from .postgres_v19_recovery_candidate import _capture_candidate_connection
from .recovery import RecoveryError, _destination, _publish


def _v3_keys(key):
    encryption, manifest = _keys(key)
    return (hmac.new(encryption,b"uai-pg-archive-v3",hashlib.sha256).digest(),
            hmac.new(manifest,b"uai-pg-platform-v3",hashlib.sha256).digest(),
            hmac.new(manifest,b"uai-pg-fence-v3",hashlib.sha256).digest())


def _validate(database, flag, max_rows):
    if not isinstance(database,PostgresDatabase) or flag is not True:
        raise ValueError("trusted isolated database and explicit operator consent required")
    if type(max_rows) is not int or not 1 <= max_rows <= 1000000:
        raise ValueError("bounded row limit required")


def _snapshot(conn, platform_key, fence_key, *, held, max_rows):
    platform = _capture_candidate_connection(conn,platform_key,max_rows)
    fence = _candidate_fence_digest(conn,key=fence_key,held=held,max_rows=max_rows)
    return FenceManifest(platform,fence)


def _assert_manifest(actual, expected):
    if (actual.platform.version != expected.platform.version
            or actual.platform.server_major != expected.platform.server_major
            or not hmac.compare_digest(actual.platform.digest,expected.platform.digest)
            or not hmac.compare_digest(actual.fence_digest,expected.fence_digest)):
        raise RecoveryError("candidate archive manifest mismatch")


def _capture(database, platform_key, fence_key, *, held, max_rows):
    with database.transaction(read_only=True) as conn:
        _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
        for sidecar in ("uai_recovery_promotion","uai_recovery_activation"):
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(sidecar,)).fetchone()!=(None,):
                raise RecoveryError("prepared promotion cannot be archived by this format")
        return _snapshot(conn,platform_key,fence_key,held=held,max_rows=max_rows)


def _decode(source, plain, archive, encryption):
    meta = _open_archive(source,plain,archive,encryption,magic=_MAGIC_V3)
    return meta["source"], FenceManifest(
        RecoveryManifest(meta["version"],meta["major"],meta["digest"]),meta["fence_digest"])


def _backup_candidate(database, destination, key, *, tools, writers_fenced=False,
                      max_rows=100000):
    """Seal the complete candidate platform and fence in one authenticated archive."""
    _validate(database,writers_fenced,max_rows)
    encryption,platform_key,fence_key = _v3_keys(key)
    try:
        destination = _destination(destination)
        before = _capture(database,platform_key,fence_key,held=False,max_rows=max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-backup-",dir=destination.parent) as tmp:
            archive = _private_file(Path(tmp)/"archive")
            sealed = _private_file(Path(tmp)/"sealed")
            tools.dump_fenced(database.target,archive)
            _assert_manifest(_capture(database,platform_key,fence_key,held=False,max_rows=max_rows),before)
            _seal(archive,sealed,{"source":database.target.database,"version":19,
                "major":before.platform.server_major,"digest":before.platform.digest,
                "fence_digest":before.fence_digest},encryption,magic=_MAGIC_V3)
            _publish(sealed,destination)
        return before
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("candidate fenced backup failed or outcome unknown") from None


def _restore_acl(database, major):
    with database.transaction() as conn:
        _check_isolated_connection(conn,major,require_empty=False)
        _verify_hold(conn)
        conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
        conn.execute("REVOKE ALL ON FUNCTION uai_recovery_fence.guard_historical() FROM PUBLIC")
        _verify_candidate_gate(conn)
        acl = _bounded(conn,_ACL)
        if any(r[3].startswith("role:") or r[4].startswith("role:") or not r[2] for r in acl):
            raise RecoveryError("candidate restore has unexpected nonowner grants")


def _restore_candidate(database, source, key, *, tools, isolated=False, max_rows=100000):
    """Authenticate first; commit an offline hold before invoking pg_restore."""
    _validate(database,isolated,max_rows)
    encryption,platform_key,fence_key = _v3_keys(key)
    try:
        source = _existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-restore-",dir=source.parent) as tmp:
            plain = _private_file(Path(tmp)/"plain")
            archive = _private_file(Path(tmp)/"archive")
            source_name,expected = _decode(source,plain,archive,encryption)
            _install_hold(database,source_name,expected.platform.server_major)
            tools.restore(database.target,archive)
            _restore_acl(database,expected.platform.server_major)
            _assert_manifest(_capture(database,platform_key,fence_key,held=True,max_rows=max_rows),expected)
        return {"manifest":expected,"verified":True,"held":True,
                "activation_allowed":False,"runtime_grants_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("candidate restore failed or outcome unknown; keep target isolated") from None


def _release_candidate(restored, reference, source, key, evidence, *,
                       isolated=False, consent=False, max_rows=100000):
    """Verify the original authenticated archive and independently check the commit.

    No grant or CONNECT changes. A postcommit error is ambiguous and must
    never be treated as authorization to retry or activate the target.
    """
    _validate(restored,isolated,max_rows)
    if consent is not True or type(evidence) is not ReleaseEvidence:
        raise ValueError("fresh independent evidence and explicit release consent required")
    encryption,platform_key,fence_key = _v3_keys(key)
    try:
        source = _existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-release-",dir=source.parent) as tmp:
            plain = _private_file(Path(tmp)/"plain")
            archive = _private_file(Path(tmp)/"archive")
            source_name,manifest = _decode(source,plain,archive,encryption)
        expected = _candidate_reference(reference)
        with restored.transaction() as conn:
            report = _release_candidate_transaction(conn,manifest=manifest,
                platform_key=platform_key,fence_key=fence_key,evidence=evidence,
                expected=expected,source=source_name,target=restored.target.database,max_rows=max_rows)
        with restored.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,manifest.platform.server_major,require_empty=False)
            if _hold_present(conn):
                raise RecoveryError("candidate postcommit hold remains")
            _verify_fence(conn)
            if _verify_candidate_gate(conn)!=report["guarded_tables"]:
                raise RecoveryError("candidate postcommit guard inventory mismatch")
            _verify_all_scopes_fenced(conn,max_rows)
            _assert_manifest(_snapshot(conn,platform_key,fence_key,held=False,max_rows=max_rows),
                             report["manifest"])
            receipt = conn.execute("""SELECT manifest_digest FROM uai_recovery_fence.release_receipt
                WHERE singleton=1""").fetchone()
            if not receipt or not hmac.compare_digest(receipt[0],report["receipt"]):
                raise RecoveryError("candidate postcommit receipt mismatch")
        return {**report,"hold_removed":True,"postcommit_verified":True,
                "runtime_grants_allowed":False,"production_activated":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("candidate held release failed or outcome unknown; keep target isolated") from None
