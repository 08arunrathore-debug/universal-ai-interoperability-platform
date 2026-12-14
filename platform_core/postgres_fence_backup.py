"""Version-2 encrypted archives including the permanent recovery fence.

A restored release-gated database is held offline. Old release evidence does
not authorize the new target. No release-hold removal or CONNECT grants.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .postgres_backup import (
    _keys, _MAGIC_V2, _seal, _open_archive, _private_file, _check_isolated_connection,
)
from .postgres_persistence import PostgresDatabase, LOCK_KEY
from .postgres_recovery_release import _verify_release_gate
from .postgres_recovery_reconciliation import _SCHEMA, _ACL, _bounded, _schema_fingerprint
from .postgres_recovery_verification import capture_manifest, verify_manifest, RecoveryManifest
from .recovery import RecoveryError, _destination, _publish

_HOLD = "uai_recovery_hold"


@dataclass(frozen=True)
class FenceManifest:
    platform: RecoveryManifest
    fence_digest: str


def _v2_keys(key):
    # Keep the original archive key domains distinct from v2.
    encryption, manifest = _keys(key)
    return (hmac.new(encryption,b"uai-pg-archive-v2",hashlib.sha256).digest(),
            hmac.new(manifest,b"uai-pg-platform-v2",hashlib.sha256).digest(),
            hmac.new(manifest,b"uai-pg-fence-v2",hashlib.sha256).digest())


def _hold_present(conn):
    row=conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(_HOLD,)).fetchone()
    if not row:
        raise RecoveryError("restore hold inspection unavailable")
    return row[0] is not None


def _verify_hold(conn):
    row=conn.execute("""SELECT n.nspowner=(SELECT oid FROM pg_catalog.pg_roles
        WHERE rolname=current_user), NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(coalesce(n.nspacl,
            pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
        FROM pg_catalog.pg_namespace n WHERE n.nspname=%s""",(_HOLD,)).fetchone()
    if tuple(row or ())!=(True,True):
        raise RecoveryError("offline restore hold missing or changed")


def _fence_digest(database, *, key, held=False, max_rows=100000):
    with database.transaction(read_only=True) as conn:
        return _fence_digest_connection(conn,key=key,held=held,max_rows=max_rows)


def _fence_digest_connection(conn, *, key, held=False, max_rows=100000):
    conn.execute("SET LOCAL row_security = off")
    if held:
        _verify_hold(conn)
    elif _hold_present(conn):
        raise RecoveryError("held restore cannot be backed up as a released source")
    _verify_release_gate(conn)
    return _hash_fence_inventory(conn, key=key, max_rows=max_rows,
                                 domain=b"uai-pg-fence-manifest-v2\0")


def _hash_fence_inventory(conn, *, key, max_rows, domain):
    """Hash reviewed sidecar rows, catalog definitions and audit sequence state."""
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    digest=hmac.new(key,domain,hashlib.sha256)
    # Exact owner-only sidecar rows, including immutable receipt and scope keys.
    remaining=max_rows
    for table in ("historical_projects","release_receipt"):
        rows=conn.execute(
            "SELECT pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.to_jsonb(t)::text,'UTF8'))"
            " AS row_digest FROM uai_recovery_fence."+table+" t ORDER BY row_digest LIMIT %s",
            (remaining+1,)).fetchall()
        if not rows or len(rows)>remaining:
            raise RecoveryError("invalid fence row inventory or bound")
        digest.update(table.encode("ascii")+b"\0"+len(rows).to_bytes(8,"big"))
        for row in rows:
            if len(row)!=1 or not isinstance(row[0],(bytes,memoryview)) or len(row[0])!=32:
                raise RecoveryError("invalid fence row digest")
            digest.update(row[0])
        remaining-=len(rows)
    # Include platform catalog fingerprints (including ALWAYS trigger
    # definitions) and non-consuming sequence state. ACLs are deliberately
    # omitted by pg_dump; gate ACL checks and hold are verified separately.
    schema={name:_schema_fingerprint(name,_bounded(conn,sql))
            for name,sql in _SCHEMA.items()}
    sidecar_schema={name:_schema_fingerprint(name,_bounded(conn,sql.replace(
        "'uai_persistence'","'uai_recovery_fence'"))) for name,sql in _SCHEMA.items()}
    seq=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
    highest=conn.execute("SELECT coalesce(max(seq),0) FROM uai_persistence.audit_events").fetchone()
    config=conn.execute("""SELECT seqincrement,seqmax,seqmin,seqcycle,seqcache
        FROM pg_catalog.pg_sequence WHERE seqrelid=
        'uai_persistence.audit_events_seq_seq'::regclass""").fetchone()
    if (not seq or not highest or not config or config[0]!=1 or config[2]!=1
            or config[3] or config[4]!=1 or type(seq[0]) is not int
            or type(seq[1]) is not bool or type(highest[0]) is not int
            or not highest[0]<seq[0]+int(seq[1])<=config[1]):
        raise RecoveryError("unsafe audit sequence state")
    digest.update(json.dumps({"schema":schema,"sidecar_schema":sidecar_schema,"sequence":list(seq)},
        sort_keys=True,separators=(",",":")).encode("ascii"))
    return digest.hexdigest()


def _capture(database, platform_key, fence_key, *, held=False, max_rows=100000):
    platform=capture_manifest(database,expected_version=18,key=platform_key,max_rows=max_rows)
    fence=_fence_digest(database,key=fence_key,held=held,max_rows=max_rows)
    return FenceManifest(platform,fence)


def _verify(database, expected, platform_key, fence_key, *, held=False, max_rows=100000):
    verify_manifest(database,expected.platform,key=platform_key,max_rows=max_rows)
    actual=_fence_digest(database,key=fence_key,held=held,max_rows=max_rows)
    if not hmac.compare_digest(actual,expected.fence_digest):
        raise RecoveryError("recovery fence manifest mismatch")


def backup_fenced(database, destination, key, *, tools, writers_fenced=False, max_rows=100000):
    """Archive a v18 release-gated source, with no ACLs or external credentials."""
    if not isinstance(database,PostgresDatabase) or writers_fenced is not True:
        raise ValueError("trusted source and explicit writer/DDL/sequence fencing required")
    encryption,platform_key,fence_key=_v2_keys(key)
    try:
        destination=_destination(destination)
        before=_capture(database,platform_key,fence_key,max_rows=max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-pg-fence-backup-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_fenced(database.target,archive)
            _verify(database,before,platform_key,fence_key,max_rows=max_rows)
            _seal(archive,sealed,{"source":database.target.database,
                "version":before.platform.version,"major":before.platform.server_major,
                "digest":before.platform.digest,"fence_digest":before.fence_digest},
                encryption,magic=_MAGIC_V2)
            _publish(sealed,destination)
        return before
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fence-aware backup failed or publication outcome unknown") from None


def _install_hold(database, source_name, major):
    if database.target.database==source_name:
        raise RecoveryError("restore requires a distinct database name")
    # Commit the hold BEFORE invoking the archive tool; it survives a failed
    # or uncertain pg_restore. No implicit cleanup or retry.
    with database.transaction() as conn:
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        _check_isolated_connection(conn,major,require_empty=True)
        conn.execute("CREATE SCHEMA uai_recovery_hold")
        conn.execute("REVOKE ALL ON SCHEMA uai_recovery_hold FROM PUBLIC")
        _verify_hold(conn)


def _restore_private_acl(database, major):
    # --no-privileges restores default PUBLIC EXECUTE. Revoke the two known
    # security-sensitive functions, never copy original runtime grants.
    with database.transaction() as conn:
        _check_isolated_connection(conn,major,require_empty=False)
        _verify_hold(conn)
        conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
        conn.execute("REVOKE ALL ON FUNCTION uai_recovery_fence.guard_historical() FROM PUBLIC")
        _verify_release_gate(conn)
        acl=_bounded(conn,_ACL)
        if any(r[3].startswith("role:") or r[4].startswith("role:") or not r[2] for r in acl):
            raise RecoveryError("restored platform has unexpected nonowner grants")


def restore_fenced(database, source, key, *, tools, isolated=False, max_rows=100000):
    """Authenticate and restore once. Result remains under durable offline hold.

    A new independently reviewed recovery release is required for every scope.
    A valid old release receipt is NOT authorization to reactivate this target.
    """
    if not isinstance(database,PostgresDatabase) or isolated is not True:
        raise ValueError("trusted isolated restore target required")
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    encryption,platform_key,fence_key=_v2_keys(key)
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-fence-restore-",dir=source.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(source,plain,archive,encryption,magic=_MAGIC_V2)
            expected=FenceManifest(RecoveryManifest(meta["version"],meta["major"],meta["digest"]),
                                   meta["fence_digest"])
            _install_hold(database,meta["source"],expected.platform.server_major)
            tools.restore(database.target,archive)
            _restore_private_acl(database,expected.platform.server_major)
            _verify(database,expected,platform_key,fence_key,held=True,max_rows=max_rows)
        return {"manifest":expected,"verified":True,"held":True,
                "activation_allowed":False,"runtime_grants_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("fence-aware restore failed or outcome unknown; keep target isolated") from None
