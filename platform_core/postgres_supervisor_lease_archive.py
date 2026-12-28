"""Encrypted, owner-only lease rehearsal archive; no recovery release authority."""
from dataclasses import dataclass
import hashlib
import hmac
import json
from pathlib import Path
import tempfile

from .identity_cli import _existing_private_path
from .postgres_backup import (
    _MAGIC_LEASE, _check_isolated_connection, _keys, _open_archive, _private_file, _seal,
)
from .postgres_fence_backup import _install_hold
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded, _schema_fingerprint
from .postgres_supervisor_lease_candidate import CANDIDATE
from .postgres_supervisor_lease_profile import LeaseRehearsalManifest, _capture_lease_connection
from .recovery import RecoveryError, _destination, _publish


@dataclass(frozen=True)
class LeaseArchiveCheckpoint:
    logical: LeaseRehearsalManifest
    schema_digest: str
    sequence_next: int


def _archive_keys(key):
    encryption, manifest = _keys(key)
    return (hmac.new(encryption,b"uai-supervisor-lease-archive-v1",hashlib.sha256).digest(),
            hmac.new(manifest,b"uai-supervisor-lease-checkpoint-v1",hashlib.sha256).digest())


def _validate(database, flag, max_rows):
    if not isinstance(database, PostgresDatabase) or flag is not True:
        raise ValueError("explicit isolated owner database and consent required")
    if type(max_rows) is not int or not 1 <= max_rows <= 1000000:
        raise ValueError("bounded row limit required")


def _sequence_next(conn):
    config=conn.execute("""SELECT seqincrement,seqmin,seqmax,seqcycle,seqcache
        FROM pg_catalog.pg_sequence WHERE seqrelid='uai_persistence.audit_events_seq_seq'::regclass""").fetchone()
    last,called=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
    greatest=conn.execute("SELECT coalesce(max(seq),0) FROM uai_persistence.audit_events").fetchone()[0]
    if (not config or config[0]!=1 or config[1]!=1 or config[3] or config[4]!=1
            or type(last) is not int or type(called) is not bool or type(greatest) is not int
            or not 1<=last+int(called)<=config[2] or last+int(called)<=greatest):
        raise RecoveryError("unsafe audit sequence checkpoint")
    return last+int(called)


def _check_held_acl(conn):
    # PUBLIC's default type USAGE and database TEMP privilege carry no
    # table, routine, schema or CONNECT authority. All other nonowner grants
    # are forbidden on the held target, including column/default grants.
    for kind,_,owner,grantee,grantor,privilege,grantable in _bounded(conn,_ACL):
        if (not owner or grantor!="owner" or grantee.startswith("role:")
                or (grantee=="public" and ((kind,privilege) not in
                    (("type","USAGE"),("database","TEMPORARY")) or grantable))):
            raise RecoveryError("held lease restore has unexpected platform privileges")


def _schema_digest(conn,key):
    schema={name:_schema_fingerprint(name,_bounded(conn,query)) for name,query in _SCHEMA.items()}
    return hmac.new(key,json.dumps(schema,sort_keys=True,separators=(",",":")).encode("ascii"),
                    hashlib.sha256).hexdigest()


def _snapshot_connection(conn,key,max_rows,*,held=False):
    major=conn.info.server_version//10000
    _check_isolated_connection(conn,major,require_empty=False)
    logical=_capture_lease_connection(conn,key,max_rows,held=held)
    if held:
        _check_held_acl(conn)
    return LeaseArchiveCheckpoint(logical,_schema_digest(conn,key),_sequence_next(conn))


def _snapshot(database,key,max_rows,*,held=False):
    with database.transaction(read_only=True) as conn:
        return _snapshot_connection(conn,key,max_rows,held=held)


def _metadata(source, checkpoint):
    return {"source":source, "version":18, "major":checkpoint.logical.server_major,
            "digest":checkpoint.logical.digest, "candidate_digest":checkpoint.logical.candidate_digest,
            "schema_digest":checkpoint.schema_digest, "sequence_next":checkpoint.sequence_next}


def _decode(source,plain,archive,encryption):
    meta=_open_archive(source,plain,archive,encryption,magic=_MAGIC_LEASE)
    if meta["candidate_digest"]!=CANDIDATE.digest:
        raise RecoveryError("lease candidate archive DDL pin mismatch")
    return meta["source"], LeaseArchiveCheckpoint(
        LeaseRehearsalManifest(meta["candidate_digest"],meta["major"],meta["digest"]),
        meta["schema_digest"],meta["sequence_next"])


def _assert_checkpoint(observed, expected):
    if (observed.logical.server_major!=expected.logical.server_major
            or observed.logical.candidate_digest!=expected.logical.candidate_digest
            or observed.sequence_next!=expected.sequence_next
            or not hmac.compare_digest(observed.logical.digest, expected.logical.digest)
            or not hmac.compare_digest(observed.schema_digest, expected.schema_digest)):
        raise RecoveryError("lease archive checkpoint mismatch")


def backup_lease_archive(database,destination,key,*,tools,writers_fenced=False,max_rows=100000):
    """Archive only terminal lease histories from an owner-only fenced source."""
    _validate(database,writers_fenced,max_rows)
    encryption,manifest_key=_archive_keys(key)
    try:
        destination=_destination(destination)
        before=_snapshot(database,manifest_key,max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-lease-archive-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            # v18 schema dump includes the isolated lease table; no ACLs.
            tools.dump(database.target,archive,18)
            _assert_checkpoint(_snapshot(database,manifest_key,max_rows),before)
            _seal(archive,sealed,_metadata(database.target.database,before),encryption,magic=_MAGIC_LEASE)
            _publish(sealed,destination)
        return before
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("lease archive backup rejected or outcome unknown") from None


def _sanitize_restored_acl(database,major):
    from .postgres_fence_backup import _verify_hold
    with database.transaction() as conn:
        _check_isolated_connection(conn,major,require_empty=False)
        _verify_hold(conn)
        # Restore omitted ACLs; never reissue original runtime roles.
        conn.execute("REVOKE ALL ON SCHEMA uai_persistence FROM PUBLIC")
        conn.execute("REVOKE ALL ON ALL TABLES IN SCHEMA uai_persistence FROM PUBLIC")
        conn.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA uai_persistence FROM PUBLIC")
        conn.execute("REVOKE ALL ON ALL FUNCTIONS IN SCHEMA uai_persistence FROM PUBLIC")
        _check_held_acl(conn)


def restore_lease_archive(database,source,key,*,tools,isolated=False,max_rows=100000):
    """Authenticate before DDL; commit hold before pg_restore; never remove it."""
    _validate(database,isolated,max_rows)
    encryption,manifest_key=_archive_keys(key)
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-lease-restore-",dir=source.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            name,expected=_decode(source,_private_file(Path(tmp)/"plain"),archive,encryption)
            _install_hold(database,name,expected.logical.server_major)
            tools.restore(database.target,archive)
            _sanitize_restored_acl(database,expected.logical.server_major)
            _assert_checkpoint(_snapshot(database,manifest_key,max_rows,held=True),expected)
        return {"checkpoint":expected,"held":True,"runtime_grants_allowed":False,"activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("lease restore rejected or outcome unknown; keep target isolated") from None


def verify_held_lease_archive(database,source,key,*,isolated=False,max_rows=100000):
    """Reobserve authenticated checkpoint and hold. No release or grant operation."""
    _validate(database,isolated,max_rows)
    encryption,manifest_key=_archive_keys(key)
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-lease-verify-",dir=source.parent) as tmp:
            name,expected=_decode(source,_private_file(Path(tmp)/"plain"),
                                   _private_file(Path(tmp)/"archive"),encryption)
            if database.target.database==name:
                raise RecoveryError("held verification requires distinct target")
            _assert_checkpoint(_snapshot(database,manifest_key,max_rows,held=True),expected)
        return {"checkpoint":expected,"held":True,"runtime_grants_allowed":False,"activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("held lease archive verification failed; keep target isolated") from None
