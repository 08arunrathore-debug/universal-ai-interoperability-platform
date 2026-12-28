"""Trusted operator-only PostgreSQL archive encryption and offline restore.

Requires fenced writers and independently trusted database/CLI configurations.
Never creates databases, grants runtime access, retries or activates recovery.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from time import monotonic, sleep

from .identity_cli import _existing_private_path
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .postgres_recovery_verification import capture_manifest, verify_manifest, RecoveryManifest
from .recovery import RecoveryError, _destination, _publish

_MAGIC = b"UAIPPG01"
_MAGIC_V2 = b"UAIPPG02"
_MAGIC_V3 = b"UAIPPG03"
_MAGIC_V4 = b"UAIPPG04"
_MAGIC_V5 = b"UAIPPG05"
_MAGIC_V6 = b"UAIPPG06"
_MAGIC_V7 = b"UAIPPG07"
_MAGIC_V8 = b"UAIPPG08"
_MAGIC_V9 = b"UAIPPG09"
_MAGIC_LEASE = b"UAIPLS01"
_MAX = 512 * 1024 * 1024
_META_MAX = 4096
_CHUNK = 65536
_HEADER_SIZE = len(_MAGIC) + 12


def _keys(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("32-byte private backup key required")
    return tuple(hmac.new(key, domain, hashlib.sha256).digest() for domain in
                 (b"uai-pg-backup-encryption-v1", b"uai-pg-backup-manifest-v1"))


def _private_file(path):
    path.touch(mode=0o600, exist_ok=False)
    return path


class PostgresArchiveTools:
    """Fixed pg_dump/pg_restore commands with trusted libpq service configuration.

    Operator supplies reviewed absolute executable paths and private service and
    password files. Service endpoint, server authentication and equivalence to
    the independently configured PostgresDatabase are operator trust boundaries.
    """
    def __init__(self, *, pg_dump, pg_restore, service, service_file, password_file,
                 timeout_seconds=120):
        paths = (Path(pg_dump), Path(pg_restore))
        if any(not p.is_absolute() or not p.is_file() or not os.access(p, os.X_OK) for p in paths):
            raise ValueError("trusted absolute PostgreSQL tool paths required")
        if not isinstance(service, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", service):
            raise ValueError("explicit libpq service required")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
            raise ValueError("bounded tool timeout required")
        self._dump, self._restore = map(str, paths)
        self._env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PGSERVICE": service,
                     "PGSERVICEFILE": str(_existing_private_path(service_file)),
                     "PGPASSFILE": str(_existing_private_path(password_file)),
                     "PGCONNECT_TIMEOUT": "5"}
        self._timeout = timeout_seconds

    def _run(self, executable, args, target):
        if not isinstance(target, PostgresTarget):
            raise TypeError("explicit trusted PostgreSQL target required")
        # Explicit database and user override service defaults. No shell, DSN,
        # password, arbitrary SQL, or caller-supplied command flags.
        try:
            subprocess.run([executable, "--no-password",
                            "--dbname=" + target.database, "--username=" + target.role,
                            *args], env=self._env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=self._timeout, check=True)
        except (OSError, subprocess.SubprocessError):
            raise RecoveryError("PostgreSQL archive command failed or outcome unknown") from None

    def dump(self, target, archive, version):
        # Schema-scoped dumps do not automatically include extension dependencies.
        extension = ["--extension=vector"] if version >= 9 else []
        self._run(self._dump, ["--format=custom", "--schema=uai_persistence",
                               *extension, "--no-owner", "--no-privileges", "--no-tablespaces",
                               "--file=" + str(archive)], target)

    def dump_fenced(self, target, archive):
        self._run(self._dump, ["--format=custom", "--schema=uai_persistence",
                               "--schema=uai_recovery_fence", "--extension=vector",
                               "--no-owner", "--no-privileges", "--no-tablespaces",
                               "--file=" + str(archive)], target)

    def dump_journal(self, target, archive):
        # Include the owner-only approval receipts, not just platform rows.
        self._run(self._dump, ["--format=custom", "--schema=uai_persistence",
                               "--schema=uai_billing_v20_write", "--extension=vector",
                               "--no-owner", "--no-privileges", "--no-tablespaces",
                               "--file=" + str(archive)], target)

    def dump_fenced_journal(self, target, archive):
        # Hold is recreated independently before any subsequent restore.
        self._run(self._dump, ["--format=custom", "--schema=uai_persistence",
                               "--schema=uai_billing_v20_write", "--schema=uai_recovery_fence",
                               "--extension=vector", "--no-owner", "--no-privileges",
                               "--no-tablespaces", "--file=" + str(archive)], target)

    def restore(self, target, archive):
        self._run(self._restore, ["--single-transaction", "--exit-on-error",
                                  "--no-owner", "--no-privileges", "--no-tablespaces",
                                  str(archive)], target)


def _seal(archive, output, metadata, key, *, magic=_MAGIC):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    archive = _existing_private_path(archive)
    size = archive.stat().st_size
    if not 5 <= size <= _MAX:
        raise RecoveryError("archive size outside recovery bounds")
    meta = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("ascii")
    if not 1 <= len(meta) <= _META_MAX:
        raise RecoveryError("invalid backup metadata")
    header = magic + os.urandom(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(header[len(magic):])).encryptor()
    enc.authenticate_additional_data(header)
    with archive.open("rb") as source, output.open("wb") as sealed:
        if source.read(5) != b"PGDMP":
            raise RecoveryError("PostgreSQL custom archive required")
        source.seek(0)
        sealed.write(header)
        sealed.write(enc.update(len(meta).to_bytes(4, "big") + meta))
        remaining = size
        while remaining:
            chunk = source.read(min(_CHUNK, remaining))
            if not chunk:
                raise RecoveryError("archive changed during encryption")
            remaining -= len(chunk)
            sealed.write(enc.update(chunk))
        if source.read(1):
            raise RecoveryError("archive changed during encryption")
        sealed.write(enc.finalize())
        sealed.write(enc.tag)


def _open_archive(source, plain, archive, key, *, magic=_MAGIC):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    size = source.stat().st_size
    if not _HEADER_SIZE + 16 + 9 < size <= _HEADER_SIZE + 16 + 4 + _META_MAX + _MAX:
        raise RecoveryError("invalid encrypted archive size")
    with source.open("rb") as encrypted, plain.open("wb") as out:
        header = encrypted.read(_HEADER_SIZE)
        if len(header) != _HEADER_SIZE or not header.startswith(magic):
            raise RecoveryError("unsupported PostgreSQL backup format")
        encrypted.seek(-16, os.SEEK_END)
        tag = encrypted.read(16)
        encrypted.seek(_HEADER_SIZE)
        dec = Cipher(algorithms.AES(key), modes.GCM(header[len(magic):], tag)).decryptor()
        dec.authenticate_additional_data(header)
        remaining = size - _HEADER_SIZE - 16
        try:
            while remaining:
                chunk = encrypted.read(min(_CHUNK, remaining))
                if not chunk:
                    raise RecoveryError("truncated encrypted archive")
                remaining -= len(chunk)
                out.write(dec.update(chunk))
            out.write(dec.finalize())
        except InvalidTag:
            raise RecoveryError("backup authentication failed") from None
    # No parsing or restore invocation until the entire ciphertext is authenticated.
    with plain.open("rb") as verified, archive.open("wb") as out:
        length = int.from_bytes(verified.read(4), "big")
        if not 1 <= length <= _META_MAX:
            raise RecoveryError("invalid backup metadata")
        meta = json.loads(verified.read(length))
        fields = {"source", "version", "major", "digest"}
        if magic in (_MAGIC_V2, _MAGIC_V3, _MAGIC_V4, _MAGIC_V5):
            fields.add("fence_digest")
        if magic == _MAGIC_V4:
            fields.add("promotion_evidence")
        if magic == _MAGIC_V5:
            fields.add("preparation_evidence")
        if magic == _MAGIC_V6:
            fields.update(("schema_digest","receipt_digest","sequence_next"))
        if magic == _MAGIC_V7:
            fields.update(("fence_digest","acl_digest","approval_digest"))
        if magic == _MAGIC_V8:
            fields.update(("checkpoint_digest","readback_digest","schema_digest","acl_digest","sequence_next","upgrade_policy_digest"))
        if magic == _MAGIC_V9:
            fields.update(("journal_checkpoint_digest","fence_checkpoint_digest","approval_digest",
                "original_archive_digest","readback_digest","recovery_policy_digest","upgrade_policy_digest","sequence_next"))
        if magic == _MAGIC_LEASE:
            fields.update(("candidate_digest", "schema_digest", "sequence_next"))
        if (type(meta) is not dict or set(meta) != fields
                or not isinstance(meta["source"], str)
                or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,62}", meta["source"])
                or type(meta["version"]) is not int or type(meta["major"]) is not int
                or not isinstance(meta["digest"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", meta["digest"])):
            raise RecoveryError("invalid backup metadata")
        if magic in (_MAGIC_V2, _MAGIC_V3, _MAGIC_V4, _MAGIC_V5) and (meta["version"] != (18 if magic == _MAGIC_V2 else 19)
                or not isinstance(meta["fence_digest"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", meta["fence_digest"])):
            raise RecoveryError("invalid fence-aware backup metadata")
        if magic == _MAGIC_V4:
            from .postgres_v19_promotion_archive import _validate_evidence
            _validate_evidence(meta["promotion_evidence"],meta["source"])
        if magic == _MAGIC_V5:
            from .postgres_v19_prepared_archive import _validate_evidence
            _validate_evidence(meta["preparation_evidence"],meta["source"])
        if magic == _MAGIC_V6:
            if (meta["version"]!=20 or any(not isinstance(meta[f],str) or not re.fullmatch(r"[a-f0-9]{64}",meta[f])
                    for f in ("schema_digest","receipt_digest")) or type(meta["sequence_next"]) is not int
                    or not 1<=meta["sequence_next"]<=2**63-1):
                raise RecoveryError("invalid v20 offline archive metadata")
        if magic == _MAGIC_V7:
            if (meta["version"]!=20 or any(not isinstance(meta[f],str) or not re.fullmatch(r"[a-f0-9]{64}",meta[f])
                    for f in ("fence_digest","acl_digest","approval_digest"))):
                raise RecoveryError("invalid v20 fenced archive metadata")
        if magic == _MAGIC_V8:
            if (meta["version"]!=20 or not 9<=meta["major"]<=99
                    or any(not isinstance(meta[f],str) or not re.fullmatch(r"[a-f0-9]{64}",meta[f])
                        for f in ("checkpoint_digest","readback_digest","schema_digest","acl_digest","upgrade_policy_digest"))
                    or type(meta["sequence_next"]) is not int
                    or not 1<=meta["sequence_next"]<=2**63-1):
                raise RecoveryError("invalid v20 journal archive metadata")
        if magic == _MAGIC_V9:
            if (meta["version"]!=20 or not 9<=meta["major"]<=99
                    or any(not isinstance(meta[f],str) or not re.fullmatch(r"[a-f0-9]{64}",meta[f])
                        for f in fields-{"source","version","major","sequence_next"})
                    or type(meta["sequence_next"]) is not int
                    or not 1<=meta["sequence_next"]<=2**63-1):
                raise RecoveryError("invalid v20 fenced journal archive metadata")
        if magic == _MAGIC_LEASE:
            if (meta["version"]!=18 or not 15<=meta["major"]<=99
                    or not isinstance(meta["candidate_digest"],str)
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}",meta["candidate_digest"])
                    or not isinstance(meta["schema_digest"],str)
                    or not re.fullmatch(r"[0-9a-f]{64}",meta["schema_digest"])
                    or type(meta["sequence_next"]) is not int
                    or not 1<=meta["sequence_next"]<=2**63-1):
                raise RecoveryError("invalid isolated supervisor lease archive metadata")
        first = verified.read(5)
        if first != b"PGDMP":
            raise RecoveryError("invalid custom archive")
        out.write(first)
        total = len(first)
        while chunk := verified.read(_CHUNK):
            total += len(chunk)
            if total > _MAX:
                raise RecoveryError("archive exceeds recovery bounds")
            out.write(chunk)
    return meta


def _check_isolated_connection(conn, major, *, require_empty):
    """Check direct database isolation; inherited/privileged access is operator-fenced."""
    if conn.info.server_version // 10000 != major:
        raise RecoveryError("restore PostgreSQL major version mismatch")
    # Database owner only; no PUBLIC or other direct CONNECT grants.
    owner_only = conn.execute(
        "SELECT d.datdba = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)"
        " AND NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode("
        "coalesce(d.datacl, pg_catalog.acldefault('d',d.datdba))) a"
        " WHERE a.privilege_type='CONNECT' AND a.grantee<>d.datdba)"
        " FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()"
    ).fetchone()
    if not owner_only or owner_only[0] is not True:
        raise RecoveryError("restore target requires owner-only direct CONNECT privileges")
    if require_empty:
        for schema in ("uai_persistence", "uai_recovery_fence", "uai_recovery_hold", "uai_recovery_promotion", "uai_recovery_activation", "uai_recovery_v20_release","uai_billing_v20_write"):
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()[0] is not None:
                raise RecoveryError("restore target already contains platform or recovery schema")
    # PostgreSQL can retain a transaction-local statistics snapshot, and
    # closed clients or maintenance workers may take a moment to exit.
    # Observe actual zero other backends using a fresh snapshot each time.
    # This is a bounded read-only drain, not a retry of a migration, restore,
    # grant or commit. Do not ignore any backend type or terminate sessions.
    deadline = monotonic() + 2
    while True:
        conn.execute("SELECT pg_catalog.pg_stat_clear_snapshot()")
        remaining = conn.execute(
            "SELECT count(*) FROM pg_catalog.pg_stat_activity"
            " WHERE datname=pg_catalog.current_database() AND pid<>pg_catalog.pg_backend_pid()"
        ).fetchone()[0]
        if remaining == 0:
            break
        if monotonic() >= deadline:
            raise RecoveryError("restore target has other database sessions")
        sleep(0.05)



def _isolated_target(database, source_name, major):
    if database.target.database == source_name:
        raise RecoveryError("restore requires a distinct database name")
    with database.transaction(read_only=True) as conn:
        _check_isolated_connection(conn, major, require_empty=True)


def _reject_release_sidecar(database):
    # The v1 archive includes only the platform schema. Never silently omit
    # the permanent recovery fence or produce an unrestorable archive.
    with database.transaction(read_only=True) as conn:
        row=conn.execute("SELECT pg_catalog.to_regnamespace(%s)",("uai_recovery_fence",)).fetchone()
        if not row or row[0] is not None:
            raise RecoveryError("v1 archive cannot capture a release-gated database")


def backup(database, destination, key, *, expected_version, tools, writers_fenced=False,
           max_rows=100000):
    """Seal a custom archive and matching logical manifest; never overwrite."""
    if not isinstance(database, PostgresDatabase) or writers_fenced is not True:
        raise ValueError("trusted PostgreSQL source and explicit writer fencing required")
    encryption_key, manifest_key = _keys(key)
    try:
        destination = _destination(destination)
        _reject_release_sidecar(database)
        before = capture_manifest(database, expected_version=expected_version,
                                  key=manifest_key, max_rows=max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-pg-backup-", dir=destination.parent) as tmp:
            archive = _private_file(Path(tmp) / "archive")
            sealed = _private_file(Path(tmp) / "sealed")
            tools.dump(database.target, archive, before.version)
            _reject_release_sidecar(database)
            verify_manifest(database, before, key=manifest_key, max_rows=max_rows)
            _seal(archive, sealed, {"source": database.target.database,
                                   "version": before.version, "major": before.server_major,
                                   "digest": before.digest}, encryption_key)
            _publish(sealed, destination)
        return before
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("PostgreSQL backup rejected or publication outcome unknown") from None


def restore(database, source, key, *, tools, isolated=False, max_rows=100000):
    """Authenticate, restore once to isolated target, then verify logical rows.

    Failures may leave a committed but unverified database; keep it isolated.
    No automated cleanup, retry, activation or grants are performed.
    """
    if not isinstance(database, PostgresDatabase) or isolated is not True:
        raise ValueError("trusted PostgreSQL target and explicit isolation required")
    encryption_key, manifest_key = _keys(key)
    try:
        source = _existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-restore-", dir=source.parent) as tmp:
            plain = _private_file(Path(tmp) / "plain")
            archive = _private_file(Path(tmp) / "archive")
            meta = _open_archive(source, plain, archive, encryption_key)
            manifest = RecoveryManifest(meta["version"], meta["major"], meta["digest"])
            from .postgres_migrations import MIGRATIONS
            if not 1 <= manifest.version <= len(MIGRATIONS):
                raise RecoveryError("unsupported backup schema version")
            if type(max_rows) is not int or not 1 <= max_rows <= 1000000:
                raise ValueError("bounded row limit required")
            _isolated_target(database, meta["source"], manifest.server_major)
            tools.restore(database.target, archive)
            verify_manifest(database, manifest, key=manifest_key, max_rows=max_rows)
        return manifest
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("PostgreSQL restore rejected or outcome unknown; keep target isolated") from None
