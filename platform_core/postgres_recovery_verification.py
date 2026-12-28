"""Operator-only logical row verification for offline PostgreSQL recovery.

No dump, restore, activation, credential storage or application endpoint.
"""
from dataclasses import dataclass
import hashlib
import hmac
import re

from .postgres_migrations import MIGRATIONS
from .postgres_persistence import PostgresDatabase, SchemaMigrator, PersistenceError


class RecoveryVerificationError(PersistenceError):
    pass


@dataclass(frozen=True)
class RecoveryManifest:
    version: int
    server_major: int
    digest: str


def _tables(version):
    return _migration_tables(MIGRATIONS[:version])


def _migration_tables(migrations):
    names = ["uai_persistence.schema_migrations"]
    for migration in migrations:
        for sql in migration.statements:
            if sql.startswith("CREATE TABLE "):
                name = sql.split()[2]
                if not re.fullmatch(r"uai_persistence\.[a-z_][a-z_0-9]*", name):
                    raise RecoveryVerificationError("invalid bundled relation")
                names.append(name)
    if len(names) != len(set(names)):
        raise RecoveryVerificationError("duplicate bundled relation")
    return sorted(names)


def capture_manifest(database, *, expected_version, key, max_rows=100000):
    """Capture a keyed fingerprint of all bundled tables in one read-only snapshot.

    The key must be independently protected; never store it with the manifest.
    Requires a trusted, offline operator with unrestricted read visibility.
    Row/statement bounds fail closed rather than returning a partial fingerprint.
    """
    if not isinstance(database, PostgresDatabase):
        raise TypeError("PostgresDatabase required")
    if type(expected_version) is not int or not 1 <= expected_version <= len(MIGRATIONS):
        raise ValueError("explicit supported schema version required")
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("32-byte verification key required")
    if type(max_rows) is not int or not 1 <= max_rows <= 1000000:
        raise ValueError("bounded row limit required")
    try:
        with database.transaction(read_only=True) as conn:
            return _capture_connection(conn,expected_version,key,max_rows)
    except RecoveryVerificationError:
        raise
    except Exception:
        raise RecoveryVerificationError("PostgreSQL recovery verification failed") from None


def _capture_connection(conn, expected_version, key, max_rows):
    """Internal snapshot helper for an already isolated operator transaction."""
    if SchemaMigrator._ledger(conn) != expected_version:
        raise RecoveryVerificationError("schema version mismatch")
    # Do not authenticate a partially installed token ledger as v18.
    if expected_version < 19 and conn.execute(
            "SELECT pg_catalog.to_regclass(%s)", ("uai_persistence.execution_token_usage",)
    ).fetchone() != (None,):
        raise RecoveryVerificationError("unexpected token accounting relation")
    if conn.execute("SELECT pg_catalog.to_regclass(%s)",
            ("uai_persistence.supervisor_lease_events",)).fetchone() != (None,):
        raise RecoveryVerificationError("isolated supervisor lease candidate requires separate recovery verification")
    return _capture_rows(conn, expected_version, key, max_rows, _tables(expected_version))


def _capture_rows(conn, expected_version, key, max_rows, tables):
    """Fingerprint an already verified, reviewed migration inventory."""
    # Never silently fingerprint only the rows visible under RLS.
    conn.execute("SET LOCAL row_security = off")
    conn.execute("SET LOCAL TimeZone = 'UTC'")
    conn.execute("SET LOCAL DateStyle = 'ISO, YMD'")
    conn.execute("SET LOCAL IntervalStyle = 'iso_8601'")
    conn.execute("SET LOCAL extra_float_digits = 3")
    conn.execute("SET LOCAL bytea_output = 'hex'")
    major = conn.info.server_version // 10000
    digest = hmac.new(key, b"uai-postgres-logical-manifest-v1\0", hashlib.sha256)
    digest.update(f"{expected_version}:{major}\n".encode("ascii"))
    remaining = max_rows
    for table in tables:
        # Identifiers are drawn only from reviewed migration constants.
        rows = conn.execute(
            "SELECT pg_catalog.sha256(pg_catalog.convert_to("
            "pg_catalog.to_jsonb(t)::text, 'UTF8')) AS row_digest FROM "
            + table + " AS t ORDER BY row_digest LIMIT %s",
            (remaining + 1,),
        ).fetchall()
        if len(rows) > remaining:
            raise RecoveryVerificationError("recovery verification row limit exceeded")
        digest.update(table.encode("ascii") + b"\0")
        digest.update(len(rows).to_bytes(8, "big"))
        for row in rows:
            if len(row) != 1 or not isinstance(row[0], (bytes, memoryview)) or len(row[0]) != 32:
                raise RecoveryVerificationError("invalid recovery row digest")
            digest.update(row[0])
        remaining -= len(rows)
    manifest = RecoveryManifest(expected_version, major, digest.hexdigest())
    return manifest


def verify_manifest(database, manifest, *, key, max_rows=100000):
    """Raise on any mismatch; success does not authorize restored execution."""
    if (not isinstance(manifest, RecoveryManifest)
            or type(manifest.version) is not int
            or type(manifest.server_major) is not int
            or not isinstance(manifest.digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", manifest.digest)):
        raise ValueError("valid recovery manifest required")
    observed = capture_manifest(database, expected_version=manifest.version,
                                key=key, max_rows=max_rows)
    if observed.server_major != manifest.server_major or not hmac.compare_digest(
            observed.digest, manifest.digest):
        raise RecoveryVerificationError("recovery manifest mismatch")
    return observed
