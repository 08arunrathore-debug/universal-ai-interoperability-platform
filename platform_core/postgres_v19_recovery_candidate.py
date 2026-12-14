"""Candidate v19 recovery inventory; not an active backup or release API.

No public restore, deployment, or migration entry point accepts this version.
The candidate can be rehearsed on isolated disposable databases.
"""
import hmac
import re

from .postgres_migrations import MIGRATIONS
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_verification import (
    RecoveryManifest, RecoveryVerificationError, _capture_rows, _migration_tables,
)
from .postgres_token_accounting_candidate import CANDIDATE

_CHAIN = (*MIGRATIONS, CANDIDATE)
_TABLES = tuple(_migration_tables(_CHAIN))
_SEQUENCE = "audit_events_seq_seq"


def _capture_candidate_connection(conn, key, max_rows=100000):
    """Require the exact candidate ledger and all reviewed relations."""
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("32-byte verification key required")
    if type(max_rows) is not int or not 1 <= max_rows <= 1000000:
        raise ValueError("bounded row limit required")
    _verify_candidate_schema(conn)
    return _capture_rows(conn, 19, key, max_rows, _TABLES)


def _verify_candidate_schema(conn):
    """Check the exact staged migration history and relation inventory."""
    if tuple(m.version for m in _CHAIN) != tuple(range(1, 20)):
        raise RecoveryVerificationError("candidate migration chain changed")
    ledger = conn.execute("""SELECT version,digest FROM uai_persistence.schema_migrations
        ORDER BY version""").fetchall()
    if [tuple(row) for row in ledger] != [(m.version,m.digest) for m in _CHAIN]:
        raise RecoveryVerificationError("candidate migration ledger mismatch")
    relations = conn.execute("""SELECT c.relname,c.relkind
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""").fetchall()
    expected = {(table.split(".")[1], "r") for table in _TABLES} | {(_SEQUENCE, "S")}
    if {tuple(row) for row in relations} != expected:
        raise RecoveryVerificationError("candidate relation inventory mismatch")


def capture_candidate_manifest(database, *, key, max_rows=100000):
    """Read-only candidate rehearsal; cannot activate or grant runtime access."""
    if not isinstance(database, PostgresDatabase):
        raise TypeError("PostgresDatabase required")
    try:
        with database.transaction(read_only=True) as conn:
            return _capture_candidate_connection(conn, key, max_rows)
    except (RecoveryVerificationError, ValueError):
        raise
    except Exception:
        raise RecoveryVerificationError("candidate recovery verification failed") from None


def verify_candidate_manifest(database, manifest, *, key, max_rows=100000):
    """Verify every candidate table, including the token ledger, or fail closed."""
    if (type(manifest) is not RecoveryManifest or type(manifest.version) is not int
            or manifest.version != 19 or type(manifest.server_major) is not int
            or not isinstance(manifest.digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", manifest.digest)):
        raise ValueError("candidate v19 recovery manifest required")
    actual = capture_candidate_manifest(database, key=key, max_rows=max_rows)
    if (actual.server_major != manifest.server_major
            or not hmac.compare_digest(actual.digest, manifest.digest)):
        raise RecoveryVerificationError("candidate manifest mismatch")
    return actual
