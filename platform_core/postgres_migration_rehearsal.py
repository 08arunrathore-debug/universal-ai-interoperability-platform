"""Operator-only rollback rehearsal on an isolated restored PostgreSQL clone."""
from .postgres_backup import _check_isolated_connection, _keys
from .postgres_migrations import MIGRATIONS
from .postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator, LOCK_KEY
from .postgres_recovery_verification import RecoveryManifest, verify_manifest, _tables
from .recovery import RecoveryError


class _RollbackRehearsal(Exception):
    """Private sentinel that must escape the database transaction to roll it back."""


def _check_future_relations(conn, version):
    later = set(_tables(len(MIGRATIONS))) - set(_tables(version))
    for name in sorted(later):
        if conn.execute("SELECT pg_catalog.to_regclass(%s)", (name,)).fetchone()[0] is not None:
            raise RecoveryError("unexpected future migration relation")


def rehearse(database, manifest, backup_key, *, source_database, isolated=False,
             max_rows=100000):
    """Run pending bundled DDL, verify ledger, force rollback, then verify baseline.

    The manifest must come from the encrypted backup restored to this clone.
    The operator must independently fence the clone and source systems. No
    production promotion, retries, arbitrary SQL or committed downgrade.
    """
    if not isinstance(database, PostgresDatabase) or isolated is not True:
        raise ValueError("trusted isolated clone and explicit isolation required")
    PostgresTarget(source_database, database.target.role)
    if database.target.database == source_database:
        raise ValueError("rehearsal requires a distinct database name")
    if (not isinstance(manifest, RecoveryManifest)
            or type(manifest.version) is not int
            or not 1 <= manifest.version < len(MIGRATIONS)):
        raise ValueError("authenticated baseline with pending migrations required")
    _, manifest_key = _keys(backup_key)
    migrator = SchemaMigrator(database)
    try:
        with database.transaction(read_only=True) as conn:
            _check_isolated_connection(conn, manifest.server_major, require_empty=False)
            _check_future_relations(conn, manifest.version)
        verify_manifest(database, manifest, key=manifest_key, max_rows=max_rows)
        # Use the real migration path. The outer transaction owns rollback.
        try:
            with database.transaction(migration=True) as conn:
                conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)", (LOCK_KEY,))
                _check_isolated_connection(conn, manifest.server_major, require_empty=False)
                _check_future_relations(conn, manifest.version)
                migrator._apply(conn, manifest.version)
                raise _RollbackRehearsal()
        except _RollbackRehearsal:
            pass
        else:
            raise RecoveryError("rehearsal rollback not confirmed")
        # A fresh transaction must see the original ledger and logical rows.
        with database.transaction(read_only=True) as conn:
            _check_isolated_connection(conn, manifest.server_major, require_empty=False)
            if migrator._ledger(conn) != manifest.version:
                raise RecoveryError("rehearsal did not preserve original ledger")
            _check_future_relations(conn, manifest.version)
        verify_manifest(database, manifest, key=manifest_key, max_rows=max_rows)
        return {"baseline_version": manifest.version, "target_version": len(MIGRATIONS),
                "rehearsed": [m.version for m in MIGRATIONS[manifest.version:]],
                "rolled_back": True, "baseline_verified": True}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("PostgreSQL migration rehearsal failed or outcome unknown; keep clone isolated") from None
