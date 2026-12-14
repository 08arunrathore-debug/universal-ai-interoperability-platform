"""Opt-in PostgreSQL transaction and schema migration foundation.

No application store is switched to PostgreSQL. Only trusted operator code may
supply a fresh, independently configured Psycopg 3 connection factory.
"""
from contextlib import contextmanager, closing
from dataclasses import dataclass
import re

from .postgres_migrations import MIGRATIONS, SUPPORTED_MIGRATIONS

SCHEMA = "uai_persistence"
LOCK_KEY = 0x5541495047534348
MIN_SERVER_VERSION = 150000
_LEDGER = "uai_persistence.schema_migrations"


class PersistenceError(RuntimeError):
    pass


class MigrationConflict(PersistenceError):
    pass


@dataclass(frozen=True)
class PostgresTarget:
    database: str
    role: str

    def __post_init__(self):
        for value in (self.database,self.role):
            if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,62}",value):
                raise ValueError("explicit database and role names required")


class PostgresDatabase:
    """Fresh connections, pinned database/role, bounded transactions, no retries.

    The factory is trusted and must enforce endpoint identity/TLS and supply a
    fresh idle autocommit Psycopg 3 connection. Credentials are not accepted or
    logged by this layer. The database is a dedicated, empty migration target.
    """
    def __init__(self,target,connect,*,statement_timeout_ms=15000,lock_timeout_ms=5000):
        if not isinstance(target,PostgresTarget) or not callable(connect):
            raise TypeError("trusted target and connection factory required")
        for value in (statement_timeout_ms,lock_timeout_ms):
            if type(value) is not int or not 100<=value<=60000:
                raise ValueError("timeouts must be 100–60000 ms")
        self.target,self._connect=target,connect
        self.statement_timeout_ms,self.lock_timeout_ms=statement_timeout_ms,lock_timeout_ms

    @contextmanager
    def transaction(self,*,read_only=False,migration=False):
        """Commit on normal exit, rollback on error, always close.

        Serializable for application transactions. Read committed for migration
        writers so the ledger is read after acquiring the transaction lock.
        No retry: serialization/commit errors are surfaced to the caller.
        """
        if type(read_only) is not bool or type(migration) is not bool:
            raise ValueError("explicit transaction flags required")
        try:
            conn=self._connect()
        except Exception:
            raise PersistenceError("PostgreSQL connection unavailable") from None
        with closing(conn):
            # The caller must not hand over a connection with prior work.
            if (getattr(conn,"autocommit",None) is not True
                or getattr(conn.info,"transaction_status",None)!=0
                or conn.info.server_version<MIN_SERVER_VERSION):
                raise PersistenceError("fresh PostgreSQL 15+ autocommit connection required")
            with conn.transaction():
                isolation="READ COMMITTED" if migration else "SERIALIZABLE"
                mode="READ ONLY" if read_only else "READ WRITE"
                conn.execute("SET TRANSACTION ISOLATION LEVEL "+isolation+" "+mode)
                conn.execute("SET LOCAL search_path = pg_catalog")
                conn.execute("SELECT pg_catalog.set_config('statement_timeout', %s, true)",
                             (str(self.statement_timeout_ms)+"ms",))
                conn.execute("SELECT pg_catalog.set_config('lock_timeout', %s, true)",
                             (str(self.lock_timeout_ms)+"ms",))
                identity=conn.execute("SELECT pg_catalog.current_database(), current_user").fetchone()
                if tuple(identity)!=(self.target.database,self.target.role):
                    raise PersistenceError("PostgreSQL target identity mismatch")
                yield conn


class SchemaMigrator:
    """Fixed bundled schema only; no arbitrary SQL, downgrade or data migration."""
    def __init__(self,database,*,target_version=None):
        if not isinstance(database,PostgresDatabase):
            raise TypeError("PostgresDatabase required")
        if target_version is not None and (type(target_version) is not int or target_version!=19):
            raise ValueError("only explicit isolated v19 target is supported")
        self.database=database
        self.target_version=target_version

    @property
    def _chain(self):
        return SUPPORTED_MIGRATIONS if self.target_version==19 else MIGRATIONS

    @staticmethod
    def _ledger(conn, *, target_version=None):
        if target_version is not None and (type(target_version) is not int or target_version!=19):
            raise ValueError("unsupported ledger target")
        chain=SUPPORTED_MIGRATIONS if target_version==19 else MIGRATIONS
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(SCHEMA,)).fetchone()[0] is None:
            return None
        if conn.execute("SELECT pg_catalog.to_regclass(%s)",(_LEDGER,)).fetchone()[0] is None:
            raise MigrationConflict("target schema exists without migration ledger")
        rows=conn.execute("SELECT version,digest FROM "+_LEDGER+" ORDER BY version").fetchall()
        expected=[(m.version,m.digest) for m in chain]
        if not rows or [tuple(row) for row in rows]!=expected[:len(rows)]:
            raise MigrationConflict("unknown, incomplete or changed migration history")
        # Check named relations too. This is not a full schema drift audit.
        for migration in chain[:len(rows)]:
            for statement in migration.statements:
                if statement.startswith("CREATE TABLE "):
                    name=statement.split()[2]
                    if conn.execute("SELECT pg_catalog.to_regclass(%s)",(name,)).fetchone()[0] is None:
                        raise MigrationConflict("migration relation missing")
        return len(rows)

    def _read_ledger(self,conn):
        # Preserve the default v18 ledger contract for existing callers.
        return self._ledger(conn,target_version=19) if self.target_version==19 else self._ledger(conn)

    def status(self):
        """Inspect version and pending steps without writing or acquiring locks."""
        try:
            with self.database.transaction(read_only=True) as conn:
                version=self._read_ledger(conn) or 0
                return {"version":version,"target_version":len(self._chain),
                        "pending":[m.version for m in self._chain[version:]]}
        except PersistenceError:
            raise
        except Exception:
            raise PersistenceError("PostgreSQL schema inspection failed") from None

    def migrate(self,*,expected_version,execute=False):
        """Dry-run by default; explicit execution and exact observed version required."""
        if type(expected_version) is not int or not 0<=expected_version<=len(self._chain) or type(execute) is not bool:
            raise ValueError("explicit bounded migration version and execute flag required")
        if not execute:
            status=self.status()
            if status["version"]!=expected_version:
                raise MigrationConflict("schema version changed")
            return status|{"executed":False}
        try:
            with self.database.transaction(migration=True) as conn:
                version=self._apply(conn,expected_version)
            # Never return success until the transaction has committed.
            return {"version":len(self._chain),"target_version":len(self._chain),
                    "pending":[],"executed":True,"applied":[m.version for m in self._chain[version:]]}
        except PersistenceError:
            raise
        except Exception:
            # A connection loss during COMMIT can leave an ambiguous outcome.
            # No automatic retry; inspect the ledger before another attempt.
            raise PersistenceError("PostgreSQL migration failed or outcome unknown; inspect status") from None

    def _apply(self,conn,expected_version):
        """Shared migration body; caller owns transaction and commit policy."""
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        observed=self._read_ledger(conn)
        version=observed or 0
        if version!=expected_version:
            raise MigrationConflict("schema version changed")
        if self.target_version==19:
            self._check_isolated_upgrade(conn,version)
        if observed is None:
            conn.execute("CREATE SCHEMA uai_persistence")
            conn.execute("REVOKE ALL ON SCHEMA uai_persistence FROM PUBLIC")
            conn.execute("""CREATE TABLE uai_persistence.schema_migrations (
                version INTEGER PRIMARY KEY CHECK(version>0),
                digest TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.clock_timestamp()
            )""")
            conn.execute("REVOKE ALL ON TABLE uai_persistence.schema_migrations FROM PUBLIC")
        for migration in self._chain[version:]:
            for statement in migration.statements:
                conn.execute(statement)
            conn.execute("INSERT INTO "+_LEDGER+" (version,digest) VALUES (%s,%s)",
                         (migration.version,migration.digest))
        conn.execute("REVOKE ALL ON ALL TABLES IN SCHEMA uai_persistence FROM PUBLIC")
        conn.execute("REVOKE ALL ON ALL SEQUENCES IN SCHEMA uai_persistence FROM PUBLIC")
        if self._read_ledger(conn)!=len(self._chain):
            raise MigrationConflict("migration verification failed")
        return version

    @staticmethod
    def _check_isolated_upgrade(conn,version):
        """Explicit v19 migration is owner-only; never upgrade a released/held restore."""
        from .postgres_backup import _check_isolated_connection
        from .recovery import RecoveryError
        try:
            _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
        except RecoveryError:
            raise MigrationConflict("v19 upgrade requires an isolated owner-only database") from None
        identity=conn.execute("SELECT session_user,current_user").fetchone()
        if not identity or len(identity)!=2 or identity[0]!=identity[1]:
            raise MigrationConflict("v19 upgrade requires direct owner identity")
        for schema in ("uai_recovery_hold","uai_recovery_fence"):
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
                raise MigrationConflict("v19 upgrade refuses recovery sidecars")
        conn.execute("SET LOCAL row_security = off")
        if version and conn.execute(
                "SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                ("recovery.quarantined",)).fetchone():
            raise MigrationConflict("v19 upgrade refuses quarantined history")
        if version<19 and conn.execute("SELECT pg_catalog.to_regclass(%s)",
                ("uai_persistence.execution_token_usage",)).fetchone()!=(None,):
            raise MigrationConflict("unexpected v19 migration relation")
