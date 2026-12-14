# Explicit registered schema v19 migration

Migration 19 now resides in the reviewed migration registry as
MIGRATION_19 and is included in SUPPORTED_MIGRATIONS. Its DDL and
digest are unchanged from the staged candidate. Existing v1-v18 DDL
and migration history remain immutable.

The default MIGRATIONS chain, native deployment startup, runtime
verification and production CLI remain pinned to v18. Only the explicit
trusted operator Python entry point SchemaMigrator(database,
target_version=19) selects the full v19 chain. This is an isolated
migration facility, not a production deployment upgrade.

The explicit migrator supports read-only status and dry-run, fresh
installation and additive migration from an existing recognized ledger.
Execution requires an exact expected version, transaction advisory lock,
direct database owner identity, owner-only CONNECT and absence of
other database sessions. It refuses recovery hold/fence schemas,
quarantine audit history and unexpected pre-existing usage relations.
The operator is still responsible for fencing writers and controlling
privileged external access. DDL, ledger insert and privilege cleanup are
atomic, with no automatic retry on uncertain commit.

Required PostgreSQL CI now uses the actual registered migration for an
independently created empty reference and a restored v18 database. It
checks fresh v19 creation, refusal of a nonisolated target and recovery
sidecars, dry-run, full rollback with the original authenticated v18
manifest preserved, committed v18 to v19 upgrade, exact ledger and
legacy migrator refusal. Historical token rows are never backfilled;
the upgraded usage table starts empty. The synthetic accounting data
is only inserted by the disposable fixture.

The native service gate still refuses v19. The next coordinated change
must wire v19 runtime role configuration, owner/runtime preflight and
atomic local dispatch accounting before enabling any native v19
listener or changing the default migration chain. Recovery-gated v18
databases require a separate reviewed conversion path, not the generic
migration. No production database was changed.
