# PostgreSQL persistence foundation (partial)

Existing runtime stays SQLite. Its connection helper is extracted unchanged
to platform_core/persistence.py. No backend environment switch, automatic
database creation, import, dual writes, credentials or new runtime dependencies.

The first PostgreSQL-native schema is deliberately isolated in a dedicated
empty database under uai_persistence. Migration 1 includes projects,
memberships, suspensions, principal attributes, project and document policies,
DLP and retention. Migration 2 includes context identities, immutable revision
rows, audit events and audit index. The reviewed DDL uses native identity
columns, BIGINT revisions, C collation, composite tenant/project keys and
foreign keys. These are schema constraints only; database rows are not an
authorization API. No PostgreSQL RLS or append-only DB role enforcement yet.

## Trusted operator usage

Use a dedicated disposable PostgreSQL 15+ database and a non-superuser
migration owner with CREATE on that database. Ensure the connection factory
uses a trusted Unix socket for local use or authenticated TLS (sslmode=verify-full)
and a pinned CA/hostname for remote use. Explicitly verify server identity;
database/role matching alone is not endpoint authentication. Install and
security-review a compatible Psycopg 3 driver in an isolated environment
before use; it is not added to the existing reviewed hash locks in this slice.
Do not pass DSNs or secrets via tool requests, command-line arguments, logs,
or repository files.

```python
from platform_core.postgres_persistence import PostgresDatabase, PostgresTarget, SchemaMigrator
# trusted_factory is operator-owned; returns a fresh idle psycopg connection
# with autocommit=True, tuple rows, explicit endpoint/database/role and secrets.
db = PostgresDatabase(PostgresTarget("uai_test", "uai_owner"), trusted_factory)
m = SchemaMigrator(db)
print(m.status())  # read-only
print(m.migrate(expected_version=0))  # dry run, no database changes
# Only after confirming the dedicated target and inspecting migration plan:
# print(m.migrate(expected_version=0, execute=True))
```

Each transaction uses fixed pg_catalog search_path, bounded statement and
lock timeouts and pinned current_database/current_user. Read-only inspection
uses SERIALIZABLE READ ONLY; application transaction primitives use
SERIALIZABLE. Migration writers use READ COMMITTED with a transaction-level
advisory lock before reading the ledger, to avoid stale snapshots after waiting.
This serializes cooperating migrators, not privileged external DDL. Bundled
migration statements and versions are SHA-256 bound in a migration ledger.
Unknown, changed, gapped, missing relations or unrecognized existing schemas
fail closed. All pending steps and ledger writes commit or roll back together.
No downgrade or retry after failure; connection loss at commit may be ambiguous,
so inspect status before another attempt. The ledger detects changed bundled
migration history, not all schema drift or malicious privileged modification.
PUBLIC privileges on the new schema, tables and sequences are revoked; configure
separate least-privilege runtime roles before runtime exposure.

## Evidence and next gates

Unit tests cover read-only dry run, ledger verification, transaction and audit
boundary behavior, stale versions, failure rollback, target pinning and SQLite
compatibility using a deterministic connection fixture. An optional real
integration test requires UAI_TEST_POSTGRES_DSN, UAI_TEST_POSTGRES_DB and
UAI_TEST_POSTGRES_ROLE in a disposable database. It exercises concurrent
migration, foreign keys, actual rollback and read-only transactions. It is
skipped by default and never drops or resets data. Do not point it at a real
project database. Run with the isolated reviewed driver environment:
python -m unittest discover -s tests -p test_postgres_persistence.py

Remaining: audited driver lock and actual database integration execution;
separate runtime roles and transaction-aware authoritative identity/policy/
document adapter; PostgreSQL-native context CRUD and scoped audit; other
subsystem schemas (knowledge, artifacts, task/action/outbox, credential
references), migration/export reconciliation, pgvector authorization,
concurrency/restore fencing, RLS or independently assessed equivalent,
production backup and performance. Do not point ContextStore or the API at a
PostgreSQL DSN. No live database or production acceptance claim.

References: PostgreSQL 18 documentation, Transaction Isolation and Explicit
Locking; Psycopg 3 documentation, Transactions management.

## Hosted disposable integration gate

The Python checks workflow has a dedicated `postgres-integration` job using
a fresh PostgreSQL 16 container with pgvector 0.8.2, pinned by image digest,
and a Psycopg 3.3.10 wheel pinned by SHA-256. The CI-only driver is separately
locked in `dependency-locks/postgres-ci.txt`; the job runs the strict
installed-package audit and pip check. Existing application dependency
locks remain unchanged. The host runner supplies libpq.
No user credentials or external database are used. A randomly generated
password is masked; the database binds only to loopback and is removed at
job exit. The job requires zero skips in the targeted persistence suite.
Ordinary test runs still skip the live test without the explicit disposable
DSN. Skip counts from other jobs are not integration failures.

Migration 9 creates the pgvector extension. Standard pgvector packages
require superuser (or an authorized managed-service extension administrator)
for installation. A non-superuser with only database CREATE is insufficient
for that migration. The temporary CI bootstrap role is privileged only
inside the disposable cluster. Separate unprivileged runtime login roles
are created and checked in the CI-only role test. Do not grant superuser
to production application roles. Production extension bootstrap/ownership
and managed-service compatibility remain separate deployment gates.

The real test covers the entire migration ledger, concurrent migrations,
constraints, rollback, native cosine distance, actual privilege inspection
and grants for all nine runtime profiles, context read/write and denied
mutations, and model registry binding/revocation. This is not complete
native-store acceptance: no real Ollama, cross-tenant RLS proof, production
migration or full end-to-end task execution. Other live integration
safeguards remain opt-in. The pinned image and driver must be reviewed and
updated periodically; dependency auditing is not a container vulnerability
scan.

## Offline logical recovery verification

The operator-only `platform_core.postgres_recovery_verification` module
captures a keyed logical row manifest for the exact bundled migration version.
It checks the existing migration ledger and known relations, uses a single
serializable read-only transaction, fixed serialization settings, sorted
SHA-256 row digests and a domain-separated HMAC-SHA-256 over the table
inventory, row counts and row digests. An explicit total row limit fails
closed; the existing statement and lock timeouts remain in effect. Row
security is disabled for the verification transaction so a filtering RLS
policy cannot silently produce a partial view. Use a separately trusted
operator connection with full visibility, not a runtime application role.

```python
from platform_core.postgres_recovery_verification import capture_manifest, verify_manifest
# Both connections are trusted, endpoint-pinned PostgresDatabase instances.
# key is an independently protected random 32-byte verification key.
# Fence writers and migrations before capture and keep them fenced through dump.
manifest = capture_manifest(source, expected_version=18, key=key)
# Restore using reviewed operator tooling into an isolated database.
verify_manifest(restored, manifest, key=key)
```

Keep the verification key separately protected from the manifest and backup.
Do not log row data, keys or DSNs. Compare on the same PostgreSQL major
version and compatible database/extension serialization environment. The
manifest covers logical rows in bundled tables (including the ledger), not
sequences, privileges, schema definitions, unknown tables, extensions,
physical page integrity, WAL continuity or external object/Vault data. It
is not a substitute for a verified dump, encryption, backup provenance,
schema/role/sequence reconciliation or independently assessed recovery.
The bounded helper is intentionally not a large-database backup engine.

Before any recovery activation, fence old workers and hosts; restore to an
isolated target; verify backup authenticity, logical manifest, constraints,
sequence state and runtime grants; reconcile identity revocation, credential
versions, worker leases, pending deliveries and ambiguous external effects
against authoritative systems. No automatic reactivation or replay.
The recovery module does not create backups, restore data, change privileges
or enable application serving. PostgreSQL dump/restore tooling, migration
rehearsal, offline quarantine, measured RPO/RTO and production disaster
recovery drills remain separate pending work.
