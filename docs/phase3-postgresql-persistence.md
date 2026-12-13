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

## Encrypted PostgreSQL custom archives (offline operator only)

`platform_core.postgres_backup` adds an opt-in bounded AES-256-GCM archive
format with encrypted source database name, migration version, server major
and keyed logical row manifest. Two domain-separated keys are derived from a
random 32-byte operator backup key; each backup has a fresh random nonce.
The source manifest is captured before dumping and checked again before
publication. The source must remain offline/fenced throughout (the two
checks alone cannot prove no intervening changes). Files use private
mode-0600 paths, temporary private directories and atomic no-overwrite
publication. The archive limit is 512 MiB, with streaming cryptography;
use an operator-controlled filesystem quota and enough space for temporary
plaintext and ciphertext. Deletion is not secure erasure.

Use reviewed PostgreSQL client binaries compatible with the server, matching
pgvector packages, authenticated libpq service files and a separately
protected password file (both mode 0600 in private directories). The
service endpoints must independently match the trusted connection factories;
database and role names alone do not authenticate servers. No credentials
or commands are accepted through application APIs. Configure authenticated
TLS verify-full or a trusted local Unix socket. Example trusted operator code:

```python
from platform_core.postgres_backup import PostgresArchiveTools, backup, restore

# source/target are separately verified PostgresDatabase instances.
# source_tools and target_tools are separately configured PostgresArchiveTools
# using absolute reviewed pg_dump/pg_restore paths, private service and passfiles.
# backup_key is a random 32-byte key, protected separately from archive copies.
backup(source, "/private/postgres.enc", backup_key,
       expected_version=18, tools=source_tools, writers_fenced=True)
# Pre-create a dedicated fresh target database with a DISTINCT name; revoke
# PUBLIC and all non-owner direct CONNECT grants. Stop workers, fence hosts,
# restrict network and inherited role access; no other sessions may exist.
restore(target, "/private/postgres.enc", backup_key,
        tools=target_tools, isolated=True)
```

The default adapter runs fixed argument lists, no shell, bounded timeouts
and no interactive password prompt. It dumps the platform schema in custom
format, explicitly including the vector extension from migration 9 onward.
Restore authenticates the entire archive before invoking the tool, rejects
same-name, existing-schema, wrong-major, non-owner/open-CONNECT and
concurrently connected targets, and uses a single transaction without
cleanup, database creation, ownership or source privilege restoration.
Trusted tool configuration and endpoint fencing are mandatory; privileged
roles can bypass direct CONNECT restrictions. A successful logical manifest
comparison is not proof of complete schema or sequence equivalence.
Never use an archive from an untrusted producer: PostgreSQL restore can
execute SQL embedded in a dump.

Wrong key, tampering and invalid format prevent the restore command.
A failed command or post-restore verification may leave an unknown or
committed but unverified target: keep it isolated; do not retry in place.
Restore does not grant runtime privileges, enable application serving,
quarantine individual historical tasks, reconcile external effects or
activate any restored identity. The operator must separately verify
schema, extension versions, sequences, constraints, grants, current
identity/credential revocations, task/lease fencing and upstream effects
before cutover. No automatic production database backup or restore occurs.

The added fixture tests cover authenticated envelope roundtrip, wrong
key/tamper/truncation, no overwrite, explicit fencing, failure handling,
fresh nonce and fixed subprocess arguments. The dedicated disposable
PostgreSQL CI job additionally exercises native pg_dump and pg_restore
against the pinned container, restores to a newly created isolated fixture
database, checks exact logical rows and denies a second restore and
runtime CONNECT. CI uses no production data. Scheduled/off-host backup,
PITR, sequence/privilege reconciliation, migration rehearsal, durable
recovery fencing, key escrow/rotation and measured disaster drills remain
pending.

## Offline migration rollback rehearsal

The operator-only `platform_core.postgres_migration_rehearsal.rehearse` helper
requires a distinct isolated clone, an authenticated logical baseline from
the encrypted backup, the same independently protected backup key, and at
least one pending bundled migration. Do not point it at an active database.
Verify the actual endpoint identity separately; name inequality is not a
substitute for fencing. Keep the source and clone fenced throughout and
prevent privileged/inherited connections. Example:

```python
from platform_core.postgres_migration_rehearsal import rehearse

# Restore a supported older-version encrypted archive to an isolated clone.
# manifest is the result of restore() and backup_key is the same protected key.
report = rehearse(clone, manifest, backup_key,
                  source_database="original_db", isolated=True)
# Report confirms the rehearsal rolled back, not that production was upgraded.
```

The helper verifies owner-only direct CONNECT privileges, no other sessions,
the same PostgreSQL major version, absence of unexpected future bundled
relations and the authenticated baseline. It runs the normal migration DDL
and ledger verification inside one transaction under the same migration
advisory lock. A private sentinel forces transaction rollback. A fresh
transaction must observe the original ledger, absence of future relations and
the same logical row manifest before a success report is returned.
No arbitrary SQL, automatic retry, production upgrade, downgrade or cutover.
A rejected rehearsal or connection loss is not permission to retry blindly;
keep the clone isolated and inspect it.

The manifest does not cover sequences, arbitrary schema objects, privilege
drift, external systems or physical state. This helper is not a complete
rollback guarantee for future migrations with nontransactional/external
effects; such migrations require independent review and acceptance.
Five fixture regressions and an actual disposable v17-to-v18 PostgreSQL
rehearsal followed by a normal committed migration are included in CI.
Production-sized restore/rehearsal, full schema/sequence/grant reconciliation,
quarantine of historical execution state, and measured recovery drills
remain pending.

## Restored-state quarantine and offline execution fence (version 18)

After authenticating and restoring a version-18 archive, trusted operators
can apply `platform_core.postgres_recovery_quarantine.quarantine` once.
The original encrypted backup must be retained because quarantine replaces
the restored project access policies. Fence old hosts, workers, connector
credentials and external dispatch separately before running this operation.
The target must have a distinct database name, matching server major,
owner-only direct CONNECT grants and no other sessions; inherited and
privileged access still requires independent operator isolation.

```python
from platform_core.postgres_recovery_quarantine import quarantine
report = quarantine(restored, manifest, backup_key,
                    source_database="original_db", isolated=True)
assert report["quarantined"] and not report["activation_allowed"]
```

This validates the authenticated baseline and uses one serializable
transaction under the migration lock. It cancels unfinished task intents
using the existing append-only event path, removes restored memberships,
disables application registrations and agent/model/connector configurations
(incrementing enabled descriptor revisions), and installs an explicit
deny-all access policy for every restored project. Completed task results,
existing outcomes and historical approvals, claims, credential-use records
and outbox events remain intact. An audit event per project binds the
quarantine to the verified manifest. The committed fence is independently
rechecked. The runtime role grant helper rejects execution when a quarantine
audit marker exists, even if memberships are accidentally reinstated.
Read-only grant inspection is still allowed. No release API is provided.

Unresolved execution claims, external requests and unacknowledged outbox
events are counted for reconciliation; none are retried, fabricated as
acknowledged, or claimed to have been applied. Quarantine does not determine
whether historical external effects occurred after the backup. Do not
manually bypass the grant guard or replace the deny-all policy. A future
recovery release procedure must independently reconcile identities, policy,
sequence/privilege/schema state, upstream effects, and permanently fence
historical requests and deliveries before granting any runtime access. Old
hosts must remain fenced. No activation, key rotation, or production
migration occurs.

Fixture regressions cover explicit isolation, authenticated baseline,
rollback and postcommit failure, fence verification and blocked runtime
grants. The disposable PostgreSQL archive integration also checks real
quarantine, preserved completed outcomes, cancelled pending intent,
denial after membership reintroduction and source isolation. Production
cutover and independently assessed recovery release remain outstanding.

## Read-only restored schema, privilege and sequence reconciliation (version 18)

An operator can compare a quarantined restore against a separately created,
empty database migrated with the reviewed version-18 migrations and trusted
matching PostgreSQL and pgvector packages. Both endpoints must remain isolated
and independently authenticated; distinct names alone do not establish this.
The reference must not originate from the recovery archive or a potentially
compromised source. Use equivalent locale and server configuration.

```python
from platform_core.postgres_recovery_reconciliation import reconcile

report = reconcile(restored, reference, isolated=True)
# A matching report is necessary but never sufficient for recovery release.
assert report["reconciled"] and not report["activation_allowed"]
```

Read-only transactions verify the ledger, direct database isolation, and the
restored quarantine fence. Bounded, order-independent catalog fingerprints
compare relation properties, column definitions, constraints, indexes, user
triggers, routine definitions/attributes, types, extensions, RLS policies and
sequence configuration/ownership. Effective ACL comparisons cover schema,
relations/sequences, columns, routines, types, database and default grants.
Owner identities are normalized; unexpected nonowner role grants are counted.
The audit identity sequence is checked without consuming a value: the next
candidate must exceed the greatest existing audit ID and remain within its
bounds. The report provides category-level drift and a minimum safe next
candidate, not arbitrary SQL or sensitive catalog definitions.

No automatic repair, setval, privilege grant, policy change or release is
performed. The archive intentionally omits source privileges, so restore may
reinstate default PUBLIC routine EXECUTE (notably the outbox trigger function).
Compare against the trusted reference and explicitly review/revoke any unwanted
grant before rerunning reconciliation. Never copy live source ACLs blindly.
An unsafe sequence requires an independently reviewed operator repair on the
isolated database; sequence changes can have nontransactional effects.
Do not rewind a sequence to reuse historical IDs or lower a safe sequence.

The comparison is not exhaustive: aggregate internals, operator classes,
collation versions, underlying extension binaries, database-wide objects
outside the platform namespace, cluster roles/memberships, inherited access,
physical integrity, external identity/credential state and upstream effects
require separate review. An empty or wrong reference is not a trust anchor
without independently verified migration provenance. No success report grants
activation authority. Seven fixture regressions and a disposable PostgreSQL
test of clean comparison, index/column privilege/sequence drift and explicit
test-only remediation are included. Production recovery release and historical
replay fencing remain pending.

## Controlled release gate for new project scopes (version 18)

Recovery does not reopen any historical project. After restoring, quarantining
and reconciling against an independently migrated reference, an operator may
install a permanent recovery fence in the owner-only
`uai_recovery_fence` schema. Keep the original archive and all external
evidence. Both database endpoints, old hosts and external credentials must
remain independently fenced. Use a freshly authenticated post-quarantine
manifest and two distinct operator/reviewer identities. Evidence digests must
refer to independently reviewed records of old-host fencing, upstream effect
reconciliation and identity/credential rotation. The code validates receipt
shape and distinct identifiers, not the authenticity of those external reviews.

```python
from platform_core.postgres_recovery_release import ReleaseEvidence, arm_release

evidence = ReleaseEvidence(operator_id, reviewer_id, hosts_sha256,
                           effects_sha256, credentials_sha256)
report = arm_release(restored, reference, quarantined_manifest, backup_key,
                     evidence, isolated=True, consent=True)
assert report["gate_armed"] and not report["production_activated"]
```

The gate checks reconciliation and the authenticated logical manifest, then
atomically records historical project keys and a manifest-bound release receipt.
Owner-only SECURITY DEFINER triggers with fixed search path deny INSERT, UPDATE
and DELETE touching historical keys on every version-18 project-scoped table.
ALWAYS-enabled statement triggers reject TRUNCATE. Historical memberships stay
absent and deny-all policies and disabled deployments remain in place.
Existing claims, credential uses and pending deliveries remain historical
records, not runnable instructions. New project scopes may be provisioned only
under new independently approved identities, credentials and IDs. The runtime
role grant helper requires the verified receipt, inventory, trigger definitions,
ACLs and historical authorization fence before issuing any ordinary grants.
It does not grant database CONNECT or configure production routing. An
unprivileged runtime must still use application-level authorization; direct
SQL SELECT on platform tables is not a tenant privacy boundary. Privileged
owners can change DDL and must remain trusted and independently controlled.

This is a deliberately conservative new-scope release gate, not in-place
resumption of old projects or automated migration of their data. Do not reuse
old project IDs, reintroduce old worker credentials or automatically resubmit
historical requests under new IDs. No upstream outcome is inferred from
local records. A future release design must address any separately required
historical read-only export, cross-project data import, cluster-level access
controls and production cutover. The existing v1 encrypted backup format
cannot include the fence schema and now refuses a release-gated database
rather than omit it. Fence-aware backup/restore and disposable disaster drills are implemented below;
production operational acceptance is still mandatory. Never remove the fence
to obtain a backup. The new triggers also mean the pre-release clean reference
comparison is not a post-release schema verification mechanism; use the gate
verification and independent catalog review.

Tests cover explicit evidence/consent, rejected reconciliation and manifest,
historical write denial, fresh scope creation, blocked grant on trigger
tampering and archive refusal. A real disposable PostgreSQL test is included.
No live release is performed.

## Fence-aware encrypted archive v2

A released version-18 database with permanent historical-project barriers can
be archived with the explicit `backup_fenced` and `restore_fenced` APIs.
The v1 format and API remain unchanged for ordinary sources and reject
release-gated databases. A distinct authenticated v2 header and derived
encryption/manifest keys prevent format confusion. The fixed custom dump
includes both `uai_persistence` and `uai_recovery_fence`, with pgvector
dependencies and without source privileges, ownership or tablespaces.

```python
from platform_core.postgres_fence_backup import backup_fenced, restore_fenced

manifest = backup_fenced(source, private_archive, backup_key,
                         tools=tools, writers_fenced=True)
result = restore_fenced(isolated_target, private_archive, backup_key,
                         tools=tools, isolated=True)
assert result["verified"] and result["held"]
assert not result["activation_allowed"]
```

Independently fence all source writers, DDL changes and sequence consumers
throughout backup. The bounded authenticated manifest verifies the platform
rows, historical scope inventory, release receipt, platform and sidecar
catalog fingerprints, and exact safe audit sequence state before/after
dump and after restore. The existing release verifier checks the complete
historical trigger inventory, function body, disabled historical
configurations and owner-only fence ACLs. The archive is authenticated
before target writes. The restore must use a fresh, differently named,
independently isolated, owner-only target with matching server major.
Runtime grants are not copied. Known security-sensitive routine PUBLIC
grants are revoked after restore, and unexpected nonowner grants fail
closed.

Before invoking pg_restore, a separately committed owner-only
`uai_recovery_hold` schema is installed. It survives failed or uncertain
restores. The runtime grant helper refuses execution whenever the hold
exists, even if the archived release receipt is valid. An old release
receipt cannot authorize a new target. Historical write guards remain
intact, but every previously active scope and identity requires a fresh
independent recovery review. The restore API does not remove the hold, enable runtime CONNECT, resume
workers or activate production. The separate [fresh-evidence release](postgres-held-recovery-release.md)
API removes the hold only after validating and fencing every restored scope.
Do not manually remove the hold or reuse a partially restored target. A held database is not an
eligible v2 backup source. Retain original encrypted archives and external
recovery evidence.

The manifest comparison is logical and bounded, not a complete physical,
cluster-level or external-state integrity proof. Source ACLs are
intentionally excluded. The operator must independently control endpoints,
owners, role inheritance, external secret rotation and all old hosts.
Eight archive regressions, an offline grant-hold regression and real
PostgreSQL second-generation archive coverage are included. Fresh target release and disposable failure drills have since been implemented.
See the [recovery engineering acceptance record](recovery-engineering-acceptance.md)
for current CI evidence and outstanding production cutover requirements.
