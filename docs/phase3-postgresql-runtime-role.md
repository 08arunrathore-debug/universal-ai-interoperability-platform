# PostgreSQL context runtime role (partial)

This is an isolated trusted-service privilege profile for the version-2
PostgreSQL schema. It is not an application backend switch, a tenant
authorization mechanism, RLS, or a production acceptance claim.

A database administrator must provision a dedicated LOGIN role (without
superuser, CREATEROLE, CREATEDB, replication, BYPASSRLS, memberships or
ownership) and separately configure authentication and endpoint verification.
Do not use the migration owner as the runtime identity. Run the following
only with an independently verified dedicated database and owner connection
factory as described in [the persistence foundation](phase3-postgresql-persistence.md).

```python
from platform_core.postgres_runtime_role import ContextRuntimeRole
profile = ContextRuntimeRole(db, "uai_context_runtime")
print(profile.configure())  # read-only plan
# Explicit operator approval after reviewing the plan:
# print(profile.configure(execute=True))
```

The fixed profile grants schema USAGE, SELECT on the eight identity/policy
tables and SELECT/INSERT on contexts, context revisions and audit events,
plus USAGE on the audit identity sequence. It denies ledger access,
policy changes, updates/deletes/truncation, schema CREATE and grant options.
The inspector checks effective table and column privileges, role attributes,
memberships, database/relation ownership and expected relation inventory.
Excess privileges fail closed rather than being silently revoked. Apply
uses the migration advisory lock and repeats inspection before commit.
It does not protect against privileged external concurrent DDL. No database
roles are created, no passwords or DSNs are received, and no grants are
executed by merely importing this module.

This service role can read all tenants in these tables. It must never be
issued to end users or tools. Review other schemas, database privileges,
functions, default privileges and external role changes separately. A
transaction-aware authoritative identity/policy adapter, context CRUD and
tenant isolation enforcement are still required before application exposure.
The role profile is intentionally version-2 specific; future migrations
must update the inventory and re-review privileges.

Fixture tests cover planning, apply/idempotence, invalid role, excessive
privileges, schema drift and failed postconditions. Live PostgreSQL grant
and denial acceptance requires an isolated database, reviewed Psycopg
driver and separately provisioned role; it is not claimed here. SQLite is
unchanged.

Version 3 extends the context profile to verify the additional knowledge tables have no effective privileges. The separate [knowledge runtime profile](phase3-postgresql-knowledge-schema.md) is version-3 only and cannot access context rows or audit. Existing version-2 behavior is retained.
