# PostgreSQL knowledge schema and runtime privileges (partial)

Migration 3 extends the isolated versioned PostgreSQL schema with six tables:
application registrations, shared/private namespaces, shared grants, knowledge
items, immutable revisions and namespace-scoped audit. Migration 1 and 2
statements/checksums are unchanged. An existing version-2 database upgrades
through the existing explicit checksum/CAS migration ledger; no SQLite data
import or production database changes are performed.

Composite keys scope all references to tenant and project. Private namespaces
require an application and an owner principal; uniqueness reserves each
application and owner once per project. A partial unique index reserves one
shared namespace per project. The shared-only grant foreign key rejects grants
on private namespaces. Versioned knowledge records include content and request
hashes, author and idempotency key. These are constraints and storage fields,
not a complete knowledge API or authorization guarantee.

Use the existing migration procedure with a trusted owner connection. Inspect
status and dry-run against the observed version before explicitly applying.
Version 3 continues to support the context runtime profile with no permissions
on knowledge/application tables. A distinct pre-provisioned, unprivileged
knowledge service login can be inspected and granted the fixed profile:

```python
from platform_core.postgres_runtime_role import KnowledgeRuntimeRole
role = KnowledgeRuntimeRole(owner_db, "uai_knowledge_runtime")
print(role.configure())  # read-only plan
# role.configure(execute=True)  # explicit trusted operator approval
```

The knowledge runtime has SELECT on core identity/policy and application,
namespace and grant tables, plus SELECT/INSERT on knowledge items, revisions
and knowledge audit. It cannot mutate grants, applications, namespaces or
policies, update/delete revisions, access context rows or the context audit,
use the context sequence, or read the migration ledger. The context runtime
cannot read knowledge. Both roles are trusted services across tenants; these
are not user or tool credentials and do not enforce row-level isolation.

Remaining work: trusted provisioning, transaction-local namespace authorization,
native publication/get/search/history with CAS/idempotency, promotion approval
and revision binding, source lineage, retention/tombstones, organization-level
exports, pgvector, migration reconciliation and external acceptance. Do not
expose the schema via API/MCP before these controls are implemented and tested.
No provider memory access, live PostgreSQL test result or production-readiness
claim. The existing SQLite KnowledgeStore is unchanged.

Fixtures test migration upgrade/rollback, exact role inventory and cross-profile
privilege denial. The optional disposable real PostgreSQL test now also checks
private grant rejection and single shared namespace uniqueness. Running fixture
tests does not establish actual PostgreSQL server behavior.
