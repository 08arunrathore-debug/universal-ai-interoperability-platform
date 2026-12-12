# PostgreSQL knowledge namespace authorization and provisioning (partial)

This opt-in version-3 implementation preserves the local shared/private
namespace model. It is not exposed through HTTP/MCP or the existing SQLite
KnowledgeStore. No live database changes or PostgreSQL acceptance are claimed.

Trusted runtime callers independently authenticate Principal and use
`authorize_namespace` inside the same serializable transaction as subsequent
scoped SQL. The function checks current project membership, suspension,
archival, RBAC/ABAC knowledge.read/write permission, explicit subject
attributes and namespace classification. Private access is limited to the
bound service identity and its currently enabled application (with a distinct
registrant). Shared access requires an explicit grant; writes require both
project and namespace writer permission. Unknown, disabled and unauthorized
namespaces return a common denial. No cached permission or bearer grant.

The operator-only KnowledgeNamespaceAdmin accepts a separate trusted owner
connection to the verified version-3 schema. Application registrations,
membership and identity attributes must already exist; this is not an identity
or application provisioning API. An operator must independently authenticate
and authorize the administrator outside this class. Never expose it to agents
or pass the owner connection into a user-facing runtime.

```python
from platform_core.postgres_knowledge_authorization import (
    KnowledgeNamespaceAdmin, authorize_namespace,
)
admin = KnowledgeNamespaceAdmin(owner_db)
shared = admin.provision("tenant", "project", classification="internal")
private = admin.provision("tenant", "project", classification="internal",
                          application_id="registered-app", service_principal="tool-service")
admin.set_grant("tenant", "project", shared, "tool-service", "writer", expected_revision=0)
with runtime_db.transaction(read_only=True) as conn:
    key, namespace = authorize_namespace(conn, principal, "project", private)
    # Future storage reads must use the exact key in this transaction.
```

Provisioning reserves a single shared namespace and one private namespace
per application and service principal. Existing bindings remain reserved
even after permanent namespace revocation. Shared grants use revision CAS
and are constrained by existing clearance and membership; a null role
revokes without deleting the revision. Each mutation writes only scoped
knowledge audit metadata in the same transaction, not project-wide audit.
Operator operations reject archived projects and unknown schema versions;
serialization and unique-key races are reported as conflicts without
automatic replay. Ambiguous commits require inspection before retry.

Serializable snapshots do not instantly revoke in-flight transactions.
The service role is privileged across tenants; database RLS, independent
security acceptance, owner credential handling and stronger external-effect
fencing remain outstanding. No application identity registration API, native
knowledge CRUD, promotion, retention, organization sharing, vector search or
migration/import is provided in this slice. Future lifecycle/semantic schemas
must integrate revocation with their dependent records. Seven SQL-shaped
fixture tests exercise tenant scope, shared/private authorization, current
policy and revocation, CAS, rollback and schema/input guards; they are not
real PostgreSQL transaction or database role tests.
