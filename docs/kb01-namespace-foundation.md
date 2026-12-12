# KB.01 local namespace foundation

Trusted Python store only. No client-facing API, provider memory import or
migration of existing context records. A trusted operator provisions one shared
namespace per project and a private namespace per application registration and
dedicated service principal. The registration is not an authentication
credential: use independently authenticated service principals, never a shared
human account or caller-supplied identity. Existing OAuth/workload mappings may
be configured by operators; transport wiring is separate KB.02 work.

Example trusted composition (existing store, project membership, application
registration and explicit principal attributes are prerequisites):

```python
from platform_core.knowledge_store import KnowledgeStore
from platform_core.context_store import Principal
kb = KnowledgeStore(store)
shared = kb.provision("tenant", "project", classification="internal")
private = kb.provision("tenant", "project", classification="internal",
                       application_id=registered_application_id,
                       service_principal="codex-service")
kb.set_grant("tenant", "project", shared, "codex-service", "writer", expected_revision=0)
# Principal must derive from trusted authentication, never from a request field.
actor = Principal("tenant", "codex-service")
item = kb.publish(actor, "project", private, "Finding", "Synthetic knowledge", "request-1")
assert kb.get(actor, "project", private, item["knowledge_id"]) == item
```

Private namespaces cannot be granted to other principals or reassigned.
Shared grants are explicit, revision-checked and never elevate project
membership. All accesses require current clearance and project permissions
knowledge.read or knowledge.write; private access also requires the bound
service identity and enabled application. Classification is fixed per namespace
and requires explicit subject attributes even for public data. Null grant
role revokes; namespace revocation is permanent. Application disable blocks
access only while disabled. Membership, suspension and policy checks are live
at the transaction boundary. Trusted database administrators can bypass controls.

Content is bounded, DLP checked, versioned with CAS and payload-bound
idempotency, and hash-verified on retrieval. Records carry server IDs, author,
timestamp and namespace classification. Knowledge is untrusted data. No
credentials or private reasoning traces should be ingested; DLP is not exhaustive.
A separate scoped knowledge_audit table records mutations transactionally without
exposing private IDs or counts in existing project-wide audit listing. Its
operator-only export is not implemented. Hashes detect content corruption, not
malicious database administration. Existing project purge enumerates scoped
tables; dedicated retention acceptance and per-item lifecycle are KB.05 work.

Source references, promotion/review state, individual labels, TTL, index
status, semantic search, discovery, MCP/API and independent host acceptance
are outstanding. No native provider memory access or physical encryption claim.
The tests exercise two applications registered by the same human, separate
service principals, tenant/project isolation, grants, policy, revocation,
concurrency, revision integrity, DLP and transactional audit rollback.
