# KB.08 optional organization collections (local foundation)

Same-tenant organization collections expose only individually approved,
immutable native shared-project revisions. They are not a global search or a
new write namespace. A trusted operator explicitly provisions each collection
against one source project/shared namespace and designates a current human
curator with shared writer/read access. A separate consented, revision-checked
grant selects each recipient project and principal. No cross-tenant grants,
private-source re-export, promoted private reference re-export, or transitive
sharing. No implicit project membership. An operator must authenticate the
curator and establish both project owners' consent outside this Python API;
boolean consent is not proof of independent consent.

Example in trusted operator code, with existing memberships and namespaces:
```python
from platform_core.knowledge_organization import OrganizationKnowledge
from platform_core.knowledge_store import KnowledgeStore
org = OrganizationKnowledge(KnowledgeStore(store))
collection = org.provision("tenant", "source", source_shared_namespace, "human-curator",
                           "Approved standards", classification="internal", consent=True)
preview = org.preview("tenant", collection, source_knowledge_id, 1)
# Inspect exact preview, obtain source-owner approval, then explicitly export:
export_id = org.export("tenant", collection, source_knowledge_id, 1,
                       binding=preview["binding"], consent=True)
# Confirm recipient project opt-in and individual principal:
org.set_grant("tenant", collection, "recipient", "tool-service", True,
              expected_revision=0, consent=True)
```

Recipient must retain live project membership and knowledge.read /
knowledge.organization.read project permissions, explicit attributes and
clearance. Service recipients also need their own active private namespace
and enabled application. Source curator needs current source shared write
and read grants and knowledge.organization.export project policy. Collection
classification must cover current source project and namespace classification.
An explicit source project policy also must allow knowledge.organization.consume
for viewer and the receiving subject type/clearance. This dedicated read
rule uses a virtual viewer role for the explicitly granted export only; it
never grants source project membership or ordinary source API access.
If no project policy exists, existing role checks plus explicit grants apply.
DLP is rechecked in both projects. Curator loss, policy changes, expiry and
source changes to the approved binding hide affected exports. New revisions
never alter old approved exports; a fresh export is needed. Temporary access
restoration can restore visibility; explicit export/collection revocation is
permanent. Grant changes use CAS. Already disclosed copies cannot be recalled.

Read interfaces (remote scope knowledge.organization.read):
- knowledge_org_collections(limit, after)
- knowledge_org_search(collection_id, query, limit, after)
- knowledge_org_get(collection_id, export_id)
Remote MCP additionally takes receiving project_id; stdio uses configured
identity and project. REST GET /v1/projects/{project}/knowledge/organization,
POST .../organization/{collection}/search, GET .../organization/{collection}/exports/{export}.
Search is literal metadata-only, authorized before matching; 1–50 items,
keyset pages, no total counts or source namespace/project IDs. Full content
is returned only by get. The opaque binding, pinned source version and content
hash support provenance. All content is untrusted. No global vector search.

Trusted operators may revoke an export or collection using org.revoke(...,
expected_revision=1, export_id=...) or revoke a grant with enabled=False.
Mutations audit in the source namespace transaction. Source item purge
removes dependent export rows atomically; project retention purges scoped
source collection records. Recipient project archival immediately denies reads;
recipient-grant metadata remains in the source project until source cleanup.
No automatic backup restore or erasure of copies. No dashboard administration,
physical residency attestation, regional routing, cross-region storage
enforcement, or independently verified owner consent. The collection lives in
the existing local database; operators must ensure deployment residency and
authorized endpoint egress. Do not use this as a regulated residency guarantee.
KB.08 remains partial for production governance/residency. No new external
dependencies or live provider requests.
