# KB.02 authenticated knowledge retrieval and publication

Six MCP tools are available on existing stdio and authenticated Streamable HTTP
servers: knowledge_namespaces, knowledge_search, knowledge_get, knowledge_history,
knowledge_publish, knowledge_update. Stdio binds the trusted startup project and
principal. Remote calls take project_id, never tenant/user identity. Existing
authentication, project authorization, dedicated service identities and namespace
grants remain authoritative. Remote knowledge.read and knowledge.write are distinct
scopes; require the existing base scope too. Shared project membership alone does
not grant knowledge access. No client-facing namespace provisioning or sharing.

HTTP routes under /v1/projects/{project_id}/knowledge:
- GET root: discover permitted namespaces.
- POST /{namespace_id}/search: query, optional limit (1–50), after (ID cursor).
- POST /{namespace_id}/items: title, content, request_key.
- GET /{namespace_id}/items/{knowledge_id}: optional version.
- PUT /{namespace_id}/items/{knowledge_id}: title, content, request_key, expected_version.
- GET /{namespace_id}/items/{knowledge_id}/history: optional limit, after (version).

Search is literal substring matching with SQLite ASCII case-insensitivity across
latest title/content. It does not search other namespaces, old revisions or
provider memory. Metadata-only pages omit content, snippets, scores and global
counts. Retrieve the exact item/version separately; content hash verification
happens on get. History returns metadata only. Results are live pages, not a
snapshot. Limits bound result size, not database scan time. Knowledge content
and metadata are untrusted. No automatic promotion or semantic indexing occurs.
Queries are DLP checked and HTTP search uses POST to avoid query strings; configure
server/proxy logging to avoid sensitive path and payload disclosure. Existing
private database and trusted administrator limitations apply. The API returns
sanitized knowledge validation errors; MCP argument validation remains SDK-managed.
Real provider identities, actual AI product acceptance, provenance links,
approval-based promotion, retention and production deployment remain pending.
