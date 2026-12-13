# Native PostgreSQL organization knowledge HTTP

Both native human and workload API factories accept an optional
organization_database. Configure a dedicated, independently verified
OrganizationRuntimeRole on the same authenticated PostgreSQL endpoint
as the authored knowledge and promotion roles. The new role must be
distinct from all other configured runtime roles, including optional
semantic and ingestion roles. The factories do not verify endpoint TLS
identity or role grants; operators must verify them before serving.

## Read-only recipient routes

Under /v1/projects/{project_id}/knowledge/organization:

| Route | Method | Purpose |
| --- | --- | --- |
| / | GET | Visible collection metadata and keyset pagination |
| /{collection_id}/search | POST | Literal search over visible pinned exports |
| /{collection_id}/exports/{export_id} | GET | Exact authorized exported revision |

All routes require both knowledge.read and knowledge.organization.read
OAuth scopes. The existing human/workload authentication and native
transaction guards remain in effect. An organization recipient obtains
no source-project membership or private namespace authority. Native
authorization validates current recipient membership, collection grant,
classification, curator authority, source policy, retention and content
binding in the same transaction. Service recipients must retain their
own enabled project-private application identity. Source and recipient
DLP policy remain in force. Search returns metadata rather than content;
explicit get returns only the pinned approved revision, with untrusted
content labeling. Disabled grants, collections, exports or application
registrations take effect on subsequent requests.

The organization routes are deliberately registered before generic
namespace routes. They use no SQLite content fallback, model calls,
automatic copying or re-export. Existing local security audit metadata,
body limits and sanitized errors are retained.

## Controlled exports remain operator-only

OrganizationKnowledgeAdmin retains the separate trusted operator
workflow: explicitly consent to a collection bound to an authorized
human curator and native shared namespace; preview an exact source
revision and approve its binding; grant a recipient project/principal
with explicit receiving consent; revoke grants or exports by revision.
Only native authored shared knowledge is eligible; private promotions
and imported lineage are not eligible. No administrative write routes,
unreviewed sharing or cross-tenant export is introduced by this change.

## Verification scope

The mandatory native PostgreSQL HTTP test provisions a source project,
a distinct recipient project, an authorized human and a dedicated
service recipient. It checks exact revision reads after a source update,
metadata-only search, visible collection pagination, dual OAuth scopes,
source membership denial, cross-tenant denial, disabled receiving
application, source policy veto, recipient grant revocation, export
revocation and absence of HTTP export administration. The existing
restricted organization read role is exercised against real PostgreSQL.
The trusted ASGI peer adapter and OAuth introspection remain test fixtures.
Fast configuration tests check role separation and no startup database
connection. CI must pass before acceptance.

Optional read-only native MCP tools reuse this store and the same role
separation; see [stdio](phase3-postgresql-mcp-stdio.md) and
[remote MCP](phase3-postgresql-remote-mcp.md). The existing disposable
native suite covers SDK calls, pinned export, dual scope checks, and live
revocation. Production identity-provider/TLS deployment, external AI client
interoperability, and a separate independently reviewed operator interface
remain outstanding.
