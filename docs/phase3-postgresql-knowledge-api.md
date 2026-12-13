# Native PostgreSQL knowledge HTTP API (partial)

The native context/document API optionally exposes shared knowledge and
independent human promotion review. Supply both dedicated KnowledgeRuntimeRole
and PromotionRuntimeRole connections to create_postgres_app as
knowledge_database and promotion_database. All four database targets must
have the same configured database name and distinct roles; independently
verify endpoint identity, TLS and exact grant profiles before serving.

The existing API remains human-only. Each data operation checks native
human eligibility, suspension, project and namespace authorization in the
same serializable transaction. Private namespaces remain owned exclusively
by their designated service principal. A bearer token mapped to a service
principal cannot access them. Do not weaken this restriction to enable
private knowledge or promotion requests. Those operations need independent
workload authentication and a separate service transport, now provided by the
[native workload knowledge API](phase3-postgresql-workload-api.md).

## Routes

Under /v1/projects/{project_id}/knowledge:

| Route | Methods |
| --- | --- |
| / | GET visible namespaces |
| /{namespace_id}/items | GET browse, POST publish |
| /{namespace_id}/search | POST literal search |
| /{namespace_id}/items/{knowledge_id} | GET latest/pinned version, PUT CAS update |
| /{namespace_id}/items/{knowledge_id}/history | GET revision metadata |
| /{namespace_id}/promotions | GET independent reviewer queue |
| /{namespace_id}/promotions/{promotion_id} | GET review |
| /{namespace_id}/promotions/{promotion_id}/decision | POST bound decision |
| /{namespace_id}/promotions/{promotion_id}/revoke | POST authorized revocation |

Publication uses the authored knowledge role. Read, search and history use
the existing unified promotion-aware store, including approved references
subject to live source and reviewer checks. All route scopes are explicit.
Denied or missing objects share 404; conflicts return 409; invalid requests
are sanitized. HTTP security auditing, bounded request bodies and no-store
responses follow the native context API. No new schema or grants are created.

## Verification

The existing required native PostgreSQL HTTP CI scenario exercises real
restricted roles, with a mocked token introspection endpoint. It seeds a
private authored source and pending promotion through trusted service
fixtures; HTTP cannot initiate that private service operation. Tests cover
shared namespace discovery, private and cross-tenant denial, idempotent
publication, revision conflicts, pinned reads, history, search, reviewer
authorization, approved reference visibility, grant removal and revocation.
Additional fast checks exercise partial or mismatched role configuration.
The tests must pass before claiming verified acceptance.

## Remaining work

Independent workload TLS deployment validation, lineage ingestion, semantic and organization
knowledge routes, native project discovery, real IdP and independent AI
host acceptance, and MCP transport remain outstanding. No public listener,
production deployment or fallback to SQLite knowledge is introduced.
