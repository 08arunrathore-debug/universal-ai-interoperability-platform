# Native PostgreSQL local MCP transport

The opt-in platform_core.postgres_mcp_server.create_native_server factory
exposes a project-bound MCP tool subset using the actual Python MCP SDK.
It does not modify the existing SQLite MCP bridge.

## Trusted local configuration

An operator-controlled launcher supplies four distinct restricted
PostgresDatabase connections (context, document, knowledge and promotion),
the approved Principal, project and explicit subject_type (human or service).
The role targets must name the same database; independently verify their
actual endpoint identity, TLS and grant profiles. Never supply database
owner credentials. No tool accepts tenant, user, role, connection or project
arguments. The operator owns the client process and startup configuration.

```python
from platform_core.postgres_mcp_server import create_native_server
from platform_core.context_store import Principal

server = create_native_server(context_database, document_database,
    knowledge_database, promotion_database,
    principal=Principal(approved_tenant, approved_user),
    project=approved_project, subject_type=approved_subject_type)
server.run(transport="stdio")
```

This is trusted local stdio only, not a network authentication mechanism.
Do not mount or run this server over HTTP or expose its process configuration
to untrusted users. The CI launcher is a disposable fixture, not a production
configuration loader. Existing native HTTP OAuth and certificate requirements
are unchanged.

## Tool coverage

Project discovery returns only the configured project. Context publication,
revision reads, metadata listing and literal search use native context
storage. Artifact publication/retrieval/list and pinned handoff creation,
retrieval/list use native document storage. Knowledge namespace discovery,
authored publication/update, unified read/browse/search and history use
the appropriate authored or promotion-aware role. A service may request
or revoke a promotion; independent human review remains on the authorized
human HTTP API. No grant administration, task execution or external action
tools are exposed.

Startup and subsequent transactions check eligible native subject type,
suspension and offline recovery hold. Each store enforces live membership,
policy, classification, revision and lineage rules as applicable. Private
knowledge still requires its dedicated enabled application binding; disabling
that registration is not a blanket revocation of context/document membership.
Use principal suspension for global native access revocation. Returned data
is untrusted; errors are sanitized and mutations are not automatically retried.

## CI and limitations

The required disposable PostgreSQL integration scenario starts separate
actual SDK stdio server subprocesses with restricted role credentials.
A writer creates context revisions, an artifact, a handoff and shared
knowledge; an independent viewer client retrieves the persisted records
and is denied writes and later reads after membership removal. A dedicated
service publishes private knowledge, requests a promotion, cannot read
the pending shared reference, and loses private access on application
disable and context access on suspension. Tests assert that tool schemas
do not expose identity or project selection. No paid AI services or actual
external AI application sessions are contacted.

Authenticated remote Streamable HTTP and optional semantic, ingestion and
organization tools are implemented in subsequent slices. Production launcher
configuration, multi-product acceptance and distributed delivery remain open.

## Optional semantic and hybrid knowledge tools

Configure both `semantic_database` and an operator-approved local `embedder`
to register `knowledge_semantic_index` and `knowledge_semantic_search`.
The startup-bound principal and project remain fixed, and each operation
uses the separate semantic runtime role and current native authorization.
The shared [semantic API configuration](phase3-postgresql-semantic-api.md)
validates role separation and pins the embedding fingerprint. Search returns
metadata for explicitly indexed current authorized revisions only, in semantic
or hybrid mode. Without the pair, the tools are absent. No model downloads or
automatic indexing occur. Disposable native CI uses separate stdio subprocesses
and deterministic fixture vectors against real pgvector, not external AI hosts.

## Optional private knowledge ingestion

For a service-bound bridge only, supply a separately verified
`ingestion_database` (IngestionRuntimeRole). It must target the same database
and a role distinct from context, document, knowledge, promotion and semantic.
The `knowledge_ingest` tool requires explicit boolean consent, a source kind
(context, handoff, task), source ID, pinned source version, namespace and
request key. Handoff/task sources have version 1. The store permits private
namespace owners only and revalidates current source access, DLP, provenance,
classification and immutable lineage. No automatic ingestion or shared copy.
Human bridges reject ingestion configuration. Without it the tool is absent.

## Optional organization knowledge tools

Configure an independently verified `organization_database`
(OrganizationRuntimeRole) on the same authenticated PostgreSQL endpoint,
with a role distinct from every other configured native role. Both human
and service identities can use the read-only tools when explicitly configured:

- `knowledge_org_collections`: visible collection metadata and pagination.
- `knowledge_org_search`: literal search of approved pinned exports, metadata only.
- `knowledge_org_get`: retrieve an exact approved export; content is untrusted.

No source project membership is granted. The existing native store enforces
current recipient, curator, source, classification, DLP and grant checks.
Revocation and disabled receiving applications take effect on subsequent calls.
No administration, re-export, automatic copy or cross-tenant access.
The tools are absent when the role is not configured.

The local bridge remains bound to its startup project and principal.

## Real native Codex host interoperability

The required disposable PostgreSQL job additionally downloads the existing
SHA-256-pinned Codex app-server release and runs it with a private temporary
home, credential-free offline model configuration and the restricted CI
stdio launcher. It performs actual MCP tool calls without starting a model
turn. A separate SDK client with a distinct native principal discovers the
publisher's context by tag, retrieves its pinned revision, and creates a
handoff and derived artifact. Codex discovers those resources, verifies the
original and revised context and observes live writer downgrade/revocation.
The native acceptance job fails if the configured binary is missing or the
scenario fails. No API keys or paid inference are required. This is real
Codex host protocol acceptance plus an independent SDK client, not evidence
of three distinct AI products, actual model reasoning, or a production
configuration. External host acceptance and real IdP deployment remain open.
