# Native PostgreSQL remote MCP (experimental)

The opt-in create_native_remote_app factory exposes stateless MCP Streamable
HTTP through the pinned Python MCP SDK. It accepts independently verified
context, document, knowledge and promotion role connections to the same
authenticated PostgreSQL endpoint. No database owner credentials, schema
changes, or SQLite content fallback are introduced.

Use NativeHumanBindings for a human OAuth listener. Supply a separate
NativeServiceBindings instance and WorkloadRegistry for a workload listener
deployed with the existing VerifiedH11Protocol TLS 1.3 adapter. The workload
listener requires a verified certificate on every request and matching
OAuth principal; client-supplied certificate headers are ignored. The human
listener rejects registered workload principals, and every native transaction
requires an explicit human subject. Workload data transactions require an
explicit service subject. No automatic certificate enrollment or role grants.

Configure resource_url as the exact canonical HTTPS /mcp URL, issuer_url as
the trusted issuer, and allowed_hosts as its canonical authority. The
TokenVerifier audience and issuer must match. Configure exact HTTPS origin
allowlists (empty is valid). Every non-metadata request is introspected and
each tool has an independent OAuth scope check at both transport and
invocation boundaries. No MCP session identity cache. The protected resource
metadata describes the resource and supported scopes; this is not an
authorization server or a complete OAuth client registration deployment.
For the workload listener even metadata requires its verified peer.

The tool subset covers project discovery, context publication and pinned
reads, literal context search, artifact bytes and handoffs, private/shared
knowledge publication, browse, search, history and retrieval. Only the
workload listener exposes promotion requests and requester revocation.
Human approval remains on the separate authorized HTTP API. Native
transactions check current subject, suspension, project and resource
permissions and offline recovery hold. Request content is bounded to
2 MiB; native successful mutations retain transactional audit. HTTP admission
and response-status audit use a separate explicit protected metadata store,
not an atomic cross-store transaction or per-tool success attestation.
No automatic retries after uncertain writes.

Required native PostgreSQL CI uses actual SDK Streamable HTTP clients
over ASGI transport, mocked introspection, and trusted certificate metadata
fixtures. It exercises distinct tenant identities, token switching,
scope denial, context/artifact/handoff/knowledge exchange, membership
revocation, private ownership, promotion request, certificate mismatch
and disable. The separate network acceptance below adds real loopback TLS.
External IdP, deployment and external AI-host acceptance are not claimed. Do not expose this prototype to untrusted
networks before independent deployment/security acceptance.

## Optional semantic and hybrid knowledge tools

Supply both `semantic_database` and `embedder` to enable
`knowledge_semantic_index` (knowledge.write) and
`knowledge_semantic_search` (knowledge.read). Without the pair, neither tool
is registered. The separate role, stable operator-approved embedding fingerprint,
current authorization and revision-bound vector logic are shared with the
[native semantic HTTP API](phase3-postgresql-semantic-api.md). Search returns
metadata only and supports semantic or hybrid mode with a bounded limit.
No automatic indexing, caller-selected model or paid provider fallback.
The native SDK integration exercises real pgvector with deterministic vectors,
mocked introspection and trusted peer fixtures; it is not real model or TLS acceptance.

## Optional private knowledge ingestion

Only the certificate-matched workload listener may configure a separate
`ingestion_database` (IngestionRuntimeRole). `knowledge_ingest` requires BOTH
knowledge.write and knowledge.ingest OAuth scopes, independently checked at
HTTP admission and invocation, plus current native source and namespace
permissions. Explicit boolean consent, pinned source version, namespace,
source kind (context, handoff, task), source ID and request key are mandatory.
Handoff and completed task sources use version 1. The native ingestion store
retains immutable lineage, deduplication and classification checks; no
background ingestion or shared namespace import. Human listeners reject
configuration and unconfigured listeners do not expose the tool. The existing
native integration suite exercises the transport with disposable PostgreSQL
and mocked introspection/trusted peer metadata, not production TLS.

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

Remote requests require both knowledge.read and knowledge.organization.read
at HTTP admission and invocation. The disposable SDK test uses mocked
introspection and trusted certificate metadata; deployed TLS remains open.

## Required real network TLS acceptance

The disposable PostgreSQL integration also starts two separate loopback
HTTPS listeners on ephemeral ports: a human bearer-only TLS 1.3 listener
and a workload listener using the existing `tls_config` and
`VerifiedH11Protocol` adapter. Temporary CA/server/client certificates
are generated with OpenSSL and client hostname and chain verification
remain enabled. Independent MCP SDK sessions share pinned context and
handoffs, enforce private/shared knowledge boundaries, and exercise
current membership revocation. The network checks reject wrong OAuth
subjects/audiences, missing scopes, disabled and unregistered certificates,
missing client certificates despite forwarded headers, TLS 1.2, and an
untrusted server certificate. The OAuth introspection endpoint is a test
fixture; the MCP network, TLS handshake and PostgreSQL transactions are real.
No production key material, public listener or external provider is used.
Missing OpenSSL or a failed network scenario fails the required native job;
there is no additional skip or fallback. This is engineering acceptance
only, not real external identity-provider/client or deployment approval.
