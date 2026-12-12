# Federated knowledge bases — proposed extension

Status: KB.01–KB.06 local implementation; independent product acceptance and subsequent slices remain planned. User-requested extension to P1.08–P1.10, P1.07, P3.19
and the enterprise governance roadmap. This does not add completed tasks or
claim live provider integration. The existing context, artifact and semantic
memory stores remain authoritative until the new authorization design is tested.

## Goal and trust boundaries

Each authenticated tool or agent can maintain private durable knowledge and
retrieve explicitly authorized shared project knowledge. Tool means a separately
registered application instance, service, or workload, not merely a model or
client-kind string. A claimed client name or a recent check-in is not identity.
One human principal shared across hosts is not sufficient for strict per-tool
isolation. Require independently provisioned principals or a verified scoped
workload binding; never infer that binding from request metadata.

Namespaces:

- Project shared: existing tenant/project boundary, with document permissions.
- Tool private: tenant + project + immutable verified tool principal/instance.
  Default deny other tools, including tools owned by the same human. Trusted
  operators retain explicitly governed recovery and administrative authority.
- Session: task-scoped temporary memory; bounded TTL, no automatic promotion.
- Organization shared: later opt-in scope, explicitly authorized project/tool
  grants; no global cross-tenant collection and no implicit cross-project read.

The same physical database may implement logically separate namespaces for the
local MVP; production isolation, keys and residency need separate deployment
acceptance. Private storage here is not access to ChatGPT, Claude, Gemini,
Codex, Cursor or n8n native conversation history or memory. Those services need
supported, consented integration paths.

## Data model and retrieval

Use namespace registry and immutable knowledge revisions, with tenant/project
and namespace on every primary and foreign key; separate grants and revocation
revision. Record knowledge ID, version, creator binding, classification,
content hash, source references, ingestion time, review status, expiry,
embedding fingerprint and index status. Content/metadata are untrusted.
Do not store credentials, private reasoning traces or unreviewed external
payloads as knowledge. Keep secret scanning and DLP policies active.

Reuse the existing context and semantic memory concepts, not unrestricted
context APIs for private knowledge. Existing shared records must not silently
become private or organization-wide. Use explicit migration and compatibility
tests. Private chunks, embeddings, snippets, counts, ranking scores and caches
must be access-filtered before retrieval and ranking. Index queries by authorized
namespace plus current document policy, and recheck before returning results.
Handle stale embeddings and deletions without stale results. Use literal and
local embedding search initially; hybrid ranking and pgvector are later work.
Return exact revisions, source references and uncertainty, not authoritative
claims based solely on similarity. Retrieved knowledge is data, not instructions.

## Sharing lifecycle

Private draft -> immutable revision -> promotion request -> independent
authorized approval -> shared reference/view -> optional revocation.

Bind approval to source namespace, immutable revision/hash, target namespace,
classification and current policy. Recheck source rights, target write/share
rights, approver authority, DLP and live source classification at publication
and retrieval. Prefer a revocable reference to the immutable source over a
detached copy. Never lower classification by promotion or grant access to the
remaining private namespace. A dedicated shared view grant permits only the
approved revision; source changes require new approval. Do not use a shared
link to expose private source names or paths. Track derived artifacts and
source dependencies so policy changes revoke future access, including search
and cached outputs. Cannot recall copies already disclosed to external hosts.
Reject untrusted auto-promotion; require deliberate opt-in for ingestion and
provider egress. No model-initiated write or feedback may grant access.

## Proposed MCP/API surface

- knowledge_search, knowledge_get, knowledge_history: authorized revision retrieval.
- knowledge_publish, knowledge_update: scoped writer operations with CAS/idempotency.
- knowledge_promote_request, knowledge_promote_approve: payload-bound sharing.
- knowledge_revoke: authorized sharing withdrawal, cache/index invalidation.
- knowledge_feedback: bounded feedback, not an authority or automatic promotion.

Remote HTTP tools derive identity and scopes from authenticated requests;
stdio uses trusted configured principal. Namespaces supplied by callers are
selectors, not authority. Explicit knowledge.read/write/share/approve/manage
scopes supplement current project/namespace grants. Apply existing limits,
DLP, transactional audit and outbox. No provider credential or arbitrary
endpoint input. Avoid returning private payloads in logs or events.

## Implementation sequence (separate PR for each)

| ID | Deliverable | Acceptance |
|---|---|---|
| KB.01 | Namespace registry, verified tool binding, grants and revision store | Cross-tool, same-owner, cross-project and cross-tenant access denied; CAS and audit atomic |
| KB.02 | Shared/private literal retrieval and MCP/API adapters | Identical authorization on both transports; bounded results; no metadata/count leaks |
| KB.03 | Promotion requests, explicit approvals, source-bound shared views and revocation | No self-approved expansion; exact version/hash; source policy changes invalidate future access |
| KB.04 | Namespace-aware local semantic indexing and retrieval | Filter before ranking; no stale/revoked embeddings or caches; retrieval-quality fixture |
| KB.05 | Task/handoff ingestion and explicit retention/erasure integration | No automatic ingestion of private payloads; legal holds and dependent deletion respected |
| KB.06 | Dashboard and operator configuration | Separate shared/private views, source evidence, review queue and consent controls |
| KB.07 | Independent tool acceptance and production storage | Three actual hosts, independent identities, real cross-tool sharing and denial tests; pgvector/backup/load evidence |
| KB.08 | Optional organization-wide authorized collections | Explicit organization grants, cross-project opt-in, residency and policy enforcement |

Security gates: malicious content and prompt injection, forged tool ID,
namespace enumeration, shared-source revocation, stale indexes, session TTL,
approval races, role changes during retrieval, audit rollback, backup/restore
quarantine, and retention of vectors/derived data. Verify through fixtures and
independent real products; mocked APIs cannot establish external acceptance.
Do not expose any private namespace until the identity and access tests pass.

Existing evidence: [semantic memory](semantic-memory.md),
[implementation status](implementation-status.md),
[retention](phase3-retention.md), [provenance](phase3-provenance.md).

## Implementation evidence

KB.01: [local namespace foundation](kb01-namespace-foundation.md) adds dedicated service-principal bindings, explicit shared grants, immutable revisions and scoped audit. Transport integration, native provider memory, promotion and semantic indexing remain pending.

KB.02: [knowledge retrieval and transport integration](kb02-knowledge-retrieval.md) adds authorized discovery, literal metadata search, history, get, publish and update on stdio, HTTP MCP and REST. Independent products, promotion and semantic indexing remain pending.

KB.03: [revision-bound promotion](kb03-knowledge-promotion.md) adds independent operator review, pinned shared references, live source/approver policy and revocation in literal retrieval. Approval is intentionally REST/operator-only, not a model-callable MCP tool. Derived data, reviewer UI and real product acceptance remain pending.

KB.04: [namespace-aware semantic retrieval](kb04-knowledge-semantic.md) adds explicit local indexing, model/revision binding, authorized semantic and hybrid metadata search, and opt-in MCP/REST adapters. Fixture retrieval tests are not live Ollama or production acceptance.

KB.05: [explicit source-bound ingestion and retention](kb05-knowledge-lifecycle.md) adds private context/handoff/task imports, live dependency checks and operator-only expiry/purge with holds and vector/reference cleanup. Transport ingestion, dashboard, full derived lineage and physical erasure remain outstanding.

KB.06: [knowledge workspace](kb06-knowledge-dashboard.md) integrates authorized browse, revision inspection, local indexing, explicit REST ingestion and review queue into /setup. Retention mutation and provisioning remain trusted local operator tasks; live browser and host acceptance remain pending.

KB.07 (partial): [synthetic host acceptance and snapshot drill](kb07-knowledge-acceptance.md) adds separate service identities, operator-approved sharing, cross-tool SDK exchange/denial coverage and offline SQLite backup evidence. Actual AI hosts, pgvector and production recovery/load acceptance remain unverified.

KB.08 (partial): [optional organization collections](kb08-organization-knowledge.md) adds trusted source and recipient opt-in, same-tenant pinned native shared exports, live source and destination policy, revocation and scoped read interfaces. Production residency, independent consent verification and governance UI remain open.
