# Implementation status

**Current audit (2026-12-14):** [requirement-by-requirement gap audit and next queue](implementation-gap-audit-2026-12-14.md), through PR #155. Historical entries below remain for provenance; use the current audit for scoring and residual gaps.

Baseline status reviewed on 2026-12-05 against the [reference architecture and roadmap](unified_ai_platform_architecture.md#5-phased-implementation-roadmap) and repository contents. This is an evidence inventory, not a production certification. The P3.15 recovery engineering inventory was refreshed on 2026-12-13; other entries retain their original review scope. “Partial” means that some local foundation or documentation exists; it does not mean that the roadmap item or its acceptance criteria are complete. Claude Code connection and Codex app-server tool-call smoke tests are recorded below; neither establishes cross-host exchange.

## Phase 0 — Architecture validation and proof of concept

| ID | Status | Evidence and remaining work |
|---|---|---|
| P0.01 | Partial | The [Phase 0 proof scope](phase0-scope.md) and [reference architecture](unified_ai_platform_architecture.md) define a local test baseline. Product and deployment requirements remain unconfirmed. |
| P0.02 | Partial | The [provider compatibility assessment](provider-compatibility.md) records documented capabilities and limits; deployment-specific clients, accounts and terms remain to be verified. |
| P0.03 | Partial | The [local MCP server](../platform_core/mcp_server.py) uses stdio, with an SDK client and subprocess integration tests in [test_mcp_server.py](../tests/test_mcp_server.py). [Claude Code connected and Codex app-server invoked tools](provider-compatibility.md) locally; remote transport and authentication remain unverified. |
| P0.04 | Partial | [Provider documentation](provider-compatibility.md) identifies prospective execution surfaces. No programmatic provider execution integration is implemented or tested here. |
| P0.05 | Partial | An initial [public terms and data-handling review](phase0-provider-terms.md) exists. Account-specific agreements, privacy settings, retention and residency still require verification for intended use. |
| P0.06 | Partial | Initial [ContextPacket](../contracts/context-packet.schema.json) and [TaskEnvelope](../contracts/task-envelope.schema.json) schemas and [contract tests](../tests/test_contracts.py) exist. They are proposed wire shapes; validation does not authenticate or authorize fields. |
| P0.07 | Partial | The [local security model](phase0-security-model.md) and [architecture threat model](unified_ai_platform_architecture.md#4-threat-model-and-security-matrix) document current controls and residual risks. Independent assessment remains unverified. |
| P0.08 | Partial | The [local identity model](phase0-security-model.md#identity-and-authorization) defines tenant, project, user and roles; identities and provisioning are trusted inputs. Authentication and delegated agent identities are not implemented. |
| P0.09 | Partial | Local [handoffs](../platform_core/handoff_store.py) pin context revisions, and [SDK subprocess tests](../tests/test_mcp_server.py) exercise sharing between client sessions. A [mixed-transport SDK regression](phase0-scope.md#repeatable-cross-transport-regression) covers independent stdio subprocesses and loopback HTTP with separate principals. Two independent AI applications have not been shown sharing permission-controlled context. |
| P0.10 | Partial | Automated [contract](../tests/test_contracts.py), [context](../tests/test_context_store.py), [handoff](../tests/test_handoff_store.py), [artifact](../tests/test_artifact_store.py), [bootstrap](../tests/test_setup_cli.py) and [MCP](../tests/test_mcp_server.py) tests exist, plus an opt-in [Codex host test](../tests/test_codex_host_opt_in.py). Two-application integration validation is outstanding. |

**Exit criterion not met:** two independent AI applications must successfully share the same permission-controlled project context through a prototype MCP server. Separate SDK sessions are useful protocol tests but do not establish this criterion.

**Transition decision:** The project owner authorized proceeding to Phase 1 with this real-client check deferred because subscriptions for multiple AI tools are unavailable. This is a waiver of the sequencing gate, not a successful test. Return to the check when suitable accounts are available.

## Phase 1 — MVP communication hub

| ID | Status | Evidence and remaining work |
|---|---|---|
| P1.01 | Partial | An experimental [FastAPI app factory](../platform_core/api.py) exposes context, artifact and handoff operations with explicit trusted dependencies. It has no deployment configuration or production controls. |
| P1.02 | Partial | An experimental [Streamable HTTP MCP factory](../platform_core/remote_mcp.py) supports authenticated project, context, artifact and handoff tools and static protected-resource metadata, tested with an SDK client and mocked IdP. It has no configured public listener, real authorization-server integration or real-provider verification. The [stdio server](../platform_core/mcp_server.py) remains separate. |
| P1.03 | Partial | The local stdio server provides a bridge for a trusted, preconfigured identity and project; see the [setup instructions](../README.md#local-mcp-prototype). Host compatibility has not been established. |
| P1.04 | Partial | An experimental [introspection verifier and subject mapping](phase1-auth-foundation.md) are tested with a mocked authorization server for the API and remote MCP prototype. HTTP scope challenges and allowlisted MCP browser preflight are implemented and tested. The [dedicated MCP OIDC launcher and acceptance probe](phase1-oidc-readiness.md) provide private configuration, pinned discovery metadata and an operator-run token/project check. Real issuer credentials, client login flow, external OAuth conformance and deployed HTTPS acceptance remain outstanding. The stdio server still uses trusted local startup identity. |
| P1.05 | Partial | Authenticated [tenant-local administration](phase1-auth-foundation.md#tenant-project-administration) can create projects and compare-and-set memberships through the API and setup dashboard. Authority requires both a current operator-granted tenant-admin role and project.manage scope; no client can grant that authority. External tenant enrollment, IdP provisioning and enterprise administration remain outside the local MVP. |
| P1.06 | Partial | Local membership checks enforce viewer/writer access per operation, with isolation and revocation exercised by [tests](../tests/test_context_store.py). This is not remote multi-user security. |
| P1.07 | Partial | A project-scoped [application registry](../platform_core/application_registry.py) and authenticated API support registration, paginated inventory and enable/disable status with transactional audit events. An [explicit MCP check-in](phase1-application-activity.md) records recent activity by the registering principal on its configured transport, with server timestamps, scope/role checks and dashboard visibility. Independent host attestation, continuous liveness, per-client token issuance and real-provider acceptance remain unverified. |
| P1.08 | Partial | Local [context publication, retrieval and search](../platform_core/context_store.py) are exposed through MCP. Search is a literal SQLite scan, and the deployment is local and trusted. |
| P1.09 | Partial | [Local semantic memory](semantic-memory.md) supports explicit version-aware indexing, cosine retrieval, per-operation access checks, and optional API/stdio/remote MCP integration. A real Ollama/all-minilm smoke test passed without paid APIs. It is bounded SQLite vector search, not pgvector deployment or a retrieval-quality benchmark. |
| P1.10 | Partial | Local context revisions are append-only through the store API with optimistic concurrency, author, timestamps and hashes; see [tests](../tests/test_context_store.py). Context and artifact content hashes are verified on retrieval, including pinned context revisions; corruption fails closed after authorization. [Corruption tests](../tests/test_content_integrity.py) cover payload, digest and storage-type changes. Metadata-only listings do not verify payloads. Stored records are not complete ContextPackets; unkeyed hashes cannot establish authenticity against a database administrator. |
| P1.11 | Partial | The [local artifact store](../platform_core/artifact_store.py) persists bounded bytes in SQLite with project membership checks; it is not production object storage. |
| P1.12 | Partial | The [local handoff store](../platform_core/handoff_store.py) saves handoffs with exact context revision references. Cross-application interoperability remains unverified. |
| P1.13 | Partial | Successful local context, artifact and handoff writes produce [transactional metadata](../platform_core/context_store.py) visible to project writers. Reads, failures, membership changes and historical actions are not recorded; SQLite owners can modify logs. Production audit controls remain absent. |
| P1.14 | Partial | Shared [initial secret checks](content-policy.md) reject selected recognizable credential formats before publication across context, artifact, handoff and application stores. Tests cover all publication fields, authorization ordering and rollback. This is bounded pattern detection, not comprehensive DLP, malware scanning or prompt-injection protection. |
| P1.15 | Partial | The API serves a [setup dashboard](../platform_core/static/setup.html) with authenticated project selection, client inventory management and stdio configuration instructions. A [loopback no-key demo](../platform_core/demo_hub.py) uses an ephemeral database and simulated IdP. Browser smoke testing covered connect, register, literal rendering of markup, disable and disconnect. Provider-specific OAuth login and verified remote connection setup remain absent. |
| P1.16 | Partial | A [disposable three-host acceptance harness](phase1-host-acceptance.md) provisions separate local identities and reviews persisted exchange evidence, with SDK subprocess regression coverage. Actual independent AI product execution and live acceptance remain unverified. |

**Exit criterion not met:** permission-aware context transfer across three supported AI applications, including tenant isolation and revocation tests, must be demonstrated. Local store and SDK tests do not establish actual provider compatibility or authenticated cross-client isolation.

**Local implementation checkpoint:** the key-free Phase 1 work is covered as documented in [local acceptance and transition](phase1-local-acceptance.md). The owner-authorized sequencing waiver permits Phase 2 work with real IdP/three-application verification deferred; the original exit criterion remains unmet.

## Phase 2 — Agent delegation and workflow automation

Phase 2 has begun under the documented transition decision.

| IDs | Status and planned capabilities |
|---|---|
| P2.01–P2.02 | Partial: [local LiteLLM gateway and project model registry](phase2-model-gateway.md), optional authenticated API, pinned local deployments, bounded credential-free worker and a real local inference smoke test. Paid providers, billing and production gateway controls are not implemented. |
| P2.03 | Partial: trusted [agent descriptors](phase2-model-gateway.md#agent-capability-registry) bind project-scoped IDs to registered local models and explicit text-generation capabilities, with paginated authenticated inventory and current enablement checks. Workload authentication and executable capabilities remain outside this registry. |
| P2.04–P2.05 | Partial: real [Temporal dispatch and LangGraph coordination](phase2-orchestration.md) for approved local text tasks, signed short-lived dispatch grants, bounded single-attempt Activities, optional API dispatch/status and a private worker CLI. Real test-server/worker and local-model integration passed. A two-stage review graph now pauses at fresh approval and reuses completed parent results on re-entry. Production server deployment, fully distributed multi-agent execution and automatic recovery remain outstanding. |
| P2.06–P2.07 | Partial: [durable local text tasks and transactional outbox](phase2-tasks.md) with schema-compatible envelopes, scoped idempotency, pinned references, current authorization, claim fencing and at-least-once publication. A [signed point-to-point HTTP delivery adapter and durable inbox](phase2-event-delivery.md) add receipt verification, revision-aware deduplication and persistent failure isolation with fixture tests. No distributed broker or live remote TLS acceptance; Temporal dispatch is implemented separately. |
| P2.08 | Partial: authenticated [local text-task API](phase2-tasks.md#api) with submission, approval, execution, cancellation, retrieval and events. [Explicit bounded delegation](phase2-delegation.md) links completed parent tasks to separately approved children with shared traces, hop/task/token caps and requester authority. No autonomous unapproved fan-out. |
| P2.09 | Partial: [A2A 0.3.0 text-task adapter](phase2-a2a.md) with discovery, authenticated submission, polling and cancellation over JSON-RPC. Approval remains mandatory. [Native PostgreSQL workload adapter and private mTLS listener](phase3-native-a2a.md) reuse native approval, project/DLP policy and verified attempts. Streaming, continuation, external client conformance and A2A 1.0 migration are deferred. |
| P2.10–P2.11 | Partial: [Codex and Claude CLI adapters](phase2-cli-adapters.md) build bounded isolated proposal requests and normalize documented JSONL/JSON output with fixture tests. Neither CLI is installed on this environment’s path. Separate [OpenAI](phase2-openai-proposals.md) and [Claude](phase2-claude-proposals.md) coding-proposal API workers add brokered credential delivery and exact-destination HTTP egress with fixture tests; authenticated CLI workers, provider workload isolation, paid budget enforcement and live provider execution remain outstanding. |
| P2.12 | Partial: [project-bound GitHub connector](phase2-connectors.md) creates explicitly approved issues and draft PRs with operator-provided credentials. Fixed repository, bounded responses, no redirects/retries or automatic merge. Fixture verification passed; an explicitly authorized real connector action created draft PR #34. Persistent product credentials are not configured. |
| P2.13 | Partial: [bidirectional n8n connector](phase2-connectors.md) posts approved events to a fixed authenticated webhook and accepts signed, idempotent inbound tasks for a fixed service principal. Fixture business workflow passed; a [disposable loopback round-trip harness](phase2-n8n-acceptance.md) generates a credential-free workflow and verifies durable approval/deduplication evidence with fixture coverage. [Native bidirectional integration](phase3-native-n8n.md) adds a private signed mTLS/OAuth task-intent listener and a native credential-broker round-trip fixture. Actual n8n import and live execution remain unverified. |
| P2.14 | Partial: explicit authenticated task decisions plus [payload-bound coding/connector approvals](phase2-approved-actions.md), recorded approver, single claims and late-result fencing; not human-presence attestation or separation-of-duties policy. |
| P2.15 | Partial: [Linux Bubblewrap coding runtime](phase2-coding-runtime.md) with network/PID/user namespaces, bounded temporary filesystems, scrubbed environment, process/CPU/file limits, output validation and cancellation cleanup. Real containment tests passed. Approved coding-action API and real key-free approval → sandbox → file-output demo passed. Provider execution adapters and production hardening remain outstanding. |
| P2.16 | Partial: revision-checked cancellation, claim fencing, runtime limits and [automatic bounded expired-task recovery](phase2-task-recovery.md), with project/document authorization, unknown cost retention and transactional audit/outbox. Distributed heartbeat/crash acceptance and external-effect reconciliation remain outstanding. No automatic inference retries. |
| P2.17 | Partial: [transactional cost ledger](phase2-costs.md) reserves before execution, records local usage at zero provider cost, releases unstarted tasks and retains unknown outcomes for trusted reconciliation. Paid-provider pricing and billing verification remain deferred. |
| P2.18 | Local text-task [execution dashboard](phase2-dashboard.md): scoped agent inventory, submission, approval/rejection, run/cancel, durable status/result and accounting inspection. Real browser-to-Ollama workflow passed. The same dashboard now inspects and approves exact coding/connector payloads, runs approved actions and displays durable results/unknown outcomes. Real browser-to-sandbox coding passed. The [native task review console](phase3-native-task-review.md) adds project-scoped intent inspection, exact decision consent and recorded outcome visibility on the human listener. The [native external-action review console](phase3-native-action-review.md) adds exact human worker/payload/destination binding review, explicit decision and recorded status/outcome inspection. Native distributed controls and live connector/provider deployment remain outstanding. |

The [TaskEnvelope schema](../contracts/task-envelope.schema.json) is now exercised by a bounded local text-task implementation; it is not a complete multi-agent execution engine. **Local scenarios demonstrated:** real Ollama planner → reviewer → explicitly approved Bubblewrap coding/file output, plus a fixture signed n8n → approved planner → approved GitHub business effect with audits and unknown-outcome recovery tests. **Original exit criterion remains unmet:** independent provider/workload identities, live business integrations, authenticated Codex/Claude workers and production distributed recovery are not established. Real integrations also depend on provider access, permissions and terms.

## Phase 3 — Production hardening

Current implementation and evidence are recorded below. The [local acceptance record](phase3-local-acceptance.md) distinguishes local checks from the production exit gate.

| IDs | Planned capabilities or verification |
|---|---|
| P3.01 | Partial: [enterprise SSO resource-server entry point](phase3-enterprise-sso.md) loads strict private configuration, explicit secret references and existing identity mappings, with loopback-only serving and canonical Host enforcement. Configured authentication/revocation tests passed using an introspection fixture. Real IdP/login/MFA deployment remains unverified. |
| P3.02 | Partial: [atomic automated deprovisioning](phase3-deprovisioning.md) revokes aliases, memberships/admin privileges, blocks cached principals and fences accepted tasks/actions with accounting/outbox/audit updates. A restricted authenticated SCIM disable profile is mounted optionally by enterprise serving. Local integration and rollback tests passed; real directory provisioning and upstream token revocation remain unverified. |
| P3.03–P3.04 | Partial: [approved-action credential broker and Vault KV v2 provider](phase3-credential-broker.md) bind references to project/action kinds, verify current running claims and authorization, fetch fresh versions, fence reference/token reload races and keep credentials out of payloads/SQLite. Fixture integration and a real temporary Vault TLS/AppRole test passed, including automatic auth renewal, KV rotation and Vault-token revocation. Optional connector credential deadlines also fence broker leases. [Restricted OAuth exchange](phase3-oauth-exchange.md) now binds fixed audience/scopes to running actions, verified subject sources and conservative lifetimes. Remote broker workloads, dynamic-secret leases and production issuer integration/rotation remain outstanding. |
| P3.05 | Partial: [project RBAC/ABAC and document labels](phase3-access-policy.md) combine current roles, trusted clearance/identity type, project classification and operation rules, with default deny, CAS updates and execution-result fencing. Context/artifact/handoff labels suppress unauthorized resources across direct reads, discovery and semantic search; tasks/handoffs inherit pinned sources and delegated ancestors. Local negative/race tests passed. Selective field redaction, automatic classification of arbitrary copied prose, distributed policy and independent policy acceptance remain outstanding. |
| P3.06 | Partial: [pinned workload identities and native mTLS](phase3-workload-identities.md) require TLS 1.3 client certificates plus matching OAuth principals, check revocation on keepalive and prevent bearer-listener downgrade. Real local CA/TLS and negative tests passed. Production PKI, automatic enrollment/rotation, remote worker channels and full SPIFFE federation remain outstanding. |
| P3.07 | Partial: [optional digest-pinned container runtime](phase3-container-isolation.md) enforces aggregate cgroup limits, unprivileged offline execution, read-only root and cleanup. Real local Docker tests passed. Production worker isolation and independent escape assessment remain outstanding. |
| P3.08 | Partial: [exact-destination HTTP egress](phase3-egress.md) validates all DNS answers, pins the selected IP while preserving TLS identity, rejects metadata/embedded addresses and scopes private service networks. Real TLS and negative tests passed. Host firewall/gateway enforcement remains outstanding. |
| P3.09 | Partial: [opt-in signed tool/agent provenance](phase3-provenance.md) verifies Ed25519 descriptor admission, live expiry/key revocation, module/model/configuration changes and task completion fencing. Local negative/integration tests passed. Production enablement, signer/key management, complete dependency provenance and independent acceptance remain outstanding. |
| P3.10 | Partial: [dependency audit and source attestation workflows](phase3-supply-chain.md) scan base/optional Python dependencies, produce an SBOM and gate main-branch OIDC source attestations on the audit. Deterministic bundle tests passed. Main-branch audit/signing succeeded and the isolated audit reported no known vulnerabilities. Reviewed hash locks now freeze CI inputs and disable source builds; production image scanning/admission remains outstanding. |
| P3.11 | Partial: [bounded encoded secret scanning and project DLP](phase3-dlp.md) add provider/Bearer rules, two decoding layers and optional SSN/payment-card blocking across publications, inference and results. Tenant/CAS/rollback and live-output tests passed. Broader classification, archives/OCR and independent acceptance remain outstanding. |
| P3.12 | Partial: [twelve-case injection boundary evaluation](phase3-injection-evaluation.md) exercises hostile objectives/context through real approval/task/gateway paths with adversarial fixture output and a pinned real local Ollama model. All twelve live cases passed with approved inference, untrusted output, unchanged capabilities, denied cross-tenant reads and zero automatic effects; the model/corpus hashes are recorded. Deployed tool-agent benchmarking and independent red-team work remain outstanding. |
| P3.13 | Partial: [explicit OpenTelemetry tracing](phase3-telemetry.md) provides fixed server/client/workflow spans, W3C traceparent propagation and bounded batch export without payloads, arbitrary resource attributes or exception text. Signed Temporal dispatch preserves its parent across ticket serialization and tracer restart; changed parents fail grant verification. In-memory/SDK propagation/privacy tests passed. Remote collector, submission/outbox tracing outside this dispatch path and distributed deployment remain outstanding. |
| P3.14 | Partial: [pseudonymous SIEM export and HTTP auditing](phase3-siem.md) provide durable acknowledged cursors, stable deduplication IDs, bounded/fenced delivery and fixed alert categories. API/remote MCP admission and transport outcomes now record reads, authentication failures and denials without paths/payloads; audit failure prevents admission or suppresses an unaudited response. Attribution/privacy/restart/concurrency/cancellation tests passed. Production SIEM/on-call delivery, protocol-level MCP failures and direct Python/stdio read coverage remain outstanding. |
| P3.15 | Partial: [recovery engineering acceptance](recovery-engineering-acceptance.md) consolidates verified SQLite and native PostgreSQL encrypted backup/restore, migration rollback, quarantine, schema/privilege reconciliation, historical fences, v2 held release, failure drills, RTO/RPO assessment, signed evidence, persistent acceptance and revocation, checkpoint rollback detection, witness CAS, mTLS and supervised lifecycle. PR #126 passed all three required CI workflows. Off-host backup lifecycle, PITR, representative capacity and service RTO/RPO, external reconciliation, independent witness deployment and formal cutover remain open. |
| P3.16 | Partial: [bounded concurrency benchmark](phase3-operations.md) records local latency/throughput, verifies no lost writes or unauthorized reads and one task-claim winner. Distributed/live-provider load and production SLO acceptance remain outstanding. |
| P3.17 | [Incident response procedure](phase3-operations.md) covers roles, evidence, containment, revocation/fencing, recovery and closure. Named operators and a human production exercise remain outstanding. |
| P3.18 | Independent penetration assessment is external and outstanding; [scope/evidence requirements](phase3-operations.md) are documented. |
| P3.19 | Partial: [archived-project retention](phase3-retention.md) enforces quiescence, archival access denial, CAS/age/hold gates, dry-run and atomic project-scoped logical purge with retained audit/tombstone metadata. Isolation/rollback/FK tests passed. Global identities/audits, backups/physical erasure and organization-specific acceptance remain outstanding. |
| P3.20 | Real pilot deployment/customer approval is external and outstanding; [acceptance gates](phase3-operations.md) are documented. |

**Exit criterion not met:** production security tests and recovery must be demonstrated, critical vulnerabilities resolved, and a pilot deployment formally approved. Independent penetration testing and a real pilot require external participants and evidence; local prototype tests cannot substitute for them.

## Phase 4 — Enterprise scaling and ecosystem

The following roadmap items are not implemented or have not been demonstrated:

| IDs | Planned capabilities or verification |
|---|---|
| P4.01–P4.07 | Kubernetes scaling, worker pools, multi-region deployment, tenant-specific keys, dedicated data planes, hybrid/private deployment, self-hosted agent runner |
| P4.08–P4.12 | Connector SDK and marketplace, organizational agent registry, advanced semantic routing, parallel multi-agent scheduling |
| P4.13–P4.18 | Enterprise governance dashboard, FinOps reporting, usage billing, data residency management, compliance evidence automation, enterprise administration and support |

Enterprise deployment and compliance claims require actual infrastructure, operational evidence, customer requirements and applicable independent assessments. No such validation is established by this repository.

## Proposed knowledge-base extension

See [federated knowledge bases](federated-knowledge-roadmap.md) for separate authenticated tool-private and shared project knowledge, approved promotion and revocation. This is a proposed extension, not implemented functionality or a change to the original 82-task completion count.

KB.01: [Local knowledge namespace foundation](kb01-namespace-foundation.md) added. Separate private/shared namespaces, dedicated service principals, scoped grants and immutable revisions are implemented at the trusted store layer; no MCP/API exposure or real-host acceptance yet. The original 82-task denominator remains unchanged.

KB.02: [Knowledge retrieval and transport integration](kb02-knowledge-retrieval.md) implemented with explicit knowledge scopes and current namespace authorization. SDK and ASGI fixture tests are not independent AI product acceptance.

KB.03: [Revision-bound promotion](kb03-knowledge-promotion.md) adds private-to-shared references, independent explicit reviewer grants, review/decision API, request/revoke MCP and live source permission checks. No native provider acceptance or derived-artifact revocation claim.

KB.04: [Namespace-aware semantic retrieval](kb04-knowledge-semantic.md) implemented with explicit local embedding configuration and live promotion checks. Actual knowledge-model quality, retention and production vector storage remain open.

KB.05: [Explicit ingestion and retention](kb05-knowledge-lifecycle.md) adds local source-bound imports, live source authorization and operator-only hold-aware logical deletion. No automatic ingestion, public deletion, full lineage or physical erasure claim.

KB.06: [Knowledge workspace](kb06-knowledge-dashboard.md) adds shared/private UI, exact revision review, publishing, explicit ingestion, semantic controls and metadata-only review queue. No live browser/product acceptance or destructive browser retention operations.

KB.07 partial: [Knowledge acceptance harness](kb07-knowledge-acceptance.md) verifies synthetic independent SDK principals, pinned sharing and revocation, and a disposable offline SQLite snapshot. No actual product or production PostgreSQL/pgvector acceptance claim.

KB.08 partial: [Optional organization collections](kb08-organization-knowledge.md) implements local source-bound cross-project reads with explicit grants and revocation. No private promotion re-export, cross-tenant access, physical residency or production governance claim.

PostgreSQL persistence foundation (partial): [isolated versioned PostgreSQL schema and transaction boundaries](phase3-postgresql-persistence.md) adds native project/identity/policy/context/audit DDL, locked CAS migration ledger, and extracted unchanged SQLite connection helper. No application backend switch, imported data, reviewed driver lock or live PostgreSQL acceptance yet.

PostgreSQL runtime role (partial): [fixed operator-only context runtime privilege profile](phase3-postgresql-runtime-role.md) adds read-only grant planning, explicit transactional grants and fail-closed privilege inspection. No live role acceptance, tenant isolation or application backend switch.

PostgreSQL authorization (partial): [transaction-local context authorization](phase3-postgresql-authorization.md) adds current membership, suspension, archival, project RBAC/ABAC, context labels and bounded publication DLP checks using the version-2 schema. SQL-shaped fixtures only; no context CRUD, policy mutation, API switch, RLS or live server acceptance.

PostgreSQL context store (partial): [native append-only context storage and retrieval](phase3-postgresql-context-store.md) adds transactional authorization, revision CAS, pinned reads, label-aware metadata discovery and literal search, and atomic successful publication audit. SQL-shaped fixtures only; no HTTP/MCP backend switch, import, production vector index or live PostgreSQL acceptance.

PostgreSQL knowledge schema (partial): [version-3 knowledge persistence and separate runtime role](phase3-postgresql-knowledge-schema.md) adds native application, namespace, grant, item, revision and scoped audit tables, additive migration compatibility and distinct restricted role profiles. No native knowledge store, promotion/organization/lifecycle migration, pgvector or live server acceptance yet.

PostgreSQL knowledge authorization (partial): [namespace authorization and trusted administration](phase3-postgresql-knowledge-authorization.md) adds live shared/private policy checks, trusted namespace provisioning, revision-bound grants and permanent namespace revocation with scoped transactional audit. No knowledge CRUD, lifecycle/promotion/organization migration or live PostgreSQL acceptance.

PostgreSQL native knowledge publication/retrieval (partial): [authored knowledge store](phase3-postgresql-knowledge-store.md) adds scoped immutable revisions, payload-bound idempotency, DLP, pinned reads, integrity checks and atomic audit. Fixture-tested only; no search/history, promotions, lineage/retention, organization sharing, API/MCP switch or live PostgreSQL acceptance.

PostgreSQL native knowledge discovery (partial): [namespace listing, browse/search and revision history](phase3-postgresql-knowledge-discovery.md) adds authorized metadata-only latest-revision discovery and bounded keyset pages, literal search and DLP query checks. No promotion, retention/lineage, organization or live PostgreSQL acceptance.

PostgreSQL knowledge promotion (partial): [version-4 promotion workflow](phase3-postgresql-knowledge-promotion.md) adds append-only requests/decisions, scoped role separation, independent reviewer provisioning, binding-checked preview/approval/rejection/revocation and explicit approved-reference reads. Unified discovery and derived lineage/retention remain pending; live PostgreSQL unverified.

PostgreSQL unified promotion discovery (partial): [promotion read facade and reviewer queue](phase3-postgresql-promotion-discovery.md) merges authorized authored/promoted metadata, pinned reference reads/history and pending reviewer pages with live checks. No schema or role expansion; retention/lineage, organization sharing and live PostgreSQL remain pending.

PostgreSQL knowledge retention (partial): [version-5 expiry and logical purge](phase3-postgresql-knowledge-retention.md) adds expiry guards, revision-bound operator retention, explicit project hold, atomic dependent promotion removal and hashed request-key retirement. Context ingestion/provenance and future dependent tables remain pending; live PostgreSQL unverified.

PostgreSQL context ingestion/provenance (partial): [version-6 context-derived knowledge](phase3-postgresql-context-ingestion.md) adds consent-based pinned context imports, immutable lineage, source classification/DLP and live reader/reviewer checks, deduplication and retention integration. Handoff/task ingestion and organization/semantic integration remain pending; fixture-tested only.

PostgreSQL organization sharing (partial): [version-7 governed collections](phase3-postgresql-organization-knowledge.md) adds same-tenant grants, exact native shared exports, separate read-only role, live curator/recipient policy, DLP, revocation, search and purge integration. Live acceptance and transports remain pending.

PostgreSQL artifact and handoff persistence (partial): [version-8 document storage](phase3-postgresql-artifact-handoff.md) adds native bounded immutable artifacts, pinned structured handoffs, current inherited authorization, DLP and binding verification, metadata pagination and append-only document runtime role. Handoff ingestion, project purge and live acceptance remain pending.

PostgreSQL semantic knowledge (partial): [version-9 pgvector retrieval](phase3-postgresql-semantic-knowledge.md) adds explicit revision-bound local embeddings, exact authorized cosine/hybrid retrieval, separate append-only vector role and dependent purge cleanup. Requires trusted pgvector package; real extension, model and production integration unverified.

PostgreSQL task persistence (partial): [version-10 non-executable task intents](phase3-postgresql-task-intents.md) adds immutable input bindings, bounded intent submission, independent consent, cancellation and atomic lifecycle/audit events. Native agent/model/cost validation, executable claims, actions, outbox delivery and recovery remain pending; fixture-tested only.

PostgreSQL agent/model registry (partial): [version-11 deployment registry](phase3-postgresql-deployment-registry.md) adds immutable local descriptors, CAS enablement, read-only role and exact transaction-local capability/model binding. Fresh execution approval, budget reservation, worker claims and live integration remain pending. CI verbose skip diagnostics enabled.

PostgreSQL live CI gate: [disposable PostgreSQL/pgvector integration](phase3-postgresql-persistence.md#hosted-disposable-integration-gate) adds an explicit zero-skip persistence job with digest/hash-pinned dependencies, real runtime grant checks, context and registry smoke acceptance. Full provider, native-store and production acceptance remain separate gates.

Docker live CI gate: [hosted container acceptance](phase3-container-isolation.md#hosted-ci-acceptance-gate) executes both previously opt-in real Docker tests with a digest-pinned fixture, zero-skip enforcement, and residual container cleanup check on disposable hosted runners. Production image review, host isolation and independent security acceptance remain pending.

Remaining live integration gates: [hosted integration checks](phase3-required-live-ci.md) configure dedicated Bubblewrap, Temporal, Codex host, Vault and Ollama jobs with explicit zero-skip requirements and pinned inputs. Production acceptance remains separate; actual run results are recorded by CI.

PostgreSQL execution admission (partial): [version-12 admission and claim foundation](phase3-postgresql-execution-admission.md) adds explicit configuration-bound consent, immutable cumulative output-token allowance, separate service identity and single-use durable claims. Dispatch remains disabled; attempts, accounting, recovery and outbox are pending.

PostgreSQL attempt/outcome persistence (partial): [version-13 local action records and expiry quarantine](phase3-postgresql-execution-attempts.md) adds claim-bound single attempts, bounded results, deadline checks, terminal recovery fencing and dedicated privileges. Actual dispatch, external action handlers, usage accounting, recovery sweeps and outbox delivery remain pending.

PostgreSQL transactional outbox (partial): [version-14 capture and delivery leases](phase3-postgresql-execution-outbox.md) adds transactional metadata events, append-only claims/receipts, expiry redelivery, bounded retry and service authorization. External broker/consumer integration, operational monitoring and dispatch remain pending.

Native PostgreSQL local text dispatch (partial): [version-15 fresh consent and one-shot inference](phase3-postgresql-local-dispatch.md) adds an explicit model-payload consent, pinned local text generation, deadline/response validation and durable result/outbox integration. External connector handlers, full usage accounting, transport wiring and production activation remain pending.

Native PostgreSQL approved external actions (partial): [version-16 external action lifecycle](phase3-postgresql-approved-actions.md) adds exact human-reviewed payload/destination consent, assigned service worker, durable single-use claims, bounded results and unknown-effect reconciliation. Real third-party acceptance, credential broker integration, cancellation and transport wiring remain pending.

Native isolated coding actions (partial): [coding worker composition](phase3-native-coding-actions.md) binds an explicit project-scoped immutable Docker image and runtime source hashes to the native independent-review/single-claim action lifecycle. Review-only mode cannot execute; results remain bounded and untrusted, with no automatic replay. SQL-shaped fixture tests and a hosted real Docker scenario cover this slice; signed provenance, supervised native transport, real PG combined acceptance and dedicated workers remain outstanding.

Native signed coding and agent provenance (partial): [opt-in native release policy](phase3-native-provenance.md) verifies existing Ed25519 statements and live revocation at native action/admission/dispatch boundaries, binds the signed release receipt into native approvals and blocks signed/unsigned downgrade. SQL-shaped tests use real signatures and mocked runtime/model clients. A separate authoritative SQLite registry remains required; atomic native trust storage, connected tool coverage, supervised HTTP/scheduler wiring and real combined acceptance remain pending.

Native Temporal/LangGraph claim supervision (partial): [guarded one-round integration](phase3-native-temporal-langgraph.md) invokes the existing journaled native supervisor through a deterministic one-attempt Temporal Activity and a LangGraph node. Fixed operator run identity, strict startup evidence, project claim fence, aggregate-only history and cancellation drain are required. No provider dispatch or automatic replay; combined live PostgreSQL/Temporal and distributed recovery remain pending.

Native multi-worker recovery (partial): [bounded reviewed recovery inventory](phase3-native-worker-recovery.md) binds an explicit worker set and all pending claim observations to human consent, atomically quarantines only expired claims using existing attempt-role grants and retains reservations. Fixture tests and a real PostgreSQL competing-confirmation scenario exercise recovery across independent workers; distributed heartbeat leases, automatic failover and production pools remain outstanding.

Native credential broker (partial): [version-17 connector credential authorization](phase3-postgresql-credential-broker.md) adds revision-bound credential references, fixed GitHub/n8n destinations, claim-bound expiring use records and current authorization checks. Combined Vault and real remote connector acceptance remain pending.

Native derived knowledge (partial): [version-18 handoff and task-result ingestion](phase3-postgresql-derived-knowledge.md) adds private imports, immutable scoped provenance and source checks reused by retrieval and sharing. Production transport and external cross-tool acceptance remain pending.

## Recovery engineering transition (2026-12-13)

The [recovery engineering acceptance record](recovery-engineering-acceptance.md) supersedes earlier P3.15 implementation summaries where they describe missing recovery release or native recovery tests. Production acceptance remains partial. The next core integration is combined real Vault TLS/AppRole/KV with the native PostgreSQL credential broker, followed by explicitly configured native-store API/MCP transport and independent AI host acceptance. The original roadmap exit criteria remain unchanged.

Native PostgreSQL HTTP subset (partial): [authenticated context/document API](phase3-postgresql-native-api.md) adds an opt-in native factory with exact startup human identity mappings, current transactional authorization, context revision CAS, artifacts and pinned handoffs, separate HTTP security metadata audit, and a mandatory native CI scenario. Existing SQLite serving remains unchanged. Project discovery, native knowledge/API coverage, workload identities, real IdP and MCP integration remain outstanding; CI evidence must be verified before claiming acceptance.

Native PostgreSQL organization MCP (partial): [stdio](phase3-postgresql-mcp-stdio.md) and [authenticated Streamable HTTP](phase3-postgresql-remote-mcp.md) optionally expose read-only collection discovery, pinned export search and exact retrieval with a distinct organization runtime role. Remote calls require both knowledge read scopes. Native integration scenarios cover current recipient and source authorization, revocation and isolation. CI evidence, real network TLS, IdP and independent AI application acceptance remain separate.

Native MCP network TLS (partial): [required loopback network acceptance](phase3-postgresql-remote-mcp.md#required-real-network-tls-acceptance) adds independent human and mTLS workload SDK sessions on actual TLS 1.3 listeners using disposable native PostgreSQL and temporary certificates. The OAuth issuer remains a mocked introspection fixture. CI results, real IdP and external AI application acceptance and production deployment remain separate evidence gates.

Native independent host interoperability (partial): the required PostgreSQL gate adds an offline real Codex app-server and separate SDK principal exchanging pinned context, handoff and artifact through native stdio with live revocation. See [native stdio acceptance](phase3-postgresql-mcp-stdio.md#real-native-codex-host-interoperability). This does not claim real multi-product or model-driven acceptance; external products and real IdP/deployment remain open.

Native task execution HTTP (partial): [dedicated human/workload API](phase3-postgresql-task-api.md) adds authenticated intent lifecycle, admission, claim, separate dispatch consent/run, result read and expiry recovery using distinct verified native roles. Required disposable HTTP scenario uses a trusted local fixture; production deployment, real IdP, combined HTTP/live model and external actions remain separate evidence gates.

Native brokered action HTTP (partial): [dedicated action listener](phase3-postgresql-action-api.md) exposes fixed-destination submission, independent bound approval, certificate-bound execution, result retrieval and explicit expiry/reconciliation over the existing native credential broker. Disposable HTTP tests use a fixture provider and mock connector; real business effects, combined live HTTP/Vault and production acceptance remain open.

Native distributed event delivery (partial): [workload-only pull API and durable consumer inbox](phase3-postgresql-execution-outbox.md#native-network-pull-and-durable-consumption) add real network delivery, competing worker claims, lease expiry, defer/backoff and commit-before-ack deduplication acceptance. Multi-node broker, fan-out, external IdP and production operations remain open.

Native end-to-end interoperability (partial): [combined required integration scenario](phase3-native-end-to-end.md) links MCP handoff, task HTTP approvals and dispatch, derived private knowledge and promotion, separate brokered action approval, and durable task event delivery using exact persisted IDs. Real network, model and Vault gates remain separate; external product and production acceptance remain open.

Native production deployment preflight (partial): [read-only owner and actual runtime role inspection, verify-full TLS startup guard and readiness latch](phase3-native-deployment-preflight.md). Production TLS deployment, independent infrastructure and operational evidence remain open.

Native deployment TLS acceptance (partial): required disposable PostgreSQL verify-full TLS, transaction-bound endpoint verification and guarded listener startup/readiness scenario. Production network, service management and independent operations evidence remain open.

Native supervised human content service (partial): [fixed private TLS launcher, example systemd isolation and periodic fail-closed readiness](phase3-native-supervised-content.md). No live service activation, external monitoring or full production acceptance.

Native supervised workload service (partial): [fixed knowledge/promotion/ingestion runtime roles, TLS 1.3 client certificates, mapped readiness and required real TLS fixture](phase3-native-supervised-workload.md). Production activation and remaining service launchers remain open.

Native supervised task service (partial): [separate human approval and mTLS worker launchers, fixed task runtime roles, readiness and required real TLS lifecycle fixture](phase3-native-supervised-task.md). Live production operations and remaining broker/outbox/MCP launchers remain open.

Native supervised external action service (partial): [separate human reference-only and mTLS Vault-backed worker launchers, pinned connector descriptors, guarded readiness and required real TLS/Vault fixture](phase3-native-supervised-action.md). No live external effects or production activation.

Native supervised event delivery (partial): [dedicated mTLS outbox listener and private one-shot durable consumer](phase3-native-supervised-events.md). No automatic polling, production activation or broker fanout.

Native supervised MCP (partial): [separate TLS human and mTLS worker Streamable HTTP services, pinned local embedding configuration, Starlette readiness and SDK acceptance](phase3-native-supervised-mcp.md). Production and independent external AI host acceptance remain open.

Native operational monitoring (partial): [private seventeen-listener readiness aggregation (version 2), explicit legacy nine-listener coverage, durable sample metrics, threshold transitions and opt-in local timer](phase3-native-operational-monitoring.md). No external alerts, production activation or automatic remediation.

Native project administration (partial): [dedicated operator-mapped human project provisioning, restricted v18 role, atomic initial policy and audit, supervised TLS service](phase3-native-project-administration.md). Existing membership edits, durable administrator registry, tenant enrollment and native management UI remain open.

Native membership administration (partial): [separate human TLS listener, scoped role changes and revision-bound atomic audit](phase3-native-membership-administration.md). Policy management, identity deprovisioning, application lifecycle and native dashboard remain open.

Native application administration (partial): [restricted human TLS inventory lifecycle, disabled-by-default registration, CAS status and bound private knowledge access](phase3-native-application-administration.md). Native connection activity, broader identity deprovisioning and production deployment remain open.

Native identity deprovisioning (partial): [one-way tenant-wide suspension, atomic membership removal, restricted TLS listener and previously consented task fencing](phase3-native-identity-deprovisioning.md). External identity/certificate revocation, SCIM, recovery and production acceptance remain separate.

Native project policy administration (partial): [restricted TLS service, monotonic classification/subject/operation restrictions and revision CAS](phase3-native-policy-administration.md). Reviewed policy widening, document labels, DLP and subject administration remain open.

Native reviewed policy expansion (partial): [separate two-person revision-bound expansion service, durable digest and atomic approval audit](phase3-native-reviewed-policy-expansion.md). Full proposal persistence, historical approval invalidation, document/DLP policy and production acceptance remain open.

Native document governance (partial): [revision-bound restrictive context/artifact/handoff labels and personal-data DLP enablement](phase3-native-document-governance.md). Historical DLP remediation, uniform read enforcement, reviewed reductions and production acceptance remain open.

Native historical DLP (partial): [current-policy context and native/unified knowledge retrieval, browse/search and history filtering](phase3-native-historical-dlp.md). Historical content is preserved; full corpus remediation, broader detection and remaining cross-service surfaces are separate.

Native management dashboard (partial): [read-only private TLS browser inventory and governance visibility](phase3-native-management-dashboard.md). Task/action/knowledge views, browser acceptance and dashboard operational metrics remain open; the separate native monitor includes dashboard readiness.

Native application console (partial dashboard mutations): [dedicated same-origin application lifecycle review and confirmation](phase3-native-application-console.md). Other administrative and independently approved mutation workflows remain separate.

Native project and membership consoles (partial): [separate browser review and confirmation on existing restricted listeners](phase3-native-project-membership-consoles.md). Policy review and full browser acceptance remain open.

Native policy consoles (partial): [restrictive review and independent expansion proposal/approval browser workflows](phase3-native-policy-consoles.md). Full proposal persistence, browser acceptance and further governance consoles remain open.

Native identity and document governance consoles (partial): [same-origin identity suspension, restrictive document classification and DLP enablement review and confirmation](phase3-native-governance-consoles.md). External directory revocation, full browser acceptance and production rollout remain open.

Native browser administration acceptance (partial): [required Chromium DOM and network acceptance on disposable supervised PostgreSQL/TLS services](phase3-native-browser-acceptance.md) covers dashboard, project, membership, application, policy proposal/approval, identity, labels and DLP. CI evidence, cross-browser/accessibility, external IdP and production acceptance remain open.

Native execution usage reporting (partial): [human-only read-only project output allowance and durable outcome aggregates](phase3-native-execution-usage.md), no new runtime privileges. Provider billing, prompt usage, reconciliation, and FinOps browser views remain open.

Native FinOps dashboard (partial): [read-only browser output-allowance and execution-state reporting on the existing human task listener](phase3-native-finops-dashboard.md), preserving management dashboard privileges. Actual billed costs, prompt usage and provider reconciliation remain open.

Native persistent token accounting (staged, inactive): [v19 candidate append-only ledger and disposable PostgreSQL rollback rehearsal](phase3-native-token-accounting-candidate.md). Active v18 schema and runtime unchanged; migration registration, role/recovery inventory upgrades, atomic dispatch wiring and usage reporting remain required.

Native v19 runtime role inventory (staged): [candidate token ledger permissions and rollback-only privilege rehearsal](phase3-native-v19-role-inventory.md). Existing v18 grants and deployment gates unchanged; recovery inventory, migration activation and transactional dispatch integration remain pending.

Native v19 backup compatibility (staged): [candidate logical manifest and isolated encrypted archive rehearsal](phase3-native-v19-backup-rehearsal.md), including legacy partial-schema refusal and restored usage/candidate catalog verification. Fence-aware backup, historical scope triggers, held recovery release, active migration and accounting integration remain pending.

Native v19 historical recovery fence (staged): [version-bound candidate receipt, exact scope guard inventory and isolated rollback rehearsal](phase3-native-v19-historical-fences.md). Active v18 release gate unchanged; held restore/release and migration activation remain pending.

Native v19 held recovery (staged): [version-specific manifest, independent reference reconciliation, fresh receipt and atomic hold-release transaction rehearsal](phase3-native-v19-held-recovery.md). Fence-aware archive integration and coordinated activation remain pending; production v18 unchanged.

Native v19 fence-aware archive (staged): [authenticated v3 archives, durable restore hold and independently verified committed recovery](phase3-native-v19-fenced-archive.md). Active migration registration and deployment/recovery version coordination remain pending.

Native v19 migration registration: [explicit isolated migration target, fresh install, v18 upgrade and rollback rehearsal](phase3-native-v19-explicit-migration.md). Default schema and runtime gate remain v18; production/native v19 activation and atomic dispatch accounting remain pending.

Native v19 atomic token accounting: [explicit dispatch mode, execution-bound provider usage and transactional outcome/outbox rollback](phase3-native-v19-atomic-dispatch.md). Native listener activation remains pinned to v18; v19 deployment preflight and reporting remain pending.

Native v19 task activation: [explicit task-listener schema selection, version-matched grants, TLS deployment preflight and atomic accounting HTTP acceptance](phase3-native-v19-task-activation.md). Default remains v18; other listeners and recovered v19 promotion remain gated.

Native v19 model-level FinOps: [provider-reported prompt/completion totals, pinned model grouping and explicit accounting coverage](phase3-native-v19-model-finops.md). Human-only read-only reporting; provider billing reconciliation and remaining deployment compatibility remain pending.

Native v19 billing reconciliation: [read-only execution-bound comparison with independently reviewed tariff and invoice evidence](phase3-native-v19-billing-reconciliation.md). Exact currency arithmetic and discrepancy coverage implemented; provider-native invoice authentication/import and durable settlement remain pending. No paid inference or live provider billing enabled.

Native v19 service compatibility: [explicit version selection across fixed native listeners, remaining knowledge/credential owner administration and disposable all-profile TLS acceptance](phase3-native-v19-service-compatibility.md). Default v18 preserved; recovered v19 runtime promotion and complete governance v19 browser lifecycle acceptance remain gated.

Native v19 recovered runtime promotion (first stage): [independently signed, manifest-bound offline object grant preparation and one-use receipt](phase3-native-v19-recovery-promotion.md). CONNECT and recovered listener activation remain disabled; promotion-aware archival and fresh-project runtime acceptance remain pending.

Native v19 recovered runtime connection activation: [separately signed CONNECT, exact activation receipt, profile-bound runtime gate and disposable fresh context acceptance](phase3-native-v19-recovery-connect.md). Historical fences remain permanent. Full fresh-project lifecycle, promotion-aware backup/re-quarantine and production acceptance remain pending.

Native v19 recovered fresh-project lifecycle: [explicit scoped owner provisioning, project creation, knowledge retention, supervised TLS task and FinOps browser acceptance](phase3-native-v19-recovered-lifecycle.md). Historical scopes remain fenced; promotion-aware backup/re-quarantine, remaining recovered provisioning and full governance acceptance remain pending.

Native v19 promotion-aware backup and re-quarantine: [authenticated v4 offline promoted archive, inert prior receipt evidence and independent second recovery](phase3-native-v19-promotion-archive.md). Old activation authority is not restored; all previously active scopes are fenced, and the next promotion requires fresh authorization. Prepared-only archival and production recovery acceptance remain pending.

Native v19 recovered organization and credential provisioning: [activation-bound source/recipient scope checks and supervised organization/Vault-backed connector acceptance](phase3-native-v19-recovered-organization-credentials.md). Historical scopes remain fenced, with full governance/browser parity, prepared-only archival and external production acceptance pending.

Native v19 ordinary governance/browser parity: [full project, membership, application, identity, restrictive/expansion policy, document/DLP and management dashboard TLS/Chromium acceptance contracts](phase3-native-v19-governance-browser-parity.md). Recovered governance lifecycle parity and external provider, cross-browser, accessibility and production acceptance remain separate pending work.

Native v19 recovered governance/browser parity: [all eight independently promoted TLS and Chromium governance lifecycle contracts, same-tenant historical denial and complete historical project-row comparison](phase3-native-v19-recovered-governance-parity.md). Prepared-only archival, external interoperability, financial settlement, cross-browser/accessibility and production recovery acceptance remain pending.

Native v19 prepared-only archival: [distinct authenticated v5 prepared backup and authority-free restore/release](phase3-native-v19-prepared-archive.md). Covers the previously unsupported prepared-but-not-activated state; old grants and approval authority are not restored. Production acceptance and external provider evidence/settlement remain pending.

Native v19 authenticated normalized invoice import: [pinned issuer signatures, transaction-scoped reconciliation and unique audit commitment](phase3-native-v19-authenticated-invoice-import.md). Provider-native retrieval/normalization, durable full evidence storage, issuer lifecycle and settlement remain pending; no billing or payment mutation.

Native v19 durable billing reconciliation decisions: [dual-signed approved/disputed decisions, exact prior invoice receipt and observed usage re-verification, unique invoice and execution approval markers](phase3-native-v19-settlement-decisions.md). Dedicated accounting ledger, adjustments, full evidence storage and real provider integration remain pending; no payments are executed.

Native OpenAI provider cost evidence: [bounded read-only Costs API retrieval, exact decimal aggregate normalization, project scope and page coverage](phase3-native-openai-cost-evidence.md). This is non-settleable aggregate cost evidence, not provider-issued invoice import; live credentials, other providers, execution attribution and full evidence retention remain pending.

Native v19 encrypted billing evidence retention: [optional atomic AES-GCM evidence storage, verified legacy retention, authorized retrieval and second recovery coverage](phase3-native-v19-encrypted-billing-evidence.md). Dedicated evidence/accounting schema, key lifecycle, historical forensic access and retention/deletion governance remain pending.

Native v20 dedicated billing schema candidate: [four scoped accounting/evidence tables, constraints, candidate manifest and rollback-only PostgreSQL rehearsal](phase3-native-v20-billing-schema-candidate.md). Staged only: the supported migration chain remains v19 and the default remains v18. Durable transition, dedicated API cutover, role review and full v20 archive/recovery remain pending.


Native workflow operational evidence (partial): [controlled supervision and local startup receipts](phase3-native-workflow-controlled-service.md) supports optional strict startup preflight and matching inspected digest, with explicit v3 host-local journal upgrade for atomic durable run-start observations. Independent deployment, cross-host fencing, and production operations evidence remain open; local receipts do not authorize execution or replay.


Native multi-pin supervision guard (partial): [cohort inspection boundary](phase3-native-workflow-controlled-service.md) revalidates all exact authorized pins, including completed pins, at initial inspection, in the fresh guarded claim-next polling snapshot (including idle graphs), and inside the final serializable claim transaction. Independent APIs, differing cohorts, persistent cross-host fencing and production acceptance remain separate.

Native project/worker claim fence (partial): [optional project-scoped single-in-flight guard](phase3-native-workflow-controlled-service.md#optional-projectworker-single-in-flight-claim-fence) extends the existing exact pin guard to durable nonterminal claims across disjoint pin sets for cooperating schedulers, with a serializable final check and matching optional startup preflight. Explicitly opted-in direct native admission services share the predicate in the final claim transaction; task and workflow scheduler HTTP factories expose the same strict opt-in to trusted hosts. Guarded claim-next checks the predicate before outbox access, including idle graphs, and rechecks in the final write. Unguarded workers, database-enforced universal exclusion and production operations remain separate.

Native workflow concurrent claim acceptance (partial): [required simultaneous PostgreSQL race fixture](phase3-native-workflow-controlled-service.md#required-simultaneous-postgresql-claim-race-acceptance) checks two real serializable restricted-role transactions on disjoint already-admitted graphs, rollback evidence, restart/expiry barriers, independent worker/project/tenant scope isolation, reciprocal direct/workflow claim blocking, simultaneous mixed direct/workflow claim transactions and explicit quarantine in disposable v18, fresh v19 TLS and recovered v19 TLS databases. No dispatch or provider call; universal exclusion and production multi-host/load acceptance remain open. CI results are required to verify the rehearsal.

Native A2A integration (partial): [private native 0.3.0 JSON-RPC workload listener](phase3-native-a2a.md) uses distinct intent/attempt roles, certificate-bound OAuth, native idempotency and observed execution artifacts without dispatch authority. Pending-only cancellation and explicit unknown outcomes preserve execution safety. Independent client conformance, A2A 1.0 and production federation remain unverified.

Native n8n integration (partial): [signed private PostgreSQL ingress and approved native outbound round-trip](phase3-native-n8n.md) uses one fixed workload, native task idempotency, current permissions/DLP and the existing credential-broker outbound path. SQL-shaped and mandatory disposable PostgreSQL fixture coverage exercises replay, uncertain acknowledgements and no execution bypass; real n8n runtime and independent production integration remain unverified.

Native task review dashboard (partial): [private human task intent review](phase3-native-task-review.md) adds bounded inventory, exact objective/pinned revision/binding review, explicit approve/reject consent, native CAS authorization and sanitized recorded outcomes. Required supervised TLS/Chromium fixture coverage added; native knowledge review, admission/dispatch UI, cross-browser and production acceptance remain outstanding.

Native external action review dashboard (partial): [human-only known-action lookup and exact assignment review](phase3-native-action-review.md) adds read-only status/outcome inspection, independent reviewer preview, explicit bound decision consent and same-origin browser security. Supervised TLS/PostgreSQL/Vault fixture exercises the browser decision before separate mTLS worker execution with mocked connector effects. Action enumeration, knowledge review, admission/dispatch UI, live third-party and production acceptance remain pending.
