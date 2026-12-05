# Implementation status

Status reviewed on 2026-12-04 against the [reference architecture and roadmap](unified_ai_platform_architecture.md#5-phased-implementation-roadmap) and repository contents. This is an evidence inventory, not a production certification. “Partial” means that some local foundation or documentation exists; it does not mean that the roadmap item or its acceptance criteria are complete. Claude Code connection and Codex app-server tool-call smoke tests are recorded below; neither establishes cross-host exchange.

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
| P0.09 | Partial | Local [handoffs](../platform_core/handoff_store.py) pin context revisions, and [SDK subprocess tests](../tests/test_mcp_server.py) exercise sharing between client sessions. Two independent AI applications have not been shown sharing permission-controlled context. |
| P0.10 | Partial | Automated [contract](../tests/test_contracts.py), [context](../tests/test_context_store.py), [handoff](../tests/test_handoff_store.py), [artifact](../tests/test_artifact_store.py), [bootstrap](../tests/test_setup_cli.py) and [MCP](../tests/test_mcp_server.py) tests exist, plus an opt-in [Codex host test](../tests/test_codex_host_opt_in.py). Two-application integration validation is outstanding. |

**Exit criterion not met:** two independent AI applications must successfully share the same permission-controlled project context through a prototype MCP server. Separate SDK sessions are useful protocol tests but do not establish this criterion.

**Transition decision:** The project owner authorized proceeding to Phase 1 with this real-client check deferred because subscriptions for multiple AI tools are unavailable. This is a waiver of the sequencing gate, not a successful test. Return to the check when suitable accounts are available.

## Phase 1 — MVP communication hub

| ID | Status | Evidence and remaining work |
|---|---|---|
| P1.01 | Partial | An experimental [FastAPI app factory](../platform_core/api.py) exposes context, artifact and handoff operations with explicit trusted dependencies. It has no deployment configuration or production controls. |
| P1.02 | Partial | An experimental [Streamable HTTP MCP factory](../platform_core/remote_mcp.py) supports authenticated project, context, artifact and handoff tools and static protected-resource metadata, tested with an SDK client and mocked IdP. It has no configured public listener, real authorization-server integration or real-provider verification. The [stdio server](../platform_core/mcp_server.py) remains separate. |
| P1.03 | Partial | The local stdio server provides a bridge for a trusted, preconfigured identity and project; see the [setup instructions](../README.md#local-mcp-prototype). Host compatibility has not been established. |
| P1.04 | Partial | An experimental [introspection verifier and subject mapping](phase1-auth-foundation.md) are tested with a mocked authorization server for the API and remote MCP prototype. HTTP scope challenges and allowlisted MCP browser preflight are implemented and tested. There is no configured real identity provider, client login flow, external OAuth conformance test or production deployment. The stdio server still uses trusted local startup identity. |
| P1.05 | Partial | Authenticated [tenant-local administration](phase1-auth-foundation.md#tenant-project-administration) can create projects and compare-and-set memberships through the API and setup dashboard. Authority requires both a current operator-granted tenant-admin role and project.manage scope; no client can grant that authority. External tenant enrollment, IdP provisioning and enterprise administration remain outside the local MVP. |
| P1.06 | Partial | Local membership checks enforce viewer/writer access per operation, with isolation and revocation exercised by [tests](../tests/test_context_store.py). This is not remote multi-user security. |
| P1.07 | Partial | A project-scoped [application registry](../platform_core/application_registry.py) and authenticated API support registration, paginated inventory and enable/disable status with transactional audit events. This is user-declared inventory, not verified connection telemetry, token issuance or client-specific authorization. |
| P1.08 | Partial | Local [context publication, retrieval and search](../platform_core/context_store.py) are exposed through MCP. Search is a literal SQLite scan, and the deployment is local and trusted. |
| P1.09 | Partial | [Local semantic memory](semantic-memory.md) supports explicit version-aware indexing, cosine retrieval, per-operation access checks, and optional API/stdio/remote MCP integration. A real Ollama/all-minilm smoke test passed without paid APIs. It is bounded SQLite vector search, not pgvector deployment or a retrieval-quality benchmark. |
| P1.10 | Partial | Local context revisions are append-only through the store API with optimistic concurrency, author, timestamps and hashes; see [tests](../tests/test_context_store.py). Context and artifact content hashes are verified on retrieval, including pinned context revisions; corruption fails closed after authorization. [Corruption tests](../tests/test_content_integrity.py) cover payload, digest and storage-type changes. Metadata-only listings do not verify payloads. Stored records are not complete ContextPackets; unkeyed hashes cannot establish authenticity against a database administrator. |
| P1.11 | Partial | The [local artifact store](../platform_core/artifact_store.py) persists bounded bytes in SQLite with project membership checks; it is not production object storage. |
| P1.12 | Partial | The [local handoff store](../platform_core/handoff_store.py) saves handoffs with exact context revision references. Cross-application interoperability remains unverified. |
| P1.13 | Partial | Successful local context, artifact and handoff writes produce [transactional metadata](../platform_core/context_store.py) visible to project writers. Reads, failures, membership changes and historical actions are not recorded; SQLite owners can modify logs. Production audit controls remain absent. |
| P1.14 | Partial | Shared [initial secret checks](content-policy.md) reject selected recognizable credential formats before publication across context, artifact, handoff and application stores. Tests cover all publication fields, authorization ordering and rollback. This is bounded pattern detection, not comprehensive DLP, malware scanning or prompt-injection protection. |
| P1.15 | Partial | The API serves a [setup dashboard](../platform_core/static/setup.html) with authenticated project selection, client inventory management and stdio configuration instructions. A [loopback no-key demo](../platform_core/demo_hub.py) uses an ephemeral database and simulated IdP. Browser smoke testing covered connect, register, literal rendering of markup, disable and disconnect. Provider-specific OAuth login and verified remote connection setup remain absent. |
| P1.16 | Not implemented | Automated SDK client tests exist, but integration tests for three distinct AI applications have not been demonstrated. |

**Exit criterion not met:** permission-aware context transfer across three supported AI applications, including tenant isolation and revocation tests, must be demonstrated. Local store and SDK tests do not establish actual provider compatibility or authenticated cross-client isolation.

**Local implementation checkpoint:** the key-free Phase 1 work is covered as documented in [local acceptance and transition](phase1-local-acceptance.md). The owner-authorized sequencing waiver permits Phase 2 work with real IdP/three-application verification deferred; the original exit criterion remains unmet.

## Phase 2 — Agent delegation and workflow automation

Phase 2 has begun under the documented transition decision.

| IDs | Status and planned capabilities |
|---|---|
| P2.01–P2.02 | Partial: [local LiteLLM gateway and project model registry](phase2-model-gateway.md), optional authenticated API, pinned local deployments, bounded credential-free worker and a real local inference smoke test. Paid providers, billing and production gateway controls are not implemented. |
| P2.03 | Partial: trusted [agent descriptors](phase2-model-gateway.md#agent-capability-registry) bind project-scoped IDs to registered local models and explicit text-generation capabilities, with paginated authenticated inventory and current enablement checks. Workload authentication and executable capabilities remain outside this registry. |
| P2.04–P2.05 | Partial: real [Temporal dispatch and LangGraph coordination](phase2-orchestration.md) for approved local text tasks, signed short-lived dispatch grants, bounded single-attempt Activities, optional API dispatch/status and a private worker CLI. Real test-server/worker and local-model integration passed. A two-stage review graph now pauses at fresh approval and reuses completed parent results on re-entry. Production server deployment, fully distributed multi-agent execution and automatic recovery remain outstanding. |
| P2.06–P2.07 | Partial: [durable local text tasks and transactional outbox](phase2-tasks.md) with schema-compatible envelopes, scoped idempotency, pinned references, current authorization, claim fencing and at-least-once publication. No distributed broker; Temporal dispatch is implemented separately. |
| P2.08 | Partial: authenticated [local text-task API](phase2-tasks.md#api) with submission, approval, execution, cancellation, retrieval and events. [Explicit bounded delegation](phase2-delegation.md) links completed parent tasks to separately approved children with shared traces, hop/task/token caps and requester authority. No autonomous unapproved fan-out. |
| P2.09 | Partial: [A2A 0.3.0 text-task adapter](phase2-a2a.md) with discovery, authenticated submission, polling and cancellation over JSON-RPC. Approval remains mandatory. Streaming, continuation, external client conformance and A2A 1.0 migration are deferred. |
| P2.10–P2.11 | Partial: [Codex and Claude CLI adapters](phase2-cli-adapters.md) build bounded isolated proposal requests and normalize documented JSONL/JSON output with fixture tests. Neither CLI is installed on this environment’s path; authenticated provider workers, credential delivery and controlled provider egress are not implemented. No live provider execution claim. |
| P2.12 | Partial: [project-bound GitHub connector](phase2-connectors.md) creates explicitly approved issues and draft PRs with operator-provided credentials. Fixed repository, bounded responses, no redirects/retries or automatic merge. Fixture verification passed; an explicitly authorized real connector action created draft PR #34. Persistent product credentials are not configured. |
| P2.13 | Partial: [bidirectional n8n connector](phase2-connectors.md) posts approved events to a fixed authenticated webhook and accepts signed, idempotent inbound tasks for a fixed service principal. Fixture business workflow passed; a real n8n instance is not configured. |
| P2.14 | Partial: explicit authenticated task decisions plus [payload-bound coding/connector approvals](phase2-approved-actions.md), recorded approver, single claims and late-result fencing; not human-presence attestation or separation-of-duties policy. |
| P2.15 | Partial: [Linux Bubblewrap coding runtime](phase2-coding-runtime.md) with network/PID/user namespaces, bounded temporary filesystems, scrubbed environment, process/CPU/file limits, output validation and cancellation cleanup. Real containment tests passed. Approved coding-action API and real key-free approval → sandbox → file-output demo passed. Provider execution adapters and production hardening remain outstanding. |
| P2.16 | Partial: revision-checked cancellation, claim fencing, runtime limits and explicit expired/unknown-outcome recovery. No automatic inference retries. |
| P2.17 | Partial: [transactional cost ledger](phase2-costs.md) reserves before execution, records local usage at zero provider cost, releases unstarted tasks and retains unknown outcomes for trusted reconciliation. Paid-provider pricing and billing verification remain deferred. |
| P2.18 | Local text-task [execution dashboard](phase2-dashboard.md): scoped agent inventory, submission, approval/rejection, run/cancel, durable status/result and accounting inspection. Real browser-to-Ollama workflow passed. The same dashboard now inspects and approves exact coding/connector payloads, runs approved actions and displays durable results/unknown outcomes. Real browser-to-sandbox coding passed. Distributed controls and live connector/provider deployment remain outstanding. |

The [TaskEnvelope schema](../contracts/task-envelope.schema.json) is now exercised by a bounded local text-task implementation; it is not a complete multi-agent execution engine. **Local scenarios demonstrated:** real Ollama planner → reviewer → explicitly approved Bubblewrap coding/file output, plus a fixture signed n8n → approved planner → approved GitHub business effect with audits and unknown-outcome recovery tests. **Original exit criterion remains unmet:** independent provider/workload identities, live business integrations, authenticated Codex/Claude workers and production distributed recovery are not established. Real integrations also depend on provider access, permissions and terms.

## Phase 3 — Production hardening

The following roadmap items are not implemented or have not been demonstrated:

| IDs | Planned capabilities or verification |
|---|---|
| P3.01 | Partial: [enterprise SSO resource-server entry point](phase3-enterprise-sso.md) loads strict private configuration, explicit secret references and existing identity mappings, with loopback-only serving and canonical Host enforcement. Configured authentication/revocation tests passed using an introspection fixture. Real IdP/login/MFA deployment remains unverified. |
| P3.02 | Partial: [atomic automated deprovisioning](phase3-deprovisioning.md) revokes aliases, memberships/admin privileges, blocks cached principals and fences accepted tasks/actions with accounting/outbox/audit updates. A restricted authenticated SCIM disable profile is mounted optionally by enterprise serving. Local integration and rollback tests passed; real directory provisioning and upstream token revocation remain unverified. |
| P3.03–P3.04 | Partial: [approved-action credential broker and Vault KV v2 provider](phase3-credential-broker.md) bind references to project/action kinds, verify current running claims and authorization, fetch fresh versions, fence reference/token reload races and keep credentials out of payloads/SQLite. Fixture integration tests passed. OAuth exchange, remote workload authentication, automatic Vault auth/lease renewal and real issuer-side rotation remain outstanding. |
| P3.05 | Partial: [project RBAC/ABAC overlay](phase3-access-policy.md) combines current roles, trusted clearance/identity type, project classification and operation rules, with default deny, CAS policy updates and execution-result fencing. Storage/worker tests passed. Per-document labels/redaction, distributed policy and independent policy acceptance remain outstanding. |
| P3.06 | Partial: [pinned workload identities and native mTLS](phase3-workload-identities.md) require TLS 1.3 client certificates plus matching OAuth principals, check revocation on keepalive and prevent bearer-listener downgrade. Real local CA/TLS and negative tests passed. Production PKI, automatic enrollment/rotation, remote worker channels and full SPIFFE federation remain outstanding. |
| P3.07 | Partial: [optional digest-pinned container runtime](phase3-container-isolation.md) enforces aggregate cgroup limits, unprivileged offline execution, read-only root and cleanup. Real local Docker tests passed. Production worker isolation and independent escape assessment remain outstanding. |
| P3.08 | Partial: [exact-destination HTTP egress](phase3-egress.md) validates all DNS answers, pins the selected IP while preserving TLS identity, rejects metadata/embedded addresses and scopes private service networks. Real TLS and negative tests passed. Host firewall/gateway enforcement remains outstanding. |
| P3.09 | Tool and agent provenance verification remains outstanding. |
| P3.10–P3.14 | Supply-chain scanning and signing, advanced DLP, prompt-injection evaluation, distributed tracing, SIEM and alerts |
| P3.15–P3.20 | Backup and recovery, performance testing, incident response procedures, independent penetration testing, privacy and retention controls, pilot deployment |

**Exit criterion not met:** production security tests and recovery must be demonstrated, critical vulnerabilities resolved, and a pilot deployment formally approved. Independent penetration testing and a real pilot require external participants and evidence; local prototype tests cannot substitute for them.

## Phase 4 — Enterprise scaling and ecosystem

The following roadmap items are not implemented or have not been demonstrated:

| IDs | Planned capabilities or verification |
|---|---|
| P4.01–P4.07 | Kubernetes scaling, worker pools, multi-region deployment, tenant-specific keys, dedicated data planes, hybrid/private deployment, self-hosted agent runner |
| P4.08–P4.12 | Connector SDK and marketplace, organizational agent registry, advanced semantic routing, parallel multi-agent scheduling |
| P4.13–P4.18 | Enterprise governance dashboard, FinOps reporting, usage billing, data residency management, compliance evidence automation, enterprise administration and support |

Enterprise deployment and compliance claims require actual infrastructure, operational evidence, customer requirements and applicable independent assessments. No such validation is established by this repository.
