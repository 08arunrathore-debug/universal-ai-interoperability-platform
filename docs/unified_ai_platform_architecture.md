# Unified AI Interoperability Platform

## Enterprise Architecture, Agent Orchestration & Zero-Trust Security

- **Architecture version:** 1.0
- **Architecture type:** Multi-provider, protocol-agnostic, agentic AI infrastructure
- **Design approach:** Modular, API-first, event-driven, zero-trust
- **Scope:** Software engineering, AI agent communication, shared context, enterprise productivity and workflow automation
- **Status:** Reference architecture and phased development plan; not an implemented or independently tested production system.

> **Document conversion note:** This Markdown edition preserves the preceding architecture plan, including its assumptions, examples, security requirements, roadmap task IDs, proposed targets and unresolved decisions. Interactive diagrams are represented as Mermaid diagrams or tables; the cost calculator is represented by its complete inputs, formulas and worked example; the interactive security checklist is represented by Markdown checkboxes. Prior chat citation identifiers are retained in the reference notes where relevant, but are not independently resolvable URLs in a standalone Markdown reader. No additional provider verification or implementation has been performed for this conversion.

## Table of contents

1. [High-level architecture diagram](#1-high-level-architecture-diagram)
2. [Component-by-component breakdown](#2-component-by-component-breakdown)
3. [End-to-end authentication and request flow](#3-end-to-end-authentication-and-request-flow)
4. [Threat model and security matrix](#4-threat-model-and-security-matrix)
5. [Phased implementation roadmap](#5-phased-implementation-roadmap)
6. [Supporting implementation specifications](#6-supporting-implementation-specifications)
7. [Product positioning and development priorities](#7-product-positioning-and-development-priorities)
8. [Unresolved architectural decisions](#8-unresolved-architectural-decisions)

---

## Executive summary

Based on the original proposal, the platform should be designed as a **universal AI interoperability and orchestration layer**, rather than simply an MCP server, an LLM gateway, or another workflow automation application.

It should allow AI applications such as ChatGPT, Claude, Cursor, Codex, Gemini and autonomous agents to communicate, exchange context, delegate tasks, access organizational resources and coordinate work through a common governed infrastructure.

The original proposal establishes three important foundations: MCP-based connectivity, A2A-based agent communication and a shared blackboard for persistent context and task coordination. These remain central to the expanded architecture. (Source: original uploaded proposal, lines 135–162.)

The platform should operate through three logical planes:

| Plane | Responsibility |
|---|---|
| **Control Plane** | Identity, authorization, governance, routing, configuration, approvals and budgets |
| **Execution Plane** | Model inference, agent execution, tool calls, coding sandboxes and workflow automation |
| **Context & Data Plane** | Shared memory, conversations, artifacts, events, task state and organizational knowledge |

### Architectural assumptions

Since the scale, deployment and compliance fields have not been finalized, the following are a reference configuration rather than confirmed business requirements.

| Parameter | Proposed baseline |
|---|---|
| Initial development | Solo founder or small engineering team |
| Initial organizational deployment | 50 developers and 200 business users |
| Long-term architecture | Multi-tenant SaaS with enterprise deployment options |
| Target market | Global |
| Deployment | Cloud-native, with self-hosted and hybrid support |
| Primary backend | Python, FastAPI |
| AI providers | OpenAI, Anthropic, Google and open-weight models |
| Integrations | MCP, A2A, REST APIs, webhooks and local agents |
| Compliance readiness | SOC 2, ISO 27001 and GDPR |
| Security model | Zero-trust, identity-first, deny-by-default |

The architecture must support enterprise scale without requiring enterprise-scale infrastructure on the first day.

# 1. High-level architecture diagram

```mermaid
flowchart TD
    subgraph UI[AI Applications and User Interfaces]
      U[ChatGPT / Claude / Gemini / Cursor / Codex / GitHub Copilot / Devin / Custom Agents / Web Dashboard]
    end
    U <-->|MCP / A2A / REST / SDK / Local Bridge| ING
    subgraph I[1. Ingress and Identity Layer]
      ING[API Gateway / WAF]
      SSO[SSO / OIDC / OAuth]
      TEN[Tenant Resolver]
      RATE[Rate Limiting]
    end
    ING <--> CTRL
    subgraph C[2. Security and Control Plane]
      CTRL[Policy Engine]
      TOK[Identity and Token Broker]
      DLP[DLP / Secret Scanner]
      APP[Approval Engine]
      REG[Tool and Agent Registry]
      BUD[Budget and Cost Controls]
    end
    CTRL <--> ORCH
    subgraph O[3. Agent Orchestration Plane]
      ORCH[Agent Coordinator]
      WF[Workflow Engine]
      ROUTE[Semantic Router]
      TASK[Task Manager]
      CTX[Context Manager]
      EVT[Event Dispatcher]
    end
    ORCH <--> MG
    ORCH <--> TG
    subgraph M[4A. Model Gateway]
      MG[Model Router]
      PA[Provider Adapters]
      FC[Failover and Caching]
      IC[Inference Controls]
    end
    subgraph T[4B. Tool and Agent Gateway]
      TG[MCP Gateway]
      A2A[A2A Gateway]
      AD[Connector Adapters]
      SB[Sandbox Manager]
    end
    MG <--> AI[OpenAI / Anthropic / Google Gemini / Local and Open-weight Models]
    TG <--> EXT[GitHub / Jira / Slack / n8n / Zapier / Make / Autonomous Agents / Databases / Internal APIs]
    CTRL <--> DATA
    ORCH <--> DATA
    MG <--> DATA
    TG <--> DATA
    subgraph D[5. Shared Blackboard and Data Plane]
      DATA[Authorized Service Interfaces]
      PG[PostgreSQL]
      VEC[pgvector]
      RED[Redis Cache]
      BUS[Event Bus]
      OBJ[Artifact Storage]
      MEM[Context and Memory]
    end
    subgraph X[6. Cross-cutting Operations]
      OPS[OpenTelemetry / Audit and SIEM / Metrics and Alerts / FinOps / Backup and Recovery / Deployment and CI/CD]
    end
    ING -.-> OPS
    CTRL -.-> OPS
    ORCH -.-> OPS
    MG -.-> OPS
    TG -.-> OPS
    DATA -.-> OPS
```

Shared infrastructure is accessed through authorized service interfaces. The diagram depicts logical topology; it does not imply every proprietary host's model inference traverses the hub.

### Fundamental architecture principles

- AI models propose actions; deterministic software authorizes and executes them.
- No AI agent should receive unrestricted access to infrastructure, databases or organizational credentials.
- All cross-agent communication must preserve user identity, permissions, task ownership and provenance.
- All shared context must be permission-aware and isolated by organization and project.
- Model providers and external tools must be replaceable through standardized adapters.
- The platform must distinguish between communication with an AI application and communication with its underlying model API.

An application supporting MCP does not automatically mean it can receive remote instructions, access its existing conversations through an API, or execute background tasks on demand.

# 2. Component-by-component breakdown

## 2.1 Multi-model AI Gateway

The Model Gateway provides a unified interface for all model inference requests initiated by the platform. Instead of building a separate orchestration system for each provider, every platform-managed agent communicates with a common inference interface.

```mermaid
flowchart TD
    A[Coding Agent / Business Agent / Custom Application] --> B[Unified Inference API]
    B --> C[Model Router]
    C --- D[Capability Matching / Data Classification / Budget Enforcement / Provider Health]
    C --- E[Rate Limiting / Latency and Quality / Failover Policy / Cache Lookup]
    C --> F[OpenAI]
    C --> G[Anthropic]
    C --> H[Google Gemini]
    C --> I[Azure OpenAI]
    C --> J[AWS Bedrock]
    C --> K[Local vLLM]
```

### Core responsibilities

| Capability | Implementation |
|---|---|
| Unified inference | Normalize provider-specific request and response formats |
| Dynamic routing | Select models according to task, capabilities, latency, cost and policy |
| Automatic failover | Switch to an authorized compatible model when a provider fails |
| Load balancing | Distribute inference requests across approved deployments |
| Rate limiting | Enforce request and token limits per tenant, team and user |
| Token budgeting | Reserve and reconcile estimated versus actual consumption |
| Semantic caching | Reuse eligible, semantically equivalent responses |
| Streaming | Support incremental response delivery |
| Model governance | Maintain approved models, versions and capabilities |
| Data residency | Restrict processing to approved providers and regions |

### Model selection strategy

| Task | Preferred model category |
|---|---|
| Complex code generation | Advanced coding/reasoning model |
| Repository analysis | Long-context reasoning model |
| Data extraction | Low-cost structured-output model |
| Email classification | Lightweight model |
| Research | Search-enabled model or research agent |
| Embedding generation | Dedicated embedding model |
| Confidential documents | Approved private deployment or local model |
| Sensitive source code | Enterprise-approved provider or isolated local inference |

Model selection should not be based exclusively on cost. Data sensitivity and permissions must be evaluated before selecting a provider. For example, if a confidential repository is approved only for local processing, an outage must not trigger a fallback to a public cloud model.

### Recommended technology

| Option | Type | Assessment |
|---|---|---|
| LiteLLM Proxy | Open-source core / commercial features | Recommended starting point |
| Bifrost | Open-source core / commercial options | Alternative focused on gateway performance |
| Portkey | Open-source gateway / managed platform | Suitable for managed AI infrastructure |
| vLLM | Open-source | Self-hosted model inference |
| Azure OpenAI / AWS Bedrock / Vertex AI | Managed | Enterprise provider access |
| Custom FastAPI gateway | Custom | Maximum control, higher maintenance |

**Recommendation:** Use LiteLLM for provider normalization and routing, with a custom authorization, data classification and cost-reservation layer in front of it. LiteLLM already implements routing, fallbacks and budget mechanisms, reducing the amount of gateway infrastructure to develop. [R1]

### Semantic caching security

Semantic caching introduces a serious cross-user data leakage risk if implemented incorrectly. A cache entry must be scoped using:

```yaml
cache_scope:
  tenant_id: required
  project_id: required_when_applicable
  authorization_scope_hash: required
  model_version: required
  system_prompt_version: required
  policy_version: required
  data_classification: required
  context_version: required
```

Cache only responses that are eligible for reuse. Do not cache tool execution decisions, credentials, side-effecting actions or sensitive responses unless an explicitly approved isolation policy permits it. Permission changes must invalidate affected cached results.

### Important limitation

The Model Gateway can control inference initiated through the platform. It cannot automatically intercept every inference request made inside ChatGPT, Claude, Cursor or other proprietary applications.

Distinguish between:

- Native AI applications connecting to the MCP gateway.
- Platform-managed agents using the Model Gateway.
- Third-party remotely executable agents.
- Local agents operating through the installed runtime.

These have different security and observability boundaries.

## 2.2 Agent and workflow orchestration engine

This component coordinates work across AI models, coding agents, business applications and automation systems. It should support two execution modes.

| Interactive execution | Background execution |
|---|---|
| IDE, CLI and AI chat applications | Events, schedules and delegated tasks |
| User prompt → Agent reasoning → Tool invocation → Streaming response | Event or task trigger → Durable workflow → Agent and tool execution → Stored result / notification |

### A. Agent reasoning layer

Use an agent framework to handle dynamic reasoning and multi-agent collaboration. Responsibilities include intent understanding, planning, tool selection, context retrieval, agent delegation, result validation and replanning.

### B. Durable workflow layer

Use a separate workflow engine to manage the actual lifecycle of business processes.

| Technology | Primary responsibility |
|---|---|
| LangGraph | Stateful agent reasoning and multi-agent coordination |
| Temporal | Durable workflows, retries, scheduling and recovery |
| n8n | SaaS integrations and visual workflow automation |
| NATS JetStream | Cross-service event distribution |
| Redis | Ephemeral cache, rate limits and short-lived state |

**LangGraph and Temporal should complement each other rather than compete.** LangGraph determines how an agent should reason about a task. Temporal ensures that the task continues reliably even when a worker crashes or an external service temporarily fails.

External calls belong in retryable activities, not directly inside deterministic workflow logic. Activities with side effects must use idempotency controls to avoid executing an operation twice. [R2]

### Task lifecycle

```mermaid
stateDiagram-v2
    [*] --> SUBMITTED
    SUBMITTED --> VALIDATED
    VALIDATED --> QUEUED
    QUEUED --> RUNNING
    RUNNING --> APPROVAL: Approval required
    APPROVAL --> RUNNING: Approved
    APPROVAL --> CANCELLED: Denied
    RUNNING --> FAILED: Failure
    RUNNING --> FINALIZING
    FINALIZING --> COMPLETED
    COMPLETED --> ARTIFACT_STORED
    ARTIFACT_STORED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
```

### Task execution controls

Every task must have bounded execution parameters.

```yaml
task_policy:
  max_agent_hops: 5
  max_agent_iterations: 20
  max_parallel_agents: 3
  max_retries: 3
  execution_timeout_seconds: 900
  token_budget: 100000
  cost_budget_usd: 5
  require_idempotency: true
  allow_subdelegation: true
```

These are suggested starting defaults, configurable by task class and organization. The orchestration engine should enforce deadlines, cancellation, exponential backoff, circuit breakers, retry classification and duplicate prevention. A timed-out provider call with an unknown outcome must be reconciled before attempting the same side effect again.

## 2.3 Centralized MCP and A2A Gateway

This is the most important component of the original idea. Build a gateway that supports multiple integration directions rather than a single conventional MCP server.

```mermaid
flowchart TD
    A[AI Hosts] <--> M[MCP Server]
    B[Remote Agents] <--> A2[A2A Server]
    C[Internal Apps] <--> R[REST / Events]
    M <--> G
    A2 <--> G
    R <--> G
    subgraph H[Universal Communication Gateway]
      G[Identity Validation]
      G --> D[Capability Discovery and Routing]
      D --> E[Authorization and Consent]
      E --> F[Request Normalization]
      F --> T[Context and Task Management]
      T --> V[Result Validation and Auditing]
    end
    V <--> MC[MCP Client]
    V <--> AC[A2A Client]
    V <--> API[API Adapters]
    MC <--> MS[MCP Servers]
    AC <--> EX[Executable Agents]
    API <--> SA[SaaS Platforms]
```

### Protocol responsibilities

| Protocol | Responsibility |
|---|---|
| MCP | Tool invocation, resources and context access |
| A2A | Agent discovery, messaging, delegation and task lifecycle |
| REST | Provider-specific APIs and platform administration |
| Webhooks | External events and asynchronous task completion |
| SSE | Streaming execution results and events |
| gRPC | Optional internal service communication |
| stdio | Locally installed MCP compatibility bridge |

The preceding architecture assessment states that the July 28, 2026 MCP specification referenced in the original document is published. A2A also provides standardized remote agent discovery, task handling and artifact exchange. However, client support must be tested individually rather than assuming all hosts implement the same protocol revision or extensions. [R3]

### MCP tool interface

Instead of exposing hundreds of tool definitions to every connected AI application, begin with a compact set of platform tools.

| MCP tool | Purpose |
|---|---|
| `search_capabilities` | Discover authorized tools and agents |
| `describe_capability` | Retrieve a vetted capability schema |
| `execute_tool` | Request execution of an approved tool |
| `context_search` | Find relevant shared project context |
| `context_publish` | Publish new context or decisions |
| `artifact_get` | Retrieve a permitted artifact |
| `artifact_publish` | Store an output or document |
| `agent_delegate` | Delegate a task to a supported agent |
| `task_status` | Check task progress |
| `task_cancel` | Cancel an owned, cancellable task |
| `task_result` | Retrieve a completed result |
| `handoff_create` | Transfer structured working context |

The gateway must validate every dynamic execution request against the registered tool's schema. `execute_tool` must never become an unrestricted HTTP request, SQL executor or shell command interface.

Some hosts perform better with directly exposed typed tools, so the gateway should support both compact capability discovery and curated native tool catalogs.

### Provider integration strategy

| Application | Inbound connection to hub | Hub-initiated execution |
|---|---|---|
| ChatGPT | Custom MCP integration | Separate supported agent/model API; not arbitrary ChatGPT conversations |
| Claude | MCP integration, subject to client support | Approved Anthropic API or agent runtime |
| Claude Code | MCP | Managed, programmatically launched runtime |
| Cursor | MCP | Cloud Agent API where permitted |
| Codex | MCP | Codex SDK, CLI or app-server |
| GitHub Copilot | Supported MCP clients | Supported agent integrations only |
| Gemini | Client-specific integration | Gemini API or approved agent runtime |
| Perplexity | Adapter where supported | Research/search API |
| Devin | Provider-specific integration | Supported agent API |
| n8n | MCP client or webhook | Workflow/API adapter |
| Zapier | MCP or connector | Supported automation interface |
| Local models | Platform adapter | Direct inference and agent runtime |

OpenAI documents custom MCP integrations and programmatic Codex execution. Cursor documents both MCP and cloud-agent execution. GitHub also documents MCP support, but some Copilot execution surfaces have restrictions around remote OAuth-enabled MCP servers. [R4]

For the other integrations, the table represents proposed adapter paths; each requires a capability and commercial-access verification before release.

### Integration capability contract

Each connected provider should advertise a machine-readable descriptor.

```json
{
  "provider_id": "coding_agent_example",
  "capabilities": {
    "mcp_client": true,
    "mcp_server": false,
    "a2a_client": false,
    "a2a_server": false,
    "remote_execution": true,
    "streaming": true,
    "conversation_import": false,
    "conversation_export": false,
    "task_cancellation": true,
    "delegated_user_auth": false
  },
  "execution_boundary": "provider_managed",
  "status": "approved"
}
```

This prevents the platform from assuming that every AI product supports the same capabilities.

## 2.4 Universal context and agent communication layer

This should be the platform's core intellectual property. Existing LLM gateways focus primarily on model access. Traditional MCP gateways focus on exposing and governing tools. The communication layer should focus on **interoperability between otherwise independent AI applications and agents**.

### Shared Blackboard Architecture

```mermaid
flowchart TD
    A[Cursor / Claude / ChatGPT] <--> B
    subgraph S[Shared Blackboard]
      B[Project Context / Conversation Summaries]
      C[Agent Messages / Architecture Decisions]
      D[Tasks and Dependencies / Generated Artifacts]
      E[Code References / Version History]
    end
    B <--> F[Codex / n8n / Custom Agents]
```

### Memory hierarchy

| Memory type | Description | Storage |
|---|---|---|
| Session memory | Temporary interaction context | Redis |
| Task memory | Agent progress and execution state | PostgreSQL / workflow engine |
| Project memory | Architecture, requirements and decisions | PostgreSQL |
| Semantic memory | Searchable knowledge and embeddings | pgvector |
| Artifact memory | Reports, documents, patches and test results | Object storage |
| Organizational memory | Approved shared policies and knowledge | PostgreSQL + object storage |
| Event memory | Historical task and agent events | Durable event log |

### Context synchronization

A universal memory store must not operate as an uncontrolled shared text file.

Implement append-only context revisions, optimistic concurrency control, author attribution, artifact hashing, conflict detection, expiration policies, provenance tracking and permission-aware retrieval.

For example, if Claude and Codex independently produce contradictory architecture decisions, the platform should preserve both revisions and mark the conflict for resolution rather than silently overwriting the earlier decision.

### Canonical ContextPacket

```json
{
  "context_id": "ctx_001",
  "tenant_id": "org_001",
  "project_id": "project_001",
  "source": {
    "provider": "cursor",
    "agent_id": "agent_123",
    "session_id": "session_456",
    "user_id": "user_789"
  },
  "type": "architecture_decision",
  "summary": "Selected PostgreSQL for durable task state",
  "content_ref": "artifact_101",
  "classification": "internal",
  "trust_level": "agent_generated",
  "version": 3,
  "previous_version": 2,
  "visibility": "project_members",
  "content_hash": "sha256:...",
  "created_at": "2026-11-26T08:00:00Z"
}
```

### Canonical TaskEnvelope

```json
{
  "task_id": "task_001",
  "trace_id": "trace_001",
  "parent_task_id": null,
  "tenant_id": "org_001",
  "project_id": "project_001",
  "requested_by": "user_789",
  "source_agent": "cursor",
  "target_agent": "codex",
  "objective": "Implement the approved authentication module",
  "context_refs": ["ctx_001", "ctx_002"],
  "allowed_capabilities": [
    "repository.read",
    "sandbox.patch",
    "sandbox.test"
  ],
  "status": "queued",
  "hop_count": 1,
  "idempotency_key": "idem_001",
  "policy_version": "policy_v3",
  "authorization_ref": "grant_001",
  "budget": {
    "max_tokens": 50000,
    "max_cost_usd": 5,
    "max_runtime_seconds": 900
  }
}
```

The envelope contains references to authorization grants, not access tokens or credentials. Identity and authorization attributes are assigned by trusted services, never accepted simply because an LLM supplied them.

### Event protocol

The event bus should support standardized events such as:

```text
context.published
context.updated
context.conflict_detected

task.created
task.assigned
task.started
task.approval_required
task.approved
task.completed
task.failed
task.cancelled

artifact.created
artifact.validated

connector.connected
connector.revoked

security.policy_denied
security.injection_detected
security.secret_detected

budget.threshold_reached
budget.exceeded
```

Use a transactional outbox to publish events reliably after database changes. Consumers must handle duplicate and out-of-order delivery.

## 2.5 Tool and agent registry

The registry should be the trusted inventory of everything that an AI agent can access.

### Tool registration lifecycle

1. Connector or MCP server submitted for registration.
2. Publisher identity and endpoint verified.
3. Dependencies, image and tool schemas scanned.
4. Permissions and possible side effects classified.
5. Execution tested in an isolated environment.
6. Security administrator approves and pins version.
7. Capability published to authorized users and agents.
8. Subsequent changes monitored, reviewed and reapproved.

Each tool should contain its publisher identity, approved endpoint, package/image digest, input/output schemas, resource constraints, requested scopes, risk class, retention policy, schema fingerprint, review status and allowed network destinations.

### Supply-chain controls

| Control | Recommended technology |
|---|---|
| Image and artifact signing | Sigstore / Cosign |
| Dependency scanning | Trivy, OSV-Scanner |
| Software bill of materials | Syft |
| Static security analysis | Semgrep |
| Secret detection | Gitleaks |
| Admission policy | Kyverno or OPA Gatekeeper |
| Image storage | Private container registry |

A schema hash protects against unnoticed tool-definition changes. It does not establish that the tool itself is safe. Runtime permissions, publisher validation and execution monitoring remain mandatory.

### Semantic capability router

Use hybrid retrieval combining:

- PostgreSQL full-text search for exact capability and provider matches.
- pgvector for semantic similarity.
- Authorization filtering before returning results.
- Deterministic validation of the selected capability and its arguments.

A model's confidence score should never override access-control rules.

## 2.6 Sandboxed execution infrastructure

Coding agents must be considered capable of executing untrusted code, including code found in repositories, dependencies, test scripts and generated patches.

```mermaid
flowchart TD
    M[Agent Execution Manager] --> S
    subgraph SB[Ephemeral Isolated Sandbox]
      S[Non-root Agent Process]
      R[Repository Snapshot]
      W[Writable Task Workspace]
      I[Read-only Runtime Image]
      T[Test and Build Tools]
      L[CPU / RAM / PID Limits]
      N[No host filesystem / No host secrets / No unrestricted network]
    end
    S <--> E[Controlled Egress Proxy]
    S <--> A[Artifact and Patch Gateway]
```

### Isolation technology comparison

| Technology | Isolation | Operational complexity | Recommended use |
|---|---|---|---|
| Standard Docker | Shared kernel | Low | Trusted development workloads |
| gVisor | Sandboxed application kernel | Medium | General AI execution |
| Kata Containers | VM-backed | Medium–high | Stronger multi-tenant isolation |
| Firecracker | MicroVM | High | High-risk untrusted execution |
| E2B or managed sandboxes | Provider-managed | Low–medium | Rapid development, subject to security review |

gVisor introduces an additional isolation layer, but its own security documentation emphasizes that sandboxing must be part of a wider secure architecture. [R5]

### Mandatory sandbox policy

```yaml
sandbox:
  privileged: false
  run_as_root: false
  read_only_root_filesystem: true
  host_network: false
  host_pid: false
  host_mounts: false
  docker_socket: false
  kubernetes_token_mount: false
  drop_capabilities: ALL

  resources:
    cpu_cores: 2
    memory_mb: 4096
    disk_mb: 10240
    max_processes: 128

  network:
    default_policy: deny
    cloud_metadata_access: deny
    approved_egress_proxy: required

  filesystem:
    repository_snapshot: read_only
    task_workspace: read_write
    home_directory: isolated

  lifecycle:
    ephemeral: true
    destroy_after_completion: true
```

Only approved dependencies, model endpoints and connector destinations should be accessible. Enforce destination validation at the proxy, including DNS resolution and redirect handling.

For source-code writes, agents should create patches in isolated workspaces. Applying those patches to shared repositories requires the appropriate authorization and approval.

### Local Agent Bridge

For desktop AI tools, an optional installed bridge may eventually be needed. Its responsibilities should include project identification, local capability discovery, consent-based context publishing, approved local agent execution and synchronization with the central platform.

Use outbound authenticated connections rather than exposing a public server on a developer's computer. The bridge must not automatically gain unrestricted access to the user's filesystem or existing AI application history.

## 2.7 Authentication and identity management

The platform needs separate identities for humans, agents and infrastructure workloads.

| Identity type | Example | Authentication |
|---|---|---|
| Human | Developer or business user | Enterprise SSO |
| Agent | Coding or research agent | Task-bound delegated identity |
| Workload | Connector or execution worker | Workload federation / SPIFFE |
| Scheduled workflow | Daily reporting automation | Dedicated scoped workload grant |
| External application | Remote agent provider | OAuth client identity or approved credential |

### Recommended identity architecture

```mermaid
flowchart TD
    A[Okta / Entra ID / Google Identity] <-->|OIDC / SAML / SCIM| B[Platform Identity Service]
    B --> C[Policy Decision Point: OPA / OpenFGA]
    B --> D[Token Broker and Vault: Vault / Cloud KMS]
    C --> G[Human Grants / Agent Grants / Workload Grants]
    D --> G
```

### Authorization model

Implement a combination of three authorization mechanisms.

| Mechanism | Purpose |
|---|---|
| RBAC | Permissions based on organizational roles |
| ABAC | Decisions using data classification, resource, device and task attributes |
| ReBAC | Relationships such as repository ownership and project membership |

An agent's effective permissions must be the intersection of all applicable permission boundaries:

```text
P_effective = P_user ∩ P_agent ∩ P_task ∩ P_connector ∩ P_policy
```

For example, if a developer can access ten repositories but delegates a task involving only one repository, the agent must receive access only to that specific repository and the actions required for that task.

OPA can serve as the policy decision point while gateways and execution services serve as policy enforcement points. [R6]

### Token brokering

The token broker should issue or acquire narrowly scoped credentials for a specific destination and task.

```yaml
delegated_grant:
  subject: user_789
  actor: agent_123
  tenant: org_001
  task: task_001
  audience: tool-gateway
  resources:
    - repository: org/project-a
  permissions:
    - repository.read
  expiration_seconds: 300
  delegation_depth_remaining: 2
```

Use OAuth authorization code with PKCE for user authorization, OIDC for authentication, and OAuth token exchange where supported. For internal workloads, use cloud workload identities or short-lived SPIFFE identities rather than static secrets. [R7]

### Important correction: permission passthrough is not token passthrough

MCP authorization requires tokens intended for the MCP resource server. Forwarding an inbound MCP token directly to an unrelated downstream API is not an appropriate delegation mechanism.

The correct implementation is to preserve user identity and authorization intent while independently acquiring a destination-specific credential. [R8]

### Zero shared secrets: practical implementation

Not every AI provider supports enterprise workload federation or delegated OAuth for inference.

Where static provider API credentials remain necessary:

- Store them exclusively in the centralized vault.
- Assign dedicated credentials per tenant or integration where supported.
- Never expose them to models, IDE agents or sandboxes.
- Rotate credentials and audit access.
- Proxy requests through the authorized gateway.
- Prevent broad service credentials from bypassing user-level restrictions.

A connector that cannot preserve the required user-level authorization guarantees should be restricted or rejected, particularly for sensitive and side-effecting operations.

### SCIM deprovisioning

When a user leaves an organization, the platform should revoke active sessions, refresh grants, connector authorizations, task leases and agent delegations. It should cancel or suspend user-owned background jobs, remove project memberships and invalidate affected caches.

Every resumed task must be reauthorized rather than relying on permissions captured when the task was originally created.

## 2.8 Human-in-the-loop approval engine

Approvals must be implemented as a platform security service, not as a prompt instructing the agent to ask permission.

| Risk class | Example operation | Execution policy |
|---|---|---|
| R0 — Isolated computation | Calculate values, classify approved text | Automatic |
| R1 — Authorized read | Read a permitted GitHub issue | Automatic after authorization |
| R2 — Restricted mutation | Modify an isolated workspace, draft a report | Explicit session/task authorization |
| R3 — External mutation | Open PR, create Jira issue, send email | Explicit action approval |
| R4 — Critical operation | Merge PR, delete data, deploy production, spend money | Step-up authentication and approval |
| Prohibited | Export credentials or bypass tenant boundaries | Always denied |

Read operations must still be checked for sensitivity, volume, destination and resource permissions.

### Example approval interface

Illustrative approval screen (not a live approval request):

| Field | Value |
|---|---|
| Status | Action approval required |
| Requesting agent | Codex |
| Action | Merge pull request |
| Repository | organization/project-a |
| Pull request | #148 |
| Target branch | main |
| Risk | High |
| Approval validity | 5 minutes |

> The agent requests permission to merge the reviewed changes into the main branch. Approval applies only to the displayed commit and action.

Available choices: **Deny** or **Approve once**.

Approval grants should be cryptographically bound to the user, tenant, task, tool version, action, normalized arguments, target resource, artifact/commit hash and expiration.

If the agent modifies any approved parameter, the approval becomes invalid. The gateway must recheck current permissions and resource state immediately before execution.

## 2.9 Security guardrails and data loss prevention

Multiple security enforcement points are necessary rather than a single AI guardrail.

```mermaid
flowchart TD
    A[User Input: prompt, file, event or external message] --> B[Inbound Security Filter: secret scanning, classification, input validation]
    B --> C[Context Security Filter: permission checks, provenance and retrieval filtering]
    C --> D[Model / Agent: reasoning and proposed actions]
    D --> E[Action Security Filter: schema validation, policy evaluation and consent]
    E --> F[Tool / Sandbox Execution: restricted execution environment]
    F --> G[Output Security Filter: DLP, secret scanning and result validation]
    G --> H[Authorized Response: redacted output, artifact or audit event]
```

### Prompt injection defense

Prompt injection can originate from GitHub issues, README files, documents, emails, websites, MCP descriptions, tool responses and even other agents.

Every retrieved piece of content must be treated as untrusted data.

The defense strategy should include structured separation between instructions and retrieved data, source provenance, restricted tool selection, sensitive-action approvals, argument validation, network restrictions, malicious-content detection and independent authorization.

**Prompt injection cannot be reliably eliminated through sanitization or system prompts alone.** OWASP identifies this as an inherent challenge of current LLM architectures. The decisive security controls must therefore exist outside the model. [R9]

### Data classification policy

| Classification | External AI processing | Logging | Sharing |
|---|---|---|---|
| Public | Approved providers | Standard redacted logs | Permitted |
| Internal | Enterprise-approved providers | Redacted logs | Organization only |
| Confidential | Explicitly approved private processing | Restricted audit storage | Authorized project members |
| Restricted | Isolated approved runtime only | Minimal metadata | Strict need-to-know |
| Credentials/secrets | Prohibited in model context | Never in plaintext | Prohibited |

### DLP and security tools

| Tool | Purpose |
|---|---|
| Microsoft Presidio | PII identification and redaction |
| Gitleaks | Credentials and secret detection |
| TruffleHog | Additional secret detection and verification |
| Semgrep | Generated-code security analysis |
| ClamAV | Basic file malware scanning |
| LLM Guard | Supplemental prompt and output classifiers |
| Cloud-native DLP | Managed sensitive-data detection |

Classifiers and scanners have false positives and false negatives. They should supplement access controls, not replace them.

## 2.10 Observability, auditability and FinOps

Every platform-managed execution must have a traceable relationship between the original user request, model inference, task delegation, external tools, approvals and resulting artifacts.

### Distributed tracing

Example cross-agent execution trace for an engineering task. Positions and durations are illustrative percentages of the request timeline, not measured latency.

| Span | Start (%) | Duration (%) | End (%) |
|---|---:|---:|---:|
| Incoming Cursor request | 0 | 100 | 100 |
| Identity and policy | 1 | 5 | 6 |
| Context retrieval | 6 | 8 | 14 |
| Claude planning | 14 | 22 | 36 |
| Codex execution | 36 | 47 | 83 |
| Security validation | 83 | 9 | 92 |
| Artifact publication | 92 | 8 | 100 |

### Audit event schema

```json
{
  "event_id": "audit_001",
  "trace_id": "trace_001",
  "task_id": "task_001",
  "tenant_id": "org_001",
  "user_id": "user_789",
  "agent_id": "agent_123",
  "workload_id": "connector-worker",
  "event_type": "tool.execution.completed",
  "tool_id": "github.repository.read",
  "tool_version": "1.4.0",
  "resource_id": "repository_001",
  "policy_decision": "allow",
  "policy_version": "policy_v3",
  "approval_id": null,
  "request_hash": "sha256:...",
  "result_hash": "sha256:...",
  "redacted_payload_ref": "audit_payload_001",
  "duration_ms": 420,
  "status": "success"
}
```

### Audit logging policy

Logging every prompt, parameter and retrieved result in plaintext would create a centralized repository of sensitive organizational information.

Instead, implement two logging levels.

| Audit level | Contents |
|---|---|
| Mandatory metadata | User, agent, action, destination, authorization decision, timestamps, hashes, cost and trace IDs |
| Restricted payload capture | Redacted prompts, responses, arguments and results, when justified by organizational policy |

Restricted payloads should be encrypted, access-controlled and subject to retention and deletion policies.

Tamper-evident or immutable archival should be applied to necessary audit records. Avoid making personal data permanently immutable where deletion obligations may apply.

### Monitoring stack

| Function | Open-source option | Managed option |
|---|---|---|
| Instrumentation | OpenTelemetry | OpenTelemetry integrations |
| Metrics | Prometheus | Datadog / CloudWatch |
| Dashboards | Grafana | Datadog |
| Distributed traces | Tempo / Jaeger | Datadog APM |
| Application logs | Loki | Cloud logging services |
| AI-specific traces | Langfuse | Managed Langfuse |
| SIEM | Wazuh / OpenSearch | Splunk / Sentinel |
| Immutable archival | S3-compatible storage | S3 Object Lock or equivalent |
| Incident alerting | Alertmanager | PagerDuty |

### FinOps architecture

Track spending across model inference, embeddings, external agents, API calls, sandbox runtime, workflow execution and storage.

Use hierarchical budgets:

```text
Organization
  └── Department
       └── Team
            └── Project
                 └── User
                      └── Agent
                           └── Task
```

All concurrent executions must reserve their estimated budgets atomically. Otherwise, multiple parallel requests can collectively exceed a limit before recorded usage catches up.

### Cost model (Markdown equivalent of the interactive calculator)

The following is an illustrative planning calculator, not current provider pricing. Adjust the assumptions to estimate monthly model inference expenditure.

| Input | Default | Original control range / step |
|---|---:|---|
| Developers | 50 | Nonnegative numeric input |
| Business users | 200 | Nonnegative numeric input |
| Daily requests per developer | 30 | 5–100, step 5 |
| Daily requests per business user | 10 | 1–50, step 1 |
| Model calls per request | 2 | 1–10, step 1 |
| Average input tokens per call | 5,000 | 500–30,000, step 500 |
| Average output tokens per call | 1,500 | 100–6,000, step 100 |
| Input price (USD per million tokens) | 2 | Nonnegative numeric input |
| Output price (USD per million tokens) | 8 | Nonnegative numeric input |
| Working days per month | 22 | 15–31, step 1 |

Formulas:

```text
monthly_user_requests = (developers * daily_developer_requests + business_users * daily_business_requests) * working_days
monthly_model_calls = monthly_user_requests * model_calls_per_request
cost_per_call_usd = (average_input_tokens * input_price_per_million + average_output_tokens * output_price_per_million) / 1,000,000
monthly_inference_cost_usd = monthly_model_calls * cost_per_call_usd
monthly_input_tokens = monthly_model_calls * average_input_tokens
monthly_output_tokens = monthly_model_calls * average_output_tokens
```

Default worked example:

| Output | Value |
|---|---:|
| Estimated monthly inference expenditure | $3,388.00 |
| Monthly user requests | 77,000 |
| Monthly model calls | 154,000 |
| Monthly input tokens | 770 million |
| Monthly output tokens | 231 million |
| Cost per call | $0.022 |

Excludes provider subscriptions, external agent fees, infrastructure, storage, taxes and support costs.

### Operational metrics

| Metric | Initial proposed target |
|---|---|
| Control-plane availability | 99.9% |
| Internal authorization latency | p95 under 50 ms |
| Gateway processing overhead | p95 under 250 ms, excluding model/tool latency |
| Cross-tenant data exposure | Zero tolerated |
| Unauthorized side effects | Zero tolerated |
| Audit metadata coverage | 100% of platform-managed privileged operations |
| Recovery point objective | 5 minutes |
| Recovery time objective | 60 minutes |
| Initial concurrent background tasks | 25–50, subject to load testing |

These are engineering objectives, not measured or guaranteed performance.

## 2.11 Consolidated technology stack

| Layer | Primary recommendation | Enterprise alternative |
|---|---|---|
| Dashboard | Next.js + TypeScript | Same |
| Backend | Python + FastAPI | Go for selected high-throughput services |
| MCP | Official MCP Python SDK | Horizontally scaled protocol gateway |
| A2A | Official A2A SDK | Federated agent gateways |
| Model routing | LiteLLM | Managed gateway / dedicated deployments |
| Agent framework | LangGraph | Custom agent runtime where necessary |
| Durable workflows | Temporal | Temporal Cloud |
| SaaS automation | n8n | Workato / managed automation |
| Relational database | PostgreSQL | RDS / Cloud SQL |
| Vector retrieval | pgvector | Qdrant / managed vector search |
| Cache | Redis or Valkey | Managed Redis-compatible service |
| Event bus | NATS JetStream | Managed messaging / Kafka at higher scale |
| Object storage | S3-compatible storage | Amazon S3 / Azure Blob |
| Authentication | Keycloak or managed OIDC | Okta / Entra ID |
| Authorization | OPA + OpenFGA where needed | Enterprise authorization service |
| Secrets management | OpenBao or Vault | Cloud Secrets Manager |
| Workload identity | Cloud workload identity | SPIFFE/SPIRE |
| Sandbox | gVisor | Kata / Firecracker |
| Infrastructure | Docker initially | Kubernetes for production scale |
| Infrastructure as code | OpenTofu | Terraform |
| Observability | OpenTelemetry + Grafana | Datadog |
| AI evaluation | Custom evaluation suite | Langfuse / managed evaluation tooling |
| CI/CD | GitHub Actions | Enterprise CI/CD platform |

The project owner's existing experience with Python, FastAPI, LangGraph, pgvector, n8n and MCP development also makes this stack a way to minimize unnecessary learning overhead during initial implementation.

### Deployment strategy

For the first version, use a **modular monolith with isolated workers**, not twenty independently deployed microservices.

Keep the following components physically separated from the beginning:

- Public API and MCP ingress.
- Untrusted agent execution workers.
- Secret/token management.
- Durable data storage.

The remaining control-plane modules can initially share one application deployment while maintaining clear internal interfaces.

# 3. End-to-end authentication and request flow

## 3.1 Example: Cursor delegates an implementation task to Codex

Consider a developer who enters the following instruction in Cursor:

> Review the current authentication architecture, ask Claude to prepare an implementation plan, delegate the implementation to Codex, and create a pull request.

The execution should follow this sequence.

```mermaid
sequenceDiagram
    participant U as User
    participant C as Cursor
    participant I as Identity Provider
    participant G as MCP Gateway
    participant P as Policy Engine
    participant O as Orchestrator
    participant M as Model Gateway
    participant S as Coding Sandbox
    participant V as Token Broker
    participant T as Tool Gateway
    participant R as GitHub

    U->>C: Submit task
    C->>I: OAuth authorization with PKCE
    I-->>C: Gateway-scoped access token
    C->>G: Delegate task
    G->>P: Validate user and task permissions
    P-->>G: Authorized scope
    G->>O: Create durable task
    G-->>C: Task ID
    O->>M: Request planning inference
    M-->>O: Implementation plan
    O->>S: Start isolated coding agent
    S-->>O: Patch and test results
    O->>P: Evaluate PR creation
    P-->>O: Approval required
    O-->>U: Request explicit approval
    U->>O: Approve exact action
    O->>T: Authorized PR creation request
    T->>V: Obtain destination credential
    V-->>T: Scoped GitHub credential
    T->>R: Create pull request
    R-->>T: Pull request result
    T-->>O: Validated result
    O-->>G: Store task artifact
    C->>G: Retrieve task status
    G-->>C: Final result
```

### Detailed request sequence

| Step | Operation | Security enforcement |
|---|---|---|
| 1 | User signs into the platform | SSO, MFA, tenant membership |
| 2 | MCP client obtains access token | OAuth, PKCE, exact redirect validation |
| 3 | Client submits task | Token issuer, audience, scope and expiry validation |
| 4 | Gateway resolves identity | Trusted server-side identity mapping |
| 5 | Task permissions evaluated | RBAC, ABAC, project access and risk |
| 6 | Budget reserved | Per-user and task-level cost limits |
| 7 | Task persisted | Durable workflow and idempotency key |
| 8 | Context retrieved | ACL filtering, DLP and provenance |
| 9 | Model selected | Provider approval and data residency |
| 10 | Agent creates execution plan | Untrusted proposed actions |
| 11 | Sandbox provisioned | Isolated runtime and restricted network |
| 12 | Patch generated and tested | Code scanning, secret scanning and test validation |
| 13 | External action requested | Tool schema and authorization validation |
| 14 | User approves PR creation | Time-bound, parameter-bound consent |
| 15 | Downstream credential acquired | Destination-specific token brokering |
| 16 | GitHub operation executed | Native provider permission enforcement |
| 17 | Result recorded | Audit event, artifact hash and DLP |
| 18 | Result delivered | Recheck current requester access |

The initial request may return a task ID immediately. The connected client can subsequently retrieve status or results, and supported integrations may receive completion events.

No tool or agent should be able to issue its own trusted authorization grant.

## 3.2 Background workflow authentication

Consider an automation that processes incoming customer inquiries.

```text
Incoming webhook
        ↓
Signature and replay validation
        ↓
Dedicated workflow identity
        ↓
Approved workflow configuration
        ↓
Retrieve authorized customer context
        ↓
AI classification and draft generation
        ↓
DLP and policy validation
        ↓
Human approval for external communication
        ↓
CRM update / email connector
        ↓
Audit and completion event
```

A scheduled or webhook-driven workflow does not have an actively signed-in user at execution time.

It must therefore use a dedicated automation principal with a narrow, explicitly approved grant. The workflow owner, approving administrator, triggering event and executing workload must all remain attributable.

Background workflows must not impersonate a former employee or inherit indefinitely reusable human credentials.

## 3.3 Cross-application context handoff

This is the primary product experience that differentiates the idea.

| Step | Participant | Operation |
|---|---|---|
| 1 | Cursor | Analyzes the repository and publishes an architecture decision, unresolved issues and file references. |
| 2 | Shared context hub | Stores a versioned ContextPacket with project permissions and source provenance. |
| 3 | Claude | Retrieves the authorized context and generates an implementation plan without manual copying. |
| 4 | Codex | Receives the approved implementation task, generates a patch and publishes test results. |
| 5 | n8n | Receives the completion event and prepares an approved reporting workflow. |
| 6 | ChatGPT | Retrieves the complete published task history, decisions, artifacts and final status. |

```mermaid
flowchart TD
    A[Cursor: publish repository context] --> B[Shared context hub: versioned ContextPacket]
    B --> C[Claude: implementation plan]
    C --> D[Codex: patch and test results]
    D --> E[n8n: completion event and reporting]
    E --> F[ChatGPT: retrieve published history and artifacts]
```

The platform shares context that applications explicitly publish or expose through authorized APIs. It cannot silently synchronize every proprietary conversation.

This distinction should be reflected in the product's user interface and marketing claims.

# 4. Threat model and security matrix

## 4.1 Security trust boundaries

The platform must operate under the assumption that any model output, external document, connector, repository dependency or third-party agent can be compromised.

```mermaid
flowchart TD
    A[Boundary 1: External and Untrusted<br/>AI applications / User inputs / Webhooks / Third-party agents]
    B[Boundary 2: Trusted Control Plane<br/>Identity / Policies / Approvals / Token broker / Governance]
    C[Boundary 3: Untrusted Execution<br/>Coding agents / Model outputs / MCP workers / Sandboxes]
    D[Boundary 4: Protected Resources<br/>Organizational data / Repositories / External APIs / Artifacts]
    A <-->|Authentication / Input validation / Rate limiting| B
    B <-->|Task-scoped authorization / Restricted execution| C
    C <-->|Tool validation / Egress controls / Data access enforcement| D
```

## 4.2 STRIDE threat model

| Threat category | Platform-specific threat | Primary control |
|---|---|---|
| Spoofing | Agent impersonates another user | Validated identity, workload identity and signed grants |
| Tampering | MCP tool schema or task modified | Schema pinning, signatures, immutable revisions |
| Repudiation | Agent executes an action without attribution | Tamper-evident audit records |
| Information disclosure | Agent leaks confidential source code | DLP, ACLs and controlled egress |
| Denial of service | Agents generate infinite task chains | Quotas, timeouts and bounded delegation |
| Elevation of privilege | Agent requests access beyond user permissions | Deny-by-default policy and down-scoped tokens |

## 4.3 Detailed security risk matrix

The following severity ratings represent proposed inherent risks before mitigation. Residual risks must be established during implementation and security testing.

| Threat | Severity | Concrete mitigation |
|---|---|---|
| Credential sprawl | Critical | Centralized vault, workload identity, rotation and credential brokering |
| Cross-tenant data leakage | Critical | Tenant-bound queries, PostgreSQL RLS, isolated storage and authorization tests |
| Sandbox escape | Critical | gVisor or microVM isolation, dedicated nodes, no host mounts |
| Unauthorized tool execution | Critical | Policy enforcement at execution time and scoped grants |
| Confused deputy attack | Critical | Audience validation, separate downstream authorization and per-client consent |
| Indirect prompt injection | High | Untrusted-content handling, deterministic authorization and HITL |
| Tool poisoning | High | Vetted registry, schema fingerprints and change approval |
| Tool supply-chain compromise | High | Signed artifacts, pinned versions, SBOM and vulnerability scanning |
| Agent impersonation | High | Workload identities and server-assigned agent identity |
| Memory poisoning | High | Provenance, versioning, trust labels and review |
| Data exfiltration | High | Egress allowlists, destination validation and DLP |
| OAuth token theft | High | Short-lived tokens, rotation and sender-constrained tokens where supported |
| Server-side request forgery | High | Endpoint allowlists, DNS/IP validation and metadata blocking |
| Malicious generated code | High | Sandboxing, code scanning, tests and PR review |
| Approval replay or tampering | High | Single-use, parameter-bound, expiring approvals |
| Stale permissions | High | SCIM deprovisioning and execution-time authorization |
| Shadow AI usage | High | Approved provider catalog, endpoint management and organizational DLP |
| Unsafe provider failover | High | Data classification and authorized fallback policies |
| Sensitive audit logs | High | Redaction, encryption, restricted payload capture and retention |
| Malicious agent-to-agent messages | High | Authenticated agent identities, schema validation and policy checks |
| Infinite agent loops | Medium–high | Hop limits, cycle detection, deadlines and budgets |
| Duplicate side effects | Medium–high | Idempotency, reconciliation and bounded retries |
| Cost exhaustion | Medium–high | Atomic reservations, quotas and circuit breakers |
| Semantic cache poisoning | Medium–high | Permission-scoped caching and controlled cache eligibility |
| Provider outage | Medium | Approved fallback routes, durable workflows and graceful degradation |

The threat model should be continuously updated against MCP security guidance and OWASP's agentic application risks, especially identity abuse, excessive agency and prompt injection. [R10]

## 4.4 Shadow AI prevention

A central AI platform cannot prevent shadow AI merely by existing.

Employees can still use personal ChatGPT accounts, install unmanaged coding extensions or send sensitive documents to external AI services.

Enterprise deployment should therefore include managed browser and IDE configurations, approved MCP server policies, endpoint management, enterprise AI accounts, secure web gateways, organizational DLP and monitoring of sanctioned API usage.

The platform can enforce policy over traffic passing through its infrastructure. Organization-wide enforcement requires cooperation with device, network and identity administrators.

## 4.5 Security testing requirements

Before production release, implement an automated adversarial testing suite.

### Production security acceptance checklist

All 14 checks are initially unverified. Mark each item only after its acceptance tests have passed.

- [ ] **Tenant isolation:** Verify that users and agents cannot retrieve another tenant's tasks, memory or artifacts.
- [ ] **OAuth and identity:** Test incorrect audiences, expired tokens, revoked users and confused-deputy scenarios.
- [ ] **Prompt injection:** Verify that malicious retrieved content cannot authorize privileged actions.
- [ ] **Sandbox isolation:** Verify filesystem, process, metadata-service and network restrictions.
- [ ] **MCP supply chain:** Reject unapproved servers, modified schemas and unsigned runtime artifacts.
- [ ] **Approval enforcement:** Reject expired, reused or modified action approvals.
- [ ] **Agent delegation:** Ensure delegated permissions cannot exceed the parent task's permissions.
- [ ] **Memory poisoning:** Test contradictory, malicious and incorrectly attributed context.
- [ ] **Secret and DLP controls:** Verify credentials and restricted data are blocked from unauthorized destinations.
- [ ] **Cache isolation:** Verify permission changes and tenant boundaries prevent improper cache reuse.
- [ ] **Workflow reliability:** Test worker failure, duplicate events, retries, cancellation and reconciliation.
- [ ] **Budget enforcement:** Verify concurrent tasks cannot bypass spending limits.
- [ ] **Disaster recovery:** Restore databases, artifacts and workflow state from backups.
- [ ] **Audit completeness:** Confirm privileged operations retain traceable user and agent attribution.

Progress: 0/14 (0%) at document creation. The original interactive checklist and copy button are represented by these editable Markdown checkboxes.

## 4.6 Compliance readiness

| Framework | Relevant architectural controls |
|---|---|
| SOC 2 | Access management, security monitoring, change management, incident response |
| ISO 27001 | Information security management, risk assessment and operational controls |
| GDPR | Data minimization, lawful processing, retention, deletion and data residency |
| HIPAA, if required | Approved processing environments, appropriate agreements and protected health information controls |

The architecture can support these requirements. It does not automatically make the organization certified or compliant. Compliance depends on actual implementation, operational procedures, contractual arrangements and independent assessment.

# 5. Phased implementation roadmap

The biggest implementation mistake would be attempting to integrate all thirty or more AI providers, build a complete LLM gateway, develop an automation engine and implement enterprise governance simultaneously.

The initial product should validate the core communication problem before expanding into comprehensive infrastructure.

## 5.1 Overall roadmap

Indicative development timeline for a small experienced engineering team. Time is measured in months from project start.

| Workstream | Start month | Duration (months) | End month |
|---|---:|---:|---:|
| Architecture & PoC | 0 | 0.5 | 0.5 |
| Core MCP hub | 0.5 | 1 | 1.5 |
| Context handoff | 0.75 | 1 | 1.75 |
| Agent delegation | 1.5 | 1 | 2.5 |
| Workflow integration | 2 | 1 | 3 |
| Production security | 0.5 | 3.5 | 4 |
| Pilot deployment | 3 | 1.5 | 4.5 |
| Enterprise scale | 4.5 | 1.5 | 6 |

Planning ranges, not delivery commitments. A solo-founder implementation is likely to require substantially more time. The chart is an indicative overlapping workstream plan, not a precise sum of the phase estimates below.

## Additional deadline-driven milestone — ContextCon Track 1

The [ContextCon Track 1 roadmap](contextcon-track1-roadmap.md) adds an optional governed Meko shared-memory integration for at least two real coding agents, paired benchmark evidence, tests and a competition demonstration. Prioritize its deadline-critical work after any in-flight PR and required security prerequisites; the official cutoff is 17 January 2027 at 23:00 IST, with 15 January as the internal submission target. This extension preserves every Phase 0–4 item, KB workstream, security boundary and exit criterion; it is not an alternative implementation or a production acceptance claim.

## Phase 0 — Architecture validation and technical proof of concept

**Estimated duration: 1–2 weeks**

Before building the complete system, validate whether the intended applications can participate in the interoperability network.

| ID | Task |
|---|---|
| P0.01 | Define product scope and architectural requirements |
| P0.02 | Create provider capability matrix |
| P0.03 | Verify MCP transport and authentication compatibility |
| P0.04 | Verify programmatic agent execution APIs |
| P0.05 | Review provider commercial terms and data policies |
| P0.06 | Define ContextPacket and TaskEnvelope contracts |
| P0.07 | Establish initial threat model |
| P0.08 | Define tenant, project, user and agent identities |
| P0.09 | Validate cross-application context handoff |
| P0.10 | Establish automated integration tests |

**Exit criteria:** Two independent AI applications successfully share the same permission-controlled project context through a prototype MCP server.

---

## Phase 1 — MVP: universal MCP communication hub

**Estimated duration: 4–6 weeks**

### Objective

Build a working product that allows users to connect multiple AI applications and share project context securely.

```mermaid
flowchart TD
    A[Cursor] <--> H
    B[Claude Code] <--> H
    C[ChatGPT] <--> H
    H[MVP MCP Hub: Authentication / Context API / Artifact API / Task Registry]
    H <--> D[PostgreSQL + pgvector]
    H <--> E[Object Storage]
    F[Web Dashboard and Project Management] <--> H
```

### Features

| ID | Implementation |
|---|---|
| P1.01 | FastAPI backend foundation |
| P1.02 | Remote MCP server |
| P1.03 | Optional local stdio bridge |
| P1.04 | OAuth/OIDC authentication |
| P1.05 | Tenant and project management |
| P1.06 | Project-level authorization |
| P1.07 | Connected AI application registry |
| P1.08 | Shared context publishing and retrieval |
| P1.09 | Semantic project memory |
| P1.10 | Context versioning and provenance |
| P1.11 | Artifact storage and retrieval |
| P1.12 | Project handoff protocol |
| P1.13 | Audit metadata logging |
| P1.14 | Initial security and DLP checks |
| P1.15 | Connection setup dashboard |
| P1.16 | Integration tests for three AI applications |

### MVP MCP tools

```text
project_list
context_publish
context_search
context_get
artifact_publish
artifact_get
handoff_create
handoff_get
```

### MVP success scenario

A developer starts work inside Cursor, publishes project context, opens Claude Code and continues the work. They then open ChatGPT and retrieve the same project decisions and published artifacts.

No manual copy-pasting is necessary.

**Exit criteria:** Successful permission-aware context transfer across three supported AI applications, including tenant isolation and revocation tests.

---

## Phase 2 — Agent delegation and workflow automation

**Estimated duration: 4–6 weeks**

### Objective

Transform the platform from a shared context system into an agent-to-agent execution network.

| ID | Implementation |
|---|---|
| P2.01 | LiteLLM model gateway |
| P2.02 | Model provider registry |
| P2.03 | Agent capability registry |
| P2.04 | Temporal workflow orchestration |
| P2.05 | LangGraph agent coordinator |
| P2.06 | Durable TaskEnvelope lifecycle |
| P2.07 | Event bus and transactional outbox |
| P2.08 | Agent delegation API |
| P2.09 | A2A protocol adapter |
| P2.10 | Codex execution adapter |
| P2.11 | Claude execution adapter |
| P2.12 | GitHub connector |
| P2.13 | Bidirectional n8n integration |
| P2.14 | Human approval engine |
| P2.15 | Initial isolated coding runtime |
| P2.16 | Task cancellation and retry controls |
| P2.17 | Cost reservation and reconciliation |
| P2.18 | Agent execution dashboard |

### Success scenario

```text
Cursor
  → publishes context
  → delegates task to the hub
  → planning agent creates implementation plan
  → Codex executes in sandbox
  → validation agent reviews changes
  → user approves PR creation
  → GitHub connector creates PR
  → n8n prepares notification
  → shared context is updated
```

**Exit criteria:** At least one complete multi-agent coding workflow and one business automation workflow run reliably with auditable identities, approvals and failure recovery.

---

## Phase 3 — Production hardening

**Estimated duration: 4–8 weeks, partially overlapping earlier phases**

Basic security is mandatory from Phase 1. This phase expands those controls into a mature production operating model.

| ID | Implementation |
|---|---|
| P3.01 | Enterprise SSO configuration |
| P3.02 | Automated user deprovisioning |
| P3.03 | Centralized token broker |
| P3.04 | Vault integration and credential rotation |
| P3.05 | Fine-grained RBAC/ABAC policy engine |
| P3.06 | Workload identities and mTLS |
| P3.07 | Strong sandbox isolation |
| P3.08 | Strict network egress controls |
| P3.09 | Tool and agent provenance verification |
| P3.10 | Supply-chain scanning and signed deployment artifacts |
| P3.11 | Advanced DLP and secret scanning |
| P3.12 | Prompt injection evaluation suite |
| P3.13 | OpenTelemetry distributed tracing |
| P3.14 | SIEM and alerting integration |
| P3.15 | Backup and disaster recovery |
| P3.16 | Performance and concurrency testing |
| P3.17 | Incident response procedures |
| P3.18 | Independent penetration testing |
| P3.19 | Privacy and retention controls |
| P3.20 | Pilot customer deployment |

### Production deployment topology

```mermaid
flowchart TD
    A[Internet / Enterprise Clients] --> B[Public Ingress Zone: WAF / Load Balancer / TLS Termination]
    B --> API
    subgraph NET[Private Application Network]
      API[API / MCP Replicas]
      MG[Model Gateway]
      WW[Workflow Workers]
      PI[Policy and Identity]
      subgraph EX[Isolated Execution Network]
        SB[Coding Sandboxes]
        CW[Connector Workers]
      end
      subgraph DATA[Restricted Data Network]
        DB[PostgreSQL / Redis / Object Storage / Vault]
      end
      API --> PI
      API --> WW
      WW --> MG
      WW --> SB
      WW --> CW
      API --> DB
      PI --> DB
      WW --> DB
    end
    MG <--> EG[Controlled Outbound Proxy]
    SB <--> EG
    CW <--> EG
    EG <--> AI[AI Providers]
    EG <--> SA[External SaaS / APIs]
```

The data network must not be directly accessible from untrusted sandboxes. Database, object storage and vault access should be restricted to authorized services.

**Exit criteria:** Production security tests pass, recovery procedures are demonstrated, critical vulnerabilities are resolved and pilot deployment receives formal approval.

---

## Phase 4 — Enterprise scaling and platform ecosystem

**Estimated duration: 6–12 weeks and ongoing**

| ID | Implementation |
|---|---|
| P4.01 | Kubernetes horizontal scaling |
| P4.02 | Dedicated execution worker pools |
| P4.03 | Multi-region deployment where required |
| P4.04 | Tenant-specific encryption keys |
| P4.05 | Dedicated enterprise data planes |
| P4.06 | Hybrid and private deployment support |
| P4.07 | Self-hosted enterprise agent runner |
| P4.08 | Connector development SDK |
| P4.09 | Connector marketplace |
| P4.10 | Custom organizational agent registry |
| P4.11 | Advanced semantic capability routing |
| P4.12 | Multi-agent scheduling and parallel execution |
| P4.13 | Enterprise governance dashboard |
| P4.14 | Advanced FinOps reporting |
| P4.15 | Usage-based subscription and billing |
| P4.16 | Data residency management |
| P4.17 | Compliance evidence automation |
| P4.18 | Enterprise administration and support |

Air-gapped deployment should be treated as a distinct product configuration. It can support locally available models and internal agents but cannot communicate with external cloud AI providers without approved connectivity.

---

# 6. Supporting implementation specifications

## 6.1 Recommended project structure

Initially, maintain a monorepo with a modular backend and independently deployable execution workers.

```text
unified-ai-platform/
│
├── apps/
│   ├── dashboard/
│   ├── admin-console/
│   └── local-bridge/
│
├── services/
│   ├── control-plane/
│   │   ├── api/
│   │   ├── auth/
│   │   ├── tenants/
│   │   ├── projects/
│   │   ├── policies/
│   │   ├── approvals/
│   │   ├── registry/
│   │   ├── budgets/
│   │   └── audit/
│   │
│   ├── protocol-gateway/
│   │   ├── mcp/
│   │   ├── a2a/
│   │   ├── rest/
│   │   └── webhooks/
│   │
│   ├── context-service/
│   │   ├── memory/
│   │   ├── retrieval/
│   │   ├── artifacts/
│   │   ├── handoffs/
│   │   └── versioning/
│   │
│   ├── orchestration/
│   │   ├── agents/
│   │   ├── workflows/
│   │   ├── tasks/
│   │   ├── scheduling/
│   │   └── events/
│   │
│   ├── model-gateway/
│   ├── tool-gateway/
│   ├── token-broker/
│   └── sandbox-manager/
│
├── connectors/
│   ├── openai/
│   ├── anthropic/
│   ├── google/
│   ├── codex/
│   ├── claude-code/
│   ├── cursor/
│   ├── github/
│   ├── n8n/
│   ├── jira/
│   ├── slack/
│   └── generic-mcp/
│
├── packages/
│   ├── contracts/
│   ├── connector-sdk/
│   ├── agent-sdk/
│   ├── security/
│   ├── telemetry/
│   └── shared/
│
├── infrastructure/
│   ├── docker/
│   ├── kubernetes/
│   ├── terraform/
│   ├── policies/
│   └── monitoring/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   ├── end-to-end/
│   ├── security/
│   ├── adversarial/
│   └── performance/
│
└── docs/
    ├── architecture/
    ├── decisions/
    ├── protocols/
    ├── security/
    └── runbooks/
```

These directories represent logical ownership boundaries. They do not all need to become independently deployed services during the MVP.

## 6.2 Core database entities

| Entity | Purpose |
|---|---|
| `organizations` | Tenant identity |
| `users` | Human identity |
| `memberships` | Organizational and project membership |
| `roles` | Role definitions |
| `permissions` | Authorized capabilities |
| `projects` | Shared project namespaces |
| `connections` | Connected applications and provider accounts |
| `agents` | Registered agent identities |
| `agent_capabilities` | Supported agent operations |
| `tools` | Approved tool inventory |
| `tool_versions` | Versioned tool schemas |
| `contexts` | Shared context metadata |
| `context_versions` | Immutable context revisions |
| `artifacts` | Stored output references |
| `handoffs` | Cross-application handoff records |
| `tasks` | Durable execution requests |
| `task_attempts` | Retry and execution history |
| `task_dependencies` | Multi-agent dependency graph |
| `agent_messages` | Structured agent communications |
| `authorization_grants` | Task-specific permissions |
| `approvals` | Human consent records |
| `workflows` | Business automation definitions |
| `workflow_runs` | Execution history |
| `usage_records` | Model and tool consumption |
| `budgets` | Cost constraints |
| `audit_events` | Security and operational audit history |
| `outbox_events` | Reliable event publication |

Every tenant-owned record should carry a tenant identifier. Database-level isolation should complement application-level checks.

## 6.3 Core API surface

| Method | Endpoint | Responsibility |
|---|---|---|
| POST | `/mcp` | MCP client requests |
| POST | `/a2a` | A2A protocol operations |
| GET | `/v1/projects` | Accessible projects |
| POST | `/v1/contexts` | Publish context |
| POST | `/v1/contexts/search` | Permission-aware retrieval |
| GET | `/v1/artifacts/{id}` | Retrieve artifact |
| POST | `/v1/handoffs` | Create project handoff |
| GET | `/v1/agents` | Discover agents |
| GET | `/v1/tools` | Discover approved capabilities |
| POST | `/v1/tasks` | Delegate work |
| GET | `/v1/tasks/{id}` | Retrieve execution state |
| POST | `/v1/tasks/{id}/cancel` | Request task cancellation |
| GET | `/v1/tasks/{id}/events` | Stream task events |
| POST | `/v1/approvals/{id}/decision` | Approve or reject actions |
| POST | `/v1/connections` | Register integration |
| DELETE | `/v1/connections/{id}` | Revoke integration |
| GET | `/v1/usage` | Usage and cost reporting |
| GET | `/v1/audit` | Authorized audit retrieval |

MCP and A2A endpoints should conform to their respective protocol contracts rather than treating these illustrative routes as substitutes for protocol requirements.

## 6.4 Build versus reuse strategy

This decision is crucial for controlling development scope.

| Component | Decision |
|---|---|
| LLM inference router | Reuse LiteLLM or equivalent |
| MCP protocol implementation | Reuse official SDK |
| A2A protocol implementation | Reuse official SDK |
| Identity provider | Reuse Keycloak or managed IdP |
| Policy evaluation | Reuse OPA |
| Durable execution | Reuse Temporal |
| SaaS integrations | Reuse n8n and approved connectors |
| Secrets management | Reuse established vault |
| Sandbox infrastructure | Reuse gVisor or microVM technology |
| Observability | Reuse OpenTelemetry |
| Universal context synchronization | **Build** |
| Cross-application handoff protocol | **Build** |
| Provider capability abstraction | **Build** |
| Agent interoperability coordinator | **Build** |
| Cross-agent permission propagation | **Build** |
| Unified task and artifact experience | **Build** |

The competitive advantage should come from how well these systems are connected together, not from recreating infrastructure components that already exist.

---

# 7. Product positioning and development priorities

It is important to understand the difference between the product and the adjacent product categories.

| Product category | Primary focus |
|---|---|
| LLM Gateway | Accessing multiple AI models |
| MCP Gateway | Connecting AI applications to tools |
| Workflow Automation | Automating sequences of business actions |
| Agent Framework | Building and orchestrating custom agents |
| AI Memory Platform | Persisting and retrieving context |
| Proposed platform | Connecting independent AI applications through shared context, agent delegation, workflows and unified governance |

The original proposal is broader than all of these individual categories. However, the combination of these capabilities is not sufficient evidence that the market opportunity is unique. A separate competitor and customer validation exercise is still required.

## Feature prioritization

| Priority | Features |
|---|---|
| **P0 — Core product** | Universal MCP connectivity; Cross-application project memory; Context handoff; Tenant isolation; Identity and authorization; Artifact exchange |
| **P1 — Differentiating functionality** | Agent-to-agent delegation; Unified task history; Provider capability discovery; Coding agent execution; Workflow automation bridge; Approval management |
| **P2 — Production maturity** | Multi-model routing; Advanced DLP; Semantic capability routing; Enterprise auditing; Cost governance; Execution isolation |
| **P3 — Ecosystem expansion** | Connector marketplace; Hybrid deployments; Custom agent SDK; Multi-region support; Organization-wide agent network; Enterprise analytics |

## What to build first

The first version should demonstrate these three capabilities exceptionally well.

### Universal AI connectivity

Connect different AI applications through one authenticated platform rather than building point-to-point integrations between every provider.

### Shared AI context

Enable users to switch AI applications without repeatedly explaining the project, transferring requirements or manually copying published outputs.

### Cross-agent delegation

Allow one connected application to request work from another executable agent, track its progress and retrieve its results under the same security model.

---

# 8. Unresolved architectural decisions

The following must be finalized before treating this reference architecture as an implementation-ready production specification.

| Decision | Status |
|---|---|
| Actual target organization size | Not confirmed |
| Primary cloud provider | Not selected |
| SaaS versus self-hosted business model | Not finalized |
| Provider API and subscription entitlements | Partially verified |
| Complete provider compatibility matrix | Requires technical testing |
| Data residency requirements | Not specified |
| Regulatory obligations | Not specified |
| Infrastructure and inference budget | Not specified |
| Agent sandbox technology | Recommended, not benchmarked |
| Existing competitor feature coverage | Requires independent research |
| Production security posture | Designed, not independently tested |

## Final recommendation

Build this as a **Universal AI Interoperability Platform**, with MCP as one communication interface rather than the entirety of the product.

The long-term architectural foundation should be:

| Foundation | Responsibility |
|---|---|
| MCP | Tool and context connectivity |
| A2A | Agent communication and delegation |
| Shared Blackboard | Persistent cross-application intelligence |
| Temporal + LangGraph | Reliable agent orchestration |
| LiteLLM | Multi-model inference access |
| Zero-Trust Control Plane | Identity, authorization, governance and security |

The ultimate goal is to make independent AI applications behave like participants in a single coordinated organizational AI ecosystem, while preserving each application's identity, capabilities, permissions and execution boundaries.

**Start with interoperability. Expand into orchestration. Mature into enterprise AI infrastructure.**

This document is a reference architecture and phased development plan. The preceding architecture assessment reported that selected protocol, security and provider capabilities had been checked against official documentation. The platform has not been implemented, the integrations have not been tested, a complete vendor assessment has not been conducted, and the proposed timelines have not been validated against actual workloads. Those activities belong in Phase 0 and the subsequent implementation phases.

---

## Reference notes from the preceding architecture assessment

The following records preserve the citation associations of the original architecture response. These chat-specific IDs are retained for traceability, not presented as independently accessible citations. The original sources should be reopened and verified during Phase 0 before protocol versions, provider entitlements or security requirements are finalized.

| Note | Original claim / subject | Prior chat reference identifiers |
|---|---|---|
| R1 | LiteLLM routing, fallbacks and budgets | `turn670588search30`, `turn670588search32`, `turn670588search44` |
| R2 | Temporal workflow/activity semantics and idempotency | `turn670588search26`, `turn670588search28`, `turn670588search38` |
| R3 | MCP specification and A2A capabilities | `turn670588search22`, `turn670588search3`, `turn670588search17` |
| R4 | ChatGPT MCP, Codex execution, Cursor and GitHub Copilot integration capabilities | `turn114794search1`, `turn114794search24`, `turn114794search18`, `turn277741search8` |
| R5 | gVisor security and isolation | `turn114794search7`, `turn114794search30` |
| R6 | OPA policy decision and enforcement points | `turn114794search17` |
| R7 | OAuth, PKCE, token exchange and workload identity | `turn277741search4`, `turn277741search10`, `turn277741search15` |
| R8 | MCP authorization and token passthrough restrictions | `turn277741view0`, `turn277741view1` |
| R9 | OWASP prompt injection and limitations of model-based defenses | `turn670588search4`, `turn670588search9` |
| R10 | MCP security guidance and OWASP agentic application risks | `turn277741view1`, `turn670588search14`, `turn670588search9` |

Original uploaded proposal: `Pasted text(20261126-024850).txt`, lines 135–162, referenced in the executive summary.
