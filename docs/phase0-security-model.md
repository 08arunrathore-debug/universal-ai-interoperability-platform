# Phase 0 local proof-of-concept security model

This model describes the local stdio prototype, not a remote service or production deployment. It records the trust assumptions and controls that exist today, alongside gaps that remain to be verified. The broader proposed threat model is in the [architecture](unified_ai_platform_architecture.md#4-threat-model-and-security-matrix); the [implementation status](implementation-status.md) tracks the roadmap. Neither document makes the planned controls available in this prototype.

## Assets and trust boundaries

Protected assets include context revisions and their metadata, artifact bytes, handoff instructions and references, project memberships, and audit metadata. They reside in a plaintext SQLite database and its journal files. The OS account running the server, the local administrator, launch configuration, client host, database directory, and non-replaceable path ancestors are trusted. A host given access to the stdio process can invoke its tools with the configured user's permissions.

The server treats stored context, summaries, artifacts and handoff instructions as untrusted data. They can contain misleading or malicious instructions even when published by an authorized project writer. The server does not execute artifact bytes or interpret caller-supplied titles as filesystem paths. A consuming host still controls what it does with returned content.

The prototype aims to prevent an authorized caller from crossing project or tenant membership boundaries through its store operations. A separate OS user without access to the private database directory is also within the intended filesystem boundary. A compromised trusted host, another process with the same OS account, a database owner or an actor able to replace an ancestor of the database path can bypass assumptions; the path checks are not a defense against them. Network-facing service, transport encryption, remote client authentication, independent agent authorization and production isolation are outside this proof.

## Identity and authorization

| Term | Local meaning and boundary |
| --- | --- |
| Tenant | A trusted identifier used as a namespace in database keys and queries. It is not an authenticated organization. |
| Project | A project is identified by `(tenant_id, project_id)`; identical project names in different tenants are distinct. |
| User | A user is identified within a tenant by `(tenant_id, user_id)`. `Principal` is constructed by trusted code; neither its fields nor the startup arguments authenticate a person. |
| Membership | A trusted administrator grants a user `viewer` or `writer` on a project, or revokes membership. Each operation checks membership in the transaction that reads or changes data. An already-started transaction can finish using its existing snapshot. |
| Viewer | May retrieve and discover context, artifacts and handoffs within the authorized project. |
| Writer | Has viewer access, may publish context and artifacts and create handoffs, and may list that project's local audit metadata. |
| Agent or host | No separate agent identity, task-bound grant, authentication, or delegated permission exists. Hosts launched with the same identity and project act as the same user and cannot be individually attributed or revoked by this store. |
| Local administrator | Trusted code provisions projects and memberships. These methods do not authorize their own caller and are not exposed as MCP tools. Direct SQLite access bypasses store authorization. |

Each MCP process binds its principal and project at startup; request arguments cannot choose a different identity or project. Local setup is deliberately not an identity provider. Any future authenticated transport must establish identity from validated credentials and map it to membership without trusting caller-supplied identity fields.

## Threats, current controls and evidence

Tests cited below describe implemented checks; they do not prove absence of vulnerabilities or substitute for real-client and independent security testing.

| Threat | Current control and residual limitation | Evidence |
| --- | --- | --- |
| A host supplies another identity or project in a tool call | The stdio server closes over the configured principal and project. This relies on trusting the host and its startup configuration; anyone able to launch another server with database access can choose another configuration. | [MCP tests](../tests/test_mcp_server.py), especially `test_stdio_client_publish_read_update_revoke_and_scope`. |
| Cross-tenant or cross-project disclosure; stale access | Queries are scoped by tenant and project and check current membership within each transaction. A transaction already in progress may complete after revocation. | [Context tests](../tests/test_context_store.py), [artifact tests](../tests/test_artifact_store.py), [handoff tests](../tests/test_handoff_store.py), and [MCP tests](../tests/test_mcp_server.py) cover isolation and revocation. |
| Simultaneous updates overwrite each other | Context writes require an expected revision and serialize through a SQLite write transaction. A stale writer receives a conflict. This does not resolve the conflict for the user. | `test_competing_writes_have_one_winner` in [context tests](../tests/test_context_store.py). |
| A handoff points to the wrong project or a later revision | References are validated against exact context revisions in the same project and stored transactionally. Instructions remain untrusted data. | `test_round_trip_and_pinned_revision` and `test_project_and_tenant_isolation_for_handoffs_and_references` in [handoff tests](../tests/test_handoff_store.py). |
| Private files are exposed through unsafe local setup | Setup checks a private, current-user-owned parent and a regular single-link database file with restrictive permissions; startup checks the existing file. SQLite content is plaintext, path checks are not atomic with the later open, and directory ownership alone does not protect replaceable ancestors. | [Setup tests](../tests/test_setup_cli.py) cover file modes, symlinks and hard links; `test_startup_rejects_missing_insecure_and_unauthorized_databases` in [MCP tests](../tests/test_mcp_server.py) covers startup checks. |
| Prompt injection, memory poisoning or malicious artifacts | Revisions preserve author and version; tool descriptions identify retrieved material as untrusted, and artifact content is stored as bounded bytes without using its title as a path. These are not automatic prompt-injection prevention, content scanning, DLP or egress controls. The host must treat returned data accordingly. | [Context tests](../tests/test_context_store.py), [artifact tests](../tests/test_artifact_store.py), and [MCP tests](../tests/test_mcp_server.py) cover data transport and metadata, not model behavior under attack. |
| Repudiation or modification of audit records | Successful context, artifact and handoff mutations record metadata in the same transaction. Reads, failures, membership changes and earlier activity are not recorded. A database owner can alter or erase the log. | [Audit tests](../tests/test_audit.py) cover metadata, access, pagination and rollback on audit failure. |
| Resource exhaustion | Inputs and per-item content have size limits. There is no overall quota, rate limiting or indexed search; an authorized host can consume storage and repeated unindexed scans can be expensive. | Input validation in [context tests](../tests/test_context_store.py), [artifact tests](../tests/test_artifact_store.py), and [handoff tests](../tests/test_handoff_store.py); no load or denial-of-service assessment is claimed. |
| Corruption or unauthorized database modification | Context and artifact hashes are generated at publication. They are not checked on reads, and a database owner can modify both data and hashes. | [Context tests](../tests/test_context_store.py) and [artifact tests](../tests/test_artifact_store.py) verify hash generation, not tamper resistance. |

## Phase 0 acceptance and outstanding evidence

The initial model defines the local identities, roles, assets, boundaries and residual risks above. Changes to the prototype or deployment assumptions require revisiting it. Useful next checks include viewer-only MCP access, role downgrade and revocation between calls, cursor isolation for every discovery tool, unsafe startup paths, and concurrent revocation and writes. Tests must exercise the behavior they claim rather than treating a schema or local configuration as authentication.

The Phase 0 exit criterion in the [roadmap](unified_ai_platform_architecture.md#phase-0--architecture-validation-and-technical-proof-of-concept) additionally requires two independent AI applications to share the same permission-controlled project context through the prototype MCP server. Separate SDK subprocess sessions demonstrate protocol behavior; the recorded Codex tool-call and Claude connection checks do not demonstrate that cross-application criterion. Cross-application host testing, remote OAuth, independently scoped agent identities, production controls and independent security assessment remain unverified or unimplemented.
