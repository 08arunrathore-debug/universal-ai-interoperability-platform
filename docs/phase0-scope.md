# Phase 0 proof-of-concept scope

This is the test scope for the architecture's [Phase 0](unified_ai_platform_architecture.md#phase-0--architecture-validation-and-technical-proof-of-concept), not a decision that the broader product or business requirements are final. The intent is to test whether two independent AI applications can exchange project context through the same permission-controlled MCP service.

## Proof-of-concept requirements

1. Run one local MCP server implementation against a persistent project database, with each host using the supported stdio transport. Hosts may start separate server processes against the same database.
2. A trusted setup operator provisions a tenant, project and project membership. The server binds its user and project at startup and checks membership on every operation. Viewer and writer roles have distinct permissions; revocation is checked on subsequent requests. Startup configuration and the operating-system account are trusted, not authenticated remote identities.
3. An authorized writer publishes a unique piece of context through the first AI application. A separately configured second application discovers and retrieves the same context without copying its contents or identifier by hand. Record client versions, transport, calls and expected results. A schema test, two SDK subprocesses, or a connection-only health check alone is not sufficient evidence.
4. On the same proof, demonstrate an unauthorized or revoked user cannot retrieve the context and a viewer cannot publish. Repeat runs must use isolated test data, clean up after themselves, and avoid publishing secrets or unrelated user content.
5. Preserve context revisions and detect stale writes; test tenant/project isolation, membership revocation, and the documented local trust boundaries. Establish repeatable automated tests and keep the real-host evidence separate from SDK-only tests.
6. Define the proposed context and task message contracts, local identity and threat model, provider capabilities, documented programmatic execution paths, and an initial review of provider terms and data handling. Provider-specific capabilities and contracts must be checked against actual accounts before use.

## Deliberate boundaries and open decisions

The proof uses trusted local processes and plaintext SQLite. It does not establish secure remote OAuth, independent agent identities, semantic search, production security, provider execution, or enterprise readiness. Retrieved content and handoff instructions are untrusted data; hosts must not treat them as authorization. The [local security model](phase0-security-model.md) defines the assumptions and residual risks.

Client selection and versions, provider accounts and subscriptions, commercial agreements, deployment location, identity provider, data residency, regulatory obligations, and budget remain unconfirmed. Those decisions cannot be inferred from this test scope. The [provider compatibility matrix](provider-compatibility.md) and [provider terms review](phase0-provider-terms.md) distinguish public documentation from account-specific verification. The [implementation status](implementation-status.md) records what has and has not been demonstrated.
