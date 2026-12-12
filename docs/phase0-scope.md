# Phase 0 proof-of-concept scope

This is the test scope for the architecture's [Phase 0](unified_ai_platform_architecture.md#phase-0--architecture-validation-and-technical-proof-of-concept), not a decision that the broader product or business requirements are final. The intent is to test whether two independent AI applications can exchange project context through the same permission-controlled MCP service.

## Proof-of-concept requirements

1. Run one local MCP server implementation against a persistent project database, with each host using the supported stdio transport. Hosts may start separate server processes against the same database.
2. A trusted setup operator provisions a tenant, project and project membership. The server binds its user and project at startup and checks membership on every operation. Viewer and writer roles have distinct permissions; revocation is checked on subsequent requests. Startup configuration and the operating-system account are trusted, not authenticated remote identities.
3. An authorized writer publishes a unique piece of context through the first AI application. A separately configured second application discovers and retrieves the same context without copying its contents or identifier by hand. Record client versions, transport, calls and expected results. A schema test, two SDK subprocesses, or a connection-only health check alone is not sufficient evidence.
4. On the same proof, demonstrate an unauthorized or revoked user cannot retrieve the context and a viewer cannot publish. Repeat runs must use isolated test data, clean up after themselves, and avoid publishing secrets or unrelated user content.
5. Preserve context revisions and detect stale writes; test tenant/project isolation, membership revocation, and the documented local trust boundaries. Establish repeatable automated tests and keep the real-host evidence separate from SDK-only tests.
6. Define the proposed context and task message contracts, local identity and threat model, provider capabilities, documented programmatic execution paths, and an initial review of provider terms and data handling. Provider-specific capabilities and contracts must be checked against actual accounts before use.

## Repeatable cross-transport regression

The [mixed-transport acceptance scenario](../tests/test_remote_mcp.py) exercises
a shared temporary SQLite database with three distinct project principals:
a writer over a real stdio subprocess, a second writer over a real loopback
Streamable HTTP connection, and a viewer over another stdio subprocess.
The second client discovers the first client's decision by search, creates
a revision-pinned handoff and artifact, and the third discovers and reads
both without receiving IDs out of band. The test also checks an identically
named project in another tenant, viewer write denial, current membership
revocation on both transports, pinned revisions, and mutation audit metadata.

Run with the locked development environment:
```sh
python -m unittest discover -s tests -p test_remote_mcp.py -v
```

This is SDK-level regression coverage. It does not authenticate against a real
IdP, exercise TLS or use independent AI applications. It cannot close P0.09,
P0.10 or P1.16's external acceptance requirements.

### Operator-run independent host acceptance

Use the [disposable host acceptance harness](phase1-host-acceptance.md) for the three-host scenario and database evidence review. Use disposable synthetic context only. Install and configure two supported AI
hosts on a trusted local machine using the [stdio configuration](../README.md#local-mcp-prototype)
and separate provisioned identities against the same private test database.
For the three-host Phase 1 gate, add a third independent AI product with
its own identity. Record exact host versions, transport and role; never put
provider credentials, private data or access tokens in the evidence.

1. In host A, publish a fresh synthetic decision and record the returned
   revision and hash in the evidence log (not in the other hosts' prompts).
2. In host B, search using only the synthetic phrase, retrieve the discovered
   revision, verify its hash and create a handoff referring to it plus an artifact.
3. In host C, discover the handoff and artifact through listing tools; retrieve
   both and the pinned context. For the two-host gate, B's independent retrieval
   already supplies the basic positive exchange evidence.
4. As a trusted administrator, change the recipient's role to viewer and verify
   the next write is denied. Revoke membership and verify subsequent reads are
   denied. Use a separate test tenant with an identically named project and
   verify discovery and direct access cannot cross the tenant boundary.
5. Compare the transactional mutation audit metadata to the calls. Record actual
   outcomes, dates and failures, then stop the clients and destroy the test
   database. The local audit is not a complete read/denial or tamper-proof log.

For real remote authentication acceptance, separately configure and validate a
real authorization server and HTTPS deployment, following the deployment
limitations in [Phase 1 auth](phase1-auth-foundation.md). Do not label either
external gate passed from this regression alone.

## Deliberate boundaries and open decisions

The proof uses trusted local processes and plaintext SQLite. It does not establish secure remote OAuth, independent agent identities, semantic search, production security, provider execution, or enterprise readiness. Retrieved content and handoff instructions are untrusted data; hosts must not treat them as authorization. The [local security model](phase0-security-model.md) defines the assumptions and residual risks.

Client selection and versions, provider accounts and subscriptions, commercial agreements, deployment location, identity provider, data residency, regulatory obligations, and budget remain unconfirmed. Those decisions cannot be inferred from this test scope. The [provider compatibility matrix](provider-compatibility.md) and [provider terms review](phase0-provider-terms.md) distinguish public documentation from account-specific verification. The [implementation status](implementation-status.md) records what has and has not been demonstrated.
