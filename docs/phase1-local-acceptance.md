# Phase 1 local MVP acceptance and transition

Reviewed on 2026-12-03. This records the project owner's approved no-key local
profile, not a claim that the original external-provider exit criterion passed.

## Implemented local scope

- Authenticated API and stateless remote MCP resource-server factories, introspection validation, exact subject mapping, scope challenges, allowlisted browser preflight and per-operation project authorization.
- Trusted local stdio bridge; SDK subprocess and remote-transport tests, plus previously recorded credential-free Codex host calls.
- Tenant-local project creation and membership administration, with separate operator-granted administrator authority and stale-edit protection.
- Project-scoped application inventory, context publication and versioned retrieval, literal search, artifact storage and pinned handoffs.
- Explicit local semantic indexing and retrieval using an actual Ollama embedding model, with stale-revision exclusion and permission checks.
- Transactional success audit metadata, content-integrity checks and initial publication secret checks.
- Setup dashboard and an ephemeral loopback demonstration that needs no paid account or API key.

Evidence lives in the [test suite](../tests/), [auth/admin documentation](phase1-auth-foundation.md),
[semantic memory record](semantic-memory.md) and [initial DLP scope](content-policy.md).
Browser smoke testing covered connection, client registration/status changes,
project creation, viewer membership grants and disconnect. The real local semantic
demo ranked account recovery correctly and denied retrieval after revocation.
Before the Phase 2 gateway work, the full suite ran 118 tests with 117 passing and
one optional host test skipped; GitHub CI passed on Python 3.11–3.14.

## Deferred verification and deployment

The original exit criterion requires permission-aware sharing across three
independent AI applications. It has **not** been demonstrated. A real authorization
server, real client login/consent flow and externally hosted HTTPS deployment are
also not configured or verified. Separate SDK sessions and a simulated IdP do not
substitute for those checks.

The project owner previously authorized moving forward when checks require
unavailable AI subscriptions/API keys. With the local implementation gaps above
covered, Phase 2 can now begin under that explicit sequencing waiver. Restore the
external acceptance checks when suitable accounts and deployment configuration
are available; do not relabel them as passed.

SQLite/loopback implementations are deliberately bounded. Production object and
vector storage, broad DLP, tamper-resistant/read/failure auditing, rate limiting,
SSO/group lifecycle, security assessment and operational deployment remain
follow-up work; the architecture's later hardening/scaling phases cover those
controls. Existing table entries in [implementation status](implementation-status.md)
retain their limitations rather than claiming production readiness.
