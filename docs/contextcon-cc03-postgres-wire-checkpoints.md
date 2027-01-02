# CC.03w — Native durable wire checkpoints (candidate)

The PostgreSQL gateway now records an append-only, exact-intent-bound wire
history. The candidate schema extends DISPATCH_SCHEMA and is provisioned only
in disposable rehearsal databases. No supported migration or production grants
are added.

## Ordered checkpoints

| Effect | Phase | Recorded digest |
| --- | --- | --- |
| Export | prepare_started | Scoped write contract, conversation and upload prefix |
| Export | upload_identified | Scoped provider document key |
| Export | post_started | Same scoped document-key digest |
| Export | positive_observation | Scoped exact indexed receipt and document-key digest |
| Delete | delete_started | Scoped write contract, conversation and upload prefix |
| Delete | positive_observation | Scoped exact positive deletion receipt |

The reservation, claim revision, claim digest and immutable candidate must
match the existing native intent. Each phase commits in its own serializable
transaction with fresh exact authorization; skipped, duplicate and changed-key
phases fail closed. The gateway commits the start checkpoint before sending
the corresponding request. A positive observation is committed only after
validating the exact response; the operation still moves to uncertainty and
requires independent reviewed recovery. The gateway cannot retry an attempt,
even if a checkpoint write or provider response is ambiguous. Read-only status
polls remain bounded and freshly authorized.

The trusted reviewer can call `wire_progress(principal, operation, kind)`
through the native service (not an HTTP/agent endpoint). It validates scoped
journal history and the original claim revision, returns phase names and
digests only, and does not authorize any remote call or recovery. The
append-only worker role cannot modify or delete checkpoint rows; the review
role can read, but cannot insert them. Read access still requires native
independent reviewer authorization.

Digests are SHA-256 of the project canonical JSON encoding. Domain-separated
input arrays are defined in the gateway, so an independent operator with
the exact externally obtained values can recompute them. Provider keys,
document IDs, signed URLs, credentials, payloads and response bodies are
not persisted in the checkpoint table.

## Interpretation and limits

A start record is an intent to send, not proof that the provider received the
request. A missing positive observation is not evidence of failure or absence;
a positive digest is not independent evidence of the provider outcome. Even
when the gateway detects a timeout or a revoked review, earlier committed
checkpoints remain available and the operation stays fenced. If the key is
unknown after restart, an independent observer must locate it outside this
ledger; a digest is not a reversible locator. No automated recovery,
provider-side fencing, new public endpoint, live provider compatibility or
production readiness is claimed.

The SQL-shaped tests exercise ordering, claim/target binding, redaction,
reviewer authorization, missing/corrupt schema and interrupted wire steps.
The dedicated TLS PostgreSQL CI rehearsal checks the real role boundaries and
positive deletion checkpoint history using the actual MCP SDK and mock transport.
