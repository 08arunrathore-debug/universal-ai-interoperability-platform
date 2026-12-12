# Native PostgreSQL local text dispatch (partial)

Migration 15 adds an immutable claim-scoped local_dispatch_consents table.
LocalDispatchRuntimeRole extends the restricted attempt role; old profiles
deny consent records. Prior intent/admission approval was explicitly
non-executable. The assigned independent human execution reviewer must now
preview and approve the exact local-text-v1 payload, pinned model digest,
claim, worker, admission binding, output limit and deadline. No existing
claim or recorded attempt is automatically converted into executable work.
Stop old writers during migration and configure the separate role.

PostgresLocalDispatch builds one bounded user message from the immutable
objective and exact pinned context revisions, as explicitly marked untrusted
data. No caller-supplied messages, endpoints, tools or model parameters.
All requester, reviewer, worker, context, DLP and deployment checks repeat
before consent, before the atomic attempt insert, immediately before local
inference and in the terminal result transaction. The fresh consent also
requires task.local_dispatch.approve/run policies. Only text.generate is
enabled. A newly committed attempt is required; a pre-existing attempt,
including an ambiguous start, never invokes the provider. The trusted
operator client defaults to LiteLLMLocalClient, with fixed loopback routing,
no cloud keys, pinned inventory verification before/after inference, no
automatic retry and bounded child lifetime/output. The async timeout uses
the remaining database-clock deadline; actual host/model computation may
continue briefly after a client timeout or disconnect. No process-wide or
distributed concurrency guarantee; a runner instance allows one call.

A valid result must contain bounded nonempty UTF-8 text and explicit valid
usage with completion tokens within reservation. Current DLP, claim,
attempt, consent and deployment are checked before storing an untrusted
terminal result and capturing the existing transactional outbox event.
Reported usage is not independently billed or verified. Errors, cancellation,
revocation and uncertain results leave the attempt for expiry quarantine;
no replay or refund. Historic record-only start/finish APIs remain trusted
fixture/operator primitives, not provider authentication or public endpoints.
No external connector, shell, tool execution, paid API, cloud fallback,
model tool-call interpretation, automatic approval or API/MCP switch.
Native external action handlers require a distinct payload-bound approval
and reconciliation contract. No production deployment.

The regular disposable PG gate exercises the dispatch path with a fixture
client. The Ollama CI job additionally starts a disposable PG16/pgvector
container and runs the native approval-to-result path with the pinned real
local model. Actual CI results establish verification; model security
assessment and real production execution remain separate gates.
