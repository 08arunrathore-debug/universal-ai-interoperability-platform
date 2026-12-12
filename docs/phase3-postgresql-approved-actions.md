# Native PostgreSQL approved external actions (partial)

Migration 16 provides separately scoped, append-only action requests,
decisions, single-use claims, terminal outcomes and operator reconciliation.
Action document labels are supported. ExternalActionRuntimeRole is isolated
from contexts, knowledge, task and model mutation; existing roles deny the
new tables. It is a trusted application service, not tenant RLS.

Operator-provided HandlerBinding maps tenant/project/kind to a fixed
destination description, configuration digest and trusted validate/execute
handler. Existing GitHubConnector and N8nConnector implement the interface.
No handler, endpoint or secret is accepted from a request. Operator must
keep handler configuration immutable and update digest for any destination,
implementation, credential-scope or configuration change. The digest is
operator-attested, not independent code attestation or a dynamic credential
lease. Do not expose this interface to untrusted plugin code. Native Vault/
credential broker integration and centralized connector configuration
revocation remain separate. Handler validation must be pure.

Submission uses canonical JSON, 64 KiB cap, DLP and scoped request-key
deduplication. The independent human reviewer sees the exact payload and
destination and approves or rejects its binding with an assigned separate
service worker. Approval expires after ten minutes. Requester, reviewer,
worker, document policy and handler configuration are checked again before
claim, immediately before execution and when committing the result.
A single committed claim grants one invocation with a 60-second deadline
(clamped to approval expiry) and a 30-second callback timeout. No automatic
retry; stale or uncertain claims require inspection. No claim is reissued
even if the handler never ran. Changes during remote execution cannot recall
effects already sent. Handler must not perform additional retries. Results
are bounded JSON, DLP checked and untrusted.

After expiry, an authorized human may quarantine an unresolved claim as
unknown. An independent operator finding with bounded evidence can be
recorded once; it is explicitly reported, not provider-verified, and never
reopens the terminal record. No automatic requeue, compensation or remote
verification. No post-approval cancellation endpoint in this slice;
current policy revocation or operator handler removal prevents future
dispatch. No automatic action from model output, task/outbox routing,
transport integration or production activation. This independent lifecycle
does not yet emit task outbox events.

Real disposable PostgreSQL tests exercise grants and the approval-to-result
path with an in-process fixture handler. Fixture tests cover expiry,
identity, revocation, tampering, DLP, uncertain effects and reconciliation.
No live GitHub issue, PR, n8n workflow, or other third-party mutation is
performed by this change. Real connector acceptance, native secret
broker, distributed race tests, reconciliation evidence verification,
operator cancellation and API/MCP exposure remain pending.
