# Native bidirectional n8n (private approval-gated integration)

This integration joins the existing [native credential-broker outbound
connector](phase3-postgresql-credential-broker.md) with a dedicated PostgreSQL
inbound task-intent listener. It does not run n8n internally, approve tasks,
perform unreviewed business actions or execute inference. The original
[SQLite compatibility connector](phase2-connectors.md) remains unchanged.

## Outbound (existing broker)

Provision a native `n8n` connector credential binding for the exact project
and action kind (for example, `n8n.send`), fixed HTTPS production
`/webhook/` destination, and pinned credential reference/version. Use the
native human action listener to create and independently approve the exact
payload/worker; use the existing certificate-bound native action worker to
execute once. No secret retrieval before committed approval and claim.
The existing `N8nConnector` sends a bearer header and
`Idempotency-Key: <event_id>`, with the explicitly approved
`{"event_id":"example","data":{"objective":"Reviewed input"}}` payload.
It accepts only a matching `{"accepted":true,"event_id":"example"}`
acknowledgement. This confirms remote acceptance, not business completion.
No redirect, retry or inferred success is allowed after an uncertain outcome.

## Inbound (new native service)

Preprovision a dedicated native service subject, project writer membership,
TLS workload enrollment and matching OAuth subject binding. Pin one project,
agent, allowed local capabilities and token/time limits. Configure a distinct
random 32–128-byte HMAC signing key per binding, stored privately. Do not
reuse the outbound bearer token or the OAuth client secret.

Use the private listener configuration schema with **only** the `intent`
runtime role, `client_ca`, one mapped native service principal and audience
exactly `https://127.0.0.1:PORT/n8n/events`. No owner, execution, attempt,
dispatch or broker credentials are required by this listener.

```sh
python -m platform_core.native_n8n_service check --config /PRIVATE/service.json \
  --signing-key-file /PRIVATE/n8n-signing-key \
  --project PROJECT --agent AGENT --capability text.generate
```

Use `serve` instead of `check` after successful preflight. The signing-key
file is mode-0600, contains the exact key bytes (no implicit newline stripping
or hex decoding), and is separate from the service configuration and private
credentials. Rotation requires coordinated restart/reconfiguration; disabling
the certificate or revoking native membership stops subsequent requests.
The supervisor uses the verified TLS 1.3 workload adapter, loopback binding,
disabled proxy headers and monitored role/schema preflight. A reverse proxy
or an HTTP header cannot fabricate trusted workload identity.

A trusted n8n workflow or bridge must present the enrolled client certificate,
matching audience-bound OAuth bearer with `task.submit` + `task.read`, and
sign the exact UTF-8 JSON bytes. For example:

```json
{"event_id":"example","objective":"Reviewed input"}
```

- `Content-Type: application/json` (identity encoding only).
- `X-UAIP-Timestamp`: current Unix seconds, ten ASCII digits, within 300 s.
- `X-UAIP-Signature`: lowercase hex HMAC-SHA256 of
  `timestamp + "." + exact_raw_body` using the private ingest signing key.
- ASCII event IDs are 1–120 characters from `A-Z a-z 0-9 . _ : -`.
  Objectives must be nonempty native text of at most 16 KiB; total body 64 KiB.
  Unknown/duplicate fields, invalid JSON, credentials in recognized DLP
  patterns, expired signatures and identity mismatches are rejected.

Only the objective and namespaced event ID (`n8n:<event_id>`) are submitted
with operator-fixed task settings. The native serializable transaction checks
live service subject, suspension, project permissions, DLP and requester-scoped
idempotency, then persists an approval-gated intent. Native admission and
dispatch separately verify active target/model, budget and human consent.
There is no new execution privilege, provider handler or schema migration.

HTTP 202 returns `accepted`, `event_id`, `task_id`, `intent_status`
and `execution_enabled:false`. Identical logical event repeats return the same
task ID/current intent status, even after a process restart; a different
objective or fixed task settings for the same event key conflict (409).
The native key remains reserved for the task's retained lifetime. Use a dedicated
service identity per binding; don't reuse its `n8n:` key namespace via other
submission endpoints. No secret, binding or objective is returned.

The workflow should acknowledge the outbound event only after the inbound
202 receipt and matching event ID. A failed/ambiguous acknowledgement must
remain unresolved under the existing native action policy. A distinct,
independently approved replay is deduplicated at the task-intent boundary;
this is not a promise of arbitrary n8n downstream-effect deduplication.

## Verification and residual scope

`tests/test_postgres_n8n.py` uses SQL-shaped native fixtures to verify the
HTTP boundary, malformed/oversized inputs, identity/scope/signature checks,
native DLP/revocation, durable replay, payload conflicts and no execution.
The same round-trip fixture is required by the disposable real PostgreSQL
native task HTTP acceptance: the native broker pins a synthetic credential,
requires independent approval, sends the event through an explicit HTTP test
double that calls the signed native listener, verifies one native pending
intent and two credential-use records, and refuses retry after a simulated
lost acknowledgement. There are no additional provider/model calls.

This is not a running external n8n container, a verified production n8n
workflow import, or proof of remote OAuth/mTLS credential setup. Those require
independent operator acceptance. The legacy disposable n8n harness uses a
different authentication profile and is not a drop-in native workflow.
