# CC.03f: optional authenticated local human control plane

This is a local SQLite/Linux integration increment, not live Meko or production
acceptance. No routes are installed by default. The operator explicitly composes
the existing native review authority and managed journal, with all three native
approval callbacks; the app rejects a different context store. No endpoint,
datapack, tenant, worker, journal path or reviewer identity is supplied by the
HTTP client.

## Trusted composition

For an already provisioned public shared namespace, use the existing managed
journal setup in [CC.03d](contextcon-cc03-reviewed-recovery.md):

```python
from platform_core.api import create_app
from platform_core.meko_control_api import MekoControlPlane

# review and sync are existing, trusted NativeMekoReview and MekoSync instances.
# sync must be managed (worker_fencing=True), with native authorize_export,
# authorize_delete and authorize_recovery bound to this exact review instance.
control = MekoControlPlane(review, sync)
app = create_app(store, identities, verifier, meko_control=control)
```

Keep the local resource server behind existing deployment/security boundaries.
The optional composition does not provision identities, enable dispatch,
create provider credentials, select a datapack, or start a worker. Continue
using the separate trusted worker procedures for actual stage, export,
quarantine, recovery, reconciliation and deletion.

## HTTP contract

All paths are relative to
`/v1/projects/{project_id}/knowledge/{namespace_id}/meko`. Each call requires a
valid Bearer access token, the configured resource base scope and
`knowledge.approve`, current native project/namespace write access and an
independent human approver for the configured public shared namespace.
Tenants come from the verified identity map, never from client claims or
request bodies. The existing workload middleware, ID mapping, HTTP audit and
redacted knowledge validation remain active.

| Method | Path | Body / response |
| --- | --- | --- |
| GET | `/exports/{knowledge_id}/preview` | Native promotion ID; exact operation, knowledge ID and content/promotion/payload hashes |
| POST | `/exports/{knowledge_id}/reviews` | `expected_payload_hash`, `consent: true`; review ID and revision 1 |
| GET | `/operations/{operation}/preview` | Operation digest, state, revision, and document binding only for a quarantined row with a document |
| POST | `/operations/{operation}/delete-reviews` | `expected_revision`, `expected_document_binding`, `consent: true`; review ID and revision 1 |
| POST | `/operations/{operation}/recovery-reviews` | `expected_revision`, `expected_state`, `consent: true`; review ID and revision 1 |
| POST | `/reviews/{review_id}/revoke` | `expected_revision`; successful revocation |
| POST | `/recovery-reviews/{review_id}/revoke` | `expected_revision`; successful revocation |
| POST | `/audit/import` | Optional integer `limit` in 1–100 (default 50); imported count, last sequence, remaining flag |

Before consenting to export, inspect the native promotion using the existing
review interface. No content or raw provider document ID is returned by this
control plane. A deletion binding hashes the operation, observed revision and
document ID; the service checks it and passes the exact server-side ID to the
native deletion review, which enforces retention and hold. Actual dispatch
rechecks the native review and current policy. Recovery review is issued only
while the worker fence is free; it does not repair or retry the operation.
Audit import is bounded, local, restart-safe and does not contact Meko.

New reviews return 201; successful reads, revocation and imports return 200.
Invalid or insufficient tokens return 401/403; denied or unavailable resources
return 404; stale review or revision returns 409; malformed input returns 422
without echo; unavailable journal/fence returns a generic 503. Control
responses use no-store. No arbitrary fields are accepted. As in the native
API, credential revocation can race an already-started request; native review
transactions and dispatch checks remain authoritative.

## Verification and pending work

Run `PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_meko*.py' -v`.
The HTTP suite uses the actual FastAPI app, token introspection implementation
with a synthetic transport, native SQLite authorization, managed Linux journal,
and fake provider receipts. It covers disabled-by-default routes, mismatched
composition, token/scope/tenant/worker/reviewer denial, strict redacted inputs,
export consent and stale preview, revocation before dispatch, deletion binding,
bounded audit replay, and fenced recovery without dispatch.

No live Meko, identity provider, external coding agent, distributed worker
fencing, PostgreSQL control-plane integration or production retention has been
verified. CC.03 remains partial; live provider contracts and two-agent
acceptance remain separate gates.
