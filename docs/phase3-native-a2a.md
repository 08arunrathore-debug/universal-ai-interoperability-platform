# Native A2A (private text-task subset)

The opt-in `platform_core.postgres_a2a.create_postgres_a2a_app` factory connects
A2A 0.3.0 non-streaming JSON-RPC to the native PostgreSQL task lifecycle.
It does not replace the SQLite compatibility adapter or implement A2A 1.0.

## Operator boundary

Provide separately verified intent and attempt runtime roles for the same
native database, explicit `NativeServiceBindings`, the OAuth verifier,
and a `WorkloadRegistry` sharing the protected security-event metadata store.
Pin one project, target agent, allowed capabilities, token/time limits and
canonical HTTPS endpoint. The URL is advertised, never fetched. Serve privately
with the existing `VerifiedH11Protocol` TLS 1.3 client-certificate adapter,
proxy headers disabled, and `guard_native_listener` monitoring verified native
role/schema state. The dedicated `python -m platform_core.native_a2a_service check --config PATH
--project PROJECT --agent AGENT --capability text.generate` launcher validates
only the intent and attempt roles and requires the exact resource audience
`https://127.0.0.1:PORT/a2a`. Replace `check` with `serve` for a private
loopback TLS listener after preflight. No schema or identity provisioning or
automatic deployment is performed. Use the native human listener for
approval, admission and dispatch consent; use the native worker for execution.

No caller-supplied upstream URLs, target selection, credentials, model endpoints,
context references, streaming, push notifications, continuation, or automatic
dispatch. A2A uses the existing project-scoped task read policy (not an additional
per-requester read boundary); cancellation is requester-bound by native policy.
The card is accessible to an enrolled TLS workload, with matching OAuth scope
required for all supported task RPCs. TLS authentication failures can return an
HTTP error outside JSON-RPC. The card advertises both TLS and bearer requirements.

## Supported methods

| Method | Native behavior |
|---|---|
| `message/send` | New text-only task intent; message ID is requester/project-scoped native idempotency key. Conflicting reuse of a key is rejected. |
| `tasks/get` | Read one serializable native intent/claim/attempt/outcome snapshot for the configured agent. |
| `tasks/cancel` | Cancel pending approval only, using native revision compare-and-set; cannot cancel approved or claimed work. |

Required OAuth scopes are `task.read`, plus `task.submit` or `task.cancel`
for the corresponding mutations; native project membership, labels, DLP,
suspension and subject policy are rechecked in database transactions. Responses
never return native bindings, credentials, prompt, internal actor or token usage.

State mapping: pending approval → input-required; approved/unstarted claim →
submitted; started attempt → working; unclaimed cancelled intent → canceled;
verified completed outcome → completed with text artifact. Expired, unknown or
cancelled-but-claimed work without a completed outcome → unknown, never a false
claim that execution stopped. The context ID is the immutable native task ID;
repeated message IDs return the current task snapshot. No additional A2A state
table or independent claim/dispatch path exists.

## Verification

`tests/test_postgres_a2a.py` exercises state projection, malformed requests,
wrong-agent lookup, tampered outcome, cancellation and unknown outcomes.
The mandatory disposable PostgreSQL native task HTTP fixture exercises the real
intent/attempt roles, TLS metadata + matching OAuth, denied scope, idempotency,
approval state, safe cancellation and verified completion artifacts without extra
provider calls. This is scoped interoperability evidence, not independently
certified A2A conformance, live cross-vendor federation, or production deployment.
