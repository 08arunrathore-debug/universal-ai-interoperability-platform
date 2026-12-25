# Supervised native task execution listeners (partial)

Two opt-in launchers use the same fixed module with explicit --listener human
or --listener worker. The illustrative native-task-human.service and
native-task-worker.service units run as separate non-root accounts and
require independent operator provisioning. No automatic service activation.

Use the existing private configuration contract in
phase3-native-supervised-content.md. Both task listeners require exactly
intent, execution, attempt and dispatch role profiles, each with a separate
preprovisioned restricted database role and password file. The worker
configuration also requires client_ca and a preprovisioned local workload
certificate registry as described in phase3-native-supervised-workload.md.
Use distinct private service directories, local security metadata databases,
OAuth audiences, ports, certificates and independently reviewed identity
bindings. Only human subjects belong in the human configuration; only
service subjects belong in the worker configuration. Native subject type
checks run inside the application transaction. The real TLS fixture also
tests a mismatched subject. Owner credentials and arbitrary model endpoints
are not supported in either launcher.

The human service handles task submission, independent approval, admission
approval, dispatch approval, inspection and recovery. It exposes no claim
or execution route. The worker service requires client-certificate and
OAuth principal matching, with separate native scopes and live authority.
It cannot issue approval or recovery decisions. Both services enforce the
existing native budget, claim, pinned deployment, consent, DLP and one-shot
execution semantics. The worker's default local inference client uses the
existing fixed loopback Ollama worker, no provider keys or remote fallback.
Provision its locked model dependencies and an independently reviewed
local model deployment; the launcher does not install or start Ollama.

The private **worker** configuration accepts the optional JSON boolean
`"require_project_claim_fence": true` (default false). The launcher passes it
to the native task claim service; the human listener and other service
profiles reject the field. A guarded direct claim checks for any unresolved
claim assigned to the same tenant, project and worker inside the authorized
serializable claim transaction. It cooperates with guarded workflow
schedulers using the same database; expiry alone does not release the
barrier. Only independent native completion or consented quarantine clears
it. This is not a request parameter, dispatch permission or database-wide
uniqueness constraint; all cooperating claim entry points must opt in.
See [controlled workflow claim fencing](phase3-native-workflow-controlled-service.md#optional-projectworker-single-in-flight-claim-fence).

The readiness guard checks runtime roles periodically and latches closed
on failure. Worker readiness additionally requires a live registered
certificate; no OAuth token is required for this narrow health route.
The systemd shutdown deadline can interrupt a long-running execution;
inspect durable task state and recover explicitly rather than retrying
unknown outcomes. No auto-restart, automatic dispatch, or automatic
recovery. Local inference runs under the same worker OS account; this
is not an independent OS sandbox.

Required disposable PostgreSQL CI tests the real supervised listener
configuration, actual TLS 1.3 and mTLS, verified database TLS, task
submission and separate approvals, claim, fresh consent, deterministic
local-client dispatch, durable result, replay denial and certificate
revocation. Mocked OAuth and the test-only patched local client do not
prove external IdP or actual model execution through these launchers.
The v18 TLS fixture also enables the strict private worker option and verifies
two independently admitted tasks in a separate disposable project: one claim
blocks the other before and after expiry, and explicit human quarantine permits
the second claim. It verifies durable claim, audit, event and reservation
evidence without new inference or dispatch. The v19 fixtures enable the same
option on their original claim path. The existing separate local model integration remains mandatory.
Production service startup, network controls, live model, audit/SIEM,
credential rotation and operational drills remain unverified.
