# Native brokered external action HTTP API (partial)

The optional create_postgres_action_app factory requires an independently
verified CredentialActionRuntimeRole and trusted startup handler/provider
bindings. Only brokered GitHub and n8n handlers are accepted; arbitrary
handler callbacks are not exposed. Human and workload listeners are separate,
using the native HTTP guards, OAuth introspection and verified workload
certificate metadata. Registered workloads cannot use the bearer-only listener.

Under /v1/projects/{project_id}/actions both listeners expose POST submit and
GET /{action_id}. Only humans expose POST /{action_id}/preview, /decision,
/recover and /reconcile; only workloads expose POST /{action_id}/run.
Submission requires action.submit and action.read; approval requires
action.approve and action.read; recovery/reconciliation requires action.manage
and action.read. Run requires action.execute, action.read and
action.credential.use. Native transactions recheck current authority,
independent reviewer, exact payload/destination/configuration binding,
assigned worker, single-use claim and credential version. Request models
forbid extra fields; no endpoint, provider, secret, handler or identity
override is accepted. Credentials are retrieved only in the worker after
committed approval and claim. Human-side provider reference validation
must be pure. No automatic retries or external effects on submission.

A per-listener execution slot bounds concurrent local dispatch; durable
claims prevent duplicate invocation of the same action across processes.
Unknown remote outcomes remain unknown, require authorized expiry quarantine,
and may receive one explicitly unverified operator finding. No cancellation,
automatic compensation, requeue, third-party verification, administrative
credential endpoints or task routing is introduced. All responses are
no-store; HTTP audit and transaction audit remain distinct. Runtime grants
and endpoint identity require separate operator verification. Do not expose
to untrusted networks before deployment acceptance.

The required disposable PostgreSQL scenario uses mocked OAuth introspection,
trusted peer metadata, an in-memory credential provider and a mock GitHub
HTTP endpoint. It checks independent approval, scopes, identity binding,
secret non-disclosure, fixed destination, successful result, one-shot
claim, lost acknowledgement, credential rotation fencing and disabled
certificate. Real Vault TLS/AppRole remains separately tested in the same
native gate. No actual GitHub issue or n8n workflow is created. Real external
connector acceptance, combined live HTTP/Vault and production deployment
remain separate evidence gates.
