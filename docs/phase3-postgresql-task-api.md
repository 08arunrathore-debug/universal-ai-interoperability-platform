# Native task execution HTTP API (partial)

The opt-in create_postgres_task_app factory accepts four independently verified
native role connections (TaskIntentRuntimeRole, ExecutionAdmissionRuntimeRole,
ExecutionAttemptRuntimeRole, LocalDispatchRuntimeRole) targeting the same
authenticated database. Human and workload listeners use separate bindings and
resource verifier configurations. Workloads require the existing TLS 1.3 adapter
and certificate registry; human listeners reject registered workload principals.
No public listener is started or roles provisioned automatically.

Under /v1/projects/{project_id}/tasks, both listeners support submit, list,
get, events, cancel and execution status. Only the human listener exposes
decision, admission/preview, admission/approve, dispatch/preview,
dispatch/approve and execution/recover. Only the workload listener exposes
admission/claim and dispatch/run. All mutations require operation-specific OAuth
scopes and task.read; native transaction checks independently enforce the current
actor, project, exact binding, source and lifecycle state. Human reviews must be
independent of the requester. All request models forbid extra fields and require
strict boolean consent and integer revisions/limits. Never interpret a claim as
permission to dispatch. A separately consented local dispatch binding is needed.

The worker route invokes the existing bounded local-only dispatch service,
using the operator-configured client or default LiteLLMLocalClient. There are
no caller-supplied model endpoints, messages, credentials, arbitrary tools,
record-only start/finish endpoints or external action routes. The app-wide slot
limits one active dispatch per listener process; durable claim/attempt fencing
prevents repeat execution of the same task. Unknown outcomes require inspection
and authorized expiry quarantine, not retry. No distributed concurrency or
billing guarantee. HTTP audit metadata is separate from transactional native
writes; responses are no-store. Errors are sanitized.

Required disposable PostgreSQL CI exercises the complete approval-to-result
HTTP sequence with a deterministic trusted local fixture, distinct OAuth
subjects, mocked introspection and trusted peer metadata. Real local model
dispatch remains covered by the existing dedicated Ollama integration; the
combined HTTP/real model and external IdP deployment are not claimed.
No paid API keys are needed. External actions and distributed delivery remain
separate work.

## Optional cooperating project/worker claim fence

Trusted operators may set `require_project_claim_fence=True` when constructing
`create_postgres_task_app` and `create_postgres_workflow_scheduler_app`.
The option is a strict boolean, defaults to false, and is not request data.
The workload claim routes honor the same tenant/project/worker nonterminal
claim predicate in the final serializable transaction as the controlled
workflow service. Conflicts retain the existing identifier-free HTTP 409
response; expiry alone does not clear the barrier. All cooperating callers
must explicitly enable the policy; unguarded clients and direct database
writers remain outside this protocol. No schema, grants, dispatch or
production deployment changes. See [controlled workflow supervision](phase3-native-workflow-controlled-service.md#optional-projectworker-single-in-flight-claim-fence).
