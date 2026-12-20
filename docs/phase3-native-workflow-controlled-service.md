# Controlled native workflow supervision service

The opt-in private ASGI service combines the bounded supervisor with the existing native deployment readiness gate. Supports explicitly selected v18 and fresh or separately activated recovered v19 native execution and outbox profiles (distinct roles on one verified TLS endpoint). Recovered v19 requires the exact signed activation digest already bound to the restored database and both runtime profiles. Existing recovery holds, activation verification and permanent historical-project fences apply to every guarded PostgreSQL transaction. No historical permission is restored by this service. No database is migrated or activated by this feature.

Trusted host setup, after separate offline owner preflight and independent workload authentication:

```python
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.postgres_workflow_worker import WorkflowWorkerPin

pins = [WorkflowWorkerPin(principal, project_id, workflow_id, digest)]
service = NativeWorkflowService(deployment, pins, max_rounds=10, interval_seconds=1)
app = service.create_app(monitor_interval=10, probe_deadline=30, metrics=metrics)
# Serve with lifespan enabled on a private TLS listener if separately approved.
```

The service must be explicitly configured and started by the operator. It is single-use, one process/one ASGI lifespan, and must not be run with an automatic reload or independent multi-worker process configuration. Startup runs the existing runtime role and TLS preflight before any polling. The service uses only the deployment's guarded execution and outbox databases, with current service principal eligibility rechecked in each transaction. The existing scheduler authorization, consent and claim fences remain authoritative. The host must independently authenticate and approve the pinned service principal; this is not an OAuth or certificate enrollment mechanism.

Periodic readiness monitoring is mandatory. On readiness loss, the gate closes and the supervisor receives a cooperative stop; a database step that has begun is allowed to finish, and a committed claim is retained in the in-process report. A completed, exhausted, failed or attention-required run closes readiness and never restarts automatically. A periodic probe is not continuous authorization, and a step may race with readiness loss; the normal database transaction checks still apply. Graceful ASGI shutdown signals stop, cancels periodic monitoring and awaits the supervisor without cancelling its thread. Configure finite connection, statement and lock timeouts and adequate host shutdown grace; abrupt process death can still leave uncertain outcomes. Resolve these through the existing native recovery workflow before starting another service instance.

Private GET endpoints:

- /livez and /readyz use the existing guard.
- /ops/workflow-status exposes only run-local aggregate status and counts, even after readiness closes. No claims, IDs, digests or exception details.
- /ops/readiness-metrics is available only when explicitly configured with the existing durable probe-counter store.

The trusted in-process host may inspect `service.report()` for a completed run's claim metadata; the report is not durable or exposed over HTTP. PostgreSQL remains the durable authority. Restrict the monitoring routes at the network/proxy layer. This dedicated app has no dispatch, approval or scheduling HTTP routes. No automatic service deployment, public bind, provider call, new credentials, database migration or global concurrency fence is included.

## Disposable v19 compatibility rehearsal

The existing v19 task activation fixture now creates a pinned one-node workflow for its existing approved and admitted task. The controlled service uses actual verified TLS PostgreSQL execution/outbox roles to acquire the claim, then the existing independently consented task HTTP dispatch completes that same task with v19 durable usage accounting. A new service instance observes completion and closes readiness without another claim or provider call. The other v19 fixture project still exercises the original workload HTTP claim path. The service status endpoints are exercised in-process using ASGI transport; this is not a production network deployment test. No new task, reservation, measured usage row, or provider invocation is added.

## Disposable recovered v19 compatibility rehearsal

The signed recovery lifecycle reuses its fresh supervised task and reservation. The owner and both dedicated runtime profiles are verified against the existing activation; missing or incorrect activation prevents polling. A pin targeting a fenced historical project fails closed with no claim and unchanged historical admission, outbox and context row counts. The fresh pin acquires one claim, the separate mTLS task endpoint denies a replay and executes only after independent dispatch consent, and a separate supervisor observes completion. The existing v18 fixture continues to exercise the direct mTLS claim path. The disposable signed promotion profile list explicitly includes outbox; no production activation, production grants, extra usage records or provider calls are introduced.
