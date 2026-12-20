# Controlled native workflow supervision service

The opt-in private ASGI service combines the bounded supervisor with the existing native deployment readiness gate. This slice is intentionally restricted to the v18 native execution and outbox profiles (distinct roles on one verified TLS endpoint). It does not activate v19 scheduling or migrate any database.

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
