# Native listener operational health

This extends the existing optional native deployment guard rather than adding a second readiness decision. Keep owner preflight separate; build the listener using the verified runtime databases, private TLS and lifespan enabled. No service is started by this change.

```python
from pathlib import Path
from platform_core.native_deployment import guard_native_listener
from platform_core.native_readiness_metrics import NativeReadinessMetrics

# Operator provisions this existing private directory and controls probe access.
metrics = NativeReadinessMetrics(Path("/var/lib/uaip-private/workflow-readiness.sqlite"))
guard_native_listener(app, deployment, monitor_interval=10, probe_deadline=15, metrics=metrics)
```

Private GET probes (all no-store):

- /livez: process/ASGI liveness, even when the readiness latch is closed. No DB call.
- /readyz: existing readiness gate. An on-demand probe now has the same bounded deadline as the periodic probe; a failure, timeout or cancellation closes the gate until controlled restart. An in-flight thread cannot be forcibly terminated, so finite connection and database statement timeouts remain required.
- /ops/readiness-metrics: only installed when metrics are explicitly configured. Returns fixed aggregate counts of passed, failed and timed-out readiness probes, including startup and periodic/on-demand probes. Reading metrics does not execute a readiness probe. A failed metrics read returns 503 without exception details. Failure to persist a configured probe closes readiness; no retry is attempted.

Restrict these routes to private monitoring clients at the network/proxy layer; they have no end-user authorization protocol. Liveness is not a deployment approval or a check of every dependency. A verified runtime probe checks the selected PostgreSQL profiles using the existing endpoint and role verification. Offline owner/schema checks and recovery activation remain separate.

The counters use one operator-selected absolute POSIX SQLite file in a trusted existing private directory. A new file uses owner-only permissions; existing files must be regular, owner-controlled and inaccessible to group/other. Do not reuse application databases or share across services unless aggregate counts are deliberately desired. The fixed-size store contains only counters, no user, project, workflow IDs, credentials, errors or provider data. Concurrent reads and writes through one metrics store instance are serialized with a one-second local access timeout. SQLite writes are transactional and retain a one-second busy timeout for contention with other instances or processes; a failed or uncertain operation is not retried. No migrations to PostgreSQL are needed. Counters persist across normal restarts, but process crashes, cancellations or uncertain local writes can omit a probe or leave its outcome uncertain; this is operational telemetry, not an audit ledger or a distributed time-series system. No exporter, public bind, provider call, or live production activation is included.
