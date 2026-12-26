# Native Temporal and LangGraph claim supervision (partial)

The optional orchestration dependencies now support the native PostgreSQL
claim supervisor as well as the earlier SQLite task path. This slice runs
one bounded supervisor round, stops at a newly acquired claim or inspection
barrier, and does **not** dispatch inference, execute coding, create approvals,
or recover/replay uncertain effects.

The existing guarded native service is the authority. The bridge requires
one round, a private v4 journal, strict operational preflight and the
project/workload claim fence. It uses the service's existing ASGI lifespan
without opening a listener: actual role/readiness verification, startup
evidence, journal locks, cohort checks, cooperative stop and terminal
journal persistence remain in effect. PostgreSQL retains authoritative
claim and task history. The LangGraph node calls only that guarded lifespan
and returns aggregate counters with no task, claim, tenant, workflow-pin,
payload or result data. LangSmith tracing is disabled.

## Trusted local composition

Install the existing pinned orchestration requirements. Provision and verify
the native deployment, immutable workflow pins and private journal with the
existing owner/activation procedures. Configure the dedicated execution and
outbox roles and current workload principal independently of Temporal. Use a
trusted private Temporal server and dedicated queue; do not expose the worker
or its queue to untrusted clients. The following illustrates operator-owned
composition, not automatic deployment:

```python
import secrets
from temporalio.worker import Worker
from platform_core.native_workflow_service import NativeWorkflowService
from platform_core.native_workflow_execution import NativeWorkflowExecution
from platform_core.native_orchestration import (
    NativeClaimCoordinator, NativeClaimActivities, start_native_claim_workflow,
)
from platform_core.native_temporal_workflow import NativeClaimWorkflow

service = NativeWorkflowService(
    verified_deployment, independently_pinned_workflows, max_rounds=1,
    journal=private_v4_journal, require_operational_preflight=True,
    require_project_claim_fence=True,
)
nonce = secrets.token_hex(32)
coordinator = NativeClaimCoordinator(NativeWorkflowExecution(service))
activities = NativeClaimActivities(coordinator, nonce)
async with Worker(trusted_temporal_client, task_queue="native-claim-supervision",
                  workflows=[NativeClaimWorkflow], activities=[activities.execute]):
    handle = await start_native_claim_workflow(trusted_temporal_client, nonce)
    summary = await handle.result()
```

Use a fresh nonce and service instance per explicitly approved operator run.
The nonce and matching workflow ID restrict the configured Activity to that
run, but are visible in trusted Temporal history; this is not external
caller authentication or a signed grant. No principal, database target,
workflow pin, approval, or provider configuration is accepted from workflow
history. The helper rejects workflow-ID reuse, the Activity rejects other
IDs, other nonces, retry attempts and repeat invocation in its process.
Temporal infrastructure remains trusted. Do not reconstruct a worker with
the old nonce or manually retry/reset a run.

Temporal workflow code is deterministic and schedules exactly one Activity
with one attempt, a ten-minute start-to-close deadline, heartbeat and
wait-for-cancellation-completion. The Activity requests cooperative stop on
cancellation/error and drains the guarded lifecycle; a committed claim can
survive a canceled workflow and must be inspected in the native journal.
A process crash or lost server acknowledgement is not evidence that no
claim occurred. There is no auto-restart. Observe and reconcile pending
journal entries using the existing native operator controls before starting
another operator-approved invocation. The journal is host-local, not a
distributed execution/idempotency ledger, and the Temporal server can still
disrupt scheduling. The timeouts do not guarantee that a stuck database
thread finishes in time; use the existing bounded database configuration.

## Acceptance

The dependency-free regression suite verifies strict startup, aggregate
projection, single-use behavior, failed-run journaling and repeated
cancellation preserving a committed claim. The existing optional framework
suite adds a real LangGraph coordinator test, wrong identity/retry rejection,
and a real Temporal test-server/worker scenario against the guarded native
service with fixture probe/scheduler. These are not a combined live
PostgreSQL/Temporal test or production deployment. The hosted framework
gates must pass before claiming real SDK acceptance. Native provider
dispatch, distributed worker scheduling/recovery, authoritative provenance
policy wiring, remote Temporal TLS/workload authentication and production
acceptance remain outstanding.
