# CC.03h: explicitly delegated local scheduled retention maintenance

This is an opt-in local Linux SQLite maintenance runner building on
[CC.03g](contextcon-cc03-retention-sweep.md). It does not start by default,
provision credentials, expose HTTP/MCP routes, use a background daemon,
or dispatch provider operations. It delegates only local fail-closed
quarantine of native-denied exports; no human review, deletion, recovery,
audit import, native purge, or remote reconciliation authority is delegated.

## Trusted composition and short-lived delegation

Use the existing trusted `NativeMekoReview` and managed `MekoSync` instances.
Provision a **separate service identity**, different from the export worker,
with active project membership, public shared namespace read grant and
service subject attributes. If project ABAC is configured, allow the
`meko.maintenance` operation and existing knowledge read policy for that
service. No writer permission is required by the maintenance runner.
Never derive the local principal, journal or scope from request inputs.

```python
from platform_core.meko_maintenance import MekoMaintenance
from platform_core.context_store import Principal

job = MekoMaintenance(review, sync)
# human_principal is established by trusted local authentication/identity mapping.
grant = job.delegate(
    human_principal,
    "maintenance-service",
    interval_seconds=300,
    ttl_seconds=3600,
    expected_revision=0,
    consent=True,
)

# service_principal must be established by the trusted service bootstrap.
# This example assumes it has already established this exact service identity.
service_principal = Principal(review.scope.tenant, "maintenance-service")
outcome = job.run_due(service_principal)
```

Only a current independent human approver can delegate or revoke. The
delegation is pinned to one scope and managed journal inode, one service
subject, the original approving human, the current native approver revision,
both namespace grant revisions, and namespace revision. There is one
revisioned record per scope/journal. Existing service and human membership,
subject type, grants, project policy and active status are rechecked.
Deprovisioning, namespace or approver revocation, expiry and policy denial
stop the runner; removing/regranting a pinned namespace or approver grant
does not revive the old delegation. A current independent human may renew
or replace it by explicit consent with the exact current revision. TTL is
at least the interval and at most 24 hours; interval is 60–3600 seconds.
The native audit records delegation/revocation by the actual human actor.

```python
job.revoke(human_principal, expected_revision=grant["revision"])
```

Do not use long-lived human bearer tokens as scheduler credentials. The runner
accepts a trusted local service principal, not a caller-provided identity.
No provider credential or human token is persisted. Direct SQLite/process
access is still trusted administration, not an authentication boundary.

## Scheduling

A trusted local supervisor can call `run_due(service_principal)` periodically.
Alternatively, opt into an explicit foreground loop:

```python
from threading import Event

stop = Event()
# The supervisor owns lifecycle and reporter; set stop on shutdown.
job.run_foreground(service_principal, stop, print, poll_seconds=30)
```

Polling is bounded to 5–60 seconds; the durable due interval is independently
fixed by the human grant. No background task starts merely by constructing
the job. The first call for a new delegation revision is due immediately.
The last completed timestamp, aggregate counts and delegation revision are
checkpointed inside the same managed journal transaction as the quarantine
and event evidence. Restarting the process cannot cause a second completed
cycle before the configured interval. There is no catch-up burst, and a
failed cycle does not advance the checkpoint. The local trusted wall clock
must be correctly maintained; a backward clock can defer due work.

The runner checks the grant before touching the journal, acquires the
existing managed worker fence, opens a journal transaction and native policy
transaction in established lock order, checks the grant again, performs the
bounded 100-row scan, and checks expiry before commit. An active provider
worker blocks maintenance; temporary failures return generic unavailable
status in the foreground loop, with another attempt only on the next poll.
Authorization denial and unexpected errors terminate that loop. The
service receives counts and fixed disposition labels only, not operation
identifiers or content. A human can still use the existing control plane
to preview exact operations and approve deletion separately.

## Verification and limitations

Run `PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_meko*.py' -v`.
The offline tests exercise restart cadence, pinned identity and policy
denial, bounded expiry and consent, revision CAS, grant revoke/regrant,
different-journal isolation, worker fence contention, rollback of checkpoint
and quarantine, expiry during scan, foreground stopping and native audit.

No supervisor/timer is installed or launched by this change. Local service
authentication and trusted bootstrap are operator responsibilities; this is
not a multi-host scheduler or PostgreSQL integration. Journal lifecycle
events remain importable by an independent human; scheduled checkpoints
retain the most recent completion rather than a distinct per-run audit
ledger. Native search/dispatch still reauthorize independently, including
between sweeps. A hold blocks deletion, not quarantine. No live Meko provider,
distributed fencing or two-real-agent acceptance is claimed; CC.03 remains
partial.
