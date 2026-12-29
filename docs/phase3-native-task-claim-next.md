# Native task claim-next (controlled cohort)

The private native task workload listener can opt in by setting both
`require_project_claim_fence: true` and `enable_task_claim_next: true` in its
trusted configuration. The latter is false by default and forbidden on human
and other service profiles; both flags must be actual booleans. No additional
database grants, schema migrations or provider credentials are required on the
supported native v18/v19 deployment.

An authenticated assigned mTLS worker with `task.read` and
`task.execution.claim` can send:

```http
POST /v1/projects/{project_id}/execution/claim-next
Content-Type: application/json

{"task_ids":["first-task-id","second-task-id"]}
```

The caller supplies and orders 1–32 unique, valid task IDs in a single project.
This is a bounded, explicitly selected cohort, not discovery or a global queue.
Missing or differently assigned admissions are ignored without returning their
identifiers. Verified completed claims may be skipped; any included unknown
claim or changed recorded state requires operator inspection. The first
remaining assigned admission is selected, not bypassed on a stale approval,
model, worker, dependency, policy or budget binding. The complete cohort is
inspected before a claim is inserted.

The existing project/worker unresolved-claim fence runs before selection and
again in the shared claim path. An expired claim still blocks until reviewed
terminal recovery; an explicitly quarantined unknown task is never replayed.
After quarantine, an operator may select different independent tasks by
excluding the unknown task from the cohort. All checks and the single claim
insert, audit and outbox emission occur in one serializable transaction.
Conflicts fail closed; there is no automatic retry.

A successful response is `{"state":"claim_acquired","claim":{...},"dispatch_enabled":false}`
with the same claim metadata as the existing known-ID claim. No eligible
admission returns `{"state":"idle","claim":null,"dispatch_enabled":false}`.
An unresolved or stale state returns the existing generic 409; malformed input
returns 422. The human listener and default workload configuration do not
expose the endpoint.

Claiming does not create an admission, reserve additional tokens, start an attempt,
grant dispatch consent, run inference, return results or execute external actions.
The independent reviewer must still preview and approve the specific claim before
the assigned worker may run it. Operators should use the separate controlled
workflow service for graph scheduling and graph closure rather than using this
endpoint as a workflow scheduler.

SQL-shaped tests exercise validation, identity, expiry, completion, quarantine,
stale approval and atomic rollback. The required disposable PostgreSQL/TLS
supervised fixture exercises the route and ordered selection, unchanged
reservation/attempt/consent inventories, listener separation, and explicit recovery.
Hosted CI must pass before claiming real-service acceptance. Unattended continuous polling,
cross-host queue coordination, automatic dispatch, production operation and
live-provider acceptance remain separate work.

## Bounded native workload polling client

A trusted workload process can use the single-use
`NativeTaskClaimPoller` without implementing its own request loop:

```python
import ssl
from platform_core.native_task_claim_poller import NativeTaskClaimPoller

tls = ssl.create_default_context(cafile="/private/native-ca.pem")
tls.minimum_version = ssl.TLSVersion.TLSv1_3
tls.load_cert_chain("/private/worker.pem", "/private/worker.key")
poller = NativeTaskClaimPoller(
    port=8777, tls=tls, project="project-id",
    task_ids=["first-task-id", "second-task-id"],
    max_rounds=10, interval_seconds=1.0,
)
# Inside an async workload process; supply its independently obtained token.
report = await poller.run(worker_token)
```

The trusted caller chooses one private IPv4 loopback task worker port,
one URL-safe project ID (letters/digits plus dot, hyphen or underscore;
starts with a letter/digit), and a fixed ordered cohort of 1–32 task IDs.
The TLS context must check hostnames, require a verified server certificate
and have TLS 1.3 as its minimum; the operator must provision its trust
roots and independently enrolled client certificate. The caller retains
ownership of the context and must not modify it during a run. The existing
listener verifies the actual certificate, bearer token, workload assignment
and current database permissions on every request. No token refresh,
credential enrollment, alternate endpoint, proxy, redirect or TLS bypass
is provided by this helper.

Each run makes at most 1–60 serial requests (default 10), spacing valid idle
responses by an operator-selected 0.1–60 seconds. Each request has a 20-second
wall-clock deadline and a 4096-byte JSON response bound; compressed responses
and unexpected or duplicate response fields are rejected. It stops immediately
on one verified claim or any unexpected HTTP response, transport failure,
timeout or malformed payload. A valid idle is the only condition for another
poll. A lost response may conceal a committed claim: no second attempt,
automatic token refresh or retry is permitted. The instance is consumed and
reports `inspection_required`; the operator must inspect durable native records
before independently authorizing another run. The same rule applies to
cancellation, including when no new claim is known.

The optional `asyncio.Event` stop signal interrupts the wait between polls,
but allows an in-flight request to finish. If a claim is received despite
the stop signal, the claim is returned. Terminal results are
`claim_acquired`, `poll_limit`, or `stopped`; the latter two contain no claim.
`status()` contains only state, rounds and false dispatch status, never a
token or task/claim ID. The private return value may contain exact claim
metadata and must be protected. A successful claim still requires separately
reviewed dispatch consent; the client never starts inference or attempts.

Mock-transport tests cover bounded idle, claim termination, cooperative stop,
cancellation, lost responses, conflicts, redirects and malformed replies.
The supervised native acceptance fixture uses the real mTLS client against
the disposable native listener, checking idle exhaustion, acquisition,
conflict, and revocation with no additional attempts or inference. This is
not a durable background daemon, persistent journal, credential refresh,
cross-host queue, production deployment or autonomous graph scheduler.

## Optional durable host-local poll-run history

A journal-backed run records its start **before any request**, then its
aggregate terminal state and number of attempted rounds before returning to
the caller. Explicitly create a private mode-0700 directory and an empty
mode-0600 file owned by the trusted workload operator. Initialize it once:

```python
from platform_core.native_task_claim_journal import NativeTaskClaimJournal

journal = NativeTaskClaimJournal.initialize("/private/poll-history.sqlite")
# For later runs open the existing journal; never reinitialize it.
journal = NativeTaskClaimJournal("/private/poll-history.sqlite")
# Pass journal=journal to the NativeTaskClaimPoller constructor.
```

The dedicated SQLite file uses FULL synchronous commits and a cooperative
nonblocking POSIX advisory lock held throughout the run. Initialization,
start, terminal write and manual review verify the full journal inventory.
The scope fingerprint binds the configured loopback URL, ordered task IDs,
maximum rounds and interval; it does **not** authenticate a workload, token,
TLS certificate or claim. Dedicate the journal to one independently
authorized operator/workload configuration. No token, raw task/claim
identifier, binding, result, credential or error message is stored.

A successful idle limit or stopped run needs no acknowledgement. A
`started` record surviving a process crash, `claim_acquired` or
`inspection_required` record blocks all subsequent runs using that journal,
even for another cohort. Failure to record completion with an already
committed start leaves a pending observation; the client cannot report
success. A concurrent process or a corrupt journal fails closed before
polling. Network errors and cancellation require review, even if no claim
is known. The independently durable PostgreSQL claim remains authoritative.

Inspect:

```python
history = journal.snapshot()  # up to 100 newest runs; pending count is global
```

After independently inspecting the original task cohort and any unresolved
project/worker claims through the authorized native human operations, and
resolving uncertain outcomes as appropriate, the trusted operator may
attest that exact local observation:

```python
journal.acknowledge(run_id, scope_digest, confirmed=True)
```

This records only a local manual inspection timestamp, retains the original
state and requires the exact run/scope fingerprint. It cannot be called
while a cooperating process is active; it does not verify native evidence,
recover or release a claim, authorize a new run, or change PostgreSQL.
Never automatically acknowledge, delete or replace a journal to bypass a
pending review. The fingerprint is correlation only, not signed evidence.
This is not a global lock, tamper-proof audit log, or automatic recovery
mechanism; other journal files, unjournaled clients and independent hosts
remain governed by the server's actual authorization and claim fence.
The existing unjournaled client remains available for compatibility.

Mock-transport and real native TLS fixture coverage exercises durable
idle/claim/conflict records and local restart blocking. Additional local
tests exercise abrupt process exit, cancellation, journal failure, private
file checks and history corruption. Evidence-bound native reconciliation,
unattended scheduling and production deployment remain separate work.

## Evidence-bound native poll-run reconciliation (journal v2)

Stop the client, back up its existing private v1 journal, then explicitly
call `journal.upgrade()`. This transaction preserves legacy observations
and their original manual-review rules; it does not reconstruct missing
worker or PostgreSQL pin evidence. Every **new v2 run** requires a matching credential-free
`TaskPollReviewPin`. The operator independently pins the actual workload
principal, listener, project and ordered task cohort, poll limits and the
verified native attempt-only deployment:

```python
from platform_core.native_task_claim_reconciliation import (
    TaskPollReviewScope, reconcile_task_poll, acknowledge_task_poll,
)

scope = TaskPollReviewScope(attempt_only_deployment, worker_principal,
    8777, "project-id", ("first-task-id", "second-task-id"), 10, 1.0)
# Supply only scope.pin to the workload process; keep the review deployment private.
# Pass journal=journal and review_pin=scope.pin to the matching poller.
# The scope is the operator's trusted configuration, not a token identity proof.
```

The review fingerprint binds the original poll configuration, worker tenant
and identity, attempt role, verified PostgreSQL endpoint, schema version and
recovery activation. The operator must establish that the HTTP listener is
actually connected to this deployment and the supplied OAuth identity
represents this worker. The fingerprint itself is not an authentication or
remote attestation mechanism.

A separately authenticated human reviewer in the same tenant, with current
task read and recovery permissions, can inspect the exact local run:

```python
report = reconcile_task_poll(scope, journal, run_id, reviewer_principal)
# After inspecting the report and independently resolving any unresolved claim:
receipt = acknowledge_task_poll(scope, journal, run_id, reviewer_principal,
    expected_review_digest=report["review_digest"], confirmed=True)
```

The read-only native attempt role verifies current runtime/activation,
authorization, visibility, exact scope, admission binding, claim/attempt/
outcome integrity and the project-wide worker pending-claim predicate in
one serializable snapshot. Missing or inaccessible cohort tasks fail closed
rather than treating missing evidence as success. Only counts, state and
fingerprints leave the inspection function; results and claim identifiers
are not returned or stored. The digest binds the local run and exact observed
native records and reviewer, excluding volatile database clock time except
when execution state changes. It is not historical attribution.

The acknowledgement reobserves native evidence under the same cooperative
journal lock, rejects changed digests and nonterminal claims (including
outside the cohort), refuses a recorded acquisition with no assigned claim
evidence, and commits a receipt and acknowledgement timestamp
together in SQLite. V2 evidence-required records cannot be manually
acknowledged; missing or inconsistent receipts block the journal. A
quarantined unknown outcome can be reviewed but never replayed. This is a
local attestation of current observations, not a native recovery write,
global database lock, authorization to dispatch, or proof that the recorded
poll acquired a particular claim. Other authorized processes may change
native state after the observation. Production operation remains pending.

## Controlled background polling supervisor and private launcher

The operator can launch a bounded series of idle-only poll batches without
embedding the client in application code. An initialized, explicitly
upgraded v2 journal and a matching credential-free review pin are mandatory.
Create a trusted private mode-0700 directory and distinct existing
mode-0600 files for the configuration, CA, enrolled client certificate/key,
bearer token and journal. Obtain the pin from the independently configured
review scope above. No PostgreSQL credentials are passed to the launcher.

Example configuration (replace the example digests and paths with the
actual independently prepared values):

```json
{
  "version": 1,
  "port": 8777,
  "project": "project-id",
  "task_ids": ["first-task-id", "second-task-id"],
  "max_rounds": 10,
  "interval_seconds": 1.0,
  "max_batches": 3,
  "batch_interval_seconds": 5.0,
  "ca": "/private/worker-ca.pem",
  "certificate": "/private/worker.pem",
  "key": "/private/worker.key",
  "token_file": "/private/worker-token",
  "history_file": "/private/poll-history.sqlite",
  "review_pin": {
    "poll_digest": "REPLACE_WITH_SCOPE_POLL_DIGEST",
    "digest": "REPLACE_WITH_SCOPE_DIGEST"
  }
}
```

```sh
python -m platform_core.native_task_poll_launcher check --config /private/poll.json
python -m platform_core.native_task_poll_launcher run --config /private/poll.json
```

The configuration rejects unknown or duplicate fields, public files,
symlinks, shared secret/config paths, invalid TLS context and nonmatching
pins. Both commands validate the local v2 journal under its cooperative
lock. The check command does not contact the listener, create a run,
consume an admission or assert native readiness or authorization. The
run command repeats the startup gate and holds the same journal lock
across every batch **including cooldown**, preventing other cooperating
processes from claiming through that journal or acknowledging it mid-run.
Each batch separately commits its start and terminal observation. A crash
during a batch therefore leaves a pending start; a crash between clean
idle batches leaves completed observations, not an uncertain claim.

A supervisor is single-use with 1–10 batches of 1–60 rounds each; idle
batches wait 0.1–60 seconds between batches. The existing per-request
deadline and interval apply unchanged. Only a durably recorded
`poll_limit` allows another batch. One received claim, uncertain response,
journal failure, rejection or stop terminates the entire run; no retry,
credential refresh, inference, dispatch or automatic acknowledgement.
SIGTERM/SIGINT request cooperative stop and preserve an in-flight
claim/response; allow sufficient shutdown grace for the existing
20-second request deadline plus journal completion. Hard process death
still requires native reconciliation if a pending start remains.

The launcher emits only aggregate state, batch and round counts and
false dispatch status. Exit 0 means clean stop or batch limit; exit 2
means claim acquired, inspection required or invalid/unavailable startup.
An operator may run it with a private host service manager **without
automatic restart**. It does not install or activate a service, read
credentials from the environment, or open a new listening socket.
Inspect the native records and v2 journal before independently approving
any new run. Native authorization, current assignment and project/worker
claim fencing remain authoritative on every request. The journal is a
single cooperative host-local fence, not a distributed queue,
cross-host lease, permanent daemon or proof of production readiness.

## Cross-host claim-next transaction contention guard

After current claim/read authorization and service-worker validation, the
claim-next transaction attempts a nonblocking PostgreSQL transaction advisory
lock keyed by the tenant, project and worker (not the caller's cohort).
Competing claim-next requests to the same database therefore cannot overlap
inside this guarded section, even if they originate from different hosts or
supply disjoint cohorts. Contention fails with the existing identifier-free
HTTP 409 inspection response; it is not idle and is never automatically retried.
The lock is released by commit, rollback or connection loss, including idle
transactions; there are no new schema objects or persistent lease records.
The stable, domain-separated SHA-256 key is truncated to a signed 64-bit
integer, so a theoretical collision conservatively rejects unrelated requests.

This is cooperative coordination inside PostgreSQL, not a cross-host process
lease: it does not hold a lock during cooldown or between requests. A serializable
snapshot can predate another transaction's commit; the durable project/worker
predicate and same-transaction claim revalidation remain essential, including
for known-ID or workflow claims. All opt-in guarded claim writes now take
the same advisory lock immediately before insertion; legacy factories with
the project fence disabled do not participate. Neither
the lock nor a successful claim authorizes dispatch. Independent databases,
noncooperating clients and ambiguous results still require existing safeguards
and operator inspection.

The required disposable PostgreSQL acceptance fixture exercises overlapping
claim-next transactions with independent restricted-role connections and
disjoint cohorts, checks unchanged persisted evidence and release on commit,
and retains the existing direct/workflow claim race. The supervised TLS fixture
also checks HTTP 409 during a held lock and successful idle after rollback.
SQL-shaped tests cover authorization ordering, key scope and malformed results;
they do not establish real PostgreSQL behavior.


## Unified guarded native claim contention

Direct task claims and workflow claim writes with the trusted project claim
fence enabled now take the same transaction advisory lock as guarded task
claim-next, after current admission binding validation and the serializable
project predicate, before any claim or audit insert. Workflow claim-next and
worker-step use this shared final write path; their separate read-only outbox
observations do not acquire a lock. Read-only handoff remains available under
contention. All three write paths return the existing sanitized conflict, not
idle or retry. Legacy callers with the fence disabled remain unchanged.

A workflow supervisor records a separate fixed
`project_worker_claim_contended` historical blocker; it is not proof of
an unresolved durable claim. Evidence-bound acknowledgement must reobserve
the whole project/worker predicate even when the current configuration omits
the strict flag. No observation proves the lock is still held, authorizes a
retry, or replaces the native claim/dispatch checks.

Required live PostgreSQL acceptance holds the same key from an independent
restricted-role connection and verifies direct and workflow acquisitions fail
without writes while handoff succeeds. Existing real parallel workflow,
mixed and direct races still observe both empty serializable predicates;
one commit and one advisory contention or SSI conflict are acceptable.
The TLS fixture checks the direct HTTP 409 during contention and verifies
the admitted state is unchanged. No persistent supervisor lease, migration,
automatic retry or dispatch is introduced.

## Task claim participation in the workflow supervisor guard

The trusted workflow supervisor has an optional [bounded-run cross-host guard](phase3-native-workflow-controlled-service.md#optional-cross-host-bounded-supervision-guard) using a distinct advisory lock. All task claim-next transactions and opt-in guarded direct task claims now take that same supervisor key after the existing per-claim transaction lock. Claim-next does this before cohort lookup or idle reporting; direct claims do it after current assignment and binding validation, before insertion. Contention is a sanitized HTTP 409, not idle or permission to retry. Malformed lock responses also fail closed.

The shared key is retained until the task transaction ends. Thus a protected workflow invocation blocks cooperating task claims across its entire bounded run, while an in-flight task claim prevents a protected workflow invocation from taking the key. The workflow's own final claim transaction takes only the per-claim key, so the supervisor does not deadlock itself. All existing authorization, serializable predicates, binding checks, read-only handoff, budget limits and dispatch boundaries remain unchanged.

The task poller uses its existing mTLS request and evidence-required journal; it does not receive a lock token or database credentials. A 409 terminates the entire supervised polling invocation and records inspection_required. Evidence-bound review observes current durable native records, not ownership or historical attribution of the advisory lock. Explicit review does not authorize replay; another request still has to acquire the key and pass native checks.

Required disposable PostgreSQL tests check both contention directions on independent connections, unchanged evidence, release and actual guarded workflow acquisition. The supervised TLS fixture checks HTTP 409, unchanged inventory, journal stop and evidence-bound acknowledgement only after current native inspection. This is task transaction participation, not a task-supervisor-wide lock held across cooldown, persistent lease, or deployment activation. Legacy unguarded direct callers and separately invoked workflow APIs do not participate.

## Bounded server-side guarded task batch

The existing explicit fenced workload listener additionally exposes
`POST /v1/projects/{project_id}/execution/claim-batch`. Its JSON body contains
the same ordered unique `task_ids` cohort (1–32), strict integer
`max_rounds` (1–3), and strict integer `interval_ms` (100–1000). The response
contains `state` (`poll_limit` or `claim_acquired`), `rounds`, `claim` and
`dispatch_enabled: false`. The human and non-opted-in listeners do not expose
the endpoint. No new capability, database grant, or client-supplied lock token
is introduced.

One dedicated read-only native transaction holds the shared supervision key
across all idle waits and rounds. Every round reauthorizes the service
principal and uses a separate serializable write transaction with the
existing per-claim lock and binding checks. The guard connection is probed
before rounds, before insertion and after each step. Only an idle result
allows another round; any conflict, malformed guard, persistence failure or
uncertain outcome terminates the batch. Claim acquisition returns immediately.
A disconnect or cancellation signals a cooperative stop; the 12-second
start window prevents starting later steps, but cannot forcibly cancel a
database transaction or guarantee a 12-second HTTP response. A disconnected
or failed caller must inspect native records; never infer absence or replay.

Required real PostgreSQL acceptance verifies contention from direct claims,
disjoint cohort polls and guarded workflow supervision during the batch's
idle wait, release and genuine claim acquisition with unchanged dispatch
state. The required TLS fixture exercises route visibility, identity,
strict bounds, contention, idle and claim responses.

## Evidence-pinned guarded batch client

The journaled poller and bounded task supervisor support explicit
`server_guarded_batch=True`. Construct the independently trusted
`TaskPollReviewScope` with the same flag, cohort, port and limits, then supply
its pin to the poller/supervisor. This binds the exact batch endpoint into
both scope digests; a legacy claim-next pin cannot authorize a batch client
or reconcile a guarded run. Existing pins and configuration remain valid
for the default claim-next mode. Guarded mode requires a v2 evidence journal,
1–3 rounds and an interval of 0.100–1.000 seconds exactly representable in
integer milliseconds. Each batch sends one bounded mTLS request with no
fallback or retry on a missing endpoint, conflict or malformed response.

The private launcher accepts its original strict version-1 configuration
unchanged. To opt in, set `"version": 2`, add the required boolean
`"server_guarded_batch": true`, select compatible limits and regenerate
the independently pinned scope. Version 2 also accepts explicit false for
legacy mode. Unknown fields and mismatched pins still fail closed; check
remains network-free. No journal migration or new database privileges.

A durable start precedes each HTTP batch. A wholly validated response
records the exact reported round count (idle limit must equal the requested
limit; a claim must be within the cohort and round bound). While an operation
is uncertain, the count is the requested maximum, an upper bound rather than
an observed number of completed server rounds; it never implies a claim
or absence of one. Native review of a guarded record labels this distinction
with `journal_rounds_authority`. A crash leaves a pending start; conflict,
lost response, cancellation or journal failure requires evidence review.
The supervisor starts another batch only after a durably recorded clean
idle limit, and may not restart while any pending record remains. A signal
requesting cooperative stop preserves an in-flight batch response and stops
further client batches; that bounded request may perform remaining server
rounds. Hard cancellation is uncertain and requires inspection.

Mock HTTP tests exercise exact endpoint and payload, pin mismatch, strict
response validation, upper-bound accounting, restart gating and launcher
compatibility. The required real TLS fixture exercises guarded idle and
claim batches, lock contention, wrong-mode review rejection and evidence
receipt after current native observation. The database guard is released
at the end of each server batch; cross-batch cooldown coordination,
durable leases, indefinite operation and production activation remain
outstanding.

## Bounded cross-batch native supervision

The same explicitly fenced workload listener now exposes
`POST /v1/projects/{project_id}/execution/claim-supervised`. It accepts
the claim-batch body plus strict integers `max_batches` (1–3) and
`cooldown_ms` (100–1000). The response has `state` (`batch_limit` or
`claim_acquired`), `rounds` (total successfully observed rounds),
`batches` (completed idle batches plus the final batch if a claim was
acquired), `claim`, and `dispatch_enabled: false`. A successful
`batch_limit` has exactly the requested batch and round counts. There
are at most nine rounds, and the same 12-second start window applies
across the entire request, not separately to each batch.

The server acquires one shared project/worker supervision guard after
authorization and retains it through both inter-round waits and
inter-batch cooldown. The per-round claim transactions stay independent,
repeat native authorization and the project fence, and check guard
liveness before any write. Only an entire clean idle batch advances
to the next batch; a claim, conflict, guard loss, disconnect, or
deadline prevents additional rounds. An in-flight transaction may
still complete; a failed or disconnected caller must inspect durable
native records instead of replaying. Existing single-batch and
single-poll response contracts, permissions and default listener
visibility remain unchanged.

Required disposable PostgreSQL acceptance verifies that a direct
claim, disjoint claim-next, batch, another server-supervised run and
guarded workflow supervisor all contend during the actual cooldown
between distinct transactions, with unchanged native records and
subsequent release. TLS acceptance covers strict bounds, workload-only
visibility, contention, idle completion and acquisition. No persistent
lease, new grant, migration, automatic dispatch or retry is introduced.
## Evidence-pinned cross-batch client

The journal-backed supervisor can explicitly select
`server_guarded_run=True` (mutually exclusive with
`server_guarded_batch=True`). The trusted `TaskPollReviewScope` must
bind this mode, the same cohort, port, round limit and interval and
the exact `max_batches` and `batch_interval_seconds`. Both intervals
must be exactly representable in integer milliseconds within the
server's bounds; the full round limit is at most nine. The new scope
fingerprint includes the supervised endpoint, both limits and both
intervals, so legacy and single-batch pins cannot access its review.

Use the original private configuration fields with `"version": 3`
and the required boolean `"server_guarded_run": true`, instead of
the version-2 single-batch flag. Set compatible max_batches and
batch_interval_seconds and regenerate the trusted review pin.
Versions 1 and 2 remain unchanged. Check remains network-free.

One durable journal start covers the entire multi-batch HTTP request.
The journal records a total round bound (rounds per batch times
batches); a fully validated idle limit is recorded as poll_limit and
a claim as claim_acquired. Returned batch and round counts must agree
mathematically, and an idle limit must equal the entire requested
bound. The existing v2 journal schema and native receipt review remain
in use, with an extra review check that the record's bound matches the
pinned run. A lost, invalid or denied response leaves inspection_required:
the supervisor's rounds and batches_started are conservative upper
bounds, not proof of execution, while batches_finished is zero.
A missing or interrupted terminal write leaves a pending record. No
additional request, fallback or automatic replay is permitted. A
cooperative stop preserves the bounded in-flight response; cancellation
requires review. The guard covers the entire server run and releases
after the response; it is not a durable process lease.

Mock tests cover exact routing/payload, pin separation, count consistency,
one durable record per request, pending restart gates and cancellation.
Required live TLS acceptance covers the v3 launcher, native contention,
wrong-mode review rejection, idle completion, claims and evidence receipts.
Durable distributed leases, indefinite operation and production activation
remain outstanding.

## Isolated durable supervisor lease candidate (v20)

The candidate module `platform_core/postgres_supervisor_lease_candidate.py`
defines an append-only PostgreSQL lease-event table scoped to tenant,
project and service worker. Its DDL is deliberately **not** included in
either supported migration chain. The API requires explicit isolated
candidate opt-in and is not connected to a listener, CLI, workflow claim
or production role inventory.

A fresh serializable transaction and the existing project/worker
supervision advisory lock protect each state change. Acquire and release
require no unresolved native claim. Each successful transition increments a
bounded generation; acquisition and renewal issue a new private random
token, and renewal/release reject stale fences. The 30-second deadline is
calculated from the database clock, not the caller. Clock rollback and
malformed latest records fail closed. Expiry never enables takeover:
a currently authorized independent human reviewer must explicitly consent
to recovery against the exact observed generation, and native unresolved
claims must already be reconciled. Inspection returns state, generation,
deadline and pending-claim status without the token. Recovery does not
acquire a new lease, authorize dispatch or replay work.

SQL-shaped unit tests cover lifecycle, exact expiry, pending claims,
revocation, scope and transaction failures. The disposable native
PostgreSQL fixture temporarily creates the table, grants only SELECT and
INSERT to the restricted execution role, exercises concurrent acquisition
and recovery with independent connections, checks unchanged native
evidence, and drops the table. No deployment grant is added.

This is the storage/lifecycle candidate, not an end-to-end distributed
execution fence. Existing native writers can still operate without it.
Before activation, review the migration/role and backup/restore contract,
bind every relevant native claim path to the current lease inside its
write transaction, and verify expiry, restart and cross-process failure
behavior under the final integrated profile. Indefinite operation and
automatic dispatch remain disabled.

## Isolated supervisor lease deployment and recovery rehearsal

The operator-only `postgres_supervisor_lease_profile` installs the
candidate on a disposable, exact v18 baseline with explicit isolated
and writer-fenced flags and the pinned candidate DDL digest. It uses
one owner transaction under the migration lock, verifies the existing
execution role and relation inventory, creates the table, removes PUBLIC
access and grants only SELECT/INSERT to that existing role. Excess
effective privileges, column grants, third-party grants, unexpected
relations, recovery/billing sidecars, quarantine and repeat installation
fail closed. The ordinary migration ledger stays at v18; no new
listener profile or production migration is enabled. The candidate's
v20 label is not a supported schema revision or billing migration.

The separate read-only restricted-role inspection confirms the entire
execution inventory plus the candidate table without ledger access.
Its private profile cannot grant privileges or start a native listener.

With writers independently fenced, an owner can capture a distinct
`LeaseRehearsalManifest`. It checks contiguous ordered history, exact
lease transitions, rotating fences and monotonic timestamps, rejecting
even expired unresolved leases. A keyed fingerprint binds the candidate
DDL, column/constraint definitions, server major and every baseline
and lease row. It never exports a plaintext fence. Verification against
an independently restored offline snapshot detects changed history,
schema evidence or rows, but does not release the restore or grant runtime
access. Legacy v18 backup verification explicitly rejects the lease table
rather than authenticating an incomplete inventory. No new archive format,
physical dump/restore command or production recovery activation is provided.

The disposable PostgreSQL gate exercises atomic setup, duplicate
installation rejection, excessive column privileges, expiry recovery,
legacy backup refusal and exact/mismatched logical checkpoint verification.
Unit tests cover malformed histories, nonterminal scopes, exact manifest
pins and prohibition of general grant/startup operations. Actual archive
round-trip and recovery-release integration remain separate work, as do
transaction-bound lease enforcement and indefinite operation.

## Encrypted supervisor lease archive and held restore rehearsal

`postgres_supervisor_lease_archive` adds a distinct authenticated
`UAIPLS01` format with separately derived encryption and checkpoint keys.
It accepts only an explicitly writer-fenced, owner-only isolated source,
with no competing database sessions, an exact v18 baseline plus the
candidate relation, and terminal lease histories. The PostgreSQL custom
archive includes the candidate table. Before and after the dump, a keyed
checkpoint binds all logical rows, the candidate DDL digest, stable catalog
definitions (including constraints, indexes and routines), PostgreSQL
major and the safe next audit sequence value. Drift prevents publication.
Temporary plaintext stays in private paths; the published archive is
encrypted, authenticated and never overwrites an existing file.

Restore authenticates and validates metadata before any target mutation,
requires a distinct empty owner-only target, and commits the existing
offline recovery hold before invoking pg_restore once. It rechecks the
hold, removes PUBLIC schema/table/sequence/routine access and rejects
unexpected nonowner grants; no source runtime grants are transferred.
After verifying the full checkpoint, the report explicitly denies runtime
grants and activation. Failed or ambiguous restores retain the hold;
no automatic retry, cleanup, release or activation exists.

`verify_held_lease_archive` reauthenticates the archive and independently
observes the same held target, exact logical/catalog/sequence checkpoint,
and restricted authority. The ordinary lease profile and legacy archive
APIs cannot treat a held lease restore as an enabled deployment. This
verification is a prerequisite for future recovery release review,
not authorization to remove the hold, resume supervision or replay work.

Unit tests cover authenticated round-trip orchestration, wrong keys,
tampered ciphertext, incompatible format and DDL pins, changed checkpoints
and interruption. The existing required hosted PostgreSQL archive rehearsal
now invokes real pg_dump/pg_restore on separate disposable owner-only
databases, verifies terminal rows and a nontrivial sequence checkpoint,
detects changed rows/sequence and tests interruption with a surviving hold.
Live CI verification, independently reviewed recovery release with
historical-scope barriers, native claim enforcement and production
activation remain separate gates.

## Isolated supervisor lease recovery release rehearsal

`postgres_supervisor_lease_release.release_lease_rehearsal` requires an
authenticated lease archive, a distinct owner-only restored target, an
independently migrated empty owner-only candidate reference on the same
PostgreSQL major, exact matching catalog checkpoint, explicit isolated
consent and independently identified operator and reviewer with evidence
digests for old-host fencing, external-effect reconciliation and identity/
credential rotation. Evidence shape and separation are verified; the
trusted operators remain responsible for the actual external records.

The archive checkpoint is compared again inside the target transaction
under the migration lock before any quarantine mutation. The existing
quarantine cancels unfinished intents, removes restored memberships,
denies historical project policies and disables old execution
configuration without fabricating outcomes. A keyed lease-specific
receipt binds source, target, reference, exact archive checkpoint and
review evidence. Permanent ALWAYS row/truncate guards cover all v18
project-scoped relations **and** the isolated supervisor lease history.
No historical lease is reissued or modified. The hold is removed only
after exact receipt, authority, guard inventory, logical history and
sequence verification; an independent postcommit read rechecks the
committed checkpoint. Transaction failure rolls back the release; an
uncertain commit or sequence drift requires offline inspection, not retry.

The candidate remains owner-only. No historical scopes are reopened,
CONNECT or runtime privileges are granted, and no listener or production
activation is allowed. Legacy v18 release validation rejects the extra
lease guard inventory. A fresh owner-only project key is distinct from
the permanently guarded restored keys; supported runtime activation and
lease enforcement on all native claim paths remain future gates.

Unit tests verify explicit consent, target-specific evidence binding,
mutation ordering and rollback on failed guard verification. The required
hosted archive rehearsal verifies reference rejection, preserved leases,
receipt and membership removal, historical INSERT/UPDATE/DELETE/TRUNCATE
denial, legacy release refusal, repeat release denial and a fresh owner-only
scope, without granting runtime privileges.

## Transaction-bound isolated supervisor lease claim fence

Trusted in-process candidate callers can explicitly construct
`PostgresExecutionAdmission` or `PostgresWorkflowScheduler` with
`require_project_claim_fence=True` and an exact
`isolated_lease_fence=SupervisorLeaseFence(...)`. The supported migration
chains and listener configuration are unchanged. Legacy callers do not
automatically adopt the candidate; deployment-wide enforcement and private
host/listener integration remain separate gates.

After native authorization, current admission/graph binding, and
project-wide claim exclusion, the common claim insert transaction holds
the existing project/worker supervision advisory key and checks the latest
lease generation, private token and database-clock expiry. A successful
claim appends a renewed lease event at the next generation in the same
transaction as the native claim, audit and transactional outbox event.
This write is essential: even if a serializable snapshot was taken before
a concurrent renewal and obtained the advisory key afterwards, both
transactions compete for the same next-generation primary key and the
stale writer cannot commit. Any failure rolls back both records; there
is no retry or dispatch. The returned `private_lease_fence` is a trusted
in-process object with a concealed token representation, not an HTTP or
journal field. The caller must adopt that rotated fence after a successful
commit, never assume it committed on an uncertain response.

Direct claim, ordered cohort, bounded batch/run and workflow claim,
claim-next and worker-step use the same final write path. Lease-mode
idle polls check expiry without extending the lease; bounded runs use
fresh transaction guards in each round rather than the separate
connection-long advisory guard, which cannot be combined with this
candidate. Existing workflow supervision guard explicitly refuses the
candidate mode. No automatic renewal between idle rounds, dispatch,
replay, new runtime permissions or indefinite operation is enabled.

SQL-shaped tests cover stale and expired fences, rotation, rollback and
workflow forwarding. Required disposable PostgreSQL acceptance pauses a
real serializable direct claim before the supervision lock, renews on
an independent connection, verifies rejection and unchanged native
records, then exercises a valid cohort and workflow worker claim with
rotated fences and terminal reconciliation.

## Mandatory isolated supervisor claim guard and private host

The isolated candidate DDL now installs an ALWAYS BEFORE INSERT row
trigger on the native execution claim table. Every native claim writer
(including legacy direct, cohort and workflow callers) must insert a
claim-specific renewed lease event first. The trigger matches the exact
tenant, project, worker and unique native claim ID, checks the preceding
active generation, token rotation, database clock and latest generation.
A unique optional claim ID on the lease event has a deferred foreign key
to the native claim. A renewal referencing an uncreated claim cannot
commit alone, and an existing claim ID cannot be reused. The transaction
still atomically commits native claim, audit, outbox and lease rotation;
ordinary lifecycle renewals carry no claim ID and confer no claim rights.

The isolated installer, restricted role inspection and offline checkpoint
verify the exact guard function and enabled trigger plus the binding
constraints. The DDL pin has changed: prior isolated candidate snapshots
and archives are not silently accepted under the new digest. The supported
v18/v19 migration chains and normal deployments are unchanged. The guard
does not replace native authorization or protect against a malicious
trusted database owner or direct credential holder fabricating records.

Trusted in-process `IsolatedSupervisorLeaseHost` pins the candidate digest
and one worker/project, verifies the restricted profile before explicit
acquisition, serializes host operations and adopts a returned successor
only after a successful claim/renewal. It removes private fence objects
from direct, cohort, bounded supervision and workflow receipts. Errors or
uncertain commits permanently stop that host and require inspection; there
is no automatic release, retry, recovery, dispatch or token persistence.

Required live PostgreSQL acceptance rejects legacy claims both without
and with an ordinary active lease, rejects a legacy workflow claim,
checks disabled-trigger detection, and exercises the private host
lifecycle. The existing stale snapshot and encrypted archive acceptance
remain required. Listener/CLI activation, final production role/migration
review, and indefinite operation remain outside this isolated implementation.

## Controlled isolated task-claim listener

The private `NativeIsolatedLeaseService` is an explicitly configured
single-use ASGI listener, bound to one service principal, one project and
1–32 ordered task IDs. A dedicated `NativeDeployment` requires
`isolated_lease=True`, the current exact candidate DDL digest, v18 and
exactly the execution role. It refuses v19/recovery activation and cannot
be used by ordinary native listener factories. The separate read-only
owner preflight verifies the ledger, catalog, guard and role inventory;
no owner connection is retained by the service. Restricted-role startup
and continuous readiness probes verify the lease profile. Each actual
application transaction rechecks the pinned TLS endpoint, session role,
recovery sidecars, quarantine, mandatory guard and candidate ACL.

The listener runs at most ten rounds at 0.1–2-second intervals under
the private lease host, with no automatic renewal. A fully confirmed
idle limit is the only path that releases its lease. A confirmed claim
stops the run with the lease retained, and a readiness loss, incomplete
shutdown or uncertain operation never attempts release, recovery or
retry. Startup and shutdown use the existing readiness gate; shutdown
drains in-flight database work rather than cancelling a potentially
committed claim. Durable lease history provides the cross-host restart
barrier even after native claim reconciliation. Actual database
authorization and claim constraints remain authoritative.

Only GET health and aggregate `/ops/lease-status` are exposed. The
trusted in-process report contains the claim receipt but not the lease
token; HTTP exposes neither identity nor claim metadata. The optional
programmatic listener preparation enforces one loopback Uvicorn
worker, TLS 1.3, private certificate/key files, no proxy headers and
mandatory lifespan. No HTTP mutation routes or docs are installed.
The operator must still separately verify owner preflight and fence
other writers on a disposable isolated target. This does not grant
production activation, provide a CLI config/launcher, enable ordinary
task/workflow listeners, recovery activation, or dispatch.

The required PostgreSQL fixture exercises actual verify-full runtime
connections, owner inspection, per-transaction disabled-trigger denial,
clean idle release, a real claim through the isolated ASGI lifespan, and
restart refusal after native reconciliation. The final unresolved
lease is deliberately retained in the disposable fixture and proves
offline checkpoint refusal.

## Private launcher and pinned isolated workflow listener

Use `python -m platform_core.native_isolated_lease_launcher check --config /private/config.json`
for read-only verification and `serve` for an explicitly authorized
single-use isolated listener. The version-one JSON config requires
`isolated: true`, `writers_fenced: true`, the exact current
`candidate_digest`, private database CA, loopback certificate/key, and
distinct restricted-role password files. It rejects ambient PostgreSQL
settings, duplicate/unknown fields, arbitrary profiles, mixed scopes,
invalid pins and unsafe file permissions. `check` prepares the TLS
listener without starting lifespan or acquiring a lease. The operator
must separately perform owner preflight and independently fence other
writers; the file assertions are not proof of isolation.

Task mode uses exactly the execution role and `task_ids` (1–32). Workflow
mode uses exactly the execution and outbox roles and a single `workflow`
object with `workflow_id` and exact content `digest`. Common fields:
`version`, `isolated`, `writers_fenced`, `candidate_digest`, `mode`
(`tasks` or `workflow`), `port`, `database`, `host`, `db_port`,
`db_ca`, `roles` (each with `role` and `password_file`), `certificate`,
`key`, `tenant`, `worker`, `project`, `max_rounds` (1–10),
`interval_seconds` (0.1–2), `monitor_interval` and `probe_deadline`.

The workflow deployment extends only the isolated inspection inventory:
the pre-existing outbox role receives no candidate lease privileges.
Its wrapper admits read-only transactions exclusively and checks the
exact guard, execution-role ACL and recovery sidecars; owner and execution
transactions additionally inspect quarantine. No extra grant or migration
is installed. The workflow listener delegates one pinned step at a time
to the private host, validates the graph receipt, and stops on the first
claim or completed workflow. A confirmed idle limit or clean completion
releases the lease; claims, readiness loss, mismatched receipts and
uncertain operations stop without retry or release. HTTP remains aggregate
status only; the CLI emits no private receipt or token.

The required real PostgreSQL fixture exercises workflow idle release,
claim-bound lease rotation, read-only outbox enforcement, excess grant
denial and restart refusal following native reconciliation. This remains
an isolated candidate, with no production activation, dispatch, automatic
recovery, indefinite polling or multi-workflow cohort activation.

## Bounded isolated multi-workflow cohort listener

The private launcher additionally accepts `mode: "workflow_cohort"`
and `workflows` instead of `workflow` or `task_ids`. Supply 1–32 unique
ordered workflow identities with their independently obtained exact content
digests; the shared tenant, service worker, project and execution/outbox
role inventory are unchanged. Example mode-specific configuration:

```json
{
  "mode": "workflow_cohort",
  "workflows": [
    {"workflow_id": "first", "digest": "sha256:REPLACE_WITH_64_HEX_DIGITS"},
    {"workflow_id": "second", "digest": "sha256:REPLACE_WITH_64_HEX_DIGITS"}
  ]
}
```

All other required launcher fields and private file checks remain the same.
In-process preparation accepts `workflow_pins` instead of `workflow_pin`.
The immutable ordered cohort is passed into the existing native scheduler
and checked in its initial observation, pending admission selection and
final claim write transaction. Already completed graphs remain in that
cohort. No new permission or admission is inferred from membership.

A round is one ordered sweep; the existing 1–10 round limit bounds the
run to at most 320 native steps. Each sweep rechecks all selected graphs,
including previously completed graphs, until one claim, inspection
barrier or failure stops the entire run. Only all-completed observations
in one sweep or a fully observed idle/completed round limit may release
the lease. The existing database-clock lease deadline is not extended
for larger cohorts; expiry fails closed, without automatic renewal or
retry. A stop between steps retains the lease. A claimed response ends
the run immediately and rotates the fence in the claim transaction.
Only the trusted process report includes the selected workflow ID and
digest with its claim; HTTP and CLI stay identifier-free.

The required disposable PostgreSQL fixture retains the single-pin idle
test and exercises an idle cohort followed by a claim on the later
admitted graph, exact lease generation and retained restart barrier.
Unit coverage checks invalid/mixed pins, full cohort forwarding, fence
rotation, stable sweep order, claim retention, receipt mismatch, stop,
completion and redaction. This is still isolated candidate operation:
no production activation, cross-project cohorts, automatic renewal,
unbounded polling, dispatch or recovery.

## Opt-in bounded idle lease renewal

The private launcher optionally accepts the JSON boolean
`"renew_between_rounds": true` (default false). The in-process service
accepts the same explicit flag. It applies to all three isolated modes
without changing their pins, roles, maximum 10 rounds or 0.1–2 second
delay. After a fully observed nonterminal idle/completed sweep and its
cooldown, if another round is authorized and no stop is requested, the
same single-use host rotates the current lease. At most nine idle
renewals can occur per invocation; there is no renewal within a sweep,
on the last round, after a claim, after full completion, or on a
partial or uncertain result.

The new `renew_idle` candidate operation uses a fresh serializable
transaction, current worker authorization, the existing shared
project/worker advisory lock, the exact current generation/token and
database-clock expiry, plus the project-wide pending-claim predicate
in the same transaction. It appends a non-claim renewal event and
rotates the private fence; any unresolved claim, expired or stale fence,
contention, revoked role or uncertain commit stops the run. No native
claim, dispatch consent, reservation, attempt or outbox acknowledgement
is created by renewal. The explicit existing lifecycle renewal remains
unchanged for trusted in-process callers.

The listener adopts the successor only after confirmed commit. When
opted in, aggregate HTTP status and the private report include
`idle_renewals` (confirmed rotations only); no generation, identity,
token or private receipt is exposed over HTTP. A stop during a renewal
drains the transaction and retains the lease without another round;
failure or invalid receipt leaves the state inspection-required with
no retry or release. Renewal does not extend an already expired lease
or enable takeover. The 30-second database-clock deadline still
applies even during a long sweep. No background heartbeat, indefinite
daemon, production activation, dispatch or automatic recovery is added.

The real disposable PostgreSQL fixture exercises a three-round task
idle run and a two-round ordered workflow cohort, exact lease generation
increments, unchanged native evidence, expiry and pending-claim renewal
denial. Unit tests cover the same transactional predicates, stale and
uncertain outcomes, private fence adoption, strict config opt-in,
stable order, default compatibility and cooperative stop.

## Private reviewed expired-lease recovery

The isolated operator can now preview an exact expired lease and explicitly
record its recovery without using the service listener. The separate module
`native_isolated_lease_recovery` is a private one-shot CLI, not an HTTP
endpoint. It requires a version-one private JSON file containing exactly:

```json
{
  "version": 1,
  "isolated": true,
  "writers_fenced": true,
  "candidate_digest": "REPLACE_WITH_CURRENT_CANDIDATE_DIGEST",
  "database": "isolated_database",
  "host": "db.example",
  "db_port": 5432,
  "db_ca": "/private/db-ca.pem",
  "execution_role": "restricted_execution_role",
  "password_file": "/private/execution-password",
  "tenant": "tenant-id",
  "reviewer": "human-reviewer-id",
  "worker": "service-worker-id",
  "project": "project-id"
}
```

The trusted operator independently confirms the exact isolated database,
application identity binding and writer fencing; the local config assertions
are not authentication or proof of fencing. The dedicated restricted
execution role is verified before use and on every actual transaction,
with verify-full PostgreSQL TLS and the existing guard/profile checks.
No owner role, outbox role, additional grants, ambient PostgreSQL settings,
service listener or schema change is required. The database revalidates
the human reviewer and service worker and existing recovery authorization
in the same transaction. Keep the config and credentials private.

```sh
python -m platform_core.native_isolated_lease_recovery preview --config /private/recovery.json
python -m platform_core.native_isolated_lease_recovery recover --config /private/recovery.json \
  --generation 1 --review-digest sha256:REPLACE_WITH_REVIEW_DIGEST --confirm-reviewed
```

Preview is read-only and returns the lease state, generation, expiry,
pending-claim flag, eligibility and a review digest only when expired with
no outstanding native claim. The digest binds the candidate, database and
role names, reviewer, exact tenant/project/worker and observed lease
fields, including a hash commitment to its private fence. It is neither
a credential nor proof of remote endpoint identity. The token, task IDs,
claim metadata and native outcomes are never returned. The operator must
resolve pending claims through the separately authorized native recovery
procedure, then obtain a fresh preview.

Confirmation acquires the shared scope lock in a fresh serializable write
transaction and recomputes the review, expiry, generation, current
authorization and pending-claim predicate. Only an exact matching eligible
review with explicit consent appends a recovery event. Replays and stale or
changed reviews fail closed. An uncertain response requires fresh independent
inspection, not retry. Recovery does not acquire a new lease, start a
listener, requeue work, resolve task outcomes, authorize dispatch or create
production activation. The existing explicit low-level recovery operation
is retained for compatibility.

Required real PostgreSQL acceptance tests the new guarded human review
against the expired fixture, wrong and replayed digest rejection,
unchanged preview and exact recovery generation before explicit
reacquisition. SQL-shaped tests cover authorization loss, pending claims,
stale snapshots, denied consent and rollback; launcher tests cover strict
private configuration, TLS pinning, identity separation and no implicit
confirmation.
