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
- /ops/workflow-status exposes only run-local aggregate status and counts, even after readiness closes. For a confirmed native claim fence conflict during a step it also returns a fixed `failure_blocker` code (`project_worker_claim_pending` or `native_claim_inspection_required`). No claims, IDs, digests or exception details.
- /ops/readiness-metrics is available only when explicitly configured with the existing durable probe-counter store.

The trusted in-process host may inspect `service.report()` for a completed run's claim metadata; the report is not durable or exposed over HTTP. PostgreSQL remains the durable authority. Restrict the monitoring routes at the network/proxy layer. This dedicated app has no dispatch, approval or scheduling HTTP routes. No automatic service deployment, public bind, provider call, new credentials, database migration or global concurrency fence is included.

## Disposable v19 compatibility rehearsal

The existing v19 task activation fixture now creates a pinned one-node workflow for its existing approved and admitted task. The controlled service uses actual verified TLS PostgreSQL execution/outbox roles to acquire the claim, then the existing independently consented task HTTP dispatch completes that same task with v19 durable usage accounting. A new service instance observes completion and closes readiness without another claim or provider call. The other v19 fixture project still exercises the original workload HTTP claim path. The service status endpoints are exercised in-process using ASGI transport; this is not a production network deployment test. No new task, reservation, measured usage row, or provider invocation is added.

## Disposable recovered v19 compatibility rehearsal

The signed recovery lifecycle reuses its fresh supervised task and reservation. The owner and both dedicated runtime profiles are verified against the existing activation; missing or incorrect activation prevents polling. A pin targeting a fenced historical project fails closed with no claim and unchanged historical admission, outbox and context row counts. The fresh pin acquires one claim, the separate mTLS task endpoint denies a replay and executes only after independent dispatch consent, and a separate supervisor observes completion. The existing v18 fixture continues to exercise the direct mTLS claim path. The disposable signed promotion profile list explicitly includes outbox; no production activation, production grants, extra usage records or provider calls are introduced.

## Operator-controlled private launcher

An explicit, single-process launcher now provides configuration-based startup:

```sh
python -m platform_core.native_workflow_launcher check --config /private/workflow.json
python -m platform_core.native_workflow_launcher serve --config /private/workflow.json
```

Use a trusted operator-owned mode-0700 directory with distinct existing mode-0600 files. The strict version-one JSON configuration requires:

- `version` (1), `port` (1024–65535), `host`, `db_port`, `database`, `db_ca` (absolute private file).
- `roles`: exactly `execution` and `outbox`, each an object with distinct `role` and absolute private `password_file`.
- `certificate` and `key`: private PEM files; certificate must be valid for 127.0.0.1.
- `tenant`, `worker`, `project`: one independently approved workload principal and project. `workflows`: 1–32 unique objects containing `workflow_id` and independently pinned `digest` (sha256: plus 64 lowercase hex characters).
- `max_rounds` (1–60), `interval_seconds` (0.1–60), `monitor_interval` (5–300 seconds), `probe_deadline` (5–60 seconds).
- `schema_version` (18 or 19); optional `recovery_activation` only for signed recovered v19 (64 lowercase hex characters).

Unknown fields, duplicate keys, nonprivate files, ambient PG* variables, and extra role profiles are rejected. The PostgreSQL connection uses verify-full TLS, a 5-second connect timeout, 15-second statement timeout and 5-second lock timeout. The listener binds only 127.0.0.1 with TLS 1.3, one worker and no reload/proxy headers. No OAuth enrollment, provider invocation, owner connection, migration or permission provisioning is performed.

`check` validates configuration, certificate/key and actual runtime roles without starting the lifespan, binding a socket or polling a workflow. It is not proof of pin eligibility; the authorized database step checks the pin on `serve`. `serve` must only be invoked after independent owner inspection and workload authorization. Status remains available locally after terminal readiness closure until the operator stops the process. Do not configure automatic process restarts. Inspect durable task/claim/outbox records and resolve uncertain outcomes before a new invocation; a process exit or readiness failure is not permission to replay. The shutdown grace is 60 seconds for HTTP requests; the supervisor still drains its active step through ASGI lifespan, so external termination deadlines must account for database work. Localhost access is not identity authentication: keep the status listener private and restrict access through the host/network.

The recovered v19 integration rehearsal starts this launcher on a disposable real loopback TLS listener after the existing independently authorized task completes. It checks the private status endpoint, terminal readiness, absence of private pin data and lack of another claim or provider call. No production service is started.

## Optional durable host-local run journal

The operator can select a separate, existing private file in the launcher JSON via `history_file` (absolute path, distinct from the configuration, credentials and certificates). Initialize an empty mode-0600 file in a mode-0700 operator-owned directory explicitly:

```sh
# Create the private empty file separately; never truncate an existing journal.
python -m platform_core.native_workflow_launcher init-history --journal /private/workflow-history.sqlite
python -m platform_core.native_workflow_launcher history --journal /private/workflow-history.sqlite
```

When a native step fails with a confirmed project or pinned-cohort claim fence conflict, the supervisor remains failed, closes readiness, and records the same allowlisted `failure_blocker` in the terminal journal counters when journaling is configured. Legacy history and other error counters are unchanged; the failure code is informational, not a claim identifier or proof that the blocker remains present. Generic transaction conflicts and other failures never receive a claim-fence code merely because of their exception text. The journal still requires explicit review; no automatic retry, restart, or acknowledgement is introduced.

The check command only reads an initialized journal. A guarded journal-backed `check` or launcher preparation rejects a pre-v4 journal before connecting to PostgreSQL; it does not inspect native operational gates, reserve a run or replace the locked startup recheck. After successful runtime readiness preflight, a run-start record must commit before any polling. A terminal record then stores a timestamp, fixed aggregate counters and outcome; only a correlation fingerprint of the target and pin configuration is persisted. No raw workflow IDs, claim IDs, model output, credentials, error text or signed recovery token are written. The status route exposes only an optional aggregate journal status, not the run history. If terminal recording fails, the in-memory report is preserved, readiness closes and journal status is `unconfirmed`; the CLI reports failure after the process stops. A start without a terminal record means **unknown or still active**, not a successful execution.

An unresolved start, claim-acquired, inspection-required or failed run blocks another run using the same journal. A local POSIX advisory lock prevents acknowledgement while a cooperating supervisor holds that journal. After stopping the prior process, inspect the durable PostgreSQL task, claims, attempts and outbox records against the original trusted pin configuration, and resolve any uncertain outcomes through the existing authorized operations. Prefer the evidence-bound review command below. If the original trusted native evidence is inaccessible and independently authorized inspection has been completed, the legacy manual attestation remains available for matching local runs **without a recorded claim-conflict blocker or strict project-fence launch policy**:

```sh
python -m platform_core.native_workflow_launcher acknowledge --journal /private/workflow-history.sqlite --run-id RUN_ID --confirm-inspected
```

Acknowledgement records the review time but does not change the previous state, certify success, release a claim, grant access or authorize dispatch. It neither retries nor resumes execution. The next run is independently configured and still subject to the normal database authorization fences. Never acknowledge a still-active process; never delete an unresolved journal to bypass review. A local advisory lock is not a global database concurrency fence and does not protect against other journal files, malicious local processes or noncooperating writers. Use a trusted local filesystem, maintain private backups and monitor disk usage; history returns at most the 100 most recent records without pruning. No new PostgreSQL grants, schema migrations or production activation are involved.

## Read-only reconciliation against current PostgreSQL evidence

For an exact recorded run, use its original trusted launcher configuration (including the initialized history file) and local run ID:

```sh
python -m platform_core.native_workflow_launcher reconcile --config /private/workflow.json --run-id RUN_ID
```

This command does not prepare or bind the listener, enter its lifespan, poll a worker, acknowledge the journal, dispatch, or write to PostgreSQL. It requires an exact match of the original deployment and ordered workflow-pin scope fingerprint before any PostgreSQL connection, and holds the cooperative journal lock while inspecting. A still-active journal cannot be reviewed. Runtime role and activation checks, service subject eligibility, task/context authorization, exact graph digest verification and recovery gates still apply. A missing, changed or inaccessible record or admission notification fails the command; it does not return a partial success.

The private JSON output reports the recorded journal state, current per-pin task state counts, unique task count across overlapping graphs, currently assigned admissions and claim states (including expired and unknown outcomes even when the graph is cancelled or closed), and verified admission notifications. It uses the existing execution role in a serializable read-only snapshot, then the distinct outbox role in a separate read-only snapshot to verify immutable admission notifications. It neither consumes nor acknowledges delivery events and does not report lease tokens or claim identifiers. A successful comparison means only that current evidence was observed; the two snapshots are not an atomic cross-role snapshot. Other authorized activity can change state, and shared task records cannot attribute a claim or result to a particular past supervisor invocation. A completed local observation may no longer match the current graph; missing claim evidence is not proof of absence of historical work. Every report requires operator review and never authorizes replay, recovery or automatic acknowledgement. Use native human recovery operations for any additional authorized inspection or resolution.


### Evidence-bound operator review receipts

New journals use local schema version 2. Existing version 1 journals remain readable and usable with their original manual attestation for runs without a recorded claim-conflict blocker or strict project-fence launch policy. Stop the supervisor, back up the private journal, and explicitly upgrade a version 1 file before requesting a review receipt:

```sh
python -m platform_core.native_workflow_launcher upgrade-history --journal /private/workflow-history.sqlite
```

The upgrade holds the journal lock and preserves existing records and pending reviews. Reconciliation returns a `review_digest` binding the run, scope, local state and observed native task, claim, attempt, outcome and notification identities. Read and independently assess the report; resolve nonterminal claims via the authorized native operations. To attest the matching current evidence:

```sh
python -m platform_core.native_workflow_launcher acknowledge-reviewed --config /private/workflow.json --run-id RUN_ID --review-digest REVIEW_DIGEST --confirm-inspected
```

The command revalidates runtime authorization and scope, and re-observes evidence under the local journal lock. If the evidence changed, access fails, or an assigned claim is still claimed, started or expired, it refuses to acknowledge. An unknown terminal outcome still requires independent human assessment and is not permission to retry. A receipt and the acknowledgement timestamp commit together in SQLite; failure does not clear the pending review. The prior outcome is unchanged. History shows the receipt for evidence-bound review and null for legacy manual acknowledgements in version 2. Journal inventory validation first checks every run record across supported local versions, including identifiers, scope fingerprints, canonical timezone-aware timestamps, eligible acknowledgement states and bounded aggregate terminal counters. Unexpected or duplicate JSON fields, invalid counter types or totals, and inconsistent started/terminal records fail closed before history output, startup, preflight or review; started records can legitimately retain null counters, including after an external inspection. Clock ordering is not inferred across observation sources. Journal inventory validation also checks every stored review receipt, even outside the history page, for an existing eligible run, matching scope and acknowledgement timestamp, bounded digest and canonical timezone-aware timestamps. Version 3 and later also validate all startup receipt linkage, digests and observation timestamps before native inspection. Acknowledged v4 guarded runs must retain their evidence-bound review receipt; a missing receipt blocks subsequent starts, history and review. Legacy records without a guarded policy may legitimately have no receipt. These checks detect incomplete or inconsistent evidence, not coordinated local tampering or removal of optional evidence. No provider or execution dispatch is called.

When a run records an allowlisted runtime `failure_blocker`, reconciliation includes that historical code and binds it into the review digest. A changed code invalidates an earlier review digest; malformed stored blocker evidence fails before native access. Legacy records without a blocker retain their digest contract. The historical code does not prove a current blocker or grant permission to replay. A recorded project-wide conflict or project claim contention requires fresh project/worker claim evidence in both reconciliation and evidence-bound acknowledgement, even when the current strict flag is omitted or false. A recorded pinned-cohort conflict alone does not expand legacy review scope. All recorded conflict codes require evidence-bound acknowledgement; the manual command refuses them regardless of journal version, even after native resolution. For v1, explicitly upgrade before recording the receipt. Invalid blocker counters also prevent manual acknowledgement. Earlier acknowledgements are not retroactively changed.

The digest is a correlation fingerprint, not a signature, authenticated operator identity, historical attribution or global database fence. The execution and outbox snapshots remain separate; other authorized activity may change the database after inspection. A review receipt attests matching observed evidence and explicit operator consent, not proof of success or permission to replay. No new PostgreSQL grants, migrations, or production activation are required.


## Read-only operational launch preflight

For a journal-backed configuration, before an independently authorized start:

```sh
python -m platform_core.native_workflow_launcher preflight --config /private/workflow.json
```

Unlike the existing transport/configuration `check`, this command inspects the exact pinned native graph, task visibility, worker eligibility, runtime roles and recovery fences. It checks the certificate and requires an initialized private journal. The cooperative journal lock is held throughout; an active journal fails, and a pending review returns a blocked report before connecting to PostgreSQL. Otherwise it reads the same authorized execution and immutable admission notification evidence as reconciliation, and checks the existing native worker inspection barrier for every pin. Closed graphs and assigned claims requiring inspection return explicit aggregate blockers and a nonzero exit. A missing notification, invalid pin or revoked access fails closed without a partial success report.

The JSON report contains counts and fixed blocker codes, not task or claim identities. A passing preflight means these particular gates were clear at observation time, not that a task is currently ready, an execution grant exists, or a launch is authorized. It does not reserve the journal, bind a listener, poll, consume outbox events, start a claim, or change any record. Native authorization, claim fencing and local start checks remain authoritative during every actual invocation. Separate read-only execution/outbox snapshots and cooperating host-local locking are not a global transaction or cross-host lock. No production activation or new database grants are needed.

### Optional enforced startup observation

Set `"require_operational_preflight": true` in the private launcher configuration with an initialized `history_file` to require the same native evidence at actual ASGI startup. The default is false for compatibility with existing launchers; the standalone preflight remains read-only. A strict start checks pending local review first, then reads the authorized native graph, immutable notifications and inspection barriers while holding the same cooperative journal lock that is retained for the run. It commits the start record only after those checks pass, before polling. A blocked or unavailable observation releases the lock, leaves no new run record and prevents readiness and polling. The existing startup runtime role probe still runs first. The check command does not run this startup observation or write a journal record.

This is an additional fail-closed local startup gate, not authorization to execute. It does not make the separate execution/outbox snapshots atomic or prevent other hosts or noncooperating processes from changing PostgreSQL after observation. Existing database transaction authorization and claim fencing remain mandatory. Allow adequate startup time for bounded native reads; no new grants, provider calls or automatic retries are introduced. The disposable recovered v19 TLS launcher rehearsal explicitly enables this option.

### Optional matching inspected evidence

The standalone operational preflight includes a `preflight_digest` when native evidence is available. After independently reviewing a passing report, the operator may set `"expected_preflight_digest": "<64 lowercase hexadecimal characters>"` in the trusted private configuration alongside `"require_operational_preflight": true`. Startup re-observes the evidence under the same journal lock and refuses to record a run or poll if the digest is absent or different. Existing configurations without an expected digest retain their previous behavior. Blocked observations cannot authorize a start even if their digest matches. Pending journal review still blocks before native inspection.

The digest binds deployment and ordered pin scope, exact observed task, admission, claim, attempt, outcome and notification records, and blockers, not just aggregate counts. Clock-only changes do not alter the digest unless the observed state changes. After any mismatch, run preflight again and independently inspect the resulting evidence before manually updating the configuration. Never automatically copy a new digest to bypass review. This is a private correlation fingerprint, not authentication, a signature, a global lock, a complete database snapshot, or authority to dispatch/replay; independent runtime authorization remains mandatory. No extra grants or provider calls are introduced. The disposable recovered v19 TLS launcher rehearsal uses the inspected digest at startup.

### Optional durable startup observation receipts (local journal v3)

Version 2 remains the initialization default. Stop the supervisor, back up the private journal, and explicitly upgrade an existing v2 journal to v3:

```sh
python -m platform_core.native_workflow_launcher upgrade-history --journal /private/workflow-history.sqlite --target-version 3
```

A v1 journal must first be upgraded to v2 using the existing command. Upgrades are locked, transactional and preserve existing runs and review receipts; they do not reconstruct missing startup evidence.

With a v3 journal, an enforced operational startup records a minimal receipt (exact observed preflight digest, optional matching expected digest, execution observation timestamp and run/scope linkage) in the same SQLite transaction as the start record. Missing/malformed evidence or receipt write failure leaves no new run and prevents polling. Even abrupt termination after that transaction preserves both the receipt and pending-run review. Legacy non-strict starts have no receipt; existing v1/v2 operation remains unchanged. The clock is the native execution snapshot time, not proof of an atomic execution/outbox snapshot.

The private `history` and `reconcile` outputs show `startup_receipt` (null for runs without a recorded observation); the public-facing status route remains aggregate-only. Evidence-bound review incorporates a recorded receipt into the review digest; legacy runs retain their existing digest contract even after upgrading. The original outcome and previous review receipts remain unchanged. The receipt is only a host-local observation, not authenticated approval, historical attribution, execution authorization, continuous verification, or a global fence. It is not a tamper-proof audit log. No PostgreSQL schema, grants, paid provider calls or production deployment are introduced. The disposable recovered v19 launcher rehearsal upgrades to v3 and verifies the observation survives startup and reconciliation.

### Multi-pin claim inspection boundary

The supervisor passes its complete ordered pin cohort to every worker step, including pins observed completed earlier in the same run. Before polling an admission notification, the execution role revalidates each exact graph, its owner and worker authorization, closure and any assigned claim requiring inspection. Inspection in another pin ends the run and identifies the actual affected pin only in the trusted in-process report. Status counters remain redacted.

Guarded claim-next repeats the complete exact cohort authorization, closure
and inspection checks in its fresh read-only polling snapshot, before candidate
selection or outbox access, even if the selected graph is idle. A changed
cohort fails closed rather than returning an idle result. Pending-claim
remains a read-only observation without this internal cohort option.

After outbox observation and before committing a new claim, the final serializable execution transaction reopens every pinned graph and rechecks its inspection barrier. A changed/closed/inaccessible graph or competing claim in any member fails closed; no automatic retry, new reservation or dispatch occurs. This narrows the race window and protects cooperating calls with the same authorized cohort; it does not create a persistent cross-host fence or prevent independent task APIs and workers using different cohorts from acting. The normal unguarded claim-next API behavior is unchanged. The fresh v19 TLS rehearsal checks two exact graphs sharing the existing approved task and observes its claim through the second pin without a duplicate claim or provider call. Separate-task, pre-poll and post-outbox race tests exercise the guard with the SQL-shaped fixture. The live claim-race fixture also verifies cohort rejection before outbox access with the project fence disabled.

### Optional project/worker single-in-flight claim fence

Set `"require_project_claim_fence": true` in the trusted private launcher
configuration (or the corresponding explicit host service/scheduler constructor
option). It defaults to false for existing deployments; every existing pin,
authorization, inspection, consent and recovery check remains mandatory.

In addition to the pinned cohort inspection, a guarded scheduler checks for
any durable claim assigned to the same tenant, project and worker that has no
matching completed or unknown terminal outcome. The check happens after current
graph and service authorization, before outbox polling, and again inside the
same serializable transaction as acquisition of a new claim. It returns only
an identifier-free conflict for an unpinned claim; the worker/supervisor stops
without retry, and the operator must inspect the existing native records.
All guarded claim writes take the same nonblocking transaction advisory lock
(see [unified contention](phase3-native-task-claim-next.md#unified-guarded-native-claim-contention))
after validation and before insertion. Between cooperating guarded claim transactions, PostgreSQL's serializable
predicate reads prevent both disjoint pins from observing an empty scope and
committing a new claim. No process-local mutex, new table, owner credentials,
or grants are required. A committed claim remains a barrier across restarts
and expired claims remain blocked until independently authorized native
resolution records a terminal outcome. A terminal unknown outside the cohort
is not a nonterminal claim; it never authorizes replay of that task, and
unknown claims in a pinned graph still require inspection.

The standalone and enforced startup preflight honor the same option and
report only the boolean `project_claim_pending` and the fixed blocker
`project_worker_claim_pending`. The strict preflight digest binds this
additional gate and differs from a legacy pin-only digest even if both pass.
The journal identity and detailed reconciliation evidence remain pin-bound.
With the strict flag enabled, `reconcile` also reports the identifier-free
`project_claim_pending` boolean, and binds that observation and flag into the
review digest. `acknowledge-reviewed` re-reads it under the journal review lock
and refuses acknowledgement while any project/worker claim is nonterminal,
even if no pinned task is involved. Expiry does not clear this blocker; an
independent native operator must resolve it. A matching legacy pin-only digest
cannot be used for a strict review, even when the predicate is clear. Legacy
configuration for runs without a recorded project-wide conflict or strict
launch policy remains unchanged. When journaling is enabled, a new guarded
run requires local journal schema v4 and atomically records
`project_claim_fence_required: true` in a separate run-policy row before the
first poll, with or without operational preflight. The policy is separate from
terminal counters and is visible in private history. A started run still has
no terminal counters. Stop the supervisor, back up the journal and apply the
explicit sequential upgrades up to v4 (from v2, use `upgrade-history --journal
/private/workflow-history.sqlite --target-version 3`, then repeat with
`--target-version 4`). A guarded launch with an older journal refuses to start;
strict read-only preflight reports `journal_policy_upgrade_required` without native access until the upgrade is complete.
The marker survives an interrupted process or failed terminal write; it is
included in private reconciliation and its review digest. Both the recorded
launch policy and a validated historical `project_worker_claim_pending` code
require project-wide evidence regardless of the current configuration.
Manual acknowledgement refuses a pending run with either recorded claim
conflict or strict launch policy (v1 requires upgrade for review receipts).
Existing records without the marker are not backfilled. The marker is not a
tamper-proof record or authority to launch, and does not constrain an
independent journal or future configuration. Older executables refuse the v4
journal inventory; never downgrade a guarded journal. Every v4 journal
inventory verification checks all stored policy rows for an existing matching
run, valid scope fingerprint and fixed true flag, including rows outside the
bounded history view. Orphaned or mismatched policy rows fail closed before
native preflight/review or local acknowledgement; journal connections enforce
SQLite foreign keys. These checks detect inconsistent existing rows, not
arbitrary deletion or coordinated tampering in an untrusted local file.
Restore only from independently verified private backups and investigate
inconsistencies rather than editing a policy to clear review. No PostgreSQL schema
change is needed. Previously inspected weaker digests must be refreshed; the
historical outcome remains unchanged.
Use authorized native task interfaces for separate review of unpinned records.
Neither a passing preflight nor a terminal outcome is execution authorization.

The fence applies only to cooperating claim callers that explicitly enable it
using the same PostgreSQL database. Trusted host code may also construct
`PostgresExecutionAdmission(database, require_project_claim_fence=True)` for
direct native task claims, using the same restricted execution role. The
shared predicate is checked after normal task authorization and admission
binding validation, inside the serializable claim transaction. It defaults
to false. The trusted task and workflow scheduler HTTP app factories also
accept `require_project_claim_fence=True`; enable it consistently on all
cooperating workload listeners. The supervised mTLS task-worker launcher also
accepts this optional boolean in its trusted private JSON configuration;
the human task launcher rejects it. This is host configuration, never a request
field. The guarded task claim and workflow claim, claim-next and worker-step
routes preserve existing authentication and sanitized conflict behavior.
Guarded `claim-next` checks the project predicate after current graph and
workload authorization but before candidate selection or outbox access; even
an idle graph fails closed while an unrelated claim is unresolved. The final
serializable claim transaction independently rechecks the predicate.
Pending-claim is a read-only observation, not an admission or claim guarantee. An unresolved direct claim blocks a cooperating workflow scheduler,
and an unresolved workflow claim blocks a cooperating direct admission
service. It is not a database-wide uniqueness constraint, a global worker
pool or a fence for different projects/workers or older unguarded callers. A noncooperating
caller can still acquire a claim outside this protocol; run all cooperating
workflow services with consistent reviewed configuration. No automatic
acknowledgement, retry, dispatch, additional provider usage, migration or
production activation is introduced. SQL-shaped regression tests simulate
a disjoint-cohort claim racing the separate outbox observation, and the
required disposable native task scenario checks a blocked disjoint graph and
subsequent clearance against actual PostgreSQL roles. The recovered v19 TLS
launcher rehearsal enables the strict gate and verifies the bound observation.

### Required simultaneous PostgreSQL claim-race acceptance

The disposable v18, fresh v19 TLS and activated recovered v19 TLS native
runtime-role gates provision a separate fixture project with two distinct
immutable one-node graphs, independently reviewed admissions, an initial
reservation of 32 fixture output tokens and no provider or dispatch integration. Two guarded schedulers use separate actual
PostgreSQL connections and admission notification reads. A bounded test-only
barrier pauses both serializable write transactions after the genuine empty
project/worker predicate read, before either can insert a claim. The test
requires different PostgreSQL backend PIDs, the restricted execution role,
exactly one committed claim and one advisory-contention or serialization conflict, with no retry.

An owner read-only inventory verifies that the losing transaction leaves no
claim, audit event or outbox event; both existing reservations are unchanged
and there are no attempts, dispatch consents, delivery leases or receipts.
A fresh guarded scheduler must then reject the disjoint losing graph, even
after real claim expiry. Only explicit human quarantine through the existing
native attempt role clears the nonterminal barrier. The original graph still
requires inspection of its terminal unknown outcome, while an independently
admitted disjoint graph may acquire its own claim. Both original disposable claims are quarantined. The fixture also verifies an
independently admitted task assigned to another worker in the same project,
the same worker in another project, and an independently authorized principal
with identical worker and project IDs in another tenant. Each unrelated scope
can acquire its own claim without clearing or mutating the original scope;
explicit quarantine clears only its own nonterminal predicate. The same
fixture additionally exercises reciprocal blocking between a direct native
claim and a workflow claim, followed by explicit quarantine and clearance,
with exactly one claim audit and outbox event per direct acquisition. No
execution or provider result is fabricated. The disposable v18 task HTTP
fixture also checks actual authenticated task and workflow routes reject a
disjoint admitted task while a workflow claim is unresolved, then verifies
direct claim clearance after independent completion and quarantine without
extra dispatch.

A second, mixed race uses two further independently reviewed admissions in
the same disposable project after prior claims are quarantined. One caller
uses the guarded direct admission service and the other uses the guarded
workflow scheduler, including its separate immutable outbox notification
read. Both real write transactions must observe the empty shared predicate
on different serializable connections before proceeding. Exactly one commits;
the other receives an advisory-contention or serialization conflict without a claim, audit or outbox
write. The losing path remains fenced after expiry; explicit human quarantine
permits its independently admitted claim, which is also quarantined. The
fixture verifies exact claim, audit and event deltas and no dispatch or
reservation changes during acquisition. This is exercised in v18 and both
v19 TLS lifecycle gates.

A third race uses two additional reviewed direct task admissions, with
independent guarded execution service instances and no workflow graph or
notification access on either acquisition path. The same bounded barrier
observes both genuine empty predicate reads on distinct serializable
restricted-role connections (TLS in v19). Exactly one commits and one
advisory-contention or serialization conflict leaves no durable claim, audit or outbox write.
A fresh direct service must reject the losing task before and after expiry
until explicit human quarantine, then acquire and quarantine that task.
Exact claim, audit, outbox and reservation inventories and zero dispatch
artifacts are required in all three lifecycle gates.

This exercises the cooperating protocol under actual simultaneous transactions,
not a database-wide exclusion guarantee or multi-host production load trial.
The v19 race fixtures additionally verify TLS on the competing connections;
the recovered fixture retains the signed activation requirement and uses fresh,
nonhistorical project scopes. Successful hosted CI is required before treating
the acceptance as observed evidence.

### Optional cross-host bounded supervision guard

An operator may add `"require_cross_host_supervision": true` to the private
workflow launcher configuration. This requires `"require_project_claim_fence":
true`, an initialized local journal explicitly upgraded to v4, and the existing
restricted execution/outbox roles. The default remains false; there is no new
HTTP activation or authorization field. The local configuration check does not
take a live guard or start a run. A bounded supervisor invocation holds it across the run; guarded task writes also use the same key for their transaction lifetime.

Before the first step, the supervisor validates the complete ordered graph
cohort and current workload claim/read/outbox authorization in a separate
read-only serializable execution-role transaction. It then tries a nonblocking
advisory transaction lock scoped to the authorized tenant/project/worker,
independent of pin set, in a distinct namespace from the existing per-claim
lock. This transaction stays open across the bounded invocation, including
between-round waits. Its retained connection is probed immediately before
and after each native worker step. The lock is released on commit, rollback or
connection closure; the guarded invocation never waits for another holder or
retries automatically. No owner credentials, new grant, migration or table is
needed.

Contention before any step records `project_supervisor_contended`; an invalid
lock response or failed connection probe records `project_supervisor_guard_lost`.
Both are historical identifier-free blockers, not evidence of a current lock
or durable claim. The local journal refuses manual acknowledgement and requires
fresh project-wide native evidence even when the current strict flag is omitted.
An uncertain in-flight step is not reported as a clean acquisition or idle;
inspect native records and the journal. A connection/transaction failure during
guard setup or teardown also fails closed. No execution or dispatch is enabled.

This is a cooperative, database-connected **bounded-run guard**, not a persistent
lease, TTL renewal/fencing token, or guarantee of uninterrupted exclusivity
under network loss. A lost guard can release while a separate claim transaction
is in flight; the existing per-claim lock and serializable native predicate
remain authoritative. Every step still reauthorizes against a fresh snapshot.
The dedicated read-only transaction retains a connection and snapshot for the
run, so deployment connection and idle-transaction limits must be reviewed;
a timeout stops the run rather than silently acquiring another guard. Keep
bounds conservative. The operator must enable this option consistently on
participating workflow supervisors; unguarded workflow APIs and other databases
do not participate. [Guarded task claims](phase3-native-task-claim-next.md#task-claim-participation-in-the-workflow-supervisor-guard)
now cooperate for the lifetime of their claim transactions, not across client cooldowns.

Required disposable PostgreSQL acceptance holds a real restricted-role guard
over one graph, verifies a disjoint-pinned supervisor fails before its first
step, verifies guarded task claims contend in both directions and the protected
workflow can acquire its own claim, and verifies release and unchanged native
records for the rejected operations. Unit tests cover guard lifetime across waits, connection probe
loss, startup config, journal blocker counters and native review. Durable
cross-host leases, task-poller-wide coordination across cooldowns, indefinitely
running daemons and production activation remain outstanding.
