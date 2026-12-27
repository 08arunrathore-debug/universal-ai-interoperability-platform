# Native execution admission and dispatch review

The existing supervised human task-service listener now serves
`https://127.0.0.1:<configured-port>/execution-review`. No new role, grant,
migration, model provider, or workload identity configuration is required.
The existing workload listener never mounts this console.

## Workflow

1. Enter a human task-service token and project ID, then discover a visible task
   through the [execution inventory](phase3-native-execution-inventory.md) or enter
   a known task ID (intent approval remains in the separate task review console). Inspect
   the approved objective, capabilities, token/runtime limits, exact pinned
   context references and intent binding.
2. Enter the assigned service worker ID. Review the native admission preview:
   reviewed intent, deployment and model revisions/digest, provenance receipt
   where configured, binding, current cumulative allowance and reserved/remaining
   output tokens. Explicitly confirm. The native admission transaction checks
   the same independent reviewer, worker, deployment, predecessors and budget
   again; it reserves output allowance exactly once without enabling dispatch.
3. The assigned workload retrieves the recorded admission through the
   [authorized handoff](phase3-native-execution-handoff.md) and explicitly
   claims it over mTLS. Retrieve the assigned claim (or enter its known ID)
   to review the native dispatch preview: assigned worker,
   model/digest, profile, output limit, input size, payload hash, exact
   dispatch binding and deadline, plus permitted predecessor-result metadata.
   The preview does not expose the prompt or predecessor-result contents.
   Review pinned inputs separately in the authorized content service.
4. Explicitly confirm the exact dispatch binding. Native checks revalidate
   the assigned reviewer, claim, deadline, deployment, policy, and payload,
   and store one consent. The assigned workload retrieves the exact binding
   through the authorized handoff and explicitly invokes the existing run.
   Only that separate workload can run inference.
5. Inspect recorded execution status and sanitized untrusted outcome.

The console performs no claim, inference, recovery, automatic retries,
or automatic polling. Authorized artifact retrieval does not approve or
execute. Duplicate/stale consent and exhausted allowances
are rejected by the native stores. The browser renders integers as exact
decimal strings where needed and all data as literal text. Changing inputs
invalidates the review; changing project/task or disconnect clears the
displayed data, and an interrupted request requires fresh inspection. Exact
loopback Host and same-origin mutation headers, no-store, CSP and in-memory
bearer authorization match the existing private consoles.

## Verification and limits

SQL-shaped HTTP tests exercise both consent stages, binding mismatches,
scope and independent-reviewer checks, origin/host isolation, duplicate
consent, pending intent denial, worker-only controls and zero attempts or
outcomes caused by browser approvals. The real supervised PostgreSQL/TLS
fixture uses one Chromium session for both approvals around the separate
mTLS claim, verifies no inference before consent, then runs once with the
existing mocked local client. The direct API fixture retains its v19 and
recovery scenarios. Cross-browser, production and live provider acceptance,
and autonomous scheduling remain separate work. The opt-in [bounded claim-next
operation](phase3-native-task-claim-next.md) supports an explicit assigned-worker
cohort without starting dispatch. The execution inventory and separate
[worker recovery console](phase3-native-worker-recovery-console.md) provide
recorded discovery and explicit quarantine.
