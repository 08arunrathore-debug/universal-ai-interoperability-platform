# Native execution inventory

The human task-service listener exposes bounded project-scoped discovery of
recorded task and execution state, including tasks not yet admitted. The
existing /execution-review browser can browse and select a task before its
separate inspection and bound admission/dispatch decisions.

## API

- GET /v1/projects/{project_id}/execution-inventory?limit=25&after=...
- Same-origin console alias: GET /v1/execution-review/projects/{project_id}/tasks.
- Human task-service audience, platform.access, task.read and current native
  project/subject authorization are required. Neither route exists on the
  workload listener. No grants, schema, provider or dispatch changes.
- An items/next_cursor page contains only task_id, intent_status,
  execution_status, reserved_output_tokens and deadline (null before a
  claim). The cursor is the last returned visible task ID; no global counts,
  objective, result, context reference, worker identifier, claim ID,
  credential or admission/dispatch binding is exposed.
- Limit is 1–50, default 25. In one read-only serializable transaction,
  scan ordered tenant/project task IDs; one extra visible item determines
  whether another page exists. Scan at most 256 candidate IDs (one extra
  detects overflow), returning sanitized 503 if a complete page cannot be
  established. Pages are separate current snapshots, not one persistent
  snapshot or unbounded search.
- Each candidate uses native task visibility and integrity checks, including
  current label, pinned context authorization and DLP. Verify recorded
  admission binding against the immutable approved task revision, budget
  cap, identities and recorded deployment binding, then reuse exact claim,
  attempt and outcome integrity/DLP checks. An inaccessible task or result
  is omitted, including from cursors; encountered record corruption fails
  the page. No current deployment/worker readiness claim is made.

## State semantics

Intent status is reported separately (approval, approved or cancelled).
Execution status is not_admitted, admitted, claimed, started, expired,
completed or unknown. The clock is sampled once per page. Expiry never
reopens an execution, and unknown retains its reserved output allowance.
An approved or admitted task does not imply execution is authorized now;
an independently bound native consent and separately authenticated
workload are still required. Cancelled intent can retain historical
execution records. This inventory is not provider usage, billing,
automatic handoff, execution or recovery authority.

## Browser

Browse executions using a project and short-lived human token; optionally
advance the visible cursor and select an ID. Selection only transfers
the task ID into the independent known-task inspection form. It clears
previous worker/claim entries and review state. Edits to project/token,
failed requests, successful consent and disconnect invalidate the page.
Text-only rendering, same-origin HTTPS loopback, no-store, CSP and
in-memory bearer handling match the existing review console.

## Verification

SQL-shaped tests cover the entire recorded lifecycle, pagination, current
classification and historical DLP, suspension, role and scope denial, scan
overflow, corrupt admission/outcome detection and retained reservations.
Required disposable real PostgreSQL/TLS supervised fixtures additionally
check unadmitted, admitted, claimed and completed states on their supported
profiles, worker route denial and response projection. Chromium selects a
task from the inventory before the existing two-consent workflow. Hosted
CI must pass to establish real-service and browser evidence. Automated
handoff, production acceptance and cross-browser/accessibility remain
separate work.
