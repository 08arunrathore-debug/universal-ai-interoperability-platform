# Native human task review dashboard

The existing supervised human task service now includes a same-origin
`/task-review` console alongside FinOps. Use the existing private TLS listener
and operator-provisioned short-lived human task-service access token. The
workload listener has no browser assets or review routes. No migration, new
role, OAuth scope, credential forwarding, paid provider call or live
deployment is introduced.

## Review workflow

1. Open `https://127.0.0.1:PORT/task-review` and supply an authorized project and
   token. Load a bounded page of accessible task intents; additional pages
   use native task keyset cursors.
2. Select a task to inspect its exact objective, requester, target agent,
   capabilities, pinned context IDs and decimal-string revision versions,
   output/time budget, intent status, revision, input binding and recorded
   intent events. The console does not retrieve context bodies; independently
   inspect the exact pinned revisions through the authorized content service.
   If the detail and history revisions disagree, review is refused until
   reloaded.
3. Select approve or reject, review the displayed values, explicitly confirm
   consent, then send one decision. Changing the selected decision clears
   consent. The console passes the reviewed revision and binding to the
   **existing** native CAS decision transaction; native current membership,
   DLP, scope and independent-human-reviewer rules remain authoritative.
   Stale revisions, self-approval and missing authorization cannot commit.
4. Re-load after a decision, error or interruption. Inspect recorded
   execution separately using the existing native attempt/outcome read
   endpoint. It displays only the observed state, deadline and verified
   stored result (untrusted content), not internal execution bindings or
   credentials. Missing execution records may mean no claim or unavailable
   access; they are not a proof of provider status.

Intent approval alone does **not** authorize admission, claim, local
dispatch or any external effect. The console contains no admission,
dispatch, recovery, cancellation-after-approval, worker or provider
controls. These remain separate explicit APIs and approval workflows.

## HTTP and browser boundary

The dedicated `/v1/task-review/projects/{project}/tasks` routes reuse the
same human API handlers, scopes and role checks. Read uses `task.read`;
decision requires `task.read` and `task.approve`. The extra review decision
body requires strict booleans and explicit `consent:true` along with the
same exact binding/revision; unknown fields fail validation. The original
native REST interfaces are unchanged.

The review namespace enforces literal loopback Host, same-origin checks,
cross-site denial and mandatory exact Origin for mutations. Fixed static
assets and API responses are no-store, with CSP, frame denial, nosniff and
no-referrer controls. Tokens remain in page memory, cleared on disconnect,
pagehide, replacement or authentication loss; no cookies, storage, redirects,
dynamic HTML or background polling. All task/result data is rendered as
literal text. A selection change aborts outstanding reads and discards stale
responses; interrupted mutations require a fresh review, never auto-retry.
No server-side claim of human UI interaction is made beyond the explicit
native authorization, CAS and consent fields.

## Evidence

- SQL-shaped HTTP tests cover strict fields, Host/Origin/scope denial,
  independent-reviewer rule, stale decisions, pagination, exact task
  detail, rejection and completed-result projection without bindings.
- Required supervised native PostgreSQL/TLS fixture exercises review
  API and workload-route denial for v18 and supported v19 deployments,
  including the actual native approval transaction and subsequent outcome.
- On v18, the required existing Chromium acceptance runs the actual page:
  select task, verify literal markup and pinned context, change decision
  to invalidate consent, approve exactly once and clear session state.

Local tests do not establish real external IdP deployment or production
browser accessibility. The CI integration must verify PostgreSQL and
Chromium. Native external-action review, knowledge workspace, admission/
dispatch administration UI, cross-browser and production acceptance remain
separate follow-up work.
