# Native FinOps dashboard (partial)

Open `https://127.0.0.1:<human-task-port>/finops` on the existing
supervised human task TLS listener. Trust its configured certificate.
Enter the authorized project ID and operator-issued human task-service
token. The token needs the existing service audience and base scope,
task.read and task.usage.read; the live native task.read and audit.read
policy and writer membership are also required.

The page uses a separate same-origin GET path, /v1/finops/projects/{project_id}/usage,
which calls the same authorization and usage-summary implementation as the
native execution-usage API. The raw API contract is unchanged. The worker
listener has no browser routes. The management dashboard's existing
database role stays restricted and receives no new grants.

The page displays cumulative output allowance, reserved and remaining
tokens, reported completed output, unknown reservations and counts
and reserved allowances for each durable execution state.
All admissions retain reservations. Reported token counts are unverified
and billing status is explicitly not accounted. No provider invoices,
actual costs, prompt-token history or pricing are inferred.

Fixed HTML/CSS/JS assets have restrictive CSP, no-store, exact loopback
Host and Origin checks, and cross-site denial. The token remains only in
memory, and the previous report is cleared when the project or token
changes. In-flight responses cannot restore stale data after disconnect,
project selection change or token expiry. Requests are not automatically
retried or refreshed. No write controls or credential forwarding.
No new role, schema migration, dependency, listener or deployment.

The existing supervised TLS fixture covers browser assets, boundary and
scope denials, worker separation, GET-only behavior and equivalence with
the original usage API. Required Chromium acceptance exercises the real
rendered counters, denial, repeated loads and disconnect. CI results
establish verification; production SSO and cross-browser acceptance
remain separate. Provider billing reconciliation and durable prompt
usage remain outstanding.
