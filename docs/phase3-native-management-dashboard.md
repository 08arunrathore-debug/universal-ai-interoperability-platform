# Native management dashboard (initial read-only slice)

Separate private loopback TLS listener, reviewed v18 management-dashboard
runtime role and dedicated service account/configuration. Use a distinct
OAuth client/audience and approved human administrator mappings. Owner
and runtime preflight and periodic readiness checks remain required.
Role inventory grants SELECT on authorization, application and audit
metadata only; no sequence usage, content/credential tables or mutation
privileges. A transaction wrapper additionally rejects writes/migrations.

Open https://127.0.0.1:<port>/dashboard after independently provisioning
the service and trusting the configured certificate. The fixed public
HTML/CSS/JS contain no data or credentials. Supply an operator-issued
short-lived token for this audience. All data endpoints require the
base scope, dashboard.read and project.manage, plus the existing section
scopes (membership.manage, application.manage, policy.manage, dlp.manage).
The same live native administrator/project authorization is reused.
Project, member and application lists support bounded keyset pages.
Application inventory omits names/free-form descriptions and never
claims a connected host. Policy and DLP show current revision/configuration.
Sections fail independently; denied sections do not receive data.

Browser assets use same-origin GET requests, no cookies, local/session
storage, inline scripts or dynamic HTML. Token kept only in JS memory,
cleared on disconnect/pagehide/401; pending requests are aborted and
stale selection responses ignored. Exact loopback Host and Origin
checks, CSP, frame denial, nosniff and no-store are applied.
This is not an SSO/login/token issuance system; operator token handling
and browser trust remain necessary. The server does not proxy tokens
to administration services. No mutation, approval, execution, identity
management or policy expansion controls; task/action/knowledge views,
operational metrics, durable sessions, independently reviewed browser
acceptance and unified management mutations are later slices.
No production deployment or monitor inventory expansion.

Tests assert read-only privileges and browser asset security contract.
Required disposable PostgreSQL/TLS fixture exercises actual listener,
scope separation, live authorization, paging, no mutation routes and
suspension denial. OAuth mocked; HTTP contract tests are not full browser
automation or accessibility certification.
