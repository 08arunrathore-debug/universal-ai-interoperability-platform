# Native application status console (first dashboard mutation slice)

The read-only dashboard remains unchanged in authority. It now directs
operators to /application-console on the separately provisioned native
application administration TLS listener. Copy the exact project and
application IDs from inventory; open the configured service origin
independently. No automatic cross-origin navigation, token forwarding,
credential exchange, additional role grants or mutation proxy.

The supervised application administration launcher exposes fixed HTML,
CSS and JS at /application-console and /application-console-assets.
An operator-issued short-lived bearer token must match the application
administration audience and have base, project.manage, application.manage
and application.console.manage scopes. This is not a login/token issuer.
The browser keeps the token in JS memory only, clears the input, resets
on disconnect/401/pagehide, and ignores stale responses. No cookies,
persistent storage, third-party assets or dynamic HTML. Exact loopback
Host and Origin boundary, including mandatory same-origin Origin for
mutation; CSP, no-store, frame denial and nosniff. No CORS opt-in.

GET /v1/application-console/projects/{project}/applications/{application}
returns only application ID, kind, transport, status, connection state and
revision as decimal string (preserving full bigint precision). The UI
shows the current status, exact target and proposed opposite status.
Explicit checkbox and confirm click submit PUT .../status with exact
status, expected_status, expected_revision (string), and consent=true.
Server rejects no-op, invalid revision, missing consent, wrong scope or
origin. The existing PostgresApplicationAdministration performs live
administrator/project checks, status/revision CAS and atomic audit.
No automatic retry, no changes before confirmation. Existing API callers
remain compatible and continue to use their existing status endpoint.
The consent route is not a cryptographically signed browser attestation
or two-person approval; independent review continues to be required for
policy expansion through its separate service. No policy expansion
route is exposed by this console.

Only application enable/disable is included. Bound private knowledge
access changes through existing authorization; not global OAuth revocation
or cancellation of ongoing work. A lost response or interrupted request
does not prove rollback; review current state before retrying.
The dashboard retains read-only grants, and no schema migration, service
installation or additional paid dependencies are introduced. Browser
scope must be provisioned explicitly by the operator. No production
activation. Real TLS fixture checks static assets, origin, scope,
explicit consent, stale revision denial, and live private namespace
access after console changes. Full browser automation, unified SSO,
membership/project/policy mutation UI and independent approval UI remain
future work.
