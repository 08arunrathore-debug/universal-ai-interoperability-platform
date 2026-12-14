# Native project and membership administration consoles (partial)

Separate same-origin browser consoles on the existing supervised project
and membership administration TLS listeners. The read-only dashboard
links by documented path only; no cross-service token forwarding,
new database role, permission expansion or schema migration.

Open /project-console on the project listener using its own audience
token with platform.access, project.manage and project.console.manage.
GET /v1/project-console/capabilities verifies current human operator
authority and returns the authenticated tenant. Review the exact new
project ID, classification, initial creator writer and human-only
policy. POST /v1/project-console/projects requires project_id,
classification, expected_tenant and consent=true. Expected tenant
is a comparison against the authenticated identity, never a selector.
Existing creation transaction enforces clearance, uniqueness, initial
membership/policy and audit. Duplicate creation conflicts; there is
no reservation or automatic retry.

Open /membership-console on the membership listener with its own
audience token plus platform.access, project.manage, membership.manage
and membership.console.manage. GET /v1/membership-console/projects/
{project}/memberships/{user} reads current role and exact decimal-string
revision, scoped to the authenticated tenant. Absent membership does
not attest identity existence. PUT to the same path requires role,
expected_role, expected_revision (decimal string), expected_tenant and
consent=true. Explicit viewer/writer grant, promotion, demotion or
revocation; no-op denied. The existing membership transaction rechecks
actor, target eligibility, suspension, clearance, policy, and role/revision
CAS; audit is atomic. No self edits, identity enrollment or tenant
selection. Existing API contracts stay unchanged. Revocation applies
to subsequent authorization, not previously disclosed/in-flight effects.

Fixed same-origin assets with CSP, no-store, exact Host/Origin checks
(including required same-origin mutation Origin), no cookies or persistent
token storage, no dynamic HTML. Tokens are held only in page memory and
cleared on disconnect/401/pagehide. Changing input invalidates the
review; request interruption requires current-state verification, not
automatic replay. Consent is explicit but not cryptographic attestation
or independent two-person approval. Operator-issued tokens and TLS
trust are required. Real TLS/PostgreSQL fixtures cover scopes, origin,
consent, tenant mismatch, stale revision, duplicate creation and live
membership grants/revocation; unit tests cover bigint precision.
No production activation or full browser automation. Policy and
independent approval console remains next.
