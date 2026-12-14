# Native identity deprovisioning (partial)

Dedicated private human TLS listener and v18 identity-admin runtime
profile. Provision a distinct non-root uaip-identity-admin account,
exact private config with only identity-admin, separate OAuth audience,
and explicit trusted tenant-wide suspension administrators (not the
ordinary user map). Independent owner and runtime preflight required.
Both project.manage and identity.manage plus base scope are required.
An active human administrator must have current writer and project.read
authority on the supplied audit anchor project, and target an existing
same-tenant principal of no higher clearance. Self-suspension denied.

GET /v1/admin/projects/{project}/identities/{user} returns suspension
state and event ID. POST to the same path plus /suspend requires exactly
{"consent":true}. This is tenant-wide, not project-only, including users
with no membership; the project is the explicit audit anchor. The
transaction inserts a durable suspension row and deletes all same-tenant
memberships, up to a reviewed bound of 1000, with audit records on anchor
and affected projects. No cross-tenant membership removal. Repeating an
already completed suspension returns its original state; a legacy
suspension with remaining memberships conflicts for operator review.
No automatic retry, restore endpoint, identity enrollment, policy change
or administrator grant. Existing attributes and historical records remain.

All native project authorization paths already check current principal
suspensions. Native task admission, claim and local dispatch check the
current requester, original reviewer, execution reviewer and worker;
brokered external actions similarly revalidate actors. The integration
fixture proves a previously admitted, claimed and consented task cannot
invoke the local provider after its requester is suspended. Existing
claims and outcome records are retained rather than rewritten; unresolved
attempts still need explicit recovery/quarantine. This does not cancel
in-flight I/O or undo effects after a last successful authorization check.
It is not a global external token revocation or SCIM directory integration.
Local certificate pins and external IdP aliases may remain; native access
denies their suspended principal, while certificate-only health probes
and non-native stores require independent operator revocation. No automatic
restoration. Any future rehire workflow must require fresh identities/grants
and prevent revival of old approvals.

The minimal trusted role reads authorization metadata, inserts suspensions
and audit events and removes memberships. It cannot remove suspension,
edit attributes, issue credentials or alter execution state. Scope is
application-enforced, not database RLS. Existing v18 recovery gate and
verified TLS startup remain in force. The illustrative unit is not enabled;
the original nine-listener monitor still needs expansion.

Required real PostgreSQL/TLS regression covers identity scope, tenant
isolation, explicit consent, self and clearance denial, atomic rollback,
idempotence, no-membership suspension, blocked regrant, and claimed
dispatch denial with zero provider calls. OAuth mocked; no live external
identity provider, production deployment or directory acceptance.
