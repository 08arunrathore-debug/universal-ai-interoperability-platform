# Native membership administration (partial)

Separate private TLS human-only listener and dedicated membership-admin
runtime profile on the reviewed v18 schema. No schema migration or
expansion of the existing project creation role. Use independently
provisioned account uaip-membership-admin, private service config,
dedicated OAuth audience and exact operator-approved administrator
mappings. Run separate owner/runtime preflight. Both project.manage and
membership.manage scopes are required, in addition to the base scope.
Administrators must be current unsuspended humans with live writer
membership and project.read access. No tenant selector in requests,
self-edit, tenant enrollment, admin grant or policy mutation.

GET /v1/admin/projects/{project}/memberships lists current memberships
with bounded pagination. GET /v1/admin/projects/{project}/memberships/{user}
returns role (null if absent) and revision. PUT to the latter accepts
exactly role, expected_role and expected_revision; roles viewer/writer
or null (revocation). Grants require pre-existing native subject
attributes, clearance no higher than the administrator, no suspension,
and explicit project policy permitting the subject and requested role.
Revocation can remove suspended or no-longer-eligible targets. No
creation of identities, roles beyond viewer/writer, or authentication
bindings. New projects start human-only; service grants require an
independently approved policy.

Revision is the latest append-only membership audit sequence (zero if
no managed event). Read before each mutation; both current role and
revision must match. This prevents stale and ABA changes made through
the service, including revoke/regrant. No-op updates do not create
events. Trusted out-of-band direct membership writes are not captured
by this revision scheme; operators must use the governed interface
for lifecycle changes. Serializable conflicts are surfaced rather than
retried. Mutations and audit share a transaction. The dedicated trusted
application role can read authorization and audit metadata, mutate
memberships and insert audit events only; it cannot edit project,
policy, identities or content. This is application-enforced scoping,
not database-level tenant isolation.

Future native access checks observe revocation; already disclosed data
and in-flight side effects cannot be recalled. No independent task
fencing or full identity deprovisioning in this slice. Administrator
allowlist remains operator-controlled and static until restart. Local
systemd example is not enabled; monitor inventory expansion is pending.
Required disposable PostgreSQL TLS fixture covers grant, read, promotion
to writer, suspension, revoke, regrant, stale/ABA conflicts, denied
cross-tenant/self/service/clearance grants, privilege checks and atomic
rollback. OAuth mocked; production installation unverified.

Next: native application lifecycle, explicit policy administration and
identity deprovisioning, durable admin grants, tenant enrollment and
management UI.
