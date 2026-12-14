# Native application lifecycle administration (partial)

Dedicated private human TLS listener and restricted application-admin v18
runtime profile. Provision a separate non-root uaip-application-admin
account, exact private service config with only application-admin role,
independent OAuth audience and approved administrator mappings. Use
existing separate owner/runtime preflight. Requests require project.manage
and application.manage in addition to platform.access, current human
administrator eligibility, live project writer and application.read/write
authorization. No owner credentials, schema migration or automatic activation.

GET/POST /v1/admin/projects/{project}/applications lists/registers.
GET /v1/admin/projects/{project}/applications/{application} inspects.
PUT /v1/admin/projects/{project}/applications/{application}/status
takes exactly status, expected_status, expected_revision.

Registration takes name (bounded and DLP checked), client_kind and
transport only. Server-generated ID, immutable descriptor, disabled by
default. No endpoint, token, credential, provider invocation, identity
or namespace provisioning. Separate explicit enable required. Enabling
does not attest a live connection. Status and latest managed audit
sequence are compared transactionally, including disable/re-enable ABA;
zero means legacy unmanaged history. Audit and writes commit together.
No-op status changes do not append events. Direct out-of-band SQL edits
are not revision-tracked; use governed lifecycle operations.

Disabled application denies its bound private namespace via existing
live authorization and removes that application from scoped service
discovery. Re-enabling makes existing eligible private grants usable
again, not new grants. Application disable is not general token
revocation, membership revocation or global workload suspension; other
project/shared operations may still be independently authorized.
Previously disclosed data cannot be recalled. Full identity deprovisioning
and application check-in/host attestation remain separate tasks.

The trusted runtime role can read authorization metadata, read/insert/
update application inventory and append/read audit metadata. It cannot
mutate identities, memberships, policy or namespaces, access credentials
or content, or delete entries. Table-level UPDATE is restricted by
application code to status only; direct SQL compromise is outside this
trust boundary. Tenant isolation is application-enforced, not RLS.
The existing nine-listener monitor is unchanged.

Required disposable real PostgreSQL/TLS tests cover role privileges,
rollback, registration, explicit enable/disable, tenant and scope
denials, live bound-namespace access and stale revision conflicts.
OAuth mocked, no real AI service activated. Native application
activity/attestation, durable admin grants, identity deprovisioning,
policy administration, dashboard and production deployment remain open.
