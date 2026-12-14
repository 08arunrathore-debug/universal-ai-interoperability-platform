# Native project administration — initial slice (partial)

New opt-in native project administration uses the reviewed v18 schema and
an independently provisioned ProjectAdminRuntimeRole. No migration, schema
change, owner credentials or automatic activation. Use a dedicated non-root
uaip-project-admin account, separate private service JSON and distinct
OAuth client/audience. Follow the existing native owner and runtime preflight
and certificate provisioning procedure. The roles object must contain exactly
project-admin with its own restricted database login/password file.

All identities in this dedicated service configuration are explicit
operator-approved tenant administrator grants; never copy the ordinary
content listener identity map. Each request also needs project.manage and
the base OAuth scope; a current native human principal with clearance
and no suspension is checked inside the same serializable transaction.
Neither token tenant claims nor caller-provided tenant fields select a tenant.
The allowlist is static until controlled restart; live suspension and token
revocation still deny requests. It is not an editable database administrator
registry. No new tenant/user enrollment, admin grant API or self-escalation.

Endpoints:
- GET /v1/admin/capabilities: verify current authority.
- GET /v1/admin/projects: bounded membership- and policy-filtered project list.
- POST /v1/admin/projects: exact project_id and integer classification (0–3).
  New project only, caller clearance must suffice. Atomically insert project,
  creator writer membership, revision-1 human-only policy, and project.create
  audit metadata. Duplicate IDs in the same tenant conflict; same name in
  another tenant remains separate. No existing-project membership changes.

The initial policy allows normal viewer/writer operations subject to current
authorization and classification, but only human subjects. Service enrollment
requires a later reviewed policy and membership workflow. Existing project
policy/identity data is not changed. The role has INSERT only on projects,
memberships, project_access_policies and audit_events, SELECT on required
authorization/discovery tables, no content/credential access and no UPDATE,
DELETE, DDL or grants. This is a trusted application role, not DB-level
tenant isolation; direct arbitrary SQL as that role is outside the trust model.
Recovery holds and runtime grant checks remain mandatory.

The separate illustrative systemd unit serves loopback TLS 1.3 and latches
readiness closed on failed periodic verification. No production install
or monitor inventory change; the original nine-service monitor does not
yet include this new administration listener. Required disposable
PostgreSQL TLS integration tests scope/identity/suspension, same-ID tenant
isolation, role privileges, classification, duplicate denial, atomic audit
rollback and actual HTTPS provisioning. Mocked OAuth, not a live IdP.

Next slices: native existing membership management, durable administrator
grant/revocation, policy updates, application lifecycle, deprovisioning,
tenant enrollment and unified admin UI. Production acceptance remains open.
