# Automated identity deprovisioning

`Deprovisioner` is a trusted integration bound to one exact issuer and tenant. Suspending a known subject resolves its local principal from the existing identity map; no tenant/user authority is accepted from an event body. One SQLite write transaction:

- blocks the tenant-local principal, including cached principal snapshots;
- revokes every issuer/subject alias for that principal in the tenant;
- removes all project memberships and tenant administrator access;
- cancels approval/queued/running text tasks and invalidates their claims;
- releases unstarted task cost reservations and retains running outcomes as unknown;
- cancels unstarted executable actions and fences running ones as unknown;
- records lifecycle metadata, scoped audit events and task outbox transitions.

An event ID is payload-bound and idempotent. Audit failure rolls back the entire change. Another tenant's identically named user is unaffected. Running providers or external systems may already have produced effects; suspension prevents result publication and further local claims, but is not an instantaneous remote process kill or provider-token revocation mechanism. Investigate unknown outcomes rather than retrying them automatically.

Membership, identity restoration and administrator grant paths reject suspended principals. Accepted tasks/actions stay canceled/unknown after a later rehire, so stale workers cannot resume them simply because membership returns.

## Restricted SCIM disable profile

The optional integration follows the [SCIM PATCH format](https://www.rfc-editor.org/rfc/rfc7644.html#section-3.5.2), limited to reading known users and replacing `active` with `false`. It does not implement complete SCIM provisioning, user discovery/filtering, Groups, bulk operations, user creation/deletion or automatic reactivation. It must not be advertised as a generally conformant SCIM provider without those additional capabilities and client acceptance testing.

Add both fields to the private enterprise settings:

```json
{
  "deprovision_tenant": "TENANT_ID",
  "deprovision_secret_env": "UAIP_SCIM_SECRET"
}
```

Supply a distinct private random Bearer integration credential through that environment reference. It authorizes lifecycle administration only within the configured issuer/tenant. The enterprise server mounts:

- `GET /identity-lifecycle/scim/v2/Users/{known-subject}`
- `PATCH /identity-lifecycle/scim/v2/Users/{known-subject}`

Use HTTPS through the configured canonical ingress; no unauthenticated discovery is exposed. Send `Authorization: Bearer <integration-credential>`, `Content-Type: application/scim+json` and optionally a stable `X-Request-ID` for retry deduplication. A request without an event ID receives a new server ID and may produce another audit record while leaving the already-suspended state unchanged.

```json
{
  "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
  "Operations": [{"op": "replace", "path": "active", "value": false}]
}
```

The equivalent single-operation `value: {"active": false}` without a path is supported. Enable/role/identity changes and multiple operations are rejected. Duplicate JSON fields, multiple authorization/event headers and bodies over 16 KiB fail closed. The credential is not an end-user access token and is never persisted in the database or responses.

## Explicit operator restoration

```sh
.venv/bin/python -m platform_core.deprovisioning restore-user \
  --db /PRIVATE/hub.sqlite --issuer https://identity.example.com/realms/company \
  --tenant TENANT_ID --user USER_ID
```

This private administrative command removes only the suspension. Restore the original identity binding and selected roles separately using trusted identity administration. It does not re-enable every historical grant, restore administrator access or resume work. A verified rehire policy and authorization are operator responsibilities.

Tests cover alias/role/admin revocation, tenant isolation, queued/running task accounting, outbox transitions, stale result fencing, cached principals, running actions across restoration, audit rollback, integration authentication, restricted PATCH behavior and the configured enterprise server denying a previously issued token after suspension. A real enterprise directory/IdP provisioning integration and upstream token revocation remain unverified.
