# Native PostgreSQL connector credential broker (partial)

Migration 17 adds scoped credential configuration and one append-only
credential-use record per action. Only references and version metadata
are stored; no secret bytes are persisted. ConnectorCredentialAdmin is a
trusted schema-owner interface. It provisions one fixed connector kind per
project and performs CAS rotation or disable. A new revision changes the
configuration digest, fencing old approvals. Reconfigure workers with the
new descriptor and obtain fresh approval for new actions. Existing roles
deny these tables; CredentialActionRuntimeRole reads configuration and
appends use records and ordinary action lifecycle/audit records.

PostgresBrokeredActions uses the existing fixed-destination GitHub and n8n
connector classes, including the existing egress controls. Providers must
be trusted, operator configured and validate references (VaultKVProvider
implements this contract). No provider calls until the exact independent
approval and assigned worker claim are committed. Provider version must
match the configured version. After retrieval, current authorization,
credential revision and claim are checked again and a single bounded
credential authorization is recorded. Local use expires within 30 seconds
and never outlives the claim or provider expiry. Authorization is repeated
before sending and before storing a result. No replay after ambiguity.
Credentials are not returned to callers or stored in results. Narrow
connector response schemas and DLP apply. A rotation cannot recall an
already-sent remote effect or invalidate the actual provider token;
operators must also revoke/rotate remotely. No claim recovery retry.
The provider configuration itself is trusted and must not change under
the same identity without coordinated rotation. No distributed secret
lease issuance, token exchange, live third-party mutations, post-approval
cancel endpoint, remote reconciliation or public transport integration.

Fixtures exercise provider reads, pinned versions, rotation before/during
execution, approved GitHub HTTP request construction, no secret persistence
and role restrictions. The disposable real PostgreSQL gate verifies the broker with an in-memory
provider and mock HTTP transport, and now requires a second combined
real Vault TLS/AppRole/KV and native PostgreSQL broker exercise. Live
third-party acceptance remains pending.


## Combined disposable integration gate

The mandatory PostgreSQL integration job also acquires the existing
checksum-pinned Vault binary and enables `UAI_TEST_POSTGRES_LIVE_VAULT=1`.
The native persistence suite uses its dedicated restricted broker role,
real version-18 PostgreSQL database and a temporary loopback-only Vault
development server with a generated CA and short-lived AppRole credentials.
The shared fixture is also used by the separate Vault renewal test.
The combined exercise runs after the backup/restore fixture so its extra
action records do not change the recovery baseline counts.

The regression requires:

- No secret retrieval or credential-use record before independent approval.
- Successful native claim, Vault authentication, pinned KV version and
  connector completion, with a durable revision/version-bound use record.
- Rejection of a changed Vault version before a connector request.
- CAS rotation of the native binding, rejection of stale approvals and
  successful fresh approval with the new version.
- Revocation of the actual cached Vault token, rejection of its subsequent
  use, and successful fresh AppRole authentication for a separately
  approved action after credential replacement.
- An injected lost connector acknowledgement retains the unresolved
  claim and prevents replay. No automatic retry or inferred external
  outcome occurs.
- No tested connector token, revoked/current Vault token or replacement
  SecretID in the native logical row inventory.

The business connector uses an explicit HTTP mock transport. It checks the
fixed URL and expected bearer credential but does not contact GitHub or
create an external issue. The actual Vault requests use verified TLS and
a restricted loopback network. No repository secrets or paid services
are required. The temporary Vault process is terminated on exit. The
separate Vault job continues to exercise real short-lived token renewal.

This adds an executable integration gate, not proof of a successful CI
run until that run completes. Production Vault deployment, external
credential revocation at its actual issuer, dynamic secret leases, remote
broker workload identities, and authorized live business effects still
require independent acceptance. Logical row inspection is not a scan of
database physical pages, WAL, process memory or external logging.
