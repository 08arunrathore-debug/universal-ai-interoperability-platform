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
and role restrictions. The disposable real PostgreSQL gate verifies the
broker with an in-memory provider and mock HTTP transport. Existing live
Vault tests cover TLS/AppRole/KV separately; a combined real Vault/native
broker/live third-party acceptance test is still pending.
