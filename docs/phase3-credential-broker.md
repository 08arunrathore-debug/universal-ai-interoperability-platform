# Approved-action credential broker and Vault KV v2

The trusted worker now has a centralized credential-reference broker. It does not expose a public token vending/exchange API. A [restricted approved-action OAuth exchange provider](phase3-oauth-exchange.md) now complements Vault-backed acquisition; this is not a general delegated-token service.

## Authority and data flow

The operator binds a credential ID to a tenant, project, action kind, provider ID and secret reference. Only references and binding revisions are stored in SQLite. `ApprovedActions` supplies an immutable execution context derived from its own successful running claim; clients cannot provide this context through the action API.

Before resolving a credential, the broker checks current project write access, suspension state, requester identity, running action revision/payload hash, enabled binding and matching action kind. It reads the referenced secret asynchronously, then rechecks authority and binding revision. A disabled/rotated binding or suspended principal fails before the connector effect. The connector is validated and authority checked again immediately before its request.

`BrokeredConnector` delivers the secret only to an operator-configured trusted connector factory. It is not included in model input, command arguments, action payloads/results or audit records. Recognized secrets are rejected as reference values, and provider-specific reference validation can narrow paths further. Credential/material representations omit secret values, and connector results that contain the actual credential are rejected. The existing GitHub/n8n handlers return bounded metadata rather than arbitrary upstream bodies.

Broker authorization lasts at most 30 seconds and is tied to the running action/binding revision. This is **not** the underlying provider token's lifetime or a provider-side revocation mechanism. A request already sent can still finish after a racing revocation. Unknown remote outcomes remain unknown and are not automatically retried. Host/worker administrators remain trusted; Python/SQLite access is not a workload identity boundary.

## Vault KV v2 provider

`VaultKVProvider` follows the documented [KV v2 read-secret API](https://developer.hashicorp.com/vault/api-docs/secret/kv/kv-v2#read-secret-version). Configure an explicit HTTPS origin, mount, private Vault access token and fixed key prefix. The provider reads the latest version of a secret containing a `token` field. Paths outside the configured prefix, traversal/encoded path segments, destroyed/deleted versions, invalid credential material and malformed versions fail closed.

Requests use verified HTTPS, no inherited proxies, no redirects/retries, a five-second total deadline and a 64 KiB response cap. Encoded responses are rejected. The Vault access token stays in provider memory. `replace_token` reloads a rotated Vault authorization token without persisting or returning it; a read crossing a reload is rejected. Each action fetches the latest KV version rather than reusing a cached secret. Operator CAS rotation of a binding invalidates unused broker authorizations.

Example trusted worker wiring (obtain private tokens through your service manager/Vault authentication integration):

```python
provider = VaultKVProvider("https://vault.example", "secret", vault_token, prefix="uaip")
broker = CredentialBroker(store, {"vault": provider})
# One-time operator provisioning, not an HTTP/user operation:
broker.provision("tenant", "project", "github", "github.create", "vault", "uaip/project/github")
handler = BrokeredConnector(
    broker, "github", GitHubConnector.validate,
    lambda token: GitHubConnector("owner/repository", token),
)
actions = ApprovedActions(store, {("tenant", "project", "github.create"): handler})
```

Use a least-privilege Vault policy and connector credential for each project. The broker never writes Vault secrets or rotates a GitHub/n8n token at its upstream issuer. Configure those rotation jobs separately, publish the new KV version, and revoke the old provider token after handling in-flight work. Vault dynamic-secret leases, hardware-backed storage and remote authenticated broker workloads remain outstanding. AppRole login/renewal is implemented below.

## Evidence

Four fixture integration tests cover approval-before-secret-resolution, real broker/connector wiring, fresh KV versions across actions, no plaintext token persistence, binding rotation during fetch, stale/forged execution contexts, current membership, invalid/deleted secret versions, path confinement and Vault authorization reload races. Existing connector/action suites also pass. The original fixture checks do not establish external controls; the real temporary Vault evidence below now covers local AppRole renewal, Vault-token revocation and KV rotation. Production and connector-issuer deployments remain unverified.

## AppRole authentication lifecycle

`VaultAppRoleSession` supplies lazy AppRole login and self-renewal to `VaultKVProvider`. Configure one HTTPS origin, auth mount, role ID and SecretID through trusted process startup. The session serializes concurrent logins, reuses only an unexpired local authorization, and renews on demand after 75% of its conservative lifetime. No background schedule is installed. Nonrenewable or expired authorizations require a fresh AppRole login. Failed/ambiguous renewal invalidates local cached state and fails the current request; no hidden fallback or retry occurs in that request.

```python
from platform_core.vault_session import VaultAppRoleSession
session = VaultAppRoleSession("https://vault.example", role_id, secret_id)
provider = VaultKVProvider("https://vault.example", "secret", session=session, prefix="uaip")
# Explicit operator rotation; old local/in-flight authorizations become invalid:
session.replace_credentials(new_role_id, new_secret_id)
```

Keep AppRole credentials outside SQLite, model inputs, job payloads and command arguments. Configure SecretID use limits/expiry and the Vault policy to match the deployment's bootstrap/re-authentication process. Local credential replacement does not revoke an already issued Vault token at its issuer; revoke compromised tokens/SecretIDs in Vault separately.

Private CAs can be supplied with an explicit `ssl_context` to both session and provider, together with narrowly scoped `allowed_networks`. That context must require certificate and hostname verification and an explicit TLS 1.2+ minimum. The default egress transport now explicitly enforces TLS 1.2+ too. No verification-disable switch is provided.

`CredentialMaterial` may additionally specify a monotonic `expires_at` when a provider knows the actual connector credential deadline. Broker authorization is capped by both that deadline and 30 seconds, and expiry is rechecked inside the database transaction after worker-thread scheduling. KV secrets do not declare a connector-token expiry; the Vault login lifetime is not substituted for the connector token lifetime.

Real local evidence: Vault 2.2.2 was run temporarily with its development TLS CA and an AppRole policy restricted to the test KV prefix. The opt-in integration passed login, actual self-renewal, latest KV version after rotation, issuer-side Vault token revocation, credential replacement/re-authentication and missing-secret denial. The binary archive checksum was checked against HashiCorp's HTTPS-published SHA256SUMS; this was an isolated development server, not a production deployment or independent assessment.

To repeat using an operator-provided local Vault binary:

```sh
UAIP_RUN_VAULT_TESTS=1 UAIP_VAULT_BINARY=/absolute/path/to/vault \
.venv/bin/python -m unittest discover -s tests -p test_vault_live.py -v
```

The test starts its own loopback TLS server, synthetic root/AppRole credentials and temporary data, then terminates it. It never connects to an existing user Vault. Implementation follows the [AppRole login API](https://developer.hashicorp.com/vault/api-docs/auth/approle#login-with-approle) and [token self-renewal API](https://developer.hashicorp.com/vault/api-docs/auth/token#renew-a-token-self). Production SecretID delivery, dynamic secret leases, remote broker workloads and upstream connector-token rotation still require deployment-specific work.
