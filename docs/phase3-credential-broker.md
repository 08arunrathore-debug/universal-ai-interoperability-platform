# Approved-action credential broker and Vault KV v2

The trusted worker now has a centralized credential-reference broker. It does not expose a public token vending/exchange API and is not a complete OAuth delegated-token broker.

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

Use a least-privilege Vault policy and connector credential for each project. The broker never writes Vault secrets or rotates a GitHub/n8n token at its upstream issuer. Configure those rotation jobs separately, publish the new KV version, and revoke the old provider token after handling in-flight work. Vault dynamic-secret leases, automatic Vault authentication/renewal, hardware-backed storage and remote authenticated broker workloads remain outstanding.

## Evidence

Four fixture integration tests cover approval-before-secret-resolution, real broker/connector wiring, fresh KV versions across actions, no plaintext token persistence, binding rotation during fetch, stale/forged execution contexts, current membership, invalid/deleted secret versions, path confinement and Vault authorization reload races. Existing connector/action suites also pass. A real Vault deployment and provider-side revocation/rotation are not verified; fixture tests do not establish those external controls.
