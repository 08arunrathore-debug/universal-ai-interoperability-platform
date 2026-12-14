# Supervised native external action services (partial)

Separate opt-in human and mTLS worker launchers, with illustrative
native-action-human.service and native-action-worker.service units.
Use independently provisioned non-root accounts, private directories,
distinct OAuth audiences and the existing supervised service JSON
contract. Both configurations require exactly the broker role profile;
worker requires client_ca and a preprovisioned certificate registry.
Do the separate owner preflight and credential administration first.

Each listener additionally requires --broker-config pointing to its
own private mode-0600 JSON file. The human file has only:

```json
{
  "version": 1,
  "prefix": "uaip",
  "bindings": [
    {"tenant": "tenant", "project": "project", "kind": "github.create",
     "binding_id": "github", "connector": "github", "destination": "owner/repo",
     "config_digest": "<exact administrator-returned digest>"}
  ]
}
```

The digest must be the exact current ConnectorCredentialAdmin descriptor,
not a placeholder. The configured provider ID in the native row must be
vault. No auto-discovery or enrollment of connector bindings. For n8n,
this launcher requires an approved HTTPS destination. Worker file has
the same fields plus a vault object:

```json
{
  "origin": "https://vault.example",
  "mount": "secret",
  "auth_mount": "approle",
  "ca": "/var/lib/uaip-action-worker/vault-ca.pem",
  "role_file": "/var/lib/uaip-action-worker/vault-role.secret",
  "secret_file": "/var/lib/uaip-action-worker/vault-secret.secret",
  "allowed_networks": []
}
```

Use the minimal Vault read-only policy for the exact approved prefix and
short-lived AppRole grants. Only the worker receives private Vault files.
The human process has a reference validator whose read operation always
fails. No credentials or arbitrary provider/transport arguments are
accepted through HTTP. Startup checks native descriptor identity and
periodic readiness checks pin drift without fetching credentials. Stale
or disabled descriptors latch the listener closed; rotate both configs
through controlled restart and obtain fresh approvals. Runtime checks
still guard each action. Readiness does not assert Vault availability
or perform live business effects. Use explicit monitoring separately.

The real disposable integration combines TLS 1.3 human and mTLS worker,
verify-full PostgreSQL, real Vault AppRole and KV retrieval, a mocked
OAuth service and a test-only mock connector destination. It checks
independent approval, credential retrieval only after approval, one
durable credential-use record, no replay, result and certificate
revocation. It does not contact the real GitHub repository or n8n.
No automatic dispatch or replay. A lost external acknowledgement must
be reconciled explicitly. No production systemd activation, remote
credential issuer acceptance or host network policy is claimed.
