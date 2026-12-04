# Enterprise SSO resource-server configuration

The platform can now start against an explicitly configured enterprise token-introspection service rather than the simulated demo issuer. This is a resource-server entry point, not an identity provider or an interactive OAuth/OIDC login implementation.

## Private configuration

Create a mode-0600 JSON file in a directory owned by the server user with mode 0700. The database must already exist with the same private permissions and explicitly initialized identity bindings. Symlinks and multiply linked files are rejected.

```json
{
  "database_path": "/PRIVATE/hub.sqlite",
  "resource_origin": "https://hub.example.com",
  "issuer": "https://identity.example.com/realms/company",
  "audience": "enterprise-hub",
  "introspection_endpoint": "https://identity.example.com/realms/company/introspect",
  "client_id": "hub-resource-server",
  "client_secret_env": "UAIP_SSO_CLIENT_SECRET",
  "required_scope": "platform.access",
  "port": 8765,
  "enable_local_models": false
}
```

Supply the named secret through the service manager's private environment configuration. Do not put it in JSON, a URL, shell history, source control or provider/model payloads. Only explicit `UAIP_...` environment references are accepted. Missing secrets, unknown or duplicate fields, insecure URLs, invalid ports and incompatible schema fail startup with sanitized diagnostics. Settings representations omit the verifier configuration and secret. Configuration reads are capped at 64 KiB. Issuers must fit the existing exact identity-binding identifier limit (128 characters).

```sh
.venv/bin/python -m platform_core.enterprise_sso --config /PRIVATE/enterprise.json --check
.venv/bin/python -m platform_core.enterprise_sso --config /PRIVATE/enterprise.json
```

`--check` validates existing private files and schema read-only, without opening a listener or contacting the identity provider. Serving binds only to 127.0.0.1; use an operator-controlled HTTPS reverse proxy at `resource_origin` and preserve its Host header. The server rejects other Hosts, ignores forwarded headers and disables HTTP access logging. This is not a complete WAF/TLS/load-balancer deployment.

## Identity-provider requirements

Configure the issuer to return access-token introspection responses containing the exact trusted issuer/audience, stable subject, Bearer token type, validity times and scopes required by the existing verifier. Configure the confidential resource client for its introspection endpoint. The platform does not infer endpoints from caller tokens or trust token-provided tenant IDs. Map exact issuer/subject pairs to local principals and grant memberships using trusted administration; claims alone cannot create bindings or grants.

Each request introspects again and resolves its current mapping. Current project roles and per-action scopes remain authoritative. Existing requests can finish after a racing revocation; deprovisioning must also revoke memberships and fence accepted work. The server can optionally enable existing local model deployments, but never provisions a model or downloads one from configuration.

Tests exercise private-file parsing, strict configuration, secret-reference failure, startup schema checks, canonical Host enforcement and the full configured token → introspection fixture → identity mapping → project authorization path, including revocation. A real enterprise IdP, browser login, MFA policy, logout/session management and organizational SSO acceptance remain external verification/deployment work.
