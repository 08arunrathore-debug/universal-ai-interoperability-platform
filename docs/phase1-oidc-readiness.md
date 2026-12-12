# Operator-configured MCP OAuth/OIDC readiness profile

This extends the existing [introspection resource server](phase1-auth-foundation.md)
with a dedicated loopback MCP launcher and explicit OIDC metadata and token
acceptance probes. It does not implement an authorization server, interactive
login, consent, OAuth token exchange or automatic user enrollment. An operator
must configure a real compatible issuer, registered resource client, access-token
audience and scopes. The issuer must guarantee that introspection describes
end-user access tokens, not refresh or ID tokens.

## Configure a private test deployment

Use the existing private-file/secret-reference profile (directory 0700, JSON
and initialized database 0600). The issuer/subject mapping and project membership
must be provisioned explicitly by the trusted identity administration CLI.

```json
{
  "database_path": "/PRIVATE/hub.sqlite",
  "resource_origin": "https://hub.example.com",
  "issuer": "https://identity.example.com/realms/test",
  "audience": "https://hub.example.com/mcp",
  "introspection_endpoint": "https://identity.example.com/realms/test/protocol/openid-connect/token/introspect",
  "client_id": "hub-resource-server",
  "client_secret_env": "UAIP_SSO_CLIENT_SECRET",
  "required_scope": "mcp",
  "port": 8765
}
```

The URLs are examples, not a registered issuer. Use your real issuer's exact
metadata and configured token audience. The dedicated MCP profile requires the
canonical HTTPS origin without a trailing slash, audience exactly that origin
plus /mcp, and base scope mcp. It rejects API-only local-model and SCIM settings
rather than silently ignoring them. For browser clients use explicit
`--allow-origin https://client.example.com` flags. No wildcard or default
browser origins are enabled. Existing egress CIDR settings apply to both
metadata and introspection; use explicit trusted networks for private issuers.

## Operator commands

Install the reviewed dev lock into a private virtual environment. Provide the
introspection client secret through the private service environment; never
paste it or any token into a chat, GitHub, configuration JSON or shell history.

```sh
python -m platform_core.oidc_mcp_server --config /PRIVATE/mcp.json --check
python -m platform_core.oidc_mcp_server --config /PRIVATE/mcp.json --check-idp
python -m platform_core.oidc_mcp_server --config /PRIVATE/mcp.json \
  --probe-token-env UAIP_TEST_ACCESS_TOKEN --expected-project test-project --expected-role viewer
python -m platform_core.oidc_mcp_server --config /PRIVATE/mcp.json
```

- `--check` is a read-only configuration/schema check and performs no network requests.
- `--check-idp` retrieves only the configured issuer's OIDC discovery document.
  It sends no credentials, follows no redirects, bounds the response, and requires
  exact issuer and pinned introspection endpoint agreement, HTTPS authorization,
  token and JWKS URLs, and advertised authorization-code/S256 PKCE support.
  Explicitly advertised grant and introspection authentication methods must
  include authorization_code and client_secret_basic respectively.
  An incompatible provider is rejected; this is a deliberately restricted OIDC
  readiness profile, not support for every OAuth authorization server.
- `--probe-token-env` also checks a real, already-issued access token via MCP
  initialization and project_list against the resource app in process. It uses
  the configured introspection service, expects an explicit project and role,
  and emits only a sanitized pass/fail outcome. It reads project metadata,
  writes normal local audit metadata and may initialize additive schema tables;
  use a disposable test database. The probe reads at most 1,000 project entries.
  It does not issue or refresh a token, mutate memberships, or test the external
  TLS hop. The token is read from a named private UAIP environment variable.
- Serving performs the same metadata check before binding to 127.0.0.1.
  Reverse proxy, HTTPS, connection limits, monitoring and production controls
  are still operator responsibilities. Preserve the configured canonical Host,
  disable forwarded-header trust and protect the backend from untrusted access.

The resource server continues to require fresh introspection and current
issuer/subject mapping for every protected request. Project membership and
per-tool scope checks remain unchanged; token claims cannot create principals.

## Acceptance and limitations

The fixture suite covers metadata agreement, fail-closed metadata handling,
configuration validation, actual MCP SDK calls, expired tokens, scope denial,
membership role changes and revoked local identity mappings. It uses simulated
issuer responses. A live operator acceptance run must obtain an access token
using a registered client and the real authorization-code/PKCE flow, run the
probe, verify the same client against the deployed HTTPS MCP endpoint, and
repeat with an expired/revoked token and a revoked membership in an isolated
test project. Record sanitized outcomes and real provider/version information,
not the token or private claims. These live checks have not yet been performed.

References: [OIDC Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html),
[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414),
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700),
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728).
