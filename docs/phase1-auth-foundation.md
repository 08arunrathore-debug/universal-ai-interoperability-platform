# Phase 1 authenticated API foundation

The FastAPI app factory in [api.py](../platform_core/api.py) and Streamable HTTP MCP factory in [remote_mcp.py](../platform_core/remote_mcp.py) are experimental resource-server foundations. They require explicit trusted instances of `ContextStore`, `IdentityMap`, and `TokenVerifier`; there is no default app, provider, account, credential or persistent network listener. Both support project discovery, context, artifact and handoff flows. Neither is a complete OAuth/OIDC integration.

The verifier calls an explicitly configured OAuth token-introspection endpoint on every protected request. It requires active status, an exact issuer and resource audience, a configured base scope, a nonexpired token, a subject, and a bearer token type; it rejects redirects and fails closed on invalid claims and service errors. The API and MCP tools additionally require `project.read` for project listing and the corresponding `context.read`/`context.write`, `artifact.read`/`artifact.write`, or `handoff.read`/`handoff.write` scope for each operation. A trusted administrator must separately bind the validated issuer and subject to a local tenant/user. A matching project membership is also required on each store operation. Identity mapping and project checks occur in separate transactions, so an already-running request may finish after a binding is revoked.

`token_type=Bearer` alone does not prove that a token is an access token or that its subject is an end-user. A real deployment needs an explicit authorization-server contract guaranteeing both properties and its claim semantics. Introspection is used without caching; token revocation depends on the configured authorization server reporting it accurately.

The current tests use a mocked introspection service, in-process ASGI transport, and an SDK-client test over a real loopback HTTP socket. They do not test TLS or a real identity provider. The MCP factory exposes static protected-resource metadata tied to its configured HTTPS resource and issuer, but does not implement an authorization server or a full OAuth client flow. **Do not expose either app to an untrusted network.** TLS termination, actual authorization-server configuration and credentials, rate limiting, secure provisioning, production persistence, and integration tests with the real identity provider are not supplied. Both factories cap encoded request bodies at 2 MiB, but buffering, connection, header and timeout limits still require deployment controls; JSON escaping can make an otherwise allowed decoded payload exceed that cap. The existing SQLite store is plaintext and its owner can bypass its authorization checks. No actual provider compatibility is claimed.

The resource servers distinguish invalid tokens (401) from otherwise valid tokens missing a required scope (403). Remote MCP returns a `WWW-Authenticate` challenge with `error="insufficient_scope"`, the canonical protected-resource metadata URL and the required scope set. The request body is bounded and duplicate JSON fields are rejected before tool dispatch. The SDK client must obtain a suitable token from the authorization server and retry; this service does not implement the client login or consent flow. Invalid claims are checked before scope challenges. This follows the [MCP authorization scope-challenge requirements](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#error-handling), but has not been validated with a real authorization server or external OAuth client.

Remote MCP supports CORS only for operator-configured exact HTTPS origins. Host and Origin checks apply to preflight, which permits only GET/POST/DELETE and a fixed set of MCP/authorization headers. Responses to allowed origins expose `WWW-Authenticate` and MCP session/protocol headers; browser cookies are not used. Protected responses use `Cache-Control: no-store`. This is transport support, not proof that a browser-hosted AI application implements the necessary OAuth flow.

The local [identity administration CLI](../platform_core/identity_cli.py) provides explicit `init-bindings`, `provision`, `revoke`, `restore`, `grant`, `set-role` and `revoke-membership` commands. Run `python -m platform_core.identity_cli --help` and each command's `--help` for arguments. These operations are for a trusted operator with direct access to a private existing database; they do not create an authorization server, store API keys, or authenticate the operator. Identity and membership revocation are separate. Path validation is not atomic with SQLite opening, so parent directories and their ancestors must be trusted.

For tests install `requirements-dev.txt`, then run `python -m unittest discover -s tests`. The implementation follows the token introspection model in [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662); MCP-specific authorization remains separate work, including its [resource server requirements](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization).

For a no-key functional demonstration, run `python scripts/demo_remote_mcp.py`. It creates a temporary database, starts an ephemeral loopback-only HTTP server, and uses simulated introspection with a random one-run token. The canonical HTTPS URL and Host header simulate a proxy; there is no TLS, real identity provider, or external provider call. The database and server are cleaned up when the demonstration exits.


## Application inventory

`POST /v1/projects/{project_id}/applications` accepts `name` (up to 256 UTF-8 bytes),
`client_kind` (`cursor`, `claude-code`, `codex`, `chatgpt`, `gemini`, `other`) and
`transport` (`stdio`, `streamable-http`). It requires `application.write` and a
current writer membership. It generates an application ID, registration identity
and timestamp on the server. Extra fields, including token or command fields,
are rejected. The service never executes or contacts registered clients.

`GET /v1/projects/{project_id}/applications?limit=50&after=...` requires
`application.read` and current project membership. The response contains `items`
and `next_cursor`; pass the latter as `after`. Pages are live, not snapshots.
`PATCH /v1/projects/{project_id}/applications/{application_id}` accepts
`{"status":"disabled"}` or `{"status":"enabled"}`, requiring the write scope
and writer membership. State changes and registrations emit metadata audit events
in the same transaction; repeated status requests do not add redundant events.

Registration remains user-declared setup. The API and setup dashboard also expose
server-observed check-in evidence. See [application activity verification](phase1-application-activity.md)
for the MCP tool, scope, five-minute freshness window and trust limitations.
Disabling an inventory entry **does not revoke access tokens, identity mappings
or memberships**. Revoke those independently using trusted administration.
No secrets, executable commands or remote URLs are requested by the registry;
names are untrusted display text and must not contain secrets.

## Tenant project administration

Tenant-administrator authority is separate from project membership and token
scope. A current administrator grant **and** `project.manage` scope are required.
Only trusted local operators can bootstrap/revoke that grant:

```sh
.venv/bin/python -m platform_core.identity_cli grant-tenant-admin --db /PRIVATE/context.sqlite --tenant TENANT --user USER
.venv/bin/python -m platform_core.identity_cli revoke-tenant-admin --db /PRIVATE/context.sqlite --tenant TENANT --user USER
```

The commands require an existing private initialized database. They do not create
an identity binding, issue tokens, grant project membership or move a user to a
new tenant. There is no HTTP endpoint to grant administrator authority. Tenant
IDs come from verified subject mappings, not request fields. Operator bootstrap
changes are not project audit events; protect and monitor the administrative host.

The authenticated API supports:

- `GET /v1/administration`: check current tenant-admin capability.
- `POST /v1/projects` with `{"project_id":"project"}`: create in the mapped tenant and give the creator writer membership.
- `GET /v1/projects/{project}/memberships?limit=100&after=...`: tenant-local membership inventory, paginated by user ID.
- `PUT /v1/projects/{project}/memberships/{user}` with `{"role":"viewer","expected_role":null}`: grant only if no membership exists.

Use `expected_role:"viewer"` or `"writer"` to change an existing membership;
`role:null` revokes it. A stale expected role returns 409. Registration of the
user's IdP subject remains an independent trusted administrative operation.
Project creation and changed memberships commit with project audit metadata;
unchanged membership updates do not emit redundant events. Tenant-admin authority
is checked within each mutation transaction, so revocation affects the next
transaction. Removing administrator authority does not remove project membership,
and removing project membership does not remove administrator authority.

The setup dashboard exposes project creation and membership editing only when
its token has the manage scope and the server confirms current administrator
authority. The no-key demo grants its temporary user that authority. Browser smoke
testing on 2026-12-03 covered creating a project and granting a viewer membership.
This is basic tenant-local management; tenant enrollment/deletion, external group
synchronization, IdP lifecycle automation and enterprise SSO remain outside it.
