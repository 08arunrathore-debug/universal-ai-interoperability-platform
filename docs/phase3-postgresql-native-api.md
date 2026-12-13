# Native PostgreSQL authenticated context/document API (partial)

The explicitly configured `platform_core.postgres_api.create_postgres_app`
factory connects authenticated HTTP requests to native context, artifact
and handoff stores. The existing SQLite `create_app`, deployment
configuration and MCP servers are unchanged. This is a bounded API slice,
not a complete replacement for the original API.

## Trusted configuration

Provision the native schema, dedicated restricted ContextRuntimeRole and
DocumentRuntimeRole, projects, memberships, and principal attributes
through independently reviewed administrative operations. Verify both
role profiles before serving. Configure two PostgresDatabase objects for
the same independently authenticated database endpoint and distinct
runtime roles. Their connection factories must enforce endpoint/TLS
identity, return fresh idle autocommit connections and use no owner
credentials. Matching database names alone do not establish endpoint
identity. No migrations, role grants or database initialization are
performed by the API factory.

Use exact, independently approved issuer/subject-to-Principal bindings.
The API accepts only explicitly mapped human identities with live native
human attributes, and checks suspension and eligibility in the same
serializable transaction as the store operation. Service principals
cannot use this bearer-only listener. Workload identity integration
requires a separate authenticated transport design. Static bindings are
copied at startup; replacing or revoking a mapping requires coordinated
restart of all replicas. Native membership removal and suspension are
effective for subsequent transactions. Already-started operations can
finish under their serializable snapshot.

```python
from platform_core.context_store import Principal, ContextStore
from platform_core.postgres_api import NativeHumanBindings, create_postgres_app

bindings = NativeHumanBindings({
    (approved_issuer, approved_subject): Principal(tenant_id, user_id),
})
# Explicit separate private SQLite database for HTTP security metadata only.
audit_store = ContextStore(private_audit_path)
app = create_postgres_app(
    context_database, document_database, bindings, configured_token_verifier,
    audit_store=audit_store,
)
```

The existing introspection verifier checks issuer, audience, expiry,
token type and base scope on every authenticated request. Each route also
requires its own read/write scope. Tenant and user are never inferred
from token claims or request data. Every operation checks current native
project permissions, relevant document labels and pinned integrity.
The transaction refuses an offline recovery hold. The runtime roles are
not tenant isolation boundaries by themselves; the trusted application
enforces scope and operators must not expose SQL access to clients.

## HTTP subset

| Route under /v1/projects/{project_id} | Operations |
| --- | --- |
| /contexts | POST publish or CAS revision, GET latest metadata page |
| /contexts/{context_id} | GET latest or explicit version |
| /context-search | GET literal scoped search with pagination |
| /artifacts | POST bounded base64 artifact, GET metadata page |
| /artifacts/{artifact_id} | GET verified content |
| /handoffs | POST pinned context references, GET metadata page |
| /handoffs/{handoff_id} | GET verified handoff with live reference checks |

Existing request/response models are reused where applicable. Native
storage semantics govern pagination. Invalid requests and persistence
errors are sanitized; 503 means unavailable or unknown outcome, not a
safe automatic retry. Responses are marked no-store and request bodies
are limited to 2 MiB. The health endpoint only indicates application
liveness; it does not validate database/IdP connectivity.

An explicit separate private SQLite security metadata store retains the
existing HTTP admission and outcome audit behavior, including denied
requests. It never stores native context or document bodies and is not a
fallback backend. Native successful writes retain their transactional
PostgreSQL audit records. Audit admission failure blocks requests; an
outcome audit failure can suppress a response after a native commit.
The two stores do not share an atomic transaction. Configure and protect
the audit store independently; production native security-event
persistence, remote SIEM and audit availability remain separate work.

## Verification and limitations

Fast regressions check exact binding resolution, explicit target
selection, absence of implicit connection on startup, sanitized
connection failures and no SQLite content fallback. The mandatory
disposable PostgreSQL job runs authenticated ASGI HTTP exchange with
real restricted native roles and a mocked introspection endpoint after
the existing recovery and Vault scenarios. It covers immutable
revisions, artifact bytes, pinned handoffs, cross-tenant isolation,
scope and viewer restrictions, native labels and suspension, service
principal denial, audit failure and metadata privacy.

The CI gate is implemented; successful execution must be verified before
merge. No actual external IdP, production HTTPS listener, workload
identity, independent AI host, project discovery/administration,
knowledge namespace/promotion API, task/action execution, or remote
MCP transport is claimed by this change. These require subsequent
explicit native integrations. Do not silently switch existing SQLite
deployments or expose this prototype publicly.
