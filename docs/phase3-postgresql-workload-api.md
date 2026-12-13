# Native PostgreSQL workload knowledge API

The dedicated create_postgres_workload_app factory enables authenticated
application service principals to use private and granted shared knowledge.
It does not alter the human-only context/document/knowledge listener.

## Configuration and trust

Use independently verified KnowledgeRuntimeRole and PromotionRuntimeRole
connections targeting the same authenticated PostgreSQL endpoint. Supply
explicit NativeServiceBindings mapping exact OAuth issuer/subject pairs to
approved native service principals. The OAuth verifier must use the workload
resource's approved audience and scopes. Provision certificate fingerprint
and canonical SPIFFE URI mappings separately through WorkloadRegistry,
using the explicitly supplied private audit metadata store. Keep its
certificate registrations and HTTP security events protected independently
of native content. No automatic certificate enrollment, grant, role or schema
migration is performed. Use coordinated restart for changes to static OAuth
bindings; registry disable and native suspension take effect on subsequent
requests/transactions. An already-started request may finish.

Deploy only through the existing trusted VerifiedH11Protocol TLS 1.3 adapter
in platform_core.workload_server. No forwarded certificate headers are
trusted. Do not expose the application via an ordinary ASGI listener or
allow untrusted middleware to populate uaip.verified_peer. The TLS adapter
must verify the client certificate chain and expiry. Each request checks the
registered leaf fingerprint, single URI SAN and validity window, and requires
the OAuth-mapped principal to match the certificate-mapped principal.
The native transaction independently requires subject_type=service, no
suspension and no offline recovery hold; the native store then checks live
membership, namespace grants, private application ownership, registration
status, classification and relevant provenance.

```python
from platform_core.postgres_workload_api import (
    NativeServiceBindings, create_postgres_workload_app,
)
from platform_core.workload_identity import WorkloadRegistry
from platform_core.workload_server import tls_config
import uvicorn

# audit_store is an explicitly configured private metadata ContextStore.
# Bindings and certificate registry are provisioned by trusted operators.
registry = WorkloadRegistry(audit_store)
app = create_postgres_workload_app(
    knowledge_database, promotion_database,
    NativeServiceBindings(approved_workload_mappings), workload_token_verifier,
    audit_store=audit_store, workloads=registry,
)
config = tls_config(app, certificate=server_certificate, key=server_key,
                    client_ca=trusted_client_ca, port=8766)
uvicorn.Server(config).run()
```

The existing adapter binds loopback only and requires the tested pinned
uvicorn protocol version. Independent endpoint provisioning, private key
handling, network topology, certificates and real identity-provider
acceptance remain operational responsibilities.

## Service routes

The dedicated listener reuses the native knowledge read/write, namespace
discovery, revision history and search endpoints. Private namespaces are
visible only to their designated service owner; shared namespaces require
the existing live grant. A service can submit a pinned promotion request
using POST /v1/projects/{project_id}/knowledge/{target_namespace}/promotions
with source_namespace, knowledge_id, source_version and request_key.
It may revoke its own pending or approved promotion using the existing
revision-bound revoke endpoint. It cannot review or decide promotions.
The separate human listener retains independent review and decision.
Approved shared references remain subject to live source and reviewer
authorization, not copies of private content.

HTTP admission/outcome audit metadata is local SQLite, not a native content
fallback. Registry or audit storage failure refuses access. Native successful
writes retain transactional audit. No request body, bearer token or private
knowledge is written to HTTP audit records. Cross-store atomicity is not
claimed. This listener does not expose task dispatch, external actions,
context/document APIs, administrative role mutations or semantic search.

## Verification

Mandatory native PostgreSQL CI exercises the workload listener through
a trusted test ASGI adapter with explicit VerifiedPeer fixtures, mocked
OAuth introspection, real certificate registry and actual restricted native
database roles. It covers spoofed headers, missing/expired/wrong-URI peers,
token/certificate mismatch, human rejection, private isolation, pinned
revision retrieval, duplicate requests, missing scope, service-originated
promotion, independent human approval, certificate disable, application
disable and revocation. Fast tests check configuration and authentication
before connecting, registry outage and sanitized native failure.

The existing TLS adapter is reused; this new combined test does not perform
an actual TLS handshake or contact a real identity provider. Independent
native workload TLS end-to-end deployment validation, native identity and
security metadata persistence, ingestion/semantic/organization APIs,
project discovery and remote MCP remain open. Verify CI before accepting
this implementation.
