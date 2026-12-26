# Signed native coding and agent provenance (partial)

Native trusted Python compositions can now opt in to the existing Ed25519
release registry. Install the existing provenance dependencies. Configure
trusted public keys and admit signed envelopes through `ProvenanceRegistry`
as described in [signed descriptor provenance](phase3-provenance.md).
Signing private keys must remain outside runtime processes.

## Explicit operator configuration

Use the same authoritative, protected, local trust registry for every
participating process. Its project scopes must match the PostgreSQL scopes.
Do not distribute stale database copies or reuse revoked key IDs. Existing
registry admission/renewal and permanent key revocation remain operator-only
and metadata-audited in the SQLite trust store. The native PostgreSQL
journals continue to audit approval, claim and terminal operations.

```python
from platform_core.provenance import NativeProvenancePolicy, ProvenanceRegistry
from platform_core.postgres_coding_actions import PostgresCodingActions, coding_descriptor
from platform_core.postgres_deployment_registry import (
    PostgresDeploymentRegistry, native_agent_descriptor,
)
from platform_core.postgres_execution_admission import PostgresExecutionAdmission
from platform_core.postgres_execution_attempts import PostgresExecutionAttempts
from platform_core.postgres_local_dispatch import PostgresLocalDispatch

registry = ProvenanceRegistry(operator_trust_store, trusted_public_keys)
policy = NativeProvenancePolicy(registry)

# After signing and admitting matching release envelopes:
review = PostgresCodingActions(review_database, images, provenance=policy)
worker = PostgresCodingActions(worker_database, images,
                               execution_enabled=True, provenance=policy)
deployments = PostgresDeploymentRegistry(registry_database, provenance=policy)
admission = PostgresExecutionAdmission(admission_database, provenance=policy)
attempts = PostgresExecutionAttempts(attempt_database, provenance=policy)
dispatch = PostgresLocalDispatch(dispatch_database, provenance=policy)
```

The identifiers in this example are trusted operator-provisioned connections,
inventory and public keys, not values from HTTP requests. Use existing
restricted runtime roles. The default compositions retain their earlier
behavior; this is not a global mandatory policy or a new transport.

For a tool sign the exact result of `coding_descriptor(image)` with
`kind="tool"` and `subject_id="coding.run"` in the correct tenant/project.
This binds the immutable image, execution options and bounded source hashes.
For an agent sign `native_agent_descriptor(agent, model)` with
`kind="agent"` and the actual agent ID. The inputs are exact current native
deployment rows from the trusted resolver (including full capabilities,
model digest, token ceiling, enablement and revisions), not caller-controlled
claims. Use the existing v1 signed envelope and `descriptor_hash` function.

## Lifecycle

The policy opens a fresh read transaction for every check and verifies
signature, scope, kind, subject, descriptor, validity and live key revocation.
An unavailable/corrupt trust store denies execution. A SHA-256 receipt of the
verified statement is incorporated into the native deployment/action binding;
agent preview includes the receipt. Signed and unsigned bindings differ.
A signed approval cannot be claimed or completed through an unsigned
composition, and a signed worker cannot simply adopt an unsigned admission.
No new numeric schema version or schema change is needed.

Native coding validates the pinned receipt at submit, review, claim,
pre-invocation and terminal commit. A renewed tool statement requires
controlled reconstruction of both compositions and a fresh action approval.
Agent deployment resolution, admission, claim, attempt and local dispatch
(including consent and terminal result) repeat current provenance checks.
Renewal changes the signed binding; approvals from the previous release
cannot be reused. Revocation, expiry, deployment revision drift and late
revocation prevent new execution or discard a late result as appropriate.
Existing explicit expiry quarantine remains available; no automatic replay.

## Limits and verification

The trust registry is a separate SQLite authority, not a transactionally
co-located PostgreSQL trust schema. Checks observe committed registry state
at each boundary; revocation between the final read and a native commit
cannot be made atomic here. Revocation cannot undo an already-started
effect, and a compromised host, stale operator-supplied trust copy or
coordinated storage tampering is outside this boundary. Signed source and
artifact digests are signer assertions, not verified binary supply-chain
attestations. Do not infer a container image signature from its digest.

Nine regressions exercise real Ed25519 signatures with native SQL-shaped
journals, mocked container and local model clients: missing, wrong-scope,
wrong-kind and altered statements, expiry, renewal, revision drift,
downgrade resistance, trust-store failure, revocation during running work
and recovery. Existing unsigned behavior is regression-tested separately.
Real combined PostgreSQL/registry/container/provider acceptance, native
transactional trust storage, signed connected tools beyond coding, managed
key rotation, supervised HTTP/scheduler policy wiring and independent
security acceptance remain outstanding. No paid provider, production
activation or automatic task dispatch is introduced.
