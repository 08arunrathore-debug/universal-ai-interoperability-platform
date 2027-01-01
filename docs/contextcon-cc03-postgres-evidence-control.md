# CC.03q: native evidence-bound human recovery controls

The existing private PostgreSQL Meko HTTP listener can optionally be composed
with a bounded `NativeMekoEvidence` inventory pinned to the exact export
scope. The operator supplies independent local recovery and reconciliation
verifiers and immutable typed evidence entries keyed by operation and kind at
startup. Inventory membership is not proof; the existing native services
invoke the relevant verifier on the current original claim or collision
snapshot. Neither raw receipts, evidence, verifier choices nor worker
commands can be submitted over HTTP. The evidence routes do not exist
without explicit composition; normal control and default HTTP behavior remain
unchanged.

| Method and relative path | Purpose |
| --- | --- |
| GET `/operations/{operation}/evidence/{kind}/preview` | Verified operation/state/revision and opaque evidence binding |
| POST `/operations/{operation}/evidence/{kind}/reviews` | Explicit consent, request key, expected revision and expected evidence binding |
| POST `/evidence/{family}/reviews/{review_id}/revoke` | Revoke a recovery or reconciliation review |

Paths are relative to the existing scoped native Meko control root.
Kinds are `recovery`, `deletion`, and `collision`; revocation families are
`recovery` and `reconciliation`. The authenticated native human approver
must satisfy the same bearer scope, identity, suspension, recovery-hold
and namespace checks as CC.03p. Preview bindings also incorporate current
native authority revisions and, for deletion reconciliation, the unheld
retention revision. The native write transaction recomputes and verifies the
binding before persisting approval; replay, changed evidence, changed grants,
hold and stale operation state are denied. No worker reconciliation or receipt
submission endpoint is exposed. Only the separate trusted worker service may
consume the native review, rechecking its evidence and authority.

The inventory is intentionally a process-start snapshot, not a dynamic
evidence intake mechanism. Real operator evidence provenance, verified
external fencing and actual provider gateway remain gated. No supported
schema migration, production listener, broader grants or paid service is
activated. Local SQL-shaped tests use synthetic evidence, and the mandatory
disposable TLS PostgreSQL rehearsal extends the earlier role and HTTP flow
with worker-only consumption and review revocation; neither proves actual
provider outcomes. Production activation requires independent provenance
verification, role inventory review and live two-agent acceptance.
