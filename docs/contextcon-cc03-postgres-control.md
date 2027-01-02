# CC.03p: private native Meko human control listener

The private, explicit `create_postgres_meko_control_app` factory composes the existing PostgreSQL review, journal and deletion services without modifying the default HTTP API, schema version or deployed grants. It requires an approved isolated export scope with dispatch **disabled**, two distinct restricted login targets for the same pinned database, immutable operator-provisioned issuer/subject bindings, a trusted token verifier and HTTP audit store. No provider configuration, credentials or worker capability is accepted over HTTP.

## HTTP contract

All routes below share `/v1/projects/{project_id}/knowledge/{namespace_id}/meko` and require a valid bearer with `knowledge.approve`, an explicitly mapped unsuspended native human and native approver rights in the exact configured tenant/project/namespace. Review and maintenance calls recheck eligibility and offline recovery hold inside their native transactions.

| Method and path | Input / output |
| --- | --- |
| GET `/exports/{knowledge_id}/preview` | Immutable promotion/export hashes and operation identifier; no content |
| POST `/exports/{knowledge_id}/reviews` | Strict `consent`, `request_key`, `expected_payload_hash`; returns review ID and revision |
| POST `/reviews/{review_id}/revoke` | `expected_revision`; terminal revocation |
| GET `/operations/{operation}/preview` | Operation, state, revision; quarantined verified document has only an opaque document binding |
| POST `/operations/{operation}/quarantine` | `expected_revision`; redacted state |
| POST `/operations/{operation}/delete-reviews` | Strict consent, request key, expected revision and exact document binding from preview; returns review ID and revision |
| POST `/delete-reviews/{review_id}/revoke` | Terminal native review revocation |
| POST `/retention/sweep` | Explicit JSON boolean `execute`; preview or bounded quarantine, never purge |

Native services retain authoritative grant, policy, immutable revision, scope and receipt checks. The delete-review HTTP binding does not replace the transactional exact-document and retention checks. Routes reject extra body fields, bound body size, return no-store responses and sanitize errors; HTTP audit records are separate from authoritative transactional native audit. Native service accounts cannot use these routes even with a valid bearer. The maintenance role has read access to the necessary native metadata and candidate tables and append access only to sync events and native audit; the review role cannot append sync events. These are application-controlled restricted roles, not a claim that database privileges alone constrain the event state machine. Restrict direct database access to the trusted service processes.

The dedicated disposable TLS PostgreSQL CI rehearsal configures the isolated roles, verifies denied writes and exercises the real ASGI HTTP path, with **synthetic** authentication and receipt fixtures. Local SQL-shaped tests cover identity isolation, precise consent/revision binding, revocations, sweep behavior, recovery hold, outage redaction and absent worker routes.

## Still gated

No public listener or startup integration, automatic DDL, new supported migration, production grants, actual Meko calls, provider receipts or external evidence submissions. Optional recovery and reconciliation human review routes are described in [CC.03q](contextcon-cc03-postgres-evidence-control.md); actual evidence provenance remains gated. Actual worker fencing, provider gateway wiring, deployment privilege review and live two-agent acceptance are still pending; this candidate does not prove production Meko integration or contest readiness.
