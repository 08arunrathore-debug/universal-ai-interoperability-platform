# Native v19 durable billing reconciliation decisions

The trusted owner-only settlement API builds on the authenticated normalized
invoice import. It records a durable independently signed reconciliation
decision; it is not a payment engine, double-entry accounting ledger,
provider-issued settlement confirmation or financial obligation.

A pinned SettlementPolicy binds the database, tenant, project, two distinct
human identities and distinct Ed25519 keys to a bounded approval window of
at most one day. The existing import operator/reviewer must be those same
two identities, and both must retain live task.read and audit.read access.
The trusted operator must establish identity/key ownership externally.
Every preview and write verifies the actual TLS endpoint, direct database
owner, reviewed v19 schema and absence of hold; recovered targets require
the explicit activation receipt and a fresh project.

The caller retains the original signed tariff/invoice and exact import
report. The API verifies issuer trust at import and decision time, reruns
the comparison in the transaction, reconstructs the original import
commitment and checks the actual scoped audit event. Any evidence,
authorization or observed record drift is rejected for reconciliation.
The two signers independently sign the exact preview and policy fingerprint
with separate purpose domains. A write recomputes the preview, validates
both signatures and requires explicit consent.

Approved decisions require a closed billing period, at least one measured
completion, fully matched observed records, no unknown/unmeasured or
unmatched records, and exact equality of invoice, calculated and matched
microunit totals. Disputed decisions hold the entire invoice amount; they
never partially approve or discard unmeasured usage. A complete match is
limited to observed terminal records, not proof of all provider activity.

One append-only audit event contains the bounded canonical signed decision
and approval signatures, not raw documents or secret signing keys. It is
visible under existing project audit authorization, including approved and
held amounts. The existing unique event ID prevents multiple decisions
per invoice. Each approved matched usage binding also receives a unique
audit marker in the same serializable transaction, preventing another
invoice from approving the same execution, even with a different
provider/account/source ID. Uniqueness and transaction conflicts fail
without automatic retries. A disputed record is final for that imported
invoice; reopening, adjustment, credit, or correction workflows require
separately reviewed subsequent work. No balances, token records, budgets,
provider charges or actual payment state change.

The owner-only read API retrieves the signed decision under current scoped
authorization and re-verifies the retained pinned approval policy and
signatures. Retain the original policy and signed evidence externally.
Existing audit rows are durable under the trusted database model, not a
tamper-proof external ledger. An untrusted actor with direct database
audit insertion ability could cause denial by occupying an identifier;
signatures prevent such an insertion alone from proving approval.
Historical recovery fences protect these records and markers; this phase
does not claim a live provider settlement or cross-database deduplication.

Tests use synthetic keys and real disposable ordinary v19 TLS PostgreSQL
with measured and record-only executions, approved and disputed decisions,
tamper and reviewer denial, restart retrieval, repeated invoice and
overlapping execution refusal, and preserved usage. No paid external API
calls are made. Provider-native import, durable full evidence retention,
correction workflows, dedicated accounting schema, external interoperability
and production acceptance remain pending.
