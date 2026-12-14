# Native persistent token accounting: v19 candidate (not active)

The existing v18 runtime stores only the reported completion-token
count in an immutable terminal execution outcome. Prompt counts from
the local provider are validated but discarded. The candidate in
platform_core/postgres_token_accounting_candidate.py defines the next
append-only ledger, but is deliberately **not registered in MIGRATIONS**.
The active schema, service launchers and runtime roles remain v18.

The candidate record binds both reported counts, pinned local model tag
and digest, tenant/project/task/claim/attempt, terminal outcome hash and
dispatch consent hash. Foreign keys enforce a completed outcome with
the exact reported completion count and the matching dispatch consent.
A primary key prevents duplicate reports. The write helper also checks
the existing reservation and the record digest; it does not commit,
update, retry or release reservations. The binding detects inconsistencies,
not independently verified provider usage or malicious database ownership.
Prompt counts are bounded but never fabricated from historical outputs.
Unknown outcomes cannot receive a completed usage record. No task text,
credentials, provider invoices or price assumptions are stored.

The only current caller is the disposable owner-only rehearsal, using
the preceding synthetic native task HTTP fixture (20 prompt, 4 completion).
It applies candidate DDL in a transaction, checks FK and uniqueness
violations, exact values, reservation and tenant mismatch, and verifies
that all existing runtime roles lack privileges on the new table.
It then deliberately rolls back both the candidate schema and record
and checks that the v18 ledger remains unchanged. Unit tests cover
strict count validation, record binding, and the append contract.
No production migration, history backfill or runtime token persistence
is performed by this change.

## Activation gates for the next implementation

- Register migration 19 and verify a real v18-to-v19 upgrade, preserving
  all earlier migration digests and existing outcome records.
- Review every runtime privilege profile and owner/runtime deployment
  inventory. Grant only the necessary append/read permissions; reject
  unexpected grants and preserve explicit denial for unrelated roles.
- Update backup, restore, fence manifests, recovery reconciliation and
  release verification for the new ledger and its scope. Do not silently
  treat a v18 manifest as covering new token records.
- Preserve both provider counts in the local dispatch response path;
  derive the record from the freshly revalidated target and terminal
  outcome, then append it in the same transaction as outcome, audit and
  outbox. Prove rollback, replay denial, revocation and legacy behavior.
- Extend authorized reporting and FinOps rendering with explicit coverage
  counts for recorded usage; missing historical prompt counts are unknown,
  not zero. Keep reservations unchanged and billing_status=not_accounted.
- Run all existing required CI checks and independent migration and
  recovery acceptance before activating the version in deployment.

Provider pricing, independent usage verification and billed-cost
reconciliation remain distinct tasks.
