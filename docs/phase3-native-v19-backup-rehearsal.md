# Native v19 backup and restore rehearsal (staged)

The active migration and backup/restore APIs remain v18. Version 19 is
still a candidate, not a supported production restore target. No live
schema, role grants, recovery release or deployment changes are made.

The candidate logical manifest uses the exact v1-v18 migration digests
and staged v19 digest, a complete reviewed relation inventory including
execution_token_usage, and the existing bounded, keyed per-row hashing.
It rejects missing/extra relations, wrong ledger history, altered or
missing token records, wrong keys and incomplete row fingerprints.
The shared v18 manifest also refuses an unexpectedly present token
ledger rather than authenticating a partial schema.

Required hosted PostgreSQL CI uses two additional owner-only disposable
databases. It clones the synthetic v18 fixture, applies the candidate
DDL and ledger entry only to the clone, and inserts the known mock
dispatch report of 20 prompt / 4 completion tokens. It captures the
candidate manifest, creates a custom pg_dump archive, seals it with
the existing authenticated encryption format, and tests that the active
restore rejects the v19 archive before creating schema in the target.
The CI-only rehearsal then authenticates and restores the archive into
a separate isolated database, compares all logical rows and catalog
fingerprints, confirms the original accounting binding and lack of
runtime CONNECT, and rejects changed/deleted token records. Unexpected
relations and wrong verification keys are also tested.

Neither clone is released or connected to native runtime services.
The source test database stays v18. There is no historical production
backfill, actual model billing assertion, or production backup execution.
The new candidate verification tests and encrypted roundtrip require
passing CI before this slice can be considered verified.

## Remaining activation gates

- Extend the permanent historical project fence trigger inventory to
  execution_token_usage; validate historical scope mutation denial and
  exact release evidence under v19.
- Extend fence-aware archive version metadata, held-restore verification,
  quarantine, reconciliation and release checks. Do not use a v18
  release receipt to authorize a v19 target.
- Register migration 19 with coordinated owner/runtime validation and
  transactional dispatch accounting. Extend the usage report and FinOps
  view with coverage counts for missing historical usage.

The staged manifest is a logical data check, not independent proof of
external provider usage, physical database durability or recovery release.
