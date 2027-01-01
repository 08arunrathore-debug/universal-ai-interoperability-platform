# CC.03l: isolated PostgreSQL export synchronization journal

This candidate extends the native human review and v18 disposable rehearsal
from CC.03j/k. It does not activate a migration, modify existing role grants,
bind a provider gateway, expose HTTP/MCP methods, or send content. A separate
trusted journal login reads current native promotion/review evidence and can
append only journal records and native audit evidence. Review issuance and
revocation stay with the independent human review service.

## Storage and lifecycle

`JOURNAL_SCHEMA` contains four fixed, unnumbered tables, provisioned explicitly
after `REVIEW_SCHEMA` only in the disposable rehearsal. Scope reservations
uniquely bind the configured endpoint/datapack fingerprint to one tenant,
project, namespace and scope; the fingerprint is not proof that two differently
configured endpoints refer to distinct physical providers. Operations bind
one promotion, one exact review, and immutable content/promotion/payload hashes;
the event stream records contiguous revisions and the receipt table uniquely
maps a confirmed provider document to one operation. No raw source bytes,
request keys, credentials or raw claim tokens are persisted.

- Stage checks the assigned service principal and current independent human
  review in one serializable transaction. Identical stage replay returns the
  existing state; conflicting review/binding is rejected. Scope capacity is 100.
- Claim requires explicit dispatch opt-in and live review. It appends one
  exporting event, pins a random claim by its hash, and commits before returning
  the opaque token. It does **not** authorize network dispatch or return bytes.
  A competing claim either loses the serializable transaction or sees a
  blocked scope; no implicit retries.
- Trusted positive `IndexedReceipt` ingestion requires the exact operation,
  datapack, payload digest, valid document identifier, positive indexing
  evidence and matching claim. It atomically persists receipt, state and native
  audit. A stale review produces a quarantined receipt, never an active mapping.
  The receipt object is not a provider attestation; a future gateway must
  validate actual provider evidence before calling this internal interface.
- Duplicate provider ID quarantines the scope through collision events for both
  operations, retaining the first receipt without assigning the ID to the
  second. An interrupted or uncertain upload blocks all new claims and mappings
  in the scope; this intentionally sacrifices availability for safety.
- Mapping checks only return true for exact pinned active documents with current
  native reader and review checks in one read-only serializable snapshot.
  Any exporting, uncertain or collision state blocks the entire datapack;
  invalid history, database outage, stale grant or mismatched scope fail closed.
  Future dispatch must still reauthorize and bind exact bytes immediately before
  egress; no transaction snapshot can prevent changes after commit.

## Verification

Eight SQL-shaped tests cover replay, restart, distinct worker and opt-in,
receipt binding, stale review quarantine, uncertainty, duplicate IDs, atomic
audit rollback, corruption and outage. The existing required
`postgres-integration` rehearsal additionally provisions these four tables
and a separate restricted append-only journal login in its disposable TLS
database, verifies grant inventory, contending operations, receipt rollback,
restart and collision. The required live job must pass before merge; local
SQLite-shaped fixtures are not real PostgreSQL or Meko evidence.

Distributed recovery, deletion/retention and hold controls, reviewed repair of
uncertain/collision states, verified installed gateway contract, role/migration
and backup/recovery deployment review, and two real coding agents remain
gated. No production activation is implied.
