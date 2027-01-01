# CC.03n: native retention quarantine and reviewed deletion candidate

This isolated candidate handles external copy lifecycle only. It never purges
native knowledge, calls a provider, changes the supported migration chain or
grants production privileges. The earlier unnumbered journal DDL now accepts
quarantine, deletion claim, deletion uncertainty and positive receipt states,
with bounded revisions through seven; no existing database upgrade is implied.

## Retention and independent approval

- A bounded (100-operation) independent human preview or execution sweeps
  denied queued/active exports in one serializable native transaction.
  Revoked/expired native evidence causes quarantine even during a project hold,
  because quarantine prevents access and does not destroy evidence. No remote
  result is inferred, and infrastructure failures roll back the sweep.
- Explicit human quarantine requires the exact current revision. A queued
  export without an indexed receipt is never eligible for provider deletion.
  An unresolved upload, collision or deletion blocks all new claims and
  mappings in its reserved datapack. A disabled/archived namespace may deny
  the sweep itself; the native mapping guard still denies access.
- Four append-only tables hold review, revocation, single-use claim and
  positive deletion receipt evidence. A deletion review binds the exact
  quarantined document and immutable operation, reviewer/worker/native grants
  and explicit unheld project retention revision. Missing policy, legal hold,
  archive, revoked approval, or changed policy/grant revision denies claim.
  Releasing a hold does not resurrect an old review. Review and revocation
  authority is independent of worker claim and receipt authority.
- A claim requires explicit opt-in, returns only an opaque token and records its
  digest; it is not authorization to call a provider. Only a trusted local
  verifier of independent positive deletion evidence can finalize the exact
  operation/document/datapack and current claim. Retention/hold and grant pins
  are checked again before recording the receipt. A hold or policy change
  after claim blocks finalization; the still-unknown result must remain
  fenced or be marked deletion-uncertain. This does not undo a remote effect.
  Future dispatch must reauthorize immediately before egress, and an
  independently reviewed reconciliation path must resolve unknown outcomes.
- Receipt, state and native audit commit together. The indexed receipt and
  document ID remain reserved as a tombstone so later provider ID reuse fences
  the scope rather than silently changing ownership. No blind retries,
  deletion of unknown/collided documents, inference from missing documents,
  or automatic retention purge.

## Evidence and remaining gates

Eight SQL-shaped tests cover expiry/revocation, preview versus execution,
missing/held/reissued policy, independent review, stale grants, exact receipts,
uncertainty, audit rollback, restart and tombstone collision. The existing
mandatory disposable PostgreSQL CI rehearsal adds separate review/worker grant
checks, real hold transitions, audit rollback and synthetic positive deletion
evidence on a recovered receipt; the native authored items remain intact.
A trusted actual Meko deletion/indexing contract, distributed external fence,
reviewed uncertain deletion/collision reconciliation, migration/archive and
production deployment review, and real two-agent acceptance remain gated.
