# CC.03m: reviewed distributed positive-receipt recovery

The isolated native journal can now reconcile a lost or interrupted claim
without uploading again. This candidate is not a production worker or provider
gateway. It requires a trusted independent evidence verifier supplied by the
host; no default verifier is provided. It must independently verify permanent
fencing of the former worker (including outstanding remote effects) and
positive indexing evidence for the exact receipt. A caller-provided boolean,
digest, elapsed timeout or process exit alone is not evidence. The real
provider/gateway and distributed worker fencing contract remain gated.

## Transaction and role boundaries

- Three fixed, unnumbered append-only candidate tables record recovery review,
  revocation and single-use consumption. They reference native journal events
  and use full tenant/project/namespace/datapack scope. The earlier candidate
  event limit increases from four to five for a subsequent collision after
  recovery; there is no supported migration or existing database upgrade.
- An independent human with current pinned native approver/namespace/worker
  grants explicitly consents to the observed exporting (revision 2) or
  uncertain (revision 3) operation. Review binds the original claim digest,
  current immutable export, exact document identity, payload digest, stopped
  worker and indexed evidence digests. Request-key replay is exact and
  revocation is terminal. Raw tokens, content and evidence are not persisted.
- A current assigned service worker consumes the review exactly once. A
  second composition/restart rereads the review, target and current grants;
  the evidence verifier must independently establish the same evidence again.
  If the operation moved, evidence changed, review was revoked, or grants
  changed, fail closed. The reviewer cannot consume; the worker cannot review.
- In one serializable transaction, a formerly exporting claim becomes
  uncertain and then receives a positive receipt (revision 4). No new claim
  is issued; old tokens cannot complete the journal after recovery.
  Receipt, terminal state, consumption link and native audit commit together.
  A revoked original export review yields a quarantined receipt; a duplicate
  provider ID fences the entire scope. No absence inference, negative receipt,
  collision repair, deletion or blind retry is supported.
- Cross-host contention relies on serializable transactions and unique
  event/consumption keys. Database fencing alone cannot stop actual remote
  traffic; do not enable dispatch until the independently verified external
  fence and provider provenance are implemented. The verifier must be a
  bounded trusted local check, with no network I/O in the transaction.

## Tests and gates

Eight SQL-shaped tests cover interrupted/uncertain recovery, restart, blocked
old claim, altered evidence, permission and revocation, stale export
quarantine, collision revision, competing completion and audit rollback.
The existing required disposable PostgreSQL rehearsal additionally proves
reviewer/worker grant separation, actual transactional audit failure and
concurrent single-use reconciliation, using synthetic evidence. It does not
prove real Meko receipt provenance or real cross-host worker fencing.
Supported migration, role/recovery archive review, negative or collision
reconciliation, deletion/hold/retention, actual gateway and real two-agent
acceptance remain pending.
