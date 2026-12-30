# CC.03d: local managed-worker fencing and independently reviewed recovery

This additive offline milestone implements local interrupted-worker recovery, not
a production distributed lease, provider acknowledgement, or proof of event
eligibility. The existing scope, independent approval, retention, promotion
and no-retry guarantees remain unchanged.

## Setup and trust boundary

Use a **fresh** owner-only SQLite journal on a trusted local Linux filesystem.
Construct `NativeMekoReview(kb, scope)` and `MekoSync(...,
worker_fencing=True, approve_export=review.authorize_export,
approve_delete=review.authorize_delete,
approve_recovery=review.authorize_recovery)` in trusted composition. The
previous default remains off. A legacy journal cannot be upgraded, even when
empty; a managed journal cannot be reopened in legacy mode. The persistent
mode binds the exact scope to the original device/inode. A copied/replaced
journal or hardlinked alias is rejected; reopening the same original journal
is supported. Never rename, replace, restore or hardlink a managed journal
while it is in use. Only trusted current-version workers using this managed
composition may access it; do not run older binaries, direct SQLite writers or
direct gateway clients on it. This does not fence malicious local processes,
forked unmanaged work, other machines, network/distributed filesystems or an
external provider. Use a dedicated private directory.

## Recovery flow

1. Every managed export, deletion and receipt-reconciliation coroutine holds
   a nonblocking exclusive Linux advisory flock on the pinned journal file
   from before its durable claim until exit. It is released on normal return,
   exception, cancellation or process exit. Concurrent managed calls fail
   closed instead of queuing, and no provider action is issued by a rejected
   call. On Linux local filesystems the advisory flock and SQLite byte-range
   transaction locking are independent.
2. An interrupted call can leave an `exporting`, `deleting` or
   `reconciling` row. A current independent native human reviewer inspects
   that exact state and revision, and explicitly consents using
   `review_recovery(principal, sync, operation, expected_revision=...,
   expected_state=..., consent=True)`. Issuance requires exclusive access
   to the managed fence and stores a review binding covering the journal
   identity, scope, row state and revision, immutable payload and promotion,
   existing egress/deletion review and document identifiers. It writes a
   native namespace-scoped, metadata-only audit record.
3. `sync.recover_interrupted(operation, reviewer=..., review_id=...)`
   reacquires the same fence, revalidates the current approver grant and
   exact review binding, then performs the existing revision-checked
   transition to **uncertain**, not queued/active/deleted. A busy lock,
   mismatched or revoked review, or stale revision denies recovery. Use
   `revoke_recovery` to revoke a review at its exact review revision.
4. Reconciliation remains read-only at the provider, receipt-bound and
   explicitly invoked. A positive receipt is necessary for changing the
   state; an uncertain or missing receipt cannot authorize retries. A local
   lock released after cancellation or process exit does not prove the
   provider stopped processing an already transmitted call.

Native decisions and journal transitions are not a single distributed
transaction. The fence serializes cooperative local worker calls, not
external provider activity or independently changing native approvals.
Authenticated service integration, PostgreSQL/distributed fencing, full
lifecycle audit, provider contract and actual isolated Meko/agent acceptance
remain gated.

## Reproduce

```sh
python -m unittest discover -s tests -p 'test_meko*.py' -v
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

Ten new Linux tests exercise cancellation/reopen, concurrent coroutine and
real subprocess contention, process exit, exact reviews, stale/revoked grants,
legacy/downgrade/copy/alias rejection, interrupted deletion and repeated
interruption during reconciliation. Provider work uses offline fixtures only.
