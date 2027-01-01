# CC.03o: reviewed deletion reconciliation and collision retirement

The unnumbered native candidate now records exact conflicting provider IDs
and their original owners. It adds append-only reconciliation review,
revocation, and consumption records, plus journal revisions through eight.
None of this changes supported migrations, production roles or provider
transport; only fresh disposable provisioning is supported.

## Positive deletion outcome

A current independent human reviewer pins the exact deleting or
deletion-uncertain revision, original deletion claim digest, operation and
document binding, explicit unheld project retention revision, native grant
revisions and independent evidence digests. Missing or held policy blocks
review; reissued policy or grants invalidate it. The old worker need not
return its original token, but a trusted verifier must independently prove
permanent fencing of the former worker and positive deletion evidence for the
exact document. Absence, timeout, caller claims and hashes alone are not
proof. Reconciliation records an observed outcome, not retrospective
authorization for provider actions that might have occurred during a hold.
Actual provider I/O and fencing/provenance remain disabled.

The assigned service worker independently consumes the exact review once,
revalidating all pins and evidence in the serializable transaction. A positive
receipt, event, consumption and audit commit together. A failure leaves
the original state fenced; no requeue, retry or native purge is performed.

## Collision outcome

The original indexed receipt remains reserved, including if its owner is
already deleted. A new collision history record binds the competing operation,
original owner and exact provider document ID. No second receipt is assigned.
An independent review covers the entire bounded scope inventory and collision
records plus local evidence of permanent external isolation. Changes to any
bound inventory invalidate the review. Consumption atomically marks all
collision entries collision-retired. This is deliberately conservative:
the datapack remains permanently fenced against new staging, claims and
mapping, and its reservation cannot move to a different scope. No ambiguous
document is deleted or remapped. Retirement can occur under hold because
it only records isolation and preserves all evidence. A future explicitly
reviewed migration to a distinct verified datapack is a separate task.

## Verification and remaining gates

Eight SQL-shaped tests cover interrupted and uncertain deletion, hold/grant
changes, exact evidence, replay, audit rollback, collision history and
retirement. The existing required disposable PostgreSQL rehearsal extends
the separate restricted reviewer/worker roles, actual receipt rollback and
synthetic positive outcome/retirement checks. Live CI must pass before merge;
synthetic evidence does not prove actual provider or external worker fencing.
Real gateway contracts, authenticated control plane, supported migration and
backup/recovery role review, and two real agent acceptance remain gated.
