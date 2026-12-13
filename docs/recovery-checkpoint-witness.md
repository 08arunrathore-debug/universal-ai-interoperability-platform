# Independent recovery checkpoint witness

The recovery checkpoint witness provides a durable, separate operator-side
SQLite backend for signed checkpoint publication. It retains the complete
signed chain and uses transactional compare-and-swap (CAS) to select one
successor of the current head. A separate [mutual TLS transport](recovery-witness-transport.md)
is available for independently hosted deployment. Actual deployment and
distributed consensus remain outside this backend.

## Deployment and trusted inputs

Deploy the authoritative witness outside the acceptance ledger, platform
database and recovery backup domain. Use a private mode-0700 directory and
local filesystem storage supporting SQLite's locking and durability
guarantees. The witness file is created explicitly, atomically, with mode
0600, and never silently replaced or repaired.

Independently approve the baseline checkpoint and configure the trusted
ledger identity, Ed25519 public key and baseline fingerprint out of band.
Keep the independent signing key protected; the witness never receives
it. Preserve the latest independently observed fingerprint in trusted
storage outside the witness to detect rollback of the witness itself.
The witness verifies its complete retained chain on each operation,
including the signed baseline, sequence, predecessor, timestamps, exact
one-row append and signatures. The history is bounded to 4096 checkpoints
and 128 MiB of canonical envelope bytes; capacity exhaustion fails closed
and requires reviewed archival/continuity planning, not automatic pruning.

## Publication procedure

```python
from platform_core.recovery_checkpoint_witness import (
    initialize_witness, CheckpointWitness, publish_verified,
)
from platform_core.recovery_ledger_checkpoints import (
    capture_successor, SignedCheckpoint,
)

trust = dict(ledger_id=trusted_ledger_id,
             public_key=trusted_checkpoint_public_key,
             expected_baseline_digest=trusted_baseline_fingerprint)
# Once, after independent baseline review:
witness = initialize_witness(witness_path, signed_baseline,
                             **trust, consent=True)
# Later:
witness = CheckpointWitness(witness_path, **trust)
head = witness.latest(minimum_digest=independent_minimum_pin)
guarded = witness.open_guarded(ledger, minimum_digest=head.fingerprint())

policy = guarded.issue(trusted_policy_template,
                       now=trusted_utc_now, consent=True)
# Do not distribute or rely on the policy yet.
proposal = capture_successor(
    ledger, head, ledger_id=trusted_ledger_id,
    public_key=trusted_checkpoint_public_key,
    expected_previous_digest=head.fingerprint(), now=trusted_utc_now,
)
# Independently review the new record and sign proposal.payload().
successor = SignedCheckpoint(proposal, independent_signature)
report = publish_verified(witness, ledger, successor,
                          expected_previous_digest=head.fingerprint(),
                          consent=True)
# Retain the latest verified fingerprint in independent trusted storage.
```

Apply this process to each issuance, consumption or revocation. Freeze
competing writers throughout mutation, signing and publication, and do
not reuse a guarded writer. The witness verifies exact local state before
and after publication through publish_verified. CAS publication itself is
atomic in the witness: concurrent competing signed successors cannot both
become its accepted head. A repeat of the exact current signed checkpoint
is idempotent. The low-level publish method checks the signed transition,
not local database state; use publish_verified for operational reliance.

## Uncertain outcomes

Retain the exact proposed signed envelope and predecessor fingerprint.
Inspect the witness rather than making another local mutation:

```python
state = witness.publication_status(
    successor, expected_previous_digest=head.fingerprint())
```

- published_current: the proposal is the current head. Recheck local
  state and the independent pin before relying on the result.
- published_historical: publication occurred but the head advanced.
  Inspect current history and state; do not replay the proposal.
- not_published: the predecessor is still current and the exact transition
  is valid. Only after independently verifying the current local ledger
  and witness freshness may the operator publish the same proposal.
- conflict: another head won or the witness diverged. Freeze and reconcile
  offline; never replace the witness or reset a pin to force publication.

There is no automatic retry. A local commit and witness commit are not
one atomic distributed transaction. A lost local unanchored mutation can
only be detected with independent evidence of that mutation; never act
on unanchored results. The witness must be protected from rollback, or
checked against an independently protected minimum pin on each operation.
A rollback of both the witness and all external pins remains outside the
guarantee. CAS rejects published forks at one authoritative witness, not
unpublished local split-brain mutations or forks at separate witnesses.
No recovery activation, external evidence truth or production failover
is authorized by a verified checkpoint.

Nine regressions use actual SQLite transactions and generated Ed25519
keys, including competing publishers, failed and acknowledged-lost
publication, local/witness rollback, invalid transitions and signatures,
privacy, capacity limits and local state mismatch.
