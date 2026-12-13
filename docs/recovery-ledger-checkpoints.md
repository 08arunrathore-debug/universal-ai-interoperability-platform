# Independently signed recovery acceptance checkpoints

The acceptance ledger is append-only through its administrative API, but an
older disk copy can erase consumption or revocation records. The checkpoint
module provides tamper-evident inventories and an optional guarded write
API. No schema migration or alteration of existing ledger records is required.

## External trust boundary

Keep the authoritative latest signed checkpoint, its fingerprint, the ledger
identity (a random 32-byte hex identifier), and an independently trusted
Ed25519 public key outside the ledger's storage and recovery domain. The
independent checkpoint signer must protect its private key and review the
ledger transition. A trusted external service or operator must serialize
updates to the latest pin, reject forks and keep earlier checkpoints.
The module supplies portable canonical checkpoint bytes. Use the separate
[checkpoint witness backend](recovery-checkpoint-witness.md) for durable
CAS publication; independent deployment and external minimum-pin storage
remain operator responsibilities.

Never derive the expected latest fingerprint from a potentially restored
ledger or accept the checkpoint supplied by an untrusted recovery package
as the latest pin. Signatures alone do not establish freshness.

## Initial checkpoint

Use the existing operator ledger. Freeze writers while capturing and
independently reviewing the starting inventory.

```python
from platform_core.recovery_ledger_checkpoints import (
    capture_baseline, capture_successor, SignedCheckpoint,
    checkpoint_bytes, parse_checkpoint, verify_checkpoint,
    CheckpointedAcceptanceLedger,
)

proposal = capture_baseline(ledger, ledger_id=trusted_ledger_id,
                            now=trusted_utc_now, consent=True)
# Independent signer signs proposal.payload() using its protected key.
anchor = SignedCheckpoint(proposal, independent_signature)
# Publish checkpoint_bytes(anchor) and pin anchor.fingerprint() independently.
```

A baseline may cover an existing ledger only after independent inspection.
It does not prove the history before that baseline. Never establish a new
baseline to work around a stale or missing previously published checkpoint.

## Protected mutation and checkpoint advancement

For every operation obtain the current authoritative pin and signed
checkpoint from independent storage. Never cache a stale pin across
operations. Parse the canonical bytes and use the pinned key and identity.

```python
anchor = parse_checkpoint(external_checkpoint_bytes)
protected = CheckpointedAcceptanceLedger(
    private_ledger_path, anchor=anchor, ledger_id=trusted_ledger_id,
    public_key=trusted_checkpoint_public_key, expected_digest=latest_pin,
)

policy = protected.issue(trusted_policy_template,
                         now=trusted_utc_now, consent=True)
# Do not distribute the policy or rely on a mutation's result yet.
proposal = capture_successor(
    protected, anchor, ledger_id=trusted_ledger_id,
    public_key=trusted_checkpoint_public_key,
    expected_previous_digest=latest_pin, now=trusted_utc_now,
)
# Independently review the single new record and sign proposal.payload().
successor = SignedCheckpoint(proposal, independent_signature)
# Atomically advance the external pin from latest_pin to successor.fingerprint()
# in the trusted external store, retaining the signed checkpoint.
verify_checkpoint(protected, successor, ledger_id=trusted_ledger_id,
                  public_key=trusted_checkpoint_public_key,
                  expected_digest=new_external_pin)
```

The same procedure applies to consume, challenge revocation and key
revocation. Each protected write verifies the entire checkpoint inventory
inside the ledger's BEGIN IMMEDIATE transaction, then checks that precisely
one record has been added and none removed or altered. Concurrent
protected writers using the same pin cannot both commit against the same
intact ledger. A successful mutation makes the old checkpoint stale and
blocks further protected writes. A successor binds the previous signed
checkpoint fingerprint and an incremented sequence number. Advancing over
multiple unanchored events is refused.

The checkpoint records domain-separated SHA-256 row fingerprints of all
four ledger tables, including their timestamps. It does not contain
private keys or original evidence. Canonical envelopes are bounded to
7 MiB and inventories to 100,000 rows. Parsing alone is not verification.
Independent review and the pinned signature are required.

## Failure response and remaining limitations

A local ledger commit and external checkpoint publication cannot be atomic
with this implementation. Freeze writers through independent publication,
do not rely on local mutation results until the successor is durably pinned
and verified, and fail closed on uncertain outcomes. Inspect the ledger and
external history offline if publication fails. Do not retry by issuing a new
challenge or resetting the pin. Rollback of an unanchored last mutation
cannot be detected solely from the previous checkpoint; this is why no
result may be relied upon before publication.

The base AcceptanceLedger API remains available for trusted local inspection
and unguarded legacy deployments; using it for writes bypasses the protected
mode. Status reads are not themselves checkpoint verification. Only the
protected write API enforces the supplied pin, and callers must obtain the
genuine latest external pin. This code cannot establish that a caller
actually used independent storage, prevent a malicious owner from changing
both stores, provide external compare-and-swap by itself, or prevent split-brain
deployments using separate ledger copies. The separate witness backend is available; independent deployment and
operational key management remain requirements.

Eight new regressions exercise real signatures, canonical serialization,
older database copies, stale anchors, altered history, concurrent writers,
failed transactions, time and inventory bounds and multiple unanchored
events. No production activation is authorized.
