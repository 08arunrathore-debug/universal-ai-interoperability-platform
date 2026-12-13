# Durable recovery acceptance ledger

The operator-side `platform_core.recovery_acceptance_ledger` module adds
single-use challenge consumption and permanent challenge/key revocations to
the stateless signed recovery evidence verifier. It is a private administrative
ledger, not a production activation gate or a runtime authorization service.

## Deployment boundary

Maintain exactly one authoritative ledger in a protected operator directory
(mode 0700), outside the platform database, backup archive, runtime hosts
and recovery target. Use local storage supporting SQLite's locking and
durability guarantees. Initialize it once, explicitly, using
`initialize_ledger(path)`. The database is created atomically with mode 0600;
existing files are never replaced. Opening a missing, nonprivate, linked or
schema-incompatible file fails closed rather than creating or repairing it.

Only an independently authorized administrator may operate the ledger.
The calling process and its clock are trusted. The API is not an
authentication service; consent flags prevent accidental writes, not
unauthorized access by a process already controlling the operator account.

## Issuance and consumption

```python
from platform_core.recovery_acceptance_ledger import (
    AcceptanceLedger, initialize_ledger,
)

# One-time initialization in a pre-existing private directory.
ledger = initialize_ledger(private_ledger_path)
# Subsequent sessions reopen the same authoritative ledger.
ledger = AcceptanceLedger(private_ledger_path)

policy = ledger.issue(trusted_policy_template, now=trusted_utc_now,
                      consent=True)
# Distribute this returned policy, with its new random challenge, independently
# to the operator and reviewer. Collect the signed evidence as before.
receipt = ledger.consume(policy, observation, evidence_bytes, approvals,
                         now=trusted_utc_now, consent=True)
```

Issuance generates a random 32-byte challenge and stores its immutable
policy fingerprint, signing-key fingerprints and issuance time. Consumption
requires the exact issued policy, nonrevoked keys and challenge, signatures
dated no earlier than issuance, and the existing signed evidence verifier.
Verification and consumption execute in one BEGIN IMMEDIATE transaction.
The unique consumed-challenge key and SQLite write serialization prevent
concurrent or subsequent acceptance of the same challenge. The receipt is
returned only after commit; its fingerprint binds the stateless verification
receipt and ledger consumption timestamp.

Do not substitute the stateless verifier for this workflow. A stateless
verification receipt explicitly does not establish single-use consumption.

## Revocation and audit

```python
ledger.revoke(policy.challenge, now=trusted_utc_now, consent=True)
ledger.revoke_key(revoked_public_key, now=trusted_utc_now, consent=True)
state = ledger.status(policy.challenge)
```

Challenge and key revocations are permanent through this API and cannot be
removed or overwritten. A key revoked after issuance blocks consumption
and future issuance with that key. Revoking an already consumed challenge
or signing key does not erase the historical consumption record; status
reports both facts. Status is read-only and never grants activation.
An administrative timestamp earlier than the latest recorded event is
rejected; use a synchronized trusted clock.

The ledger stores fingerprints and timestamps, not private keys, original
evidence, raw signatures or credentials. Preserve the signed package and
receipt separately in protected evidence storage. A successful receipt
does not verify the truth of the external operational evidence, grant
CONNECT, provision runtime roles, or activate production.

## Durability limits

Single-use protection applies to the authoritative ledger on intact
transactional storage. A malicious filesystem administrator, copied or
rolled-back ledger, or split-brain operator deployment can defeat it.
Use the optional signed checkpoint guard in
[recovery-ledger-checkpoints.md](recovery-ledger-checkpoints.md) to detect
rollback against an independently maintained latest pin. An actual external
witness, distributed consensus and OS-level access control remain outside
this API.
Do not restore this ledger from an older platform backup or create a
replacement ledger to recover an uncertain outcome. Keep it independently
backed up and reconcile with an independently protected audit history
before resuming issuance or consumption after storage loss.

On failure, preserve the ledger and inspect status. An unknown commit
outcome is not permission to retry using a new challenge. Revocation is
serialized with consumption; it cannot retrospectively undo previously
performed external actions. Actual operational acceptance remains a
separate human decision.

## Tests

Eleven unit regressions cover real Ed25519 approvals, mode-0600
initialization, durable reopen, concurrent consumption, invalid evidence
rollback, policy substitution, pre-issuance signatures, challenge/key
revocation, clock rollback, expiry, explicit consent, challenge collisions
and unexpected schema. No existing CI job or skip condition changes.
