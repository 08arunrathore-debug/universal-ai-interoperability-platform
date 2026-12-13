# Offline production recovery acceptance verification

This phase adds a read-only verifier for the recovery readiness assessment.
It validates exact evidence bytes and separate Ed25519 operator/reviewer
signatures against a trusted, externally provisioned acceptance policy.
It is not an execution or release gate and grants no database privileges.

## Trust and preparation

The service owner must independently establish the incident, consistent
checkpoint, recovery objectives, source/target identities and expected
archive and manifest digests. The operator and reviewer must independently
inspect the original evidence and validate the operational facts.

Provision an AcceptancePolicy using an independently authenticated
configuration channel, never a policy supplied by an untrusted evidence
package. Assign different trusted human identities and independently
controlled Ed25519 public keys. Authenticate their ownership and current
authorization, including key validity/revocation, outside this module.
Generate a new random 32-byte challenge (represented as 64 lowercase hex
characters) for each acceptance review. Set a UTC validity window of at
most seven days. The challenge and the complete policy, including objective
thresholds and both keys, are bound to each signature.

The evidence inventory must contain the ten named readiness records, each
as exact nonempty bytes of at most 1 MiB. Large operational evidence can be
represented by a separately reviewed record referencing protected original
artifacts. Record bytes and any sensitive supporting material must remain
in trusted operator storage. Do not log them or expose them to the runtime.
The archive digest and manifest digest are trusted policy inputs; this
module does not reopen the database or decrypt an archive.

## Sign and verify

Construct the RecoveryObservation and evidence records as described in
postgres-recovery-readiness.md. For each role use the exact policy and
observation to generate the canonical signature payload:

```python
from platform_core.postgres_recovery_acceptance import (
    Approval, approval_payload, verify_acceptance,
)

payload = approval_payload(policy, observation, "operator",
                           signed_at=operator_signing_time)
# Sign independently using the operator's protected Ed25519 private key.
# The verifier itself never handles private keys.
operator_approval = Approval("operator", operator_signing_time,
                             operator_signature)
# Repeat independently for reviewer, after operator approval.
reviewer_approval = Approval("reviewer", reviewer_signing_time,
                             reviewer_signature)

receipt = verify_acceptance(
    policy, observation, evidence_bytes,
    (operator_approval, reviewer_approval), now=trusted_utc_now,
)
```

The verifier recomputes the readiness report against the policy's approved
objectives, checks exact scope, requires a complete eligible production
drill, verifies each evidence digest, checks signing order and policy
validity, and verifies both signatures using the trusted public keys.
A domain-separated canonical message includes the policy fingerprint,
readiness record fingerprint, signer role and UTC signing timestamp.
Approval timestamps must be after observed service restoration and within
the policy's validity window, and cannot be later than verification time.

A successful receipt contains only fingerprints and status fields. It
indicates eligibility for operator acceptance, not automatic acceptance or
permission to activate production. Both signatures and evidence byte
integrity have been checked, but external evidence truth has not been
independently verified by the software. The receipt digest is a content
fingerprint, not an additional digital signature.

## Fail-closed boundaries

Reject missing, modified, unexpected or oversized records, invalid or
duplicate signatures, mismatched identities or keys, policy substitution,
expired policies, changed objectives, changed observations, nonproduction
records and unfulfilled objectives. Never use a prior release receipt in
place of the new acceptance record.

The verifier is deliberately stateless. For durable single-use acceptance,
use the separate operator-side ledger documented in
[recovery-acceptance-ledger.md](recovery-acceptance-ledger.md). Check current
signer authorization and trust through the independent operational process. Repeating the same valid package
within its policy window can verify again; the receipt explicitly reports
single_use_enforced=false. Signatures authenticate attestations, not facts
or trusted timestamps. The independently managed policy, protected private
keys, trusted clock, external evidence and actual operational acceptance
remain prerequisites. No production RTO/RPO or real failover is claimed
by passing synthetic tests.

Nine unit regressions use real generated Ed25519 keys and exercise
tampering, scope and key changes, signature roles, expiry, evidence
bounds, objective changes and environment separation.
