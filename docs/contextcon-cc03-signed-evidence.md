# CC.03r: signed native evidence provenance candidate

The optional offline verifier in `platform_core/meko_evidence_attestation.py`
implements the existing native recovery and reconciliation verifier contracts.
Its configuration is explicit: one enabled native export scope, up to 1024
signed subjects, and two distinct raw Ed25519 public keys provisioned from
independently controlled fence and outcome authorities. No private key, signing
service, external receipt intake endpoint, provider request or default startup
registration is introduced. Cryptography is already pinned in the development
dependency lock; an installation without that dependency cannot construct the
verifier.

## Contract and integration

1. Independent operators obtain evidence of permanent old-worker fencing (or
   permanent datapack isolation) and of the positive provider outcome. They
   inspect the actual native target and original receipts independently. Do
   not sign a client request or treat its digest as proof of observation.
2. Each computes the same `evidence_subject(scope, kind, target, evidence)`
   from the typed, verified native inputs. For recovery the target is the
   exact operation and original claim hash; for deletion and collision the
   target is the exact ordered snapshot passed to the native verifier.
3. Each signs `attestation_message(subject, role, observed_at, expires_at)`
   with its respective independently held key. The roles are `fence` and
   `outcome`; validity is an explicit UTC epoch interval of at most one hour.
   Configure the resulting immutable `SignedEvidence` records and trusted
   public keys into `SignedMekoEvidenceVerifier` at process startup.
4. Pass its `verify_recovery` and `verify_reconciliation` methods to
   `NativeMekoEvidence` for the human listener and to the respective native
   services for the separate worker. Both must trust the same independently
   provisioned authorities. The native transaction still verifies the
   original claim, grant/retention pins, review, state and single consumption.
   No signer has native review or worker authority simply by signing.

Signatures are domain- and role-separated and bind the immutable scope,
evidence kind, exact native target, receipt and two evidence digests. Signature
verification occurs again at preview, review and consumption; missing,
expired, future-dated, tampered, mismatched or duplicate evidence cannot
authorize a candidate. The verifier uses the system clock; operators must
maintain reliable UTC time and replace stale or revoked key material in every
trusted process before allowing further execution. Renewing a short-lived
attestation for the identical subject is permissible only after independent
re-observation and does not replace native review or authority checks.

## Boundaries

This proves cryptographic provenance relative to provisioned public keys, not
actual external fencing, provider receipt truth, signer independence, key
custody, or authorization to dispatch. The signing authorities and real
provider observation/fencing mechanism are still deployment gates. No
supported migration, public listener, new database grant, provider egress or
paid service is enabled. Synthetic signatures in automated tests are not
live provider acceptance.

A separate live Meko smoke on January 2, 2027 authenticated successfully,
discovered 49 MCP tools, and accessed datapack metadata. Isolated datapack
creation was rejected (API required a stored conversation ID, dashboard
creation also failed). The default datapack was left unchanged and the
temporary credential revoked; a subsequent authentication returned HTTP 401.
Actual shared-memory write/read and two real coding agents remain unverified.
