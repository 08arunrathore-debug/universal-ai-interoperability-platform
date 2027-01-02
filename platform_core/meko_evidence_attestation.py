"""Opt-in offline provenance verification for native Meko evidence.

A signature attests to an observation, not to the truth of the observation.
Operators must provision independent public keys and enforce real fencing and
provider observation outside this module. No network, private keys or signing
authority belongs in the native review/worker process.
"""
from dataclasses import dataclass
import re
import time
from types import MappingProxyType

from .meko_sync import ExportScope, IndexedReceipt, DeletedReceipt, _HASH, _hash, _json
from .postgres_meko_recovery import RecoveryEvidence
from .postgres_meko_reconciliation import ReconciliationEvidence

_DOMAIN = "uai.meko.native-evidence.v1"
_MAX_LIFETIME = 3600
_MAX_ENTRIES = 1024
_MAX_SUBJECT_BYTES = 128 * 1024


def _digest(value):
    return type(value) is str and re.fullmatch(_HASH, value) is not None


def evidence_subject(scope, kind, target, evidence):
    """Digest the exact native verifier inputs; no raw evidence is persisted.

    Recovery target is (operation, original claim hash). Reconciliation target
    is the exact ordered snapshot supplied by the native reconciliation service.
    This helper is also used by independently controlled offline signers.
    """
    if type(scope) is not ExportScope or not scope.enabled:
        raise ValueError("enabled trusted scope required")
    if type(target) is not tuple or not target:
        raise ValueError("exact native target required")
    if kind == "recovery" and type(evidence) is RecoveryEvidence:
        receipt = evidence.receipt
        if (len(target) != 2 or not all(_digest(v) for v in target)
                or type(receipt) is not IndexedReceipt or receipt.operation != target[0]
                or receipt.datapack != scope.datapack or receipt.indexed is not True):
            raise ValueError("invalid recovery receipt or target")
        fields = (receipt.operation, receipt.datapack, receipt.document_id,
                  receipt.payload_hash, receipt.indexed, evidence.stopped_worker_hash,
                  evidence.indexed_evidence_hash)
    elif kind in ("deletion", "collision") and type(evidence) is ReconciliationEvidence:
        receipt = evidence.receipt
        if kind == "deletion":
            if (type(receipt) is not DeletedReceipt or receipt.datapack != scope.datapack
                    or receipt.deleted is not True):
                raise ValueError("positive scoped deletion receipt required")
            receipt_fields = (receipt.operation, receipt.datapack, receipt.document_id, receipt.deleted)
        elif receipt is None:
            receipt_fields = None
        else:
            raise ValueError("collision retirement cannot carry a deletion receipt")
        fields = (receipt_fields, evidence.fence_hash, evidence.outcome_hash)
    else:
        raise ValueError("invalid evidence kind")
    payload = _json([_DOMAIN, scope.binding, kind, target, fields])
    if len(payload) > _MAX_SUBJECT_BYTES:
        raise ValueError("evidence subject exceeds budget")
    return _hash(payload)


def attestation_message(subject, role, observed_at, expires_at):
    """Canonical role-separated bytes for an independent Ed25519 signer."""
    if not _digest(subject) or role not in ("fence", "outcome"):
        raise ValueError("invalid attestation subject or role")
    if (type(observed_at) is not int or type(expires_at) is not int
            or observed_at < 0 or not 0 < expires_at - observed_at <= _MAX_LIFETIME):
        raise ValueError("invalid attestation validity interval")
    return _json([_DOMAIN, "attestation", role, subject, observed_at, expires_at])


@dataclass(frozen=True)
class SignedEvidence:
    subject: str
    observed_at: int
    expires_at: int
    fence_signature: bytes
    outcome_signature: bytes

    def __post_init__(self):
        attestation_message(self.subject, "fence", self.observed_at, self.expires_at)
        for signature in (self.fence_signature, self.outcome_signature):
            if type(signature) is not bytes or len(signature) != 64:
                raise ValueError("Ed25519 signatures must be exactly 64 bytes")


class SignedMekoEvidenceVerifier:
    """Bounded, startup-pinned inventory and separate public verification keys.

    Revalidates both signatures and their validity window at every preview,
    review and consumption. Rotating keys requires replacing the trusted
    configuration in every process; it is not an HTTP operation.
    """
    def __init__(self, scope, entries, *, fence_public_key, outcome_public_key):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if type(scope) is not ExportScope or not scope.enabled:
            raise ValueError("enabled trusted scope required")
        if (type(entries) is not tuple or not 0 < len(entries) <= _MAX_ENTRIES
                or any(type(e) is not SignedEvidence for e in entries)):
            raise ValueError("bounded signed evidence inventory required")
        for key in (fence_public_key, outcome_public_key):
            if type(key) is not bytes or len(key) != 32:
                raise ValueError("raw Ed25519 public key required")
        if fence_public_key == outcome_public_key:
            raise ValueError("independent fence and outcome keys required")
        indexed = {e.subject: e for e in entries}
        if len(indexed) != len(entries):
            raise ValueError("duplicate evidence subjects")
        self._binding = scope.binding
        self._entries = MappingProxyType(indexed)
        self._fence = Ed25519PublicKey.from_public_bytes(fence_public_key)
        self._outcome = Ed25519PublicKey.from_public_bytes(outcome_public_key)

    def _verify(self, scope, kind, target, evidence):
        try:
            if type(scope) is not ExportScope or not scope.enabled or scope.binding != self._binding:
                return False
            subject = evidence_subject(scope, kind, target, evidence)
            record = self._entries.get(subject)
            now = int(time.time())
            if record is None or not record.observed_at <= now < record.expires_at:
                return False
            self._fence.verify(record.fence_signature, attestation_message(
                subject, "fence", record.observed_at, record.expires_at))
            self._outcome.verify(record.outcome_signature, attestation_message(
                subject, "outcome", record.observed_at, record.expires_at))
            return True
        except Exception:
            # Signature, malformed input, clock and cryptographic errors deny.
            return False

    def verify_recovery(self, scope, operation, claim_hash, evidence):
        return self._verify(scope, "recovery", (operation, claim_hash), evidence)

    def verify_reconciliation(self, scope, kind, snapshot, evidence):
        if kind not in ("deletion", "collision"):
            return False
        return self._verify(scope, kind, snapshot, evidence)
