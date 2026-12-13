"""Offline verification of independently signed production recovery records.

The caller supplies a trusted policy and verification time, not a policy
embedded in the evidence package. Signatures authenticate attestations, not
the underlying operational facts. This module never grants activation.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .postgres_recovery_readiness import (
    RecoveryObjectives, RecoveryObservation, assess_recovery, _actor, _digest, _utc, _REQUIRED,
)
from .recovery import RecoveryError

_MAX_RECORD_BYTES=1024*1024
_MAX_POLICY_WINDOW=timedelta(days=7)


def _canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode("ascii")


@dataclass(frozen=True)
class AcceptancePolicy:
    """Out-of-band, administrator-approved trust anchors and drill scope."""
    challenge: str
    source_database: str
    target_database: str
    archive_digest: str
    manifest_digest: str
    objectives: RecoveryObjectives
    operator: str
    operator_key: bytes
    reviewer: str
    reviewer_key: bytes
    valid_from: datetime
    valid_until: datetime

    def __post_init__(self):
        for value in (self.challenge,self.archive_digest,self.manifest_digest):
            _digest(value)
        for value in (self.source_database,self.target_database,self.operator,self.reviewer):
            _actor(value)
        if self.source_database==self.target_database or self.operator.casefold()==self.reviewer.casefold():
            raise ValueError("distinct database identities and independent signers required")
        if not isinstance(self.objectives,RecoveryObjectives):
            raise ValueError("administrator-approved recovery objectives required")
        for key in (self.operator_key,self.reviewer_key):
            if type(key) is not bytes or len(key)!=32:
                raise ValueError("raw Ed25519 public key required")
            Ed25519PublicKey.from_public_bytes(key)
        if hmac.compare_digest(self.operator_key,self.reviewer_key):
            raise ValueError("independent signing keys required")
        start,end=_utc(self.valid_from),_utc(self.valid_until)
        if not timedelta(0)<end-start<=_MAX_POLICY_WINDOW:
            raise ValueError("bounded recovery acceptance window required")
        object.__setattr__(self,"valid_from",start)
        object.__setattr__(self,"valid_until",end)

    def fingerprint(self):
        return hashlib.sha256(_canonical({
            "version":1,"challenge":self.challenge,
            "source":self.source_database,"target":self.target_database,
            "archive":self.archive_digest,"manifest":self.manifest_digest,
            "objectives":[self.objectives.rto_seconds,self.objectives.rpo_seconds],
            "operator":self.operator,"operator_key":self.operator_key.hex(),
            "reviewer":self.reviewer,"reviewer_key":self.reviewer_key.hex(),
            "valid_from":self.valid_from.isoformat(),"valid_until":self.valid_until.isoformat(),
        })).hexdigest()


@dataclass(frozen=True)
class Approval:
    role: str
    signed_at: datetime
    signature: bytes

    def __post_init__(self):
        if self.role not in ("operator","reviewer"):
            raise ValueError("recognized signing role required")
        if type(self.signature) is not bytes or len(self.signature)!=64:
            raise ValueError("raw Ed25519 signature required")
        object.__setattr__(self,"signed_at",_utc(self.signed_at))


def _assess(policy,observation):
    if not isinstance(policy,AcceptancePolicy) or not isinstance(observation,RecoveryObservation):
        raise TypeError("trusted policy and validated observation required")
    expected=(policy.source_database,policy.target_database,policy.archive_digest,
              policy.manifest_digest,policy.operator,policy.reviewer)
    actual=(observation.source_database,observation.target_database,observation.archive_digest,
            observation.manifest_digest,observation.operator,observation.reviewer)
    if actual!=expected:
        raise RecoveryError("recovery record differs from trusted policy")
    report=assess_recovery(observation,policy.objectives)
    if not report["eligible_for_independent_acceptance_review"]:
        raise RecoveryError("recovery record is not eligible for acceptance review")
    return report


def _payload(policy,report,role,signed_at):
    return b"uai-postgres-recovery-acceptance-v1\0"+_canonical({
        "policy_digest":policy.fingerprint(),"record_digest":report["record_digest"],
        "role":role,"signed_at":signed_at.isoformat(),
    })


def approval_payload(policy,observation,role,*,signed_at):
    """Canonical bytes for independent offline Ed25519 signing.

    This helper never receives private keys. Signers must independently
    inspect the actual operational evidence before signing.
    """
    if role not in ("operator","reviewer"):
        raise ValueError("recognized signing role required")
    report=_assess(policy,observation)
    signed_at=_utc(signed_at)
    _check_signing_time(policy,observation,signed_at,policy.valid_until)
    return _payload(policy,report,role,signed_at)


def _check_signing_time(policy,observation,signed_at,now):
    if not (policy.valid_from<=signed_at<=now<=policy.valid_until
            and observation.service_restored_at<=signed_at):
        raise RecoveryError("recovery signature outside permitted observation window")


def _check_evidence(observation,records):
    # Only bounded exact bytes, never arbitrary file paths or network URLs.
    if type(records) is not dict or set(records)!=set(_REQUIRED):
        raise RecoveryError("complete recovery evidence byte inventory required")
    for check in observation.evidence:
        data=records[check.name]
        if type(data) is not bytes or not 1<=len(data)<=_MAX_RECORD_BYTES:
            raise RecoveryError("recovery evidence record exceeds bounds or is empty")
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(),check.digest):
            raise RecoveryError("recovery evidence digest mismatch")


def verify_acceptance(policy,observation,records,approvals,*,now):
    """Verify evidence bytes and two trusted signatures; never activate.

    A trusted caller must issue a unique challenge and enforce its own
    persistent consumption/revocation policy. This stateless verification
    cannot guarantee single use or independently validate external facts.
    """
    report=_assess(policy,observation)
    now=_utc(now)
    if not policy.valid_from<=now<=policy.valid_until:
        raise RecoveryError("recovery acceptance policy expired or not yet valid")
    _check_evidence(observation,records)
    if (type(approvals) is not tuple or len(approvals)!=2
            or any(not isinstance(item,Approval) for item in approvals)):
        raise RecoveryError("two independent recovery signatures required")
    by_role={item.role:item for item in approvals}
    if set(by_role)!={"operator","reviewer"}:
        raise RecoveryError("distinct operator and reviewer approvals required")
    if by_role["reviewer"].signed_at<by_role["operator"].signed_at:
        raise RecoveryError("independent review cannot precede operator approval")
    for role,key in (("operator",policy.operator_key),("reviewer",policy.reviewer_key)):
        item=by_role[role]
        _check_signing_time(policy,observation,item.signed_at,now)
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(
                item.signature,_payload(policy,report,role,item.signed_at))
        except (InvalidSignature,ValueError):
            raise RecoveryError("recovery approval signature invalid") from None
    receipt={
        "version":1,"policy_digest":policy.fingerprint(),
        "record_digest":report["record_digest"],"challenge":policy.challenge,
        "verified_at":now.isoformat(),"evidence_bytes_verified":True,
        "independent_signatures_verified":True,
        "approval_digests":{role:hashlib.sha256(by_role[role].signature).hexdigest()
                            for role in ("operator","reviewer")},
        "eligible_for_operator_acceptance":True,
        "external_evidence_verified":False,"single_use_enforced":False,
        "activation_allowed":False,"production_activated":False,
    }
    receipt["receipt_digest"]=hashlib.sha256(_canonical(receipt)).hexdigest()
    return receipt
