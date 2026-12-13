"""Read-only assessment of recovery drill observations and operator evidence.

No database mutation, service activation, credential access or approval grant.
Times and evidence records are supplied by trusted observers; the assessor
validates their structure and computes objective comparisons, not their truth.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re


_REQUIRED = (
    "source_checkpoint", "archive_authentication", "reference_reconciliation",
    "historical_replay_prevention", "old_hosts_fenced", "external_effects_reconciled",
    "identity_credentials_rotated", "restore_site_capacity", "service_health",
    "independent_review",
)
_ENVIRONMENTS = ("ci", "staging", "production_drill")
_MAX_SECONDS = 366 * 24 * 60 * 60


def _digest(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9a-f]{64}",value):
        raise ValueError("SHA-256 evidence digest required")
    return value


def _utc(value):
    if not isinstance(value,datetime) or value.utcoffset() is None:
        raise ValueError("timezone-aware observation required")
    return value.astimezone(timezone.utc)


def _elapsed_us(start,end):
    delta=end-start
    return (delta.days*86400+delta.seconds)*1000000+delta.microseconds


def _seconds(start,end):
    if start is None or end is None:
        return None
    # Round upward so a fractional-second overrun cannot pass an integer objective.
    return (_elapsed_us(start,end)+999999)//1000000


def _actor(value):
    if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",value):
        raise ValueError("explicit observer identifier required")


@dataclass(frozen=True)
class RecoveryObjectives:
    rto_seconds: int
    rpo_seconds: int

    def __post_init__(self):
        for value in (self.rto_seconds,self.rpo_seconds):
            if type(value) is not int or not 0<=value<=_MAX_SECONDS:
                raise ValueError("explicit bounded recovery objective required")


@dataclass(frozen=True)
class EvidenceCheck:
    name: str
    passed: bool
    digest: str

    def __post_init__(self):
        if self.name not in _REQUIRED or type(self.passed) is not bool:
            raise ValueError("recognized recovery evidence check required")
        _digest(self.digest)


@dataclass(frozen=True)
class RecoveryObservation:
    """Explicit observation timeline; checkpoint is not archive file mtime.

    Missing milestones remain unknown. Service-restored is an independently
    observed healthy service, not merely successful database recovery.
    """
    environment: str
    archive_digest: str
    manifest_digest: str
    source_database: str
    target_database: str
    operator: str
    reviewer: str
    incident_at: datetime
    restore_started_at: datetime
    checkpoint_at: datetime | None = None
    held_verified_at: datetime | None = None
    release_verified_at: datetime | None = None
    service_restored_at: datetime | None = None
    evidence: tuple = ()

    def __post_init__(self):
        if self.environment not in _ENVIRONMENTS:
            raise ValueError("recognized recovery environment required")
        _digest(self.archive_digest)
        _digest(self.manifest_digest)
        for name in (self.source_database,self.target_database):
            if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,62}",name):
                raise ValueError("explicit database identity required")
        if self.source_database==self.target_database:
            raise ValueError("distinct recovery source and target required")
        _actor(self.operator)
        _actor(self.reviewer)
        if self.operator.casefold()==self.reviewer.casefold():
            raise ValueError("independent recovery reviewer required")
        for field in ("incident_at","restore_started_at","checkpoint_at",
                      "held_verified_at","release_verified_at","service_restored_at"):
            value=getattr(self,field)
            if value is not None:
                object.__setattr__(self,field,_utc(value))
        if self.incident_at is None or self.restore_started_at is None:
            raise ValueError("incident and restore start observations required")
        if self.restore_started_at<self.incident_at:
            raise ValueError("restore cannot precede incident")
        if self.checkpoint_at is not None and self.checkpoint_at>self.incident_at:
            raise ValueError("recovery checkpoint cannot follow incident")
        previous=self.restore_started_at
        for milestone in (self.held_verified_at,self.release_verified_at,self.service_restored_at):
            if milestone is not None and (previous is None or milestone<previous):
                raise ValueError("recovery milestones missing or out of order")
            previous=milestone
        if type(self.evidence) is not tuple or len(self.evidence)>len(_REQUIRED):
            raise ValueError("bounded evidence tuple required")
        if any(not isinstance(item,EvidenceCheck) for item in self.evidence):
            raise ValueError("invalid recovery evidence record")
        if len({item.name for item in self.evidence})!=len(self.evidence):
            raise ValueError("duplicate recovery evidence check")


def assess_recovery(observation,objectives):
    """Return deterministic evidence assessment, never an activation decision."""
    if not isinstance(observation,RecoveryObservation) or not isinstance(objectives,RecoveryObjectives):
        raise TypeError("validated recovery observation and objectives required")
    o=observation
    checks={item.name:item for item in o.evidence}
    missing=sorted(set(_REQUIRED)-set(checks))
    failed=sorted(name for name,item in checks.items() if not item.passed)
    rpo=_seconds(o.checkpoint_at,o.incident_at)
    rto=_seconds(o.incident_at,o.service_restored_at)
    # A timestamp without corresponding successful observation evidence is
    # not a verified service RTO or verified checkpoint RPO.
    if not all(name in checks and checks[name].passed for name in
               ("source_checkpoint","archive_authentication")):
        rpo=None
    if not checks.get("service_health") or not checks["service_health"].passed:
        rto=None
    metrics={
        "restore_to_verified_hold_seconds":_seconds(o.restore_started_at,o.held_verified_at),
        "held_to_verified_release_seconds":_seconds(o.held_verified_at,o.release_verified_at),
        "incident_to_verified_release_seconds":_seconds(o.incident_at,o.release_verified_at),
        "observed_rto_seconds":rto,"observed_rpo_seconds":rpo,
        "rto_target_seconds":objectives.rto_seconds,"rpo_target_seconds":objectives.rpo_seconds,
        "rto_met":None if rto is None else rto<=objectives.rto_seconds,
        "rpo_met":None if rpo is None else rpo<=objectives.rpo_seconds,
    }
    blockers=[]
    if missing:
        blockers.append("missing_evidence")
    if failed:
        blockers.append("failed_evidence")
    if rto is None or rpo is None:
        blockers.append("unverified_recovery_objective")
    if metrics["rto_met"] is False or metrics["rpo_met"] is False:
        blockers.append("objective_exceeded")
    if o.environment!="production_drill":
        blockers.append("nonproduction_environment")
    # This only means the supplied record is complete for an independent
    # operator review. It does not authenticate identities or attestations.
    report={
        "version":1,"environment":o.environment,
        "archive_digest":o.archive_digest,"manifest_digest":o.manifest_digest,
        "source_database":o.source_database,"target_database":o.target_database,
        "operator":o.operator,"reviewer":o.reviewer,
        "timeline":{field:(getattr(o,field).isoformat() if getattr(o,field) is not None else None)
                    for field in ("incident_at","restore_started_at","checkpoint_at",
                                  "held_verified_at","release_verified_at","service_restored_at")},
        "metrics":metrics,
        "evidence":[{"name":name,"passed":checks[name].passed,"digest":checks[name].digest}
                    for name in sorted(checks)],
        "missing_evidence":missing,"failed_evidence":failed,"blockers":blockers,
        "eligible_for_independent_acceptance_review":not blockers,
        "external_evidence_verified":False,"production_activated":False,
        "activation_allowed":False,
    }
    # Content fingerprint is for reproducible records, not a signature.
    report["record_digest"]=hashlib.sha256(json.dumps(report,sort_keys=True,
        ensure_ascii=True,separators=(",",":")).encode("ascii")).hexdigest()
    return report
