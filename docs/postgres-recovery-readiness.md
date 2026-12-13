# Recovery readiness and objective assessment

The read-only `platform_core.postgres_recovery_readiness` module records a
single recovery drill observation and compares it against explicitly supplied
recovery objectives. It does not authorize recovery release, grant runtime
access or activate a service.

## Measurements

| Metric | Start | End |
| --- | --- | --- |
| Restore duration | Restore start | Verified held database |
| Release duration | Verified held database | Independently verified release |
| Database recovery elapsed | Incident | Independently verified release |
| Observed service RTO | Incident | Independently observed healthy service |
| Observed RPO | Authenticated consistent source checkpoint | Incident |

All timestamps are timezone-aware and normalized to UTC. Operators must
use synchronized trusted clocks and record the actual incident and source
checkpoint rather than file creation/modification times. Fractional
seconds are rounded upward for integer-second objective comparisons.
A missing milestone, missing source checkpoint or absent successful
service-health evidence leaves the associated objective unknown, not zero.
The source checkpoint must be supported by source-checkpoint and archive
authentication evidence.

RTO and RPO limits are explicitly supplied by the service owner; no
production targets are assumed. The native CI fixture measures real restore
and release stages with a simulated incident and illustrative thresholds
of 300/60 seconds. Neither its checkpoint nor production service restoration
is claimed, so its observed RTO/RPO remain unknown.

## Required evidence

An operator and a distinct reviewer provide immutable evidence records
with SHA-256 digests and pass/fail dispositions for:

- Source checkpoint and archive authentication
- Independent schema/privilege reconciliation
- Historical replay prevention
- Old-host fencing
- External effect reconciliation
- Identity and credential rotation
- Restore-site capacity
- Service health
- Independent review

Missing, failed or duplicate records cannot establish readiness.
The report binds the asserted source and target database identities,
archive and manifest digests, operator/reviewer identifiers, UTC timeline,
objectives, and ordered evidence inventory into a reproducible SHA-256
record digest. Store the actual evidence separately in protected operator
storage. The digest is a content fingerprint, not a signature, and the
assessor does not authenticate the observers or verify external records.

## Usage

Construct a `RecoveryObservation` with environment (`ci`, `staging`,
or `production_drill`), distinct source and target names, archive and
manifest digests, operator and reviewer IDs, incident and restore-start
times, optional checkpoint and successive verification timestamps, and
a tuple of `EvidenceCheck` records. Invoke:

```python
from platform_core.postgres_recovery_readiness import (
    assess_recovery, RecoveryObjectives,
)

report = assess_recovery(observation, RecoveryObjectives(
    rto_seconds=approved_rto_seconds,
    rpo_seconds=approved_rpo_seconds,
))
```

The report identifies missing and failed evidence, unknown objectives,
threshold overruns and nonproduction environments. Only a complete
production-drill record meeting both objectives is eligible for
independent acceptance review. Even then, `external_evidence_verified`,
`activation_allowed` and `production_activated` remain false.
An independent operator must verify the underlying records and decide
whether to accept the operational exercise.

## Validation and remaining limitations

Unit tests exercise timeline ordering, independent reviewers, bound
identities, objective boundaries, evidence absence/failure, stable
fingerprints and production-vs-CI separation. The existing native
PostgreSQL job logs actual observed offline recovery durations.

This is not a measured production RTO/RPO, a failover controller, an
automatic release approval, or evidence of physical restore-site readiness.
Live operational drills, trusted timestamps, signed evidence, capacity
tests and external reconciliation still require independent verification.
