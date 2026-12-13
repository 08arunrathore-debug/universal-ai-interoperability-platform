# Disaster recovery engineering acceptance and remaining deployment gates

Reviewed 2026-12-13 against main commit `97e9c3f0ed9ea1a9bb7a012f96555ec8b7d6b0d7`.
This is an engineering evidence inventory for roadmap P3.15, not production
certification. P3.15 and the Phase 3 exit criterion remain partial.

## Verified engineering baseline

| Capability | Repository evidence | Verification scope |
|---|---|---|
| Encrypted SQLite snapshot and quarantine | [Recovery runbook](phase3-recovery.md) | Local authenticated backup, restoration, fencing |
| PostgreSQL logical manifests and archive | [PostgreSQL persistence](phase3-postgresql-persistence.md) | Native disposable database, encrypted archive and row integrity |
| Migration rehearsal, quarantine and catalog reconciliation | [PostgreSQL persistence](phase3-postgresql-persistence.md) | Native v17/v18 rollback, privileges and sequence checks |
| Permanent historical fences and held v2 release | [Fresh-evidence release](postgres-held-recovery-release.md) | Native trigger enforcement, fresh-scope eligibility, no CONNECT grant |
| Failure injection | [Recovery failure drills](postgres-recovery-failure-drills.md) | Interrupted restore, rollback, sequence consumption, archive/ACL drift |
| Objective assessment | [Recovery readiness](postgres-recovery-readiness.md) | Observed offline stage duration, missing production RTO/RPO remain unknown |
| Signed acceptance | [Acceptance verification](postgres-recovery-acceptance.md) | Real Ed25519 signatures, evidence-byte hashes, explicit objectives |
| Durable acceptance | [Acceptance ledger](recovery-acceptance-ledger.md) | Private SQLite transactions, single-use challenges and revocation |
| External checkpoint guard | [Signed checkpoints](recovery-ledger-checkpoints.md) | Tamper/rollback detection against independently retained pin |
| Witness CAS | [Independent witness](recovery-checkpoint-witness.md) | Separate local SQLite store, signed chain and publication conflict handling |
| Remote transport | [Witness transport](recovery-witness-transport.md) | Real loopback mTLS, publisher/reader authorization and unknown outcomes |
| Supervised lifecycle | [Witness service](recovery-witness-service.md) | Private preflight, subprocess publish/stop/restart; illustrative systemd unit |

PR #126's exact head `4444458fdcfd1c823582298e7774f21575bc7327`
passed [Python checks](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/49101304292),
[dependency audit](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/49101304276)
and [live integration checks](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/49101304346).
The [Python 3.13 job](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/49101304292/job/151039829702)
reported 682 test cases, 16 skips, and no failures/errors. All 14
witness transport/service tests passed, including actual child-process
restart. The dedicated PostgreSQL and Docker jobs passed as well.
The general suite's opt-in skips are not treated as passed tests.
The [PR #120 native recovery observation](https://github.com/08arunrathore-debug/universal-ai-interoperability-platform/actions/runs/49091136904)
reported rounded stages of 1 second to held verification, 2 seconds from
hold to release, and 2 seconds incident-to-release. Each duration is
rounded independently; this is a tiny disposable fixture, not a service
RTO, production-sized load test or RPO result.

## Outstanding requirements and acceptance owners

The roles below are required assignments, not named or confirmed staff.

| Gate | Status | Required operational evidence / responsible role |
|---|---|---|
| Production data inventory and recovery scope | Open | Service/data owner: database, object store, identity, secret and external dependencies; agreed recovery scope |
| Approved RTO/RPO | Open | Service owner: approved thresholds, trusted clocks, actual consistent checkpoints and healthy service restoration |
| Off-host encrypted backup lifecycle | Open | Storage operator: retention, scheduled execution, alerts, independent copy and restore, key custody/rotation |
| PostgreSQL PITR and other stores | Open | DB/storage operator: WAL archiving, restore target validation, Vault/object-store recovery as required |
| Independent witness and pin storage | Open | Security/operator: separate administration and failure domains, protected keys, durable external minimum pins |
| Witness service hardening | Open | Infrastructure operator: actual service manager restrictions, PKI renewal/revocation, network ACLs, request deadlines/rate limits, storage and health monitoring |
| Production capacity and failover | Open | Infrastructure/service owner: representative volume, concurrency, measured restore and end-to-end service RTO/RPO |
| External effect reconciliation | Open | Connector/identity operators: old-host isolation, upstream actions, identity/credential rotation and independent review |
| Incident and security acceptance | Open | Incident owner/independent assessor: actual drill, scoped security assessment, resolved critical findings and signed review |
| Pilot/cutover authorization | Open | System/customer owners: formal acceptance, separately reviewed traffic switching and operational rollback plan |

The recovery code does not automatically enable production, restore runtime
CONNECT, or authorize old project execution. Local ledger/witness commits
are not one distributed transaction; external pin freshness, administrative
separation and independent review remain essential. The v18 logical
manifest does not cover all cluster objects, physical recovery, or
external systems. No production deployment, measured production
RTO/RPO, PITR or external infrastructure evidence was inspected here.

## Priority transition

The engineering baseline is sufficiently established to resume core
interoperability work while external recovery gates remain open. This
does not waive the original roadmap exit criteria or claim that P3.15 is
complete. Continue in this order, using separate reviewed changes:

1. Combine the existing native PostgreSQL credential broker with the
   real disposable Vault TLS/AppRole/KV integration. Validate current
   approval/claim checks, version rotation, revoked token rejection,
   credential nonpersistence and unknown-effect behavior without paid
   services or unauthorized third-party writes. See
   [native credential broker](phase3-postgresql-credential-broker.md).
2. Connect native PostgreSQL stores to explicitly configured authenticated
   API/MCP entry points, preserving transaction-local authorization,
   pinned retrieval, private/shared knowledge and revocation boundaries.
   Do not silently switch the current SQLite default.
3. Exercise end-to-end independent AI host context/handoff exchange,
   using available authorized accounts. SDK-only tests do not satisfy
   P0/P1 real-product exit criteria.
4. Complete native external-action and distributed delivery integration
   with actual authorized business endpoints and audited workload identities.
5. Conduct the production recovery, security and pilot gates above once
   infrastructure and independent participants are available.

No numerical whole-project completion estimate is inferred from the number
of merged recovery PRs. The original 82 roadmap items and their documented
acceptance criteria remain the denominator; a local capability is not a
completed production gate.
