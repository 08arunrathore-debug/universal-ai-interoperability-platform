# Phase 3 performance, incident response and deployment acceptance

## Local concurrency evidence (P3.16)

Run `python scripts/benchmark_platform.py --operations 500 --workers 8`. The benchmark always creates a fresh temporary database. It measures concurrent context publication/read/tenant-denial round trips, checks every committed write, and races task claims to require exactly one winner. A local result is recorded in `evidence/phase3-local-performance.json`. No production database or provider is used. Failures raise instead of being omitted from latency samples.

This is a reproducible local baseline, not a production capacity claim. HTTP/TLS, network/Vault/IdP latency, live inference, multi-host workers, long-duration load, overload/backpressure, memory pressure and percentile SLOs remain to be tested on deployment infrastructure.

## Incident response procedure (P3.17)

Before production, assign a named incident commander, security lead, identity/Vault operators, recovery operator and communications owner with a tested escalation channel. These roles are not assigned by this repository.

1. **Declare and preserve evidence.** Record UTC time, affected deployments/commit/image digests, symptom, scope and incident owner. Preserve audit/SIEM records and encrypted snapshots with access restrictions. Do not paste credentials or user content into tickets.
2. **Contain.** Isolate affected application/worker hosts and stop new effects. Disable compromised identities through the trusted deprovisioning path; revoke workload certificate pins/signing keys and rotate affected Vault/provider credentials upstream. A local binding change alone cannot invalidate an already issued remote credential.
3. **Fence accepted work.** Inspect running tasks/actions and external systems. Use existing revision/claim recovery controls. Mark ambiguous effects unknown and prevent automatic retries. Do not assume cancellation reverses an external write.
4. **Assess and eradicate.** Identify affected tenants, identities and data; determine whether source/dependency/image or configuration was compromised. Patch on a separate reviewed branch, run negative tests and dependency/image scans, and produce a verified new artifact. Keep vulnerable hosts isolated.
5. **Recover.** Follow the encrypted restore/quarantine drill in `phase3-recovery.md`. Reconcile current directory, revocations, signing trust, Vault versions, external effects and retention holds before restoring grants or switching traffic.
6. **Validate and communicate.** Confirm authorized and denied requests, role revocation, workload mTLS, offline sandboxes, egress denials, alert receipt, trace privacy, accounting and backup recovery. The communications owner determines required notices with the organization's responsible specialists.
7. **Close with evidence.** Record the timeline, root cause, affected scope, decisions, recovery evidence, remaining unknown effects and assigned corrective actions. Do not close because a process restarted successfully. Schedule a human tabletop/drill through the organization's process.

No destructive containment operation or external notification is performed automatically by this runbook. A production incident exercise and named owner sign-off remain outstanding.

## Independent penetration assessment (P3.18)

An independent assessor must receive written scope and test authorization from the system owner. Include tenant/role isolation, SSO/deprovisioning races, bearer/mTLS downgrade, broker/approval integrity, Vault/credential rotation, sandbox escape and aggregate limits, DNS/redirect/metadata egress, provenance/signing trust, DLP/injection, telemetry/backup privacy, retention and recovery. Use a staging environment with synthetic data and explicit rate/impact limits.

Required evidence: assessor identity/independence, deployment/artifact/configuration hashes, dates and scope, reproducible findings/severity, fixes and independent retest, accepted residual risks and owner signature. Local developer tests are not an independent penetration test. No assessment or passing result is claimed.

## Pilot deployment gate (P3.20)

A real pilot requires an identified customer/owner, approved users/data/workflows, deployment infrastructure, configured IdP/Vault/PKI/egress/SIEM/collector, verified deployment artifact, tested support/escalation, backup/key custody and agreed SLO/RPO/RTO. Confirm applicable provider permissions and select only available integrations; paid-provider credentials are not required for a local-model pilot, but operational systems still need configuration.

Start with least privilege and explicit effect approvals. Record one complete coding and business workflow, revocation during execution, failed/ambiguous effects, alert delivery, retention hold and restore/cutover drills. Approve rollout only after critical findings are resolved, independent retests and operational acceptance evidence are attached, and the named customer/system owners sign off. This repository has no real pilot customer, deployment approval or independent sign-off; those gates remain open.
