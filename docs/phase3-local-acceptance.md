# Phase 3 local acceptance record

This record distinguishes implemented local controls from production acceptance. It does not waive the architecture's production exit criteria or claim an independent assessment/customer approval.

## Reproducible validation

Reviewed universal dependency locks are in `dependency-locks/`. Verify freshness with `python scripts/check_dependency_locks.py`. CI bootstraps pip 26.2, installs the appropriate lock using `--require-hashes --only-binary=:all:`, and tests Linux Python 3.11–3.14. The audit job installs the complete optional set, performs strict vulnerability scanning and runs the full suite. Source bundles contain the committed locks and are signed with GitHub OIDC; the release workflow verifies the bundle against the repository, signer workflow, source commit/ref and hosted-runner requirement before uploading it.

`tests/test_phase3_local_acceptance.py` composes current project RBAC/ABAC, DLP, signed agent/tool descriptors, task approval, model generation, AppRole-backed credential acquisition, separately approved connector execution, deprovisioning and encrypted/quarantined recovery. It verifies denied sensitive publication, no effect before approval, no credential persistence, cached-principal denial and disabled recovered authority. The model, Vault and GitHub network responses in this integrated test are fixtures; it does not claim those services were deployed.

Separate real local evidence includes native workload mTLS, actual Docker/kernel controls, a temporary Vault 2.2.2 TLS/AppRole server (login, renewal, KV rotation and Vault-token revocation), and local Ollama generation through the gateway. See the individual component documents for their exact prerequisites and limits. Existing user databases and configured external services are not modified by these acceptance tests.

Additional local hardening includes [document labels](phase3-access-policy.md) with reference/ancestor inheritance and result fencing, [signed workflow trace propagation](phase3-telemetry.md) across ticket serialization/tracer restart, and [durable HTTP security auditing](phase3-siem.md) with a separately acknowledged SIEM stream. These controls have negative/race/privacy tests; their documentation identifies selective-redaction, other trace paths and protocol-level audit gaps. They do not establish deployed distributed policy, collector delivery or an operational SIEM.

The [live local injection record](evidence/phase3-local-injection.json) reports twelve approved real Ollama inferences against the versioned attack corpus, with unchanged capabilities, denied cross-tenant reads and no automatic connector effects. This verifies platform boundaries for one pinned text model, not deployed tool-agent safety, model refusal quality or independent red-team acceptance.

The default suite intentionally skips opt-in real Bubblewrap/container/Temporal/Vault, live local-model injection and host-Codex checks when their flags are absent. A skipped check is not a pass. Paid AI credentials are unnecessary for the core fixture suite, local Vault and installed local-model scenarios. Provider-specific subscriptions/permissions are not fabricated.

## Open production gates

The [per-item Phase 3 status](implementation-status.md) remains authoritative. Deployment-specific work includes authenticated remote workers/broker composition, issuer delegation/dynamic leases where needed, production PKI/enrollment, dedicated execution hosts/firewalls, complete provenance/dependency/image admission, organization-specific DLP/retention, collector/SIEM/on-call delivery and measured recovery/load acceptance. Local tests cannot establish an unconfigured production environment.

Independent penetration testing needs an actual independent assessor and remediation/retest evidence. A real pilot needs identified operators/customer, configured infrastructure and formal owner approval. The [operational acceptance procedure](phase3-operations.md) lists those evidence requirements. Until they are supplied, Phase 3's production exit is open; this record must not be used as a production security sign-off.

See [required hosted integration checks](phase3-required-live-ci.md) for dedicated live jobs. Generic suite skips remain deliberate when real prerequisites are absent; dedicated job results are the verification evidence.
