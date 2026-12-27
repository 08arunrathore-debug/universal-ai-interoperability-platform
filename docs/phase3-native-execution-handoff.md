# Native authorized execution handoff

A known task ID is sufficient to retrieve the next eligible artifact from
the existing supervised task-service listeners. No manual transfer of
admission or dispatch binding, or claim ID, between human and worker
sessions is required. This is an explicit pull workflow, not an executable
queue, automatic claim/run, worker reassignment or authorization shortcut.

## Listener and artifact boundaries

The routes below are relative to /v1/projects/{project_id}/tasks/{task_id}.
All require the configured listener's audience, platform.access and task.read
in addition to the operation-specific scope.

| Route (GET) | Listener / scope | Artifact |
| --- | --- | --- |
| /admission/handoff | Certificate-bound workload / task.execution.claim | task_id, binding, reserved_tokens, dispatch_enabled=false |
| /claim/handoff | Assigned human reviewer / task.local_dispatch.approve | task_id, claim_id, worker, deadline, dispatch_enabled=false |
| /dispatch/handoff | Certificate-bound workload / task.local_dispatch.run | task_id, claim_id, dispatch_binding, deadline, dispatch_enabled=false |

The human browser alias is /v1/execution-review/projects/{project_id}/tasks/{task_id}/claim/handoff;
it observes the same HTTPS loopback boundary and no-store headers as existing
review routes. The browser button retrieves the current assigned claim and
populates the claim ID only. It does not create a dispatch preview, enable
consent or approve inference automatically. The operator still reviews and
confirms independently. Manual known-ID entry remains supported.

The worker obtains an admission after independent human approval. In a
read-only serializable transaction the service runs exactly the claim
eligibility checks, including current human/worker authority, pinned source,
deployment provenance, approved intent, budget and optional project-worker
fence. It returns no binding before consent or after claim. The existing
explicit claim POST repeats the checks atomically and claims once.

The human retrieves a live claim only as its assigned reviewer and only when
the existing dispatch review checks succeed. No prompt, source content,
review digest, or dispatch binding is returned. The worker retrieves a
dispatch binding only after exact stored dispatch consent is present; the
service recomputes the current claim/payload/deployment/deadline binding
and compares the persisted consent. An existing attempt, expiration,
terminal outcome, changed authorization, policy or model denies the handoff.
The subsequent explicit run still repeats all checks and records exactly
one attempt before model access.

None of the GET operations writes admissions, claims, consents, attempts,
outcomes or execution audit evidence. Repeated reads before consumption may
return the same artifact; the write operations remain single-use. A retrieved
artifact is not an independent capability or a guarantee that its next
operation will succeed. All requests use scoped native authorization; no new
database grants, schema, token scopes, provider or identity configuration is
required. No bearer credential or provider prompt is returned or persisted
by the new interfaces.

## Verification and limits

SQL-shaped tests exercise assigned identity, scope, listener boundary, absent
consent, exact persisted binding, current label/model restrictions, optional
claim fence, tampered consent, expiry, no writes/provider calls and replay
denial. Both v18 and v19 dispatch fixture profiles exercise the transition.
The required disposable supervised PostgreSQL/TLS fixture uses worker
handoff responses for explicit claim and run (the controlled workflow
profile preserves its existing scheduler claim), checks unavailable stages,
and exercises retrieval of the human claim in Chromium. Hosted CI must
pass to establish real-service evidence.

Task-ID discovery is provided by the existing task/inventory APIs. The opt-in
[bounded claim-next operation](phase3-native-task-claim-next.md) selects one
existing admission from an explicit task cohort; no autonomous daemon, push
notification, cross-host queue, automatic
provider execution, generic external-action handoff, or production
deployment is implied.
