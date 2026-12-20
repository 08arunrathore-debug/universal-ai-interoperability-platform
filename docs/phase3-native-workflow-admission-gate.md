# Native workflow prerequisite enforcement (v18)

This is the next stage of the native workflow planner. It does not introduce a
new schema version, scheduler, external provider request or production activation.

## Immutable opt-in dependency contract

1. Submit independent predecessor task intents.
2. Call `PostgresWorkflowPlanner.prepare` with their bounded dependency graph.
3. Publish the returned content with its exact `dependency_summary`
   (`uai.workflow.predecessors.v1`) as a native context revision.
4. Submit the dependent intent with that exact context ID and version in
   `context_refs`. The existing intent binding commits its summary and content hash.
5. Obtain independent task approval and execution approval as usual.

The reserved marker is interpreted on pinned input only, never from a caller's
readiness flag or the latest context revision. Ordinary task inputs and v1
planning graphs with other summaries remain ordinary data. One pinned graph is
allowed per intent. Existing intents cannot be enrolled retroactively or
silently changed. A new unrelated intent without the pinned reference is not
part of that dependency chain.

## Enforcement

The existing admission binding path verifies the pinned graph inside the same
serializable transaction at preview, approval, claim and attempt/dispatch
revalidation. Every declared predecessor must have a current verified completed
outcome. Unknown, expired, cancelled, malformed, inaccessible, or prematurely
admitted predecessors fail closed. Nested pinned predecessors are traversed
with unique task, edge and depth bounds. No result body is returned by the gate.
The task's independent approval, deployment, cumulative budget, worker and
dispatch consent checks are unchanged.

The v18 execution admission role gains SELECT only on existing attempt/outcome
tables to verify durable results; the explicit role provision/inspection
process must be used before deploying the change. No additional writes are
granted. The opt-in v19 candidate inventory preserves the same read-only
permissions, as required by its additive role contract; v19 production
activation is not part of this change. Earlier schema profiles stay unchanged
and dependency-bearing admission must fail closed if outcome reads are
unavailable. No production grants are changed by this PR. Native v18 is the
integration acceptance target.

## Verification and remaining work

Focused SQL-shaped tests cover blocked preview and approval, no budget
reservation on rejection, success after completion, cancellation before claim,
nested cancellation after a predecessor completes, and malformed manifests.
The disposable v18 PostgreSQL fixture exercises real restricted roles and
strict cancellation before claim without another model invocation.

Next: native workflow authoring and scheduling API with explicit workflow
identity, state, and durable handoffs; graph markers do not provide global
membership for unrelated intents or automatically dispatch tasks.
