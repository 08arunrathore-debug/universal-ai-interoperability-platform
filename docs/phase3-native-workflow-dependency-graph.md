# Native workflow dependency graph planning (first slice)

The original local delegation graph is not the native PostgreSQL task
lifecycle. This slice introduces bounded native dependency planning without
changing the production schema or weakening approval boundaries.

`PostgresWorkflowPlanner.prepare` uses a single serializable read transaction
under the existing native attempt role to resolve explicit task IDs in the
same authenticated requester/project. It verifies each existing intent's
binding and current document/source permissions, rejects unknown, cyclic,
duplicate and self dependencies, and limits each graph to 32 tasks, 64
edges, eight dependency hops, eight parents per task and 4096 requested
output tokens in aggregate. Ordering is deterministic. No task is created,
approved, admitted, claimed or executed by the planner.

Persist the canonical result as a new ordinary versioned native context
through the existing authorized context publisher. Independently retain
its exact context ID, revision and SHA-256 commitment. This is a durable
planning document, not an execution grant. `evaluate` reopens exactly that
revision, validates current context authorization/DLP, checks its hash and
canonical graph against current verified intent evidence in a single
serializable read transaction. It verifies native claim, attempt and
outcome bindings without disclosing any result text. A child is eligible for
admission consideration only when its own intent is approved, every
prerequisite has a verified completed outcome and the child has not been
admitted already. Cancelled/unknown/uncompleted prerequisites block
descendants. Existing admission before dependency completion is reported
as a dependency violation, not treated as readiness.

Tests cover graph validation, durable reopen, completed prerequisites,
independent approval, cancellation, pin mismatch and no execution. The
disposable native task acceptance also adds a separate reviewer intent and
persists a graph using actual PostgreSQL restricted roles. No production
schema migration, cross-tenant data sharing or provider credit is required.

This is intentionally the first orchestration slice. A graph context is
untrusted data; the normal Native Task API is not yet dependency-gated.
The next work is dedicated durable workflow identity and admission/claim
enforcement, then a trusted scheduler with worker identity, cancellation
and recovery. A readiness report is not permission to invoke a provider.
