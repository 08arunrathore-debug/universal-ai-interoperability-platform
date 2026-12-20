# Native workflow management and durable identity

This opt-in human-only API builds on the native v18 dependency admission gate.
It does not change the migration ledger, role privileges, provider dispatch,
deployment configuration or the active production listener. Operators supply
existing separately verified context and attempt role connections.

## API

All endpoints are project scoped and authenticated through the existing OAuth
introspection, explicit identity bindings, native human eligibility and
suspension checks, security audit, content integrity and no-cache controls.
Write endpoints require task.read, task.submit and context.write; the read
endpoint requires task.read, task.submit and context.read.

- POST /v1/projects/{project_id}/workflows/predecessors: publish an immutable
  predecessor graph from existing task IDs. Returns context_id, version and
  content_hash. Pin context_id and version in a dependent task's context_refs
  through the existing native task API.
- POST /v1/projects/{project_id}/workflows: register a durable workflow identity
  for submitted task intents. Accepts only dependencies (an explicit map from
  task IDs to their pinned predecessor IDs). Returns workflow_id, context_id,
  version and content_hash; retain the digest independently.
- GET /v1/projects/{project_id}/workflows/{workflow_id}?digest=sha256:...:
  read the exact version-one workflow graph, current task status and ready
  candidates. It returns metadata, not objectives, context bodies, or results.

The members must belong to the same requester/project. Every edge must match
the dependent's reserved pinned predecessor context byte-for-byte, including
closed ancestry; advisory edges, omitted parents and multiple pins are rejected.
The registry checks current access, DLP and integrity. A later context revision
cannot change an existing workflow identity. UUID and digest are not consent,
and ordinary standalone tasks are not enrolled.

Creation reads immutable task/configuration data with the attempt role and then
publishes with the context role in a separate transaction, rechecking the human
and publication policy. It intentionally creates a new identity per successful
POST; after ambiguous publication no automatic replay is performed. This is a
metadata registry, not a scheduling/claiming service. A context writer may also
publish workflow-shaped data via the context API, but the workflow reader
revalidates membership and ownership and confers no execution authority.

## Verification

SQL-shaped tests exercise durable identity across registry instances,
dependency readiness, digest and tenant/owner checks, immutable version-one
reads, omitted/advisory edges and closed three-node graph authoring. The native
disposable v18 acceptance fixture covers real roles, OAuth scope enforcement,
human workflow publication, registration, owner-only metadata and wrong-digest
failure without calling a model. Existing admission checks remain authoritative.

Next: bounded durable scheduling/fencing and authorized cross-agent result
handoffs, idempotent creation and workflow discovery/management of lifecycle
state. No automatic dispatch or global workflow ownership index is introduced.
