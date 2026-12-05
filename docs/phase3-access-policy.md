# Project RBAC/ABAC overlay

The resource store now enforces an optional project access policy inside the same transactions as data access. Policies can restrict existing project membership; they cannot grant membership, change tenant identity, bypass suspension or give viewers write authority.

No configured policy preserves the previous role behavior. Once a policy exists, missing subject attributes and missing operation rules deny access. Trusted subject attributes specify a clearance (`public`, `internal`, `confidential`, `restricted`) and identity type (`human`, `service`). The project specifies its data classification and permitted identity types. Clearance must meet classification, and the current viewer/writer role must be allowed for the server-derived operation.

Exact operation rules override `*`; an empty role list explicitly denies that operation. For example:

```json
{
  "classification": "confidential",
  "subject_types": ["human", "service"],
  "permissions": {
    "*": ["viewer", "writer"],
    "task.approve": ["writer"],
    "action.execute": []
  },
  "expected_revision": 0
}
```

Use a positive operation allowlist instead of `*` when configuring production policy. Principal attributes are never taken from model output, request bodies or arbitrary identity-provider claims. Tenant administrators remain a separate privileged membership-management authority; this overlay controls project data/execution, not trusted operator access to the database.

## Storage and execution coverage

Operations include `context.read/write` (also semantic retrieval/indexing), `artifact.read/write`, `handoff.read/write`, `application.read/write`, `agent.read/execute`, `model.read/execute`, `task.submit/read/approve/cancel/execute/manage/delegate`, `action.submit/read/approve/execute/manage`, `project.read` for fixed-project setup and `audit.read`. Remaining internal access paths use generic `read` or `write`, which must also be explicitly allowed if used. Selecting an executable agent/model may check multiple permissions even before execution.

Project classification provides the baseline. Optional trusted document labels add stricter clearance requirements for contexts (all revisions), artifacts and handoffs. Direct reads and context appends enforce the label. Context lists, literal/semantic search, artifact/handoff lists and task lists/events filter unauthorized resources before pagination/ranking limits. Withheld resources expose neither their payloads nor their display summaries through these paths. This is whole-resource suppression, not selective field replacement. The authenticated membership inventory still lists assigned project IDs/roles; that inventory does not confer data access. Operational audit metadata remains available under the separate project writer/audit policy. Arbitrary external claims and a distributed policy service remain outside this implementation.

Handoffs inherit the current labels of pinned contexts. Tasks inherit pinned contexts and their delegated ancestors, even when a child has no explicit context references. Submission, replay of idempotent requests, approval, dispatch, claim, retrieval and completion check current labels. Increasing a source label or reducing requester clearance while a task runs discards its late result and settles accounting; a lower-clearance caller cannot retrieve the retained objective or prior results. Semantic indexing rechecks clearance after embedding and before commit; retrieval filters before returning snippets. An already authorized SQLite read transaction can finish with its prior snapshot, and bytes already delivered cannot be recalled.

Labels are trusted operator changes, not model or client classification claims. New unlabelled resources retain the project's baseline policy. Apply sensitive document labels before granting lower-clearance users project membership; do not publish confidential content into a broadly readable project and rely on a later label to undo disclosure. Manual copying into a new unlabelled resource has no automatic information-flow tracking; use a restrictive project baseline for such workflows. Automatically derived inheritance covers the explicit handoff/task reference graph described above, not arbitrary copied prose or independently submitted connector payloads.

Task claims, credential fetches and action execution recheck current policy. Task finalization and action result publication check execution permission again; revocation while inference is running fences the generated result. A network request already sent can finish after a race, so an unknown outcome still requires investigation. Existing read transactions may finish with their prior snapshot.

## Private operator commands

Set explicit trusted subject attributes:

```sh
.venv/bin/python -m platform_core.access_policy set-subject \
  --db /PRIVATE/hub.sqlite --tenant TENANT --user USER \
  --clearance confidential --subject-type human
```

Apply the private mode-0600 policy JSON with compare-and-set revision:

```sh
.venv/bin/python -m platform_core.access_policy set-project \
  --db /PRIVATE/hub.sqlite --tenant TENANT --project PROJECT \
  --policy-file /PRIVATE/project-policy.json
```

The initial expected revision is 0; subsequent updates must match the current revision. Policy/subject updates record scoped audit metadata in the same transaction. They are trusted local administration, not public HTTP APIs or independently authenticated human audit identities. Direct database access remains administrative authority.

Set a document label with a private operator command (the expected revision starts at 0):

```sh
.venv/bin/python -m platform_core.access_policy set-document \
  --db /PRIVATE/hub.sqlite --tenant TENANT --project PROJECT \
  --kind context --resource CONTEXT_ID --classification restricted --expected-revision 0
```

Kinds are `context`, `artifact` and `handoff`. Updates use compare-and-set and transactional metadata audits; a failed audit rolls back the label. Document clearance only restricts existing membership/project permission and never grants viewers write access. Labels survive restart and encrypted backup/restore and are included in project retention purge.

Deprovisioning removes clearance/type attributes as well as grants. A rehire requires explicit suspension removal, original identity restoration, selected membership grants and new attribute assignment; old clearance is not silently restored.

The project and document policy suites cover missing/insufficient clearance, human/service restrictions, non-elevation of viewers, exact-operation denial/default deny, stale policy updates, tenant boundaries, mid-generation permission revocation, rehire without historical clearance, all-version labels, discovery/search filtering, semantic races, inherited handoff/task/ancestor access, result fencing, audit rollback and restart. Existing API, MCP, credential and task suites cover the shared storage paths. External policy review and complete production ABAC acceptance remain outstanding.
