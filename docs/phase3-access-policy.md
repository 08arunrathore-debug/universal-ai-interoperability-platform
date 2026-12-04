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

Classification applies uniformly to project data, not individual rows or field labels. The authenticated membership inventory still lists assigned project IDs/roles; that inventory does not confer data access. The policy does not implement per-document redaction, query-time row filtering, arbitrary external claims, relationship-based authorization or a distributed policy service.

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

Deprovisioning removes clearance/type attributes as well as grants. A rehire requires explicit suspension removal, original identity restoration, selected membership grants and new attribute assignment; old clearance is not silently restored.

Five tests cover missing/insufficient clearance, human/service restrictions, non-elevation of viewers, exact-operation denial/default deny, stale policy updates, tenant boundaries, mid-generation permission revocation and rehire without historical clearance. Existing API, MCP, credential and task suites cover the shared storage paths. External policy review and complete production ABAC acceptance remain outstanding.
