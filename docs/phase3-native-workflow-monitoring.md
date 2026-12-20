# Native workflow monitoring and recovery dashboard

The native human workflow execution listener now exposes
POST /v1/projects/{project_id}/workflows/{workflow_id}/monitor with
`{"expected_digest":"sha256:..."}`. It requires a human workload-independent
identity with task.execution.recover, task.read and context.read and current
project/document permissions. The entire pinned graph and every node must
be visible; the response is a bounded, serializable snapshot of up to
32 nodes. It includes recorded graph and native claim states independently,
dependency blockers, deadline, state counts and quarantine availability.
A cancelled or dependency-violating graph node can still have an expired
claim. Closing prevents additional scheduling but does not suppress recovery
inspection. The report includes no task objective, input/output, credentials
or execution/dispatch binding; it is not live provider telemetry.

## Optional supervised human console

Configure the existing human workflow execution app with an explicit
`browser_port=8443`. Serve it using the operator's independently configured
HTTPS loopback listener at `https://127.0.0.1:8443/workflow-recovery`.
The app does not start a server, provision credentials or activate a
production service. The workload listener rejects dashboard configuration.

The page accepts a human bearer token (memory only), authorized project ID,
workflow ID and independently pinned digest. It shows state, counts,
dependency blockers and claim deadline, and offers quarantine only on
snapshot rows that have expired nonterminal claims. Each click requires
explicit confirmation. The backend rechecks current permissions, workflow
membership, deadline, terminal state and consent in the existing native
quarantine transaction; no action is authorized by the browser snapshot.
A success clears the display until manually refreshed. Ambiguous failures
are not retried; reload and inspect before taking further action.

Dashboard JSON routes use a dedicated /v1/workflow-admin prefix with fixed
loopback Host, same-origin checks, restrictive CSP, no caching, no token
persistence/forwarding and text-only rendering of returned metadata.
There are no automatic refreshes, background dispatch, bulk actions,
workflow discovery, new grants, schema migration or paid provider calls.
The existing independently authorized workflow and task recovery APIs
remain unchanged.
