# Payload-bound coding and connector approvals

`ApprovedActions` stores the exact canonical payload and SHA-256 digest, requester, action kind, revision, approver and result. A trusted handler is bound to one tenant/project/kind tuple. An action in a different project cannot invoke that handler even if its requester has access to both projects.

Submission is idempotent by tenant/project/requester/request key and payload. The server creates `approval` revision 1. An authenticated writer's positive decision queues revision 2; rejection is terminal cancellation. Only the requester may claim queued work. The atomic running transition occurs before the handler can execute, so competing workers cannot repeat the action. Input mutation after submission cannot alter its approved payload.

The worker rechecks current membership before claiming and before publishing a result. Interrupted, timed-out or failed calls become `unknown`, because an external service may already have committed a side effect. Unknown actions are never automatically retried. A trusted operator may fence a crashed running action with `recover(expected_revision=...)`; a late worker cannot overwrite that fence. Before any new submission after an unknown remote outcome, an operator must inspect the remote system for the original effect. These semantics prevent automatic duplicate execution but cannot provide exactly-once effects across independent systems.

All lifecycle changes write audit metadata in the same transaction. Result data is bounded, scanned for recognized secrets and treated as untrusted. This is a parallel action lifecycle for executable effects, not an extension granting shell capabilities to text-agent descriptors. It does not yet publish action events to a distributed broker or use Temporal for action execution.

## API

Configure `create_app(..., actions=ApprovedActions(store, bindings))` with the same context store. Current scopes and project membership are required:

| Method/path under `/v1/projects/{project_id}` | Scope |
|---|---|
| POST `/actions` (`kind`, `payload`, `idempotency_key`) | `action.submit` |
| GET `/actions` or `/actions/{id}` | `action.read` |
| POST `/actions/{id}/decision` (`approved`, `expected_revision`) | `action.approve` |
| POST `/actions/{id}/run` (`expected_revision`) | `action.execute` |

No HTTP route configures a handler, credentials, recovery or arbitrary host mount. Approvers must inspect the stored payload returned by GET before deciding. The same writer may approve and execute; this is not a separation-of-duties or physical-presence guarantee.

## Coding action

`CodingAction(IsolatedCodingRuntime())` accepts exactly `files`, `argv`, `stdin` and `timeout_seconds` (1–85 seconds). The complete payload is approved before a fresh network-disabled sandbox runs. The demo configures only `coding.run` for its original demo project; newly created projects have no coding handler by default.

```sh
.venv/bin/python scripts/demo_approved_coding.py
```

This real key-free demonstration submits Python source, proves execution is blocked before approval, explicitly makes a demo approval decision, runs in Bubblewrap, verifies `READY` and a generated output file, and proves a duplicate execution is rejected. The sandbox and temporary database are removed. It does not impersonate a human approver or call a paid provider.

Tests cover payload-bound idempotency, approval and requester gates, current roles, project-bound handlers, single claims, cancellation/unknown outcomes, operator recovery fencing, API scopes and actual isolated code/file generation.
