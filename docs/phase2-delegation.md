# Explicit bounded task delegation

`POST /v1/projects/{project_id}/tasks/{parent_task_id}/delegate` accepts the normal task submission fields and requires `task.delegate` plus current project write access. Only the original requester can delegate a completed parent. The selected target must be an active agent with the requested capability subset and an enabled model.

The server derives the parent ID, shared trace ID and incremented hop count. Every child starts at `approval`; a model response cannot approve or run it. Child requests retain scoped payload-bound idempotency. Trace creation is serialized in the same transaction as submission, reservation and outbox events, with limits of eight delegation hops, 32 total tasks and 4096 reserved output tokens across all tasks in the trace, including canceled tasks. Limits are conservative and not automatically replenished. Individual task runtime/model token limits remain authoritative.

The source identity remains the authenticated requesting client, not a fabricated authenticated workload identity for the parent agent. This is explicit user/service delegation, not unrestricted agent-to-agent fan-out. The caller must include the desired parent output as untrusted review input; linking a parent does not automatically grant new data or tool authority.

## LangGraph review coordination

The optional `LangGraphReviewCoordinator` runs an already approved parent through the local task runner, creates a reviewer child, and stops at that child's approval gate. A failed parent creates no reviewer request. Re-entry reuses the durable completed result and idempotent reviewer submission rather than rerunning inference. Graph state/results contain task IDs and status summaries; automatic tracing is disabled. The coordinator does not approve the reviewer or coding action. This review graph is currently a trusted worker API, not a new Temporal multi-agent workflow type.

## Real key-free coding scenario

```sh
.venv/bin/python scripts/demo_reviewed_coding.py --model llama3.2:latest
```

The script checks the installed model's full digest without downloading or cloud fallback. It creates separate planner and reviewer descriptors using that local deployment. The planner generates Python source; the linked reviewer evaluates it. Only an exact `APPROVED` review proceeds to preparation of a coding action, which still needs its own explicit demonstration approval before running in Bubblewrap. The approved payload includes the exact code and a provenance file with planner/reviewer/trace/model IDs. Generated text is never executed on the host.

On 2026-12-04 this real local scenario passed: both model calls completed, the shared trace was linked, the isolated code wrote and printed `READY`, and the temporary database/workspace were removed. Scripted demo decisions demonstrate the gate and audit, not physical human presence or separate provider subscriptions. Failure/recovery tests cover claim fencing, unknown outcomes, role revocation, approval barriers and graph re-entry. Live independent provider/workload identities and distributed multi-agent recovery remain unverified.
