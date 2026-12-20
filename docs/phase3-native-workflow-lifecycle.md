# Native workflow lifecycle

The human workflow authoring API accepts an optional `request_key` (1–128 characters)
on POST workflow registration and predecessor publication. A key is scoped to the
tenant, project, requester and operation. The deterministic UUID is an identity,
not a credential. Keyed requests additionally require context.read. An explicit
retry of the same validated graph returns the original version-one metadata
without another context publication or audit event. A different valid graph
under the same key conflicts (HTTP 409). Current task access, publication and
read policy still apply. Unkeyed requests retain the earlier random identity
behavior. Serialization failures and uncertain commits must be handled with
explicit retries, not automatic replay.

POST /v1/projects/{project_id}/workflows/{workflow_id}/close accepts
`expected_digest` and boolean `consent: true`. It requires the workflow owner
and task.read, task.submit, context.read and context.write. Closing publishes
an immutable version-one receipt atomically with its audit event. Repeated
authorized closes return the original receipt. GET reports scheduling_closed
and state closed, with an empty ready list; task state remains unchanged.
The native scheduler's preview, approve and claim all verify the receipt
within their own transaction, reject a closed workflow, and fail closed
on corrupted receipts.

Closing prevents further workflow-scoped scheduling; it is not task cancellation,
claim revocation, a recall of work already dispatched, or a global task
admission block. Other workflows may share the same task, and existing direct
task APIs retain their independent authorization rules. Concurrent close and
scheduling operations may serialize in either order. A completed closure
prevents subsequent workflow scheduler operations. There is no reopen operation
or automatic scheduler, worker loop, outbox, provider invocation or production
activation in this change. Existing role grants and schema are unchanged.
