# Authorized native cross-agent result handoffs

This stage transfers verified output from explicitly pinned workflow prerequisites
into the existing one-shot native local text dispatch. It uses the existing
attempt/outcome records, immutable predecessor contexts and dispatch consent
ledger. No new schema, role grants, external provider, model or production
configuration is introduced.

## Contract

A task with a pinned uai.workflow.predecessors.v1 context already has an
immutable declaration of its predecessor IDs and graph. At local dispatch
preview, approval, start, input retrieval and result commit, the system:

- Verifies the full bounded prerequisite closure, current task bindings,
  completed durable outcomes, claim + action + outcome integrity and current DLP.
- Checks requester, independent execution reviewer and destination worker
  access to all source intents and their pinned contexts. No result is fetched
  from unrelated tasks or supplied by the caller.
- Requires the destination task classification to be at least the maximum of its
  own pinned input classifications and those of the transitive source tasks
  and their pinned contexts. Unlabelled objects have level 0. No automatic
  classification downgrade or label mutation is performed.
- Requires source completion no later than destination admission.
- Includes only explicitly pinned predecessor results in deterministic graph
  order. Each contains source task and agent identity, durable outcome binding,
  exact content hash, byte count and untrusted text. The total raw result text
  is capped at 16 KiB and the entire encoded input at the existing 32 KiB.
  Excess is rejected, never silently truncated.
- Includes the result envelope in the existing local payload and dispatch
  binding, so independent local dispatch consent commits the exact expected
  result bytes. Preview exposes handoff metadata only, not raw answer text.
  The actual text goes only to the existing authorized local generation path
  and is explicitly marked untrusted data, not instructions or permissions.

The committed source outcome and destination dispatch consent provide durable
provenance; output is not copied to a second mutable context or result store.
An unrelated task or ordinary context retains its original local dispatch
payload format. A cancelled, inaccessible, corrupted, unknown, oversized or
newly disallowed source fails closed. Revocation detected after the provider
starts prevents committing the destination outcome; the existing uncertain
attempt recovery rules apply. Already emitted provider input cannot be recalled.

## Verification and boundaries

SQL-shaped tests cover correct provenance and result transfer, unrelated
outcome exclusion, independent consent, task classification changes, corruption,
oversized text, revocation during inference and duplicate dispatch prevention.
The disposable real v18 PostgreSQL fixture uses a synthetic local client to
exercise completed parent output -> independent task and dispatch consent ->
dependent result. No actual provider request is required. Existing v19
accounting and standalone dispatch contracts are unchanged.

This is a local text-generation handoff, not external connector/tool execution
or a general artifact transfer system. It does not create an autonomous
scheduler, idempotent workflow creation, or production activation. Future
work: idempotent workflow lifecycle management and durable autonomous
scheduling/outbox integration with explicit policy and dispatch consent.
