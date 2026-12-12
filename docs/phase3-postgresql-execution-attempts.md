# PostgreSQL execution attempts and recovery (partial)

Migration 13 adds immutable single-claim attempt records containing a local
action ID, approved capability and exact binding, plus one terminal outcome.
Composite foreign keys pin the claim and any attempt; a completed result
requires an attempt. ExecutionAttemptRuntimeRole can append attempts/outcomes
and audit, read admissions, claims, policy, registry and pinned inputs, but
cannot mint or alter claims, budgets, approvals, contexts or deployments.
Other roles deny the new tables. No tenant RLS.

The API records one local text.generate/plan/review action per task, not a
generic external connector/coding action. Start and finish require the
assigned service identity, exact claim/attempt/action binding and current
requester/reviewer/worker authorization, deployment, source and cancellation
checks. No external calls occur. Deadline is original claim timestamp plus
approved runtime, compared against database clock, without reset on start.
Existing claims use trusted application wall clock; clock synchronization
is an operator prerequisite. A deadline check is not process cancellation
or a guarantee of commit before the deadline. Results are bounded to 64 KiB,
checked against current DLP, hashed, and untrusted. Reported output tokens
are bounded by the reservation, not independently measured or billed.

Authorized human recovery with current task visibility and explicit consent
may append an unknown terminal outcome after expiry, including cancelled
or revoked-deployment claims and unstarted claims. It never requeues,
releases the reservation or retries an external effect. A late finish
cannot overwrite an existing terminal record; serializable conflicts
surface without automatic retry. Unknown commit outcomes need inspection.
Recovery cannot bypass a hidden task's document restrictions. No broad sweep,
heartbeat, reassignment, remote-effect reconciliation, provider cancellation,
or actual dispatch. Output read revalidates current task visibility and DLP,
not prior deployment enablement. No public API or MCP wiring.

The disposable PostgreSQL gate exercises actual migrations, new role and
start/finish/read smoke path. Fixtures exercise deadline, revocation,
rollback, tampering and recovery. Distributed races, full action handler
registry, payload-bound external effects and production acceptance remain
pending. No live production database was modified.
