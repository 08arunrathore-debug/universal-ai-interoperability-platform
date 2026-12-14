# Native v19 historical recovery fences (staged)

The active release gate remains pinned to v18. The candidate v19 fence
primitives reuse the existing exact historical trigger and owner-only
sidecar verification. They are not exposed as a production release API.

The candidate checks the full v19 migration ledger and relation inventory.
The historical scope inventory includes every v18 guarded relation plus
execution_token_usage. The new ledger has BEFORE INSERT/UPDATE/DELETE row
guards and a BEFORE TRUNCATE statement guard, both ENABLE ALWAYS.
Historical tenant/project pairs cannot receive new accounting rows or have
existing records changed or deleted. New scopes remain distinct even if
they reuse a project identifier in another tenant.

Arming the candidate fence requires an isolated, quarantined transaction,
the authenticated post-quarantine v19 logical manifest, and independent
operator/reviewer evidence. Its owner-only receipt carries schema_version
19. A v18 receipt lacking that marker is refused. The shared inventory
verifier checks historical scope markers, authorization/configuration
fences, trigger definitions and states, ownership and runtime sidecar
privileges. No caller can use the staged primitive as an activation or
hold-release API; the transaction remains caller-owned and independent
catalog reconciliation is required.

Hosted PostgreSQL CI extends the authenticated candidate restore rehearsal
with rollback-only quarantine, guard installation, historical mutation and
replay denial, missing receipt-version rejection, disabled trigger detection,
a synthetic FK-complete fresh tenant accounting chain, cross-tenant move
denial and unchanged restored logical content after rollback. PostgreSQL
sequence consumption itself is not transactional. The rehearsal does not
invoke a provider or grant CONNECT.

Still pending: fence-aware archive metadata and held restoration/release,
fresh receipt binding for subsequent recovery, independent reference
reconciliation, migration registration and activation, atomic runtime
accounting and reporting. No production migration or release is performed.
