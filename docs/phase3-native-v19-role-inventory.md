# Native v19 token accounting role inventory (staged)

Migration 19 is still an inactive candidate. The deployed schema and
native owner/runtime verification remain pinned to version 18. No live
database migration, role grant or runtime activation is performed.

The role profiles now describe the complete candidate v19 relation
inventory. Existing v18 permissions and sequence grants are unchanged.
For the new execution_token_usage table:

| Profile | Candidate permissions |
|---|---|
| attempt | SELECT |
| dispatch | SELECT, INSERT |
| All other runtime profiles (including management-dashboard) | None |

The attempt role is the existing authorized usage-reporting data source.
The dispatch role will write usage in the same terminal outcome
transaction; SELECT is needed by INSERT RETURNING and future checks.
Neither role can update, delete, truncate, grant privileges or alter
the table. The existing catalog inspector also rejects unauthorized
column grants, unexpected relations, ownership and role membership.
No new role or service is introduced.

Tests compare the v18 and v19 inventory of every existing profile,
including external actions, and reject unknown future versions.
The disposable PostgreSQL rehearsal applies the candidate DDL inside
a transaction, confirms all roles start without privileges on the new
table, verifies the staged grant plans for attempt and dispatch, applies
only those grants inside the rehearsal, and checks all other roles
remain denied. It also tests rejection of a column-level grant and
the old v18 inventory rejecting the candidate relation. All DDL, grants
and synthetic accounting records roll back. CI must verify the rehearsal.

Next: update backup/restore, recovery manifests and release verification
to cover the new ledger, then register the migration and coordinate the
actual runtime write/reporting paths. Keep the native startup gate
pinned until those changes and the migration/restore acceptance checks
are complete. No provider billing or prompt-token persistence is active.
