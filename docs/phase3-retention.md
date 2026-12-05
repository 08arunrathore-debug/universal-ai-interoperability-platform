# Phase 3 archived-project retention

`ProjectRetention` provides explicit trusted lifecycle administration for a quiescent tenant/project. Policies use compare-and-set revisions, a 1–3650 day retention period measured from archival, and a hold flag. Holds block purge. Archival requires no pending/running/ambiguous actions, nonterminal tasks or unresolved held costs; reconcile them through the operational process first.

Archival removes project memberships and blocks subsequent project access even if a stale operator regrants a membership. It is not a reversible UI action. Current implementations have no public archive/purge endpoint or automatic timer.

Examples for an existing private database:

```sh
.venv/bin/python -m platform_core.retention configure --db /private/hub.sqlite \
  --tenant tenant --project project --retention-days 30 --hold off --expected-revision 0
.venv/bin/python -m platform_core.retention archive --db /private/hub.sqlite \
  --tenant tenant --project project --expected-revision 1
# After the archive retention period, inspect counts without deleting:
.venv/bin/python -m platform_core.retention purge --db /private/hub.sqlite \
  --tenant tenant --project project --expected-revision 2
# Add --execute only after reviewing the plan and applicable hold/record requirements.
```

The eligible dry-run returns per-table row counts. Actual purge rechecks revision/hold/age/quiescence under the same write transaction, deletes tenant/project-scoped rows (including context/artifact/handoff/task/action/provenance/configuration data), retains the project tombstone/policy and durable audit metadata, and appends a purge audit. Foreign keys are deferred until all scoped rows are deleted; any failure, including audit failure, rolls back the entire purge. Other tenants/projects are unaffected. Tables without both tenant/project scope, such as global identity bindings and workload certificates, are not deleted by project retention.

This is logical application deletion. It is not secure disk erasure and does not remove historical SQLite/WAL/free-page bytes, encrypted backups, downstream SIEM/collector records, provider copies or global subject identities. Apply separate approved retention/hold procedures to those systems. Retained audit metadata includes historical actors/resources and requires its own retention policy. Do not describe this as a complete data-subject erasure or legal compliance implementation.

Tests cover archive denial, stale grants, age and hold gates, dry-run, CAS revisions, unresolved work, cross-tenant isolation, foreign-key integrity and atomic rollback on audit failure. No existing user data is purged by tests. P3.19 remains partial pending reviewed organization-specific data requirements, audit/global-identity retention, physical/backup deletion and production acceptance.
