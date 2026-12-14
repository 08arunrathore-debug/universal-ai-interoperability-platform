# Native v19 model-level FinOps reporting

The existing authorized human GET /v1/projects/{project_id}/execution-usage
and loopback FinOps dashboard now include a provider_usage object when the
task listener is explicitly configured with schema_version 19. The v18
response and browser assets remain unchanged. No new OAuth scopes, database
grants, workload routes or write endpoints are introduced.

The existing cumulative output allowance and all reservations are preserved.
The report groups immutable usage records by exact local model tag and pinned
digest in the same read-only transaction. Joins are scoped by tenant, project
and task, and verify completed outcome, attempt and admission consistency;
the schema's existing foreign key binds dispatch consent. The attempt reader
does not receive consent table access. Group counts, reservations, reported
completion tokens and total coverage are checked for consistency. Reports
with more than 100 model/digest groups fail closed rather than silently
truncating totals.

The provider_usage object distinguishes completed records with token reports
from completed records without a report. It exposes measured prompt and
completion token totals and other reported completion tokens. Missing prompt
history is unknown, not zero, and no records are backfilled. Prompt aggregates
are decimal strings so the dashboard can validate exact integers using
BigInt without precision loss. All counts are provider-reported, not
independently verified measurements or charges. Billing status remains
not_accounted. No prices or monetary estimates are invented.

The v19 browser dashboard displays coverage and model-specific counts,
retains the existing same-origin/loopback restrictions, memory-only bearer
token, no-store headers and text-only DOM rendering, and clears all model
metadata on project or token changes, errors and disconnect.

Required CI adds aggregate unit tests, exact mixed measured/record-only
coverage through a real restricted PostgreSQL attempt role, supervised TLS
human/worker endpoint acceptance and Chromium verification of the v19 model
table, coverage totals and clearing behavior. All tests remain subject to
CI verification. No live database or production service was modified.

Next: provider billing reconciliation with explicit tariff/currency provenance
and independent evidence, and coordinated remaining service compatibility
and recovered-v19 promotion. No live provider billing is enabled.
