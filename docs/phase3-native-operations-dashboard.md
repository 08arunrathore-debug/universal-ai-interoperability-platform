# Native operations dashboard

This opt-in read-only slice extends the existing private management dashboard.
It does not add a service listener, database privileges, production activation
or service-control authority. The dashboard cannot run probes or read sampler
credentials, configuration, or its SQLite database.

## Publish a bounded report

As the existing monitor owner, after at least one complete sampling round:

```sh
python -m platform_core.native_health_monitor snapshot --config /private/monitor/config.json
```

The command opens the existing sample database read-only, verifies the exact
configuration binding, and exports the last fully committed sampling round as
JSON. It does not probe, change counters, initialize state, or acknowledge
alerts. Missing, contradictory, mismatched or incomplete state fails closed.

A trusted operator must explicitly transfer this sanitized JSON to a distinct
absolute path owned by the dashboard service account (private directory, mode
0600 regular file, no links). Publish by atomic replacement in that directory;
never share the monitor database, TLS keys, token files or configuration.
No automatic publisher, cross-account privilege change or schedule is installed
by this change. The snapshot contains fixed service identifiers, statuses,
timestamps, bounded integer counters, failure threshold and alert flags, not
URLs, private paths, credentials or arbitrary diagnostic messages.

## Enable the existing management dashboard

Add **both** fields to its existing private configuration:

```json
{
  "monitor_snapshot": "/private/dashboard/readiness.json",
  "monitor_operators": ["explicitly-mapped-idp-subject"]
}
```

These fields supplement the existing configuration, not replace it. The path
must already exist, be distinct from all other configured private files, and
meet the existing private-path checks. The configured subjects must resolve to
mapped native principals. Enable only for trusted host-level operators: metrics
describe the host, not one tenant/project. Both fields are rejected in other
service profiles; omitting both leaves the original dashboard unchanged.

Open `/dashboard/operations` on the existing loopback TLS listener. The GET
`/v1/dashboard/operations` requires the normal dashboard token audience,
`platform.access`, `dashboard.read`, `project.manage` and
`dashboard.operations.read`, an explicitly allowlisted principal, and live
read-only database checks for human subject eligibility, suspension and recovery
hold. The same host/origin, CSP, no-store and metadata audit controls apply.
Tokens stay in page memory and disconnect clears rendered results.

The report distinguishes all 17 listeners from the legacy 9-listener inventory.
An age above 180 seconds marks data stale and returns null for current
`all_ready`; counters and alerts remain historical. The browser also expires
the freshness label without another request. Integer service counters use
decimal strings to preserve exact values in JavaScript. A corrupt or missing
report produces a sanitized 503 and the UI clears prior results.

The trust boundary is the private, operator-provisioned file; this is not a
cryptographic remote attestation, continuous uptime report or production SLA.
External alert delivery, autonomous remediation, automatic snapshot publication,
production deployment and cross-browser/accessibility acceptance remain open.

## Verification

Focused tests cover read-only export, CLI output, threshold alerts, stale and
legacy coverage, tampering, invalid configuration, opt-in and scope separation,
live eligibility, recovery boundary inheritance and unavailable snapshots.
The supervised native PostgreSQL/TLS fixture checks both supported schema
versions; the required Chromium fixture renders the 17 service rows and clears
them on disconnect. CI execution is required before accepting that evidence.
