# Native operational monitoring (partial)

An independent read-only sampler supports the complete seventeen-listener
inventory in configuration version 2: content, workload, task-human,
task-worker, action-human, action-worker, outbox, mcp-human, mcp-worker,
project-admin, membership-admin, application-admin, identity-admin,
policy-admin, policy-expansion, document-governance and management-dashboard.
The eight administrative/dashboard listeners use ordinary server-authenticated
TLS without OAuth or probe client credentials. Browser consoles share their
existing listeners and are not separate targets. It does not probe the manual one-shot event
consumer, recovery witness, model, identity provider or external connectors.
Readiness is evidence about the listener, not business availability or
complete dependency health.

Provision a dedicated non-root uaip-monitor account, private 0700 directory
and existing 0600 single-link monitor.json, empty state SQLite file and
reviewed CA files. The exact JSON fields are version (2), state (absolute
private path), failure_threshold (integer 1–5), services (object with all
seventeen exact names). Each human entry has port (distinct integer 1024–65535)
and ca (absolute private file). Each of workload, task-worker, action-worker,
outbox and mcp-worker additionally requires its own certificate and key
(absolute distinct private files). Enroll a dedicated probe certificate
mapped to a reviewed service principal in each listener's local registry.
Do not give the monitor OAuth credentials, native database credentials,
Vault access, application permissions or service-control authority. The
existing mapped readiness contract permits certificate-only health checks;
probe subjects should have no useful native application authorization.
Trusted local operator configuration and OS isolation remain prerequisites.

Example single entry (include all seventeen in the version 2 configuration):

```json
{"outbox":{"port":8774,"ca":"/var/lib/uaip-monitor/outbox-ca.pem",
"certificate":"/var/lib/uaip-monitor/outbox-client.pem",
"key":"/var/lib/uaip-monitor/outbox-client.key"}}
```

Run python -m platform_core.native_health_monitor check --config <private-file>
for local config/state validation (not a remote check); once performs one
parallel, bounded probe round. Only fixed loopback HTTPS /readyz requests,
TLS 1.3, explicit CA trust, no redirects, proxies, bearer credentials or
arbitrary URLs. Strict bounded JSON response validation distinguishes ready,
not-ready, denied, unreachable and invalid. Outputs contain only inventory version, monitored service count, complete-inventory
flag, fixed service labels, timestamp, probe latency, cumulative sample/success counts,
consecutive failures and alert state. No exception text, response content,
ports, paths, identity or credential values. Exit 0 means all ready, 1 means
one or more configured targets not ready, 2 means sampler/configuration failure.

## Upgrade from version 1

The explicit version 1 configuration still checks exactly its original nine
listeners and retains its original state binding. Outputs identify this legacy
coverage with inventory_version=1, monitored_services=9 and
complete_inventory=false; all_ready then refers only to configured legacy
targets. It must not be interpreted as health of the full platform.
Version 2 requires all seventeen entries, sets complete_inventory=true, and
cannot reuse a bound version 1 state database. Stop the timer explicitly,
retain the old state file for historical evidence, provision a new private
empty state file, and review the updated exact configuration and CA files.
Run check and once before explicitly restarting the timer. The new counters
start at zero; no automatic data migration, deletion or activation occurs.

Linux file lock prevents overlapping rounds. SQLite persists aggregate
counters and failure/recovery transitions atomically; one failed sample is
reported immediately, alert becomes active at the configured consecutive
failure threshold, recovery clears it. A changed configuration requires a
new reviewed state file; never silently reset counters. Counters measure
sampled readiness, not continuous uptime. No unbounded sample history.
Transition output is not a durable notification queue; a crash after commit
can lose a transition log. Active alert state remains in the next output.
The external operator must monitor sampler execution/staleness and consume
local journal output, including failures of the monitor itself.

Illustrative native-health-monitor.service and .timer run as a dedicated
account. No automatic installation or activation, remote exporter,
external alert destination, remediation or restart. After operator review,
the timer may explicitly be enabled for one round per minute. The existing
OpenTelemetry tracing remains independent. External collector, metrics
scraping/dashboard, long-term retention and multi-host aggregation are
still open. Unit tests exercise state persistence and alert transitions;
the required real supervised MCP fixture exercises actual TLS/mTLS health
probes and revocation. The eight native administration/dashboard fixtures
also exercise the actual token-free TLS probe independently. Versioned
coverage, upgrade binding and administrative failure/recovery transitions
are regression tested. Production timer installation and simultaneous
all-seventeen live deployment remain unverified.
