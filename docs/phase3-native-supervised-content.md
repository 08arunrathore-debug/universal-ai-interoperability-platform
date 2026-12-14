# Supervised native human content listener (partial)

A fixed opt-in launcher for context, documents and discovery only. It is
not the workload, task, connector, knowledge or MCP server. Use the locked
PostgreSQL/HTTP dependencies and the illustrative systemd unit only after
independent operator review. No service is enabled by this repository.

Provision the dedicated non-root uaip-content account, root-owned
read-only application and environment, private service directory
(mode 0700), separate existing mode-0600 single-link files and dedicated
runtime roles. Perform the separate owner deployment preflight from
phase3-native-deployment-preflight.md before startup; never supply owner
credentials to this process. The existing empty/private audit file may
be initialized by the launcher; it is local security metadata only.

The private JSON has exactly these fields (paths are operator examples):

```json
{
  "version": 1,
  "port": 8765,
  "database": "uaip",
  "host": "db.example",
  "db_port": 5432,
  "db_ca": "/var/lib/uaip-content/db-ca.pem",
  "roles": {
    "context": {"role": "uaip_context", "password_file": "/var/lib/uaip-content/context.secret"},
    "document": {"role": "uaip_document", "password_file": "/var/lib/uaip-content/document.secret"}
  },
  "issuer": "https://issuer.example",
  "introspection_endpoint": "https://issuer.example/introspect",
  "client_id": "native-content",
  "client_secret_file": "/var/lib/uaip-content/oauth.secret",
  "audience": "native-content",
  "identities": [{"subject": "approved-subject", "tenant": "tenant", "user": "user"}],
  "certificate": "/var/lib/uaip-content/server.pem",
  "key": "/var/lib/uaip-content/server.key",
  "audit_path": "/var/lib/uaip-content/audit.sqlite",
  "monitor_interval": 30
}
```

No arbitrary Python imports, DSN, bind address, environment secrets or
owner role settings. The two database connection factories use verify-full,
an explicit CA and bounded connection timeout. PG* environment variables
are rejected. Rotate private secrets/certificates and static bindings
through a controlled restart after review. The process validates the
server certificate validity and loopback IP SAN, uses TLS 1.3, a single
loopback listener, no proxy headers or access logging, bounded concurrent
connections, mandatory lifespan and a graceful shutdown deadline.
The systemd unit adds a separate user, no capabilities, restricted devices,
read-only system paths and bounded process shutdown; Restart=no prevents
automatically reopening a failed readiness latch. The writable private
service directory is an operational trust boundary, not same-user tamper
protection.

A periodic read-only runtime check (5–300 seconds) uses a single in-flight
probe. Health failure or stale evidence latches new requests closed; only
controlled restart reopens. GET /readyz returns sanitized cached readiness,
without triggering repeated SQL inspections. Existing unmonitored guards
retain their on-demand behavior. The probe is not a full dependency check:
IdP connectivity, audit durability, host network policy, external services,
certificate rotation and recovery drills remain separate. Cancellation
cannot kill a running database driver thread; finite connection and SQL
timeouts and the supervisor stop deadline remain important. Already
admitted requests may finish; reconcile unknown outcomes before restart.

Unit tests cover private config, fixed role inventory, ambient config
rejection and periodic latching. Actual production systemd startup, host
firewall and live IdP are unverified. Use operator-managed private probes
and alerts; no external monitoring destination is installed.
