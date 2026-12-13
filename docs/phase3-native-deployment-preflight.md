# Native deployment preflight (partial)

This is an opt-in deployment gate, not a public production deployment.
Configure dedicated PostgreSQL 15+ database and verified runtime role
factories for each native listener. The operator explicitly selects a
single host/port, TLS verify-full and trusted CA; do not supply ambient
multi-host failover or hostaddr overrides in the trusted connection factory.
Psycopg may populate hostaddr during resolution; post-connect inspection
checks that it matches the connected peer and, for a literal IP endpoint,
the configured IP. The original source of hostaddr cannot be inferred
from effective libpq parameters. DNS and the trusted factory remain
operator responsibilities; verify-full host identity is still mandatory. Verify network restrictions,
certificate rotation, other schemas, database grants and trusted
operator configuration separately.

```python
from platform_core.native_deployment import NativeDeployment, NativeEndpoint, guard_native_listener

deployment = NativeDeployment(NativeEndpoint("db.example", 5432), {
    "context": context_database, "document": document_database,
})
# Offline operator process only: inspect v18 checksums, recovery fences,
# and exact effective role privileges. Never pass owner to the listener.
deployment.verify_owner(owner_database)
# Listener process: same reviewed role mapping and actual app dependencies.
guard_native_listener(app, deployment)
```

Use the precise mapping for each listener's actual configured dependencies.
The caller is trusted and must not omit active roles. The owner preflight is
a separate mandatory operational step, not cryptographically bound to a
listener or an automatic migration. It verifies migration checksums,
relation inventory, role profiles and recovery release when applicable.

Runtime startup checks the actual session and current role, verified TLS
mode and server TLS state, expected v18 relation inventory and exact
effective grants using the runtime identity itself. Ledger access remains
denied. No owner credentials are retained. The guard must be installed
before Uvicorn serving with lifespan enabled. A private GET /readyz checks
runtime roles again; failure latches readiness false and denies new HTTP
requests until controlled restart. Already admitted work cannot be recalled.
No continuous full schema audit or complete dependency health guarantee;
the probe covers only configured database targets. Do not publicly expose
the readiness endpoint; use private loopback listeners and the existing
TLS 1.3 workload adapter. TLS trust configuration and database DNS
remain trusted operator responsibilities.

Required disposable PostgreSQL CI checks actual runtime privilege
self-inspection for fourteen profiles and rejects excess grants, then
restores the fixture grants. Unit tests exercise transport validation,
startup failure and readiness latching. CI PostgreSQL is not a production
verify-full TLS endpoint; successful combined production TLS startup,
actual IdP, service supervision, network policies, monitoring, restore
drill and production acceptance remain pending. No paid service needed.

## Certificate-verified disposable deployment gate

The required hosted PostgreSQL job now generates a private temporary CA and
an IP-SAN server certificate, enables TLS on the existing pinned disposable
container and connects with explicit sslmode=verify-full. It deletes the
temporary key directory and container on exit. All native persistence
scenarios in that job use certificate-verified connections. No external
certificate issuer or paid infrastructure is required.

Use deployment.runtime_database(profile) as the actual app dependency, not
the original unguarded database. Every guarded transaction independently
checks the endpoint, TLS mode and negotiated protocol, session identity
and recovery hold before yielding to application SQL. Migration through
that wrapper is forbidden. Full catalog/grant checks still run at startup
and private readiness probes rather than every request. Operator preflight
remains separate and mandatory; the guard cannot attest arbitrary app
dependency wiring.

The additional required fixture verifies owner and runtime preflight
against the real TLS database, wrong-CA connection rejection, denial of
sslmode=require even when encryption is negotiated, startup and readiness
using the guarded native content listener, privilege drift detection,
latched request denial and controlled restart after fixture grant repair.
HTTP uses ASGI in this scenario; actual workload network TLS is covered
separately. This is not a live production deployment. Service supervision,
private network policy, continuous monitoring and operational drills
remain separate acceptance work.
