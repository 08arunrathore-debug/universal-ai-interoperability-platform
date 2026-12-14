# Supervised native event delivery (partial)

The opt-in native_outbox_service exposes only native claim and finish
routes on the existing private TLS 1.3 workload transport. Use the
supervised workload JSON format with exactly one outbox runtime role,
a distinct OAuth audience, client CA and preprovisioned certificate
registry. Independently run owner preflight and provision the dedicated
non-root account, database credentials and private files. The illustrative
native-outbox.service does not activate automatically. Its periodic
readiness checks latch closed on native runtime drift; registered and
mapped client certificate required for health probes. Delivery itself
requires matching OAuth and certificate, task.read and task.outbox.deliver,
and live native project authorization. No producer, task execution or
external action route is enabled.

The separate native_event_consumer_service provides check and once
commands. The illustrative native-event-consumer.service is deliberately
manual Type=oneshot, no timer or restart. It requires an independent
private account, existing mode-0600 files and private directory.
Consumer JSON fields are exactly:

```json
{
  "version": 1,
  "origin": "https://127.0.0.1:8774",
  "tenant": "tenant",
  "project": "project",
  "inbox": "/var/lib/uaip-consumer/inbox.sqlite",
  "ca": "/var/lib/uaip-consumer/ca.pem",
  "certificate": "/var/lib/uaip-consumer/client.pem",
  "key": "/var/lib/uaip-consumer/client.key",
  "token_file": "/var/lib/uaip-consumer/access.secret"
}
```

The inbox starts as an existing empty private file or a previously bound
inbox; the local preflight initializes/checks its binding. Supply a current
short-lived OAuth access token through the private file, not argv, and
rotate it independently before invocation. No token issuance or renewal
is implemented. The client pins the loopback HTTPS origin, uses TLS 1.3,
server verification, client certificate, no proxy environment or redirects.
A single invocation claims at most one event, commits exact scoped metadata
to durable SQLite before acknowledging, and returns only a generic status.
There are no callbacks, external effects or automatic retries. Unknown
acknowledgements require inspection or lease expiry before another
invocation; the inbox deduplicates identical redelivery. Acknowledgement
is a delivery receipt, never an execution grant.

Required disposable PostgreSQL CI exercises the actual launcher and
consumer over real TLS, valid scoped claim/acknowledgement, local persisted
metadata, empty queue, insufficient scope, unavailable task route and live
certificate revocation. The existing separate delivery fixture continues to
test competing workers, lease expiry, deferral, and duplicate handling.
OAuth is mocked. Production service installation, continuous scheduling,
monitoring, token renewal, cross-host transport and broker fanout remain
unverified or unimplemented. No deployment or paid provider is required.
