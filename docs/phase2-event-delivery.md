# Signed HTTP task event delivery (P2.07)

The existing transactional task outbox can now deliver to a separate durable
consumer database. This is a point-to-point transport, not a general message
broker, distributed consensus, or a production deployment.

Trusted operators configure one publisher and one receiver binding per tenant
and project. Use separate private databases and one random 32–128 byte signing
key per binding. No secrets, endpoint URLs or routing choices come from tasks.
For example, in an operator-owned configuration:

```python
from platform_core.event_delivery import EventInbox, SignedEventTransport, create_event_receiver
from platform_core.task_outbox import TaskOutboxPublisher

# Receiver: existing private directory, independent DB, secret from private storage.
inbox = EventInbox("/PRIVATE/inbox.sqlite", "tenant", "project")
app = create_event_receiver(inbox, signing_key)
# Serve behind an authenticated TLS deployment; loopback HTTP for local testing.
# Sender: existing trusted TaskStore, same binding and key.
send = SignedEventTransport("https://receiver.example/v1/task-events",
                            "tenant", "project", signing_key)
publisher = TaskOutboxPublisher(tasks, "tenant", "project")
# Within an operator-managed worker loop:
counts = await publisher.publish_isolated(send, limit=100)
```

Run with a private umask (077), private directory, explicit endpoint and
appropriate network isolation. Never reuse a signing key across trust domains.
The receiver exposes only POST /v1/task-events and no public read interface.
Signature covers a domain-separated prefix, Unix timestamp and exact body.
Five-minute freshness, duplicate-header/JSON rejection, strict scope and
metadata validation, request/receipt limits and fixed egress constrain delivery.
HTTPS is required except literal loopback development; redirects and inherited
proxies are disabled. Receiver transaction commits before a receipt containing
the event ID and canonical SHA-256 digest is returned. The sender verifies
the exact receipt before acknowledging its current lease.

Identical redelivery succeeds; changed content for the same ID or a different
ID for the same task revision conflicts. Revisions can arrive out of order;
the latest projection selects the greatest revision and never regresses.
There are no external side effects on consumption. Receipt confirms durable
storage only, not execution. Metadata includes actor and task identifiers;
deploy only in a trusted scope where these may be disclosed. This is a
trusted system-to-system feed, not end-user document-filtered access.

The opt-in publish_isolated method defers failed events durably and continues
with other eligible events. Exponential delay is capped at 300 seconds.
The original publish method remains fail-fast; both respect existing
defer records. Failed events are never silently dropped. Lease expiration
allows redelivery; stale acknowledgements remain fenced. An operator must
monitor deferred events and repair persistent errors. At-least-once delivery
requires retaining inbox deduplication records for the replay horizon.
No automatic task/model execution or retry is introduced.

Fixture tests cover separate SQLite persistence, lost acknowledgement,
out-of-order revisions, duplicate/conflicting delivery, scoped signatures,
invalid receipts, and persistent retry isolation. They use ASGI/HTTP test
transports. Live remote TLS, multi-node broker, fan-out subscriptions,
production persistence, monitoring and retention remain unverified.
