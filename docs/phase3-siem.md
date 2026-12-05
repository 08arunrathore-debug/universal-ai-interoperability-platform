# Phase 3 audit export and alerts

`AuditSIEM` is a trusted operator component exporting existing SQLite audit metadata to one fixed HTTPS receiver (literal loopback HTTP is allowed for development). It uses the same DNS/IP egress boundary as connectors, verified TLS, no inherited proxy/redirect/retry, bounded responses and a finite request deadline. Credentials and the 32-byte HMAC pseudonym key stay in memory.

Compose `AuditSIEM(store, exporter_id, endpoint, token, pseudonym_key, allowed_networks=...)` in a trusted worker and explicitly call `await exporter.drain(limit=100)`. No public export/configuration endpoint or autonomous polling process is installed. An exporter ID is permanently bound to its destination, private network rules and pseudonym key; use a new ID to start a separate delivery stream. Token rotation can reuse the same ID. Preserve the random pseudonym key privately across restarts.

Each request is `{"events":[...]}`. The receiver must deduplicate by `event_id`, commit the events/alerts durably, then return HTTP 200 with exactly `{"accepted_event_ids":[...]}` containing the request's IDs in order. A lost or invalid acknowledgement leaves the durable cursor unchanged and allows the same event IDs to be delivered again. This is at-least-once delivery, not exactly once. A finite SQLite claim fences concurrent senders; crashed claims can be reclaimed after 60 seconds.

The exported schema is `uaip.siem.v1`. Tenant/project/actor/resource/event identifiers are domain-separated HMAC pseudonyms; raw names, identities, payloads, titles and credentials are absent. Operation, outcome and timestamp remain visible. Fixed alert metadata flags identity suspension, provenance-key revocation, ambiguous external effects and failed tasks. The receiver owns routing, alert escalation, deduplication and incident acknowledgement.

Tests verify durable restart/pagination, metadata minimization, alert classification, unchanged cursors/stable IDs after rejected acknowledgement, sender fencing and cancellation cleanup.

P3.14 remains partial: integration uses a tested HTTP receiver contract, not a configured commercial SIEM. Existing audits cover selected successful changes; failed authentication/read events are not comprehensively recorded. Production receiver durability, alert response/on-call, backpressure and full security-event coverage need deployment acceptance. HMAC pseudonyms are correlation identifiers, not a claim of anonymization.
