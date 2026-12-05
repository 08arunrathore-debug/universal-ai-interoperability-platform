# Phase 3 audit export and alerts

`AuditSIEM` is a trusted operator component exporting existing SQLite audit metadata to one fixed HTTPS receiver (literal loopback HTTP is allowed for development). It uses the same DNS/IP egress boundary as connectors, verified TLS, no inherited proxy/redirect/retry, bounded responses and a finite request deadline. Credentials and the 32-byte HMAC pseudonym key stay in memory.

Compose `AuditSIEM(store, exporter_id, endpoint, token, pseudonym_key, allowed_networks=...)` in a trusted worker and explicitly call `await exporter.drain(limit=100)`. No public export/configuration endpoint or autonomous polling process is installed. An exporter ID is permanently bound to its destination, private network rules and pseudonym key; use a new ID to start a separate delivery stream. Token rotation can reuse the same ID. Preserve the random pseudonym key privately across restarts.

Each request is `{"events":[...]}`. The receiver must deduplicate by `event_id`, commit the events/alerts durably, then return HTTP 200 with exactly `{"accepted_event_ids":[...]}` containing the request's IDs in order. A lost or invalid acknowledgement leaves the durable cursor unchanged and allows the same event IDs to be delivered again. This is at-least-once delivery, not exactly once. A finite SQLite claim fences concurrent senders; crashed claims can be reclaimed after 60 seconds.

The exported schema is `uaip.siem.v1`. Tenant/project/actor/resource/event identifiers are domain-separated HMAC pseudonyms; raw names, identities, payloads, titles and credentials are absent. Operation, outcome and timestamp remain visible. Fixed alert metadata flags identity suspension, provenance-key revocation, ambiguous external effects and failed tasks. The receiver owns routing, alert escalation, deduplication and incident acknowledgement.

Tests verify durable restart/pagination, metadata minimization, alert classification, unchanged cursors/stable IDs after rejected acknowledgement, sender fencing and cancellation cleanup.

## HTTP security events

The API and remote MCP factories install durable HTTP admission/outcome auditing. Each request records admission before invoking the application, then records the response status before releasing response headers. Fixed categories distinguish reads, other requests, 401 authentication failures, 403 denials, other rejections and service failures. Request interruption/cancellation adds a fixed outcome where possible; the admission survives a process failure or inability to record the final outcome. A response-start event proves a status was admitted for delivery, not that the caller received the entire body. No HTTP paths, query strings, client addresses, headers, token/issuer subjects, request/response bodies or exception text are recorded.

Only a principal established by token verification and identity/workload mapping can populate tenant/actor fields. Caller headers and bodies cannot select the audit actor. Concurrent requests use separate context state. These events have a server-generated request ID and their own `security_events` sequence; they do not rely on a user-provided project or a project foreign key for unauthenticated requests. The file's existing trusted-owner boundary applies. Encrypted SQLite backups include them. Global security-event retention and storage sizing need an operator policy; project purge does not erase them.

Audit storage failure before admission returns a sanitized 503 and prevents application execution. Failure to record a response before headers suppresses the original payload and returns an error. An effect committed between those steps can already have happened; investigate its durable admission and transactional action/task records rather than automatically retrying it. An audit event and an external system effect are not a distributed transaction.

Export this separate stream with a different exporter ID:

```python
exporter = AuditSIEM(store, 'security-stream', endpoint, token, pseudonym_key,
                     stream='security')
await exporter.drain(limit=100)
```

The stream is bound to its exporter identity, destination/network rules and pseudonym key. Existing default audit exporters keep their original binding and cursor. Security events use schema `uaip.siem.security.v1`, with the same acknowledgement/deduplication protocol, pseudonymized request/tenant/actor IDs, nullable unknown identities, fixed HTTP method and response status. Authentication, authorization and service failures have fixed alert categories. Raw identities and request IDs are not exported.

Tests cover actual API authentication/read attribution, SDK MCP status compatibility, parallel identity isolation, private-data omission, cancellation, admission-before-effect, suppression after outcome-audit failure, acknowledged security-stream restart, duplicate delivery after rejected acknowledgement and stream-binding enforcement.

P3.14 remains partial: integration uses a tested HTTP receiver contract, not a configured commercial SIEM. Transport-status auditing does not identify individual MCP tool failures returned inside HTTP 200, distinguish concealed authorization failures from other HTTP 404s, or record every direct Python/stdio read. Production receiver durability, alert response/on-call, backpressure and complete protocol-level event coverage need further implementation or deployment acceptance. HMAC pseudonyms are correlation identifiers, not a claim of anonymization.
