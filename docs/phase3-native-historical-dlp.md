# Native historical DLP retrieval enforcement (partial)

Extends the native context and knowledge read stores, including the unified
promotion facade, without a migration, new role or external data service.
Current project DLP is read within the authorized serializable transaction.
The bounded existing scanner is applied to the exact title/summary and
body before disclosure, even for a revision written before DLP enablement.
Secret checks remain always enabled; personal-data checks follow current
project configuration. Rejected direct reads return generic not-found,
not matched content or a rule identifier. No historical deletion or
rewriting. Safe explicit older revisions remain readable if independently
authorized; latest reads never silently substitute an older revision.

Context browse and literal search scan candidate bodies in fixed 32-row
batches, preserving the existing sort order and label restrictions.
Native knowledge browse/search and revision history likewise validate
candidate bodies and omit blocked metadata. Only visible rows can be
returned as cursors. A scan over 1024 candidates fails closed rather than
returning a misleading incomplete page. Payloads never appear in metadata
responses. This bounds candidate count, not CPU latency or database query
cost; representative load tests remain necessary. Searches reject unsafe
queries before returning results; no claims about timing side channels.
Existing semantic resolution, organization export and approved promotion
paths already rescan content. Existing derived-source checks remain
authoritative. No change to standalone SQLite or external AI products.

Required PostgreSQL integration extends the real TLS document governance
fixture with synthetic payment-card test data written before DLP enablement,
direct historical read denial, metadata filtering, safe older/newer
revisions, latest non-fallback, unified knowledge retrieval/history,
pagination, preservation of stored data and existing artifact/handoff
enforcement. Production deployment, complete historical corpus remediation,
archive/OCR, broader PII, full cross-service result/outbox audit and
column-level role isolation remain outstanding. No claim of universal DLP
or regulatory compliance.
