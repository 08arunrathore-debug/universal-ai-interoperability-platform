# PostgreSQL unified promotion discovery (partial)

Version-4 PostgresKnowledgePromotion now provides a unified read facade:
get(), history(), browse(), search() and pending_promotions(). Existing
PostgresKnowledgeStore remains the narrower authored runtime; the facade
uses the verified PromotionRuntimeRole and one read-only serializable
transaction for all authored and promoted candidates. It adds no database
privileges, migrations, provider calls or transport routes.

Native and approved reference metadata are merged by C-collated knowledge
ID, with limit+1 visible lookahead and a cursor from the last returned row.
Approved references expose only version 1; history never exposes the
private source ID or namespace. A native identity wins an ID collision
consistently, even if it does not match the search. Explicit get_approved()
remains a separate promotion-specific operation. Search matches ASCII-folded
literal title/body only after the reference passes current approval, source,
requester, reviewer, target, binding and DLP checks. Native metadata search
retains its existing semantics. No content snippets, global counts, request
keys or private source IDs. Metadata pages do not verify authored body hashes;
promoted bodies are verified before metadata or matching is returned.

Reviewer queues only return currently pending, independently reviewable
requests with valid source bindings; no source content, identity or namespace
details. Preview remains the explicit review operation. Internal SQL batches
of 64 candidate IDs prevent unbounded materialization; scans can still be
expensive if many entries are hidden, and live performance is unverified.
No hidden candidate becomes an exposed cursor. A subsequent request checks
all permissions again. These are live pages, not stable cross-request snapshots.
No source-bound imported records, retention, organization sharing, vector
search, HTTP/MCP routing or production activation. Once those schemas exist,
their source/expiry controls must be applied before any disclosure.
Fixture tests cover merged ordering, authorization, pinned history, queue,
revoked/corrupt records, collision handling, multi-batch hidden lookahead
and input/transaction failures. No real PostgreSQL server used.
