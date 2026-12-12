# PostgreSQL native knowledge discovery (partial)

The version-3 authored knowledge store now supports namespaces(), browse(),
search() and history() alongside publish()/get(). Each request uses a new
read-only serializable transaction, reauthorizes project and namespace
access, and returns only allowed metadata. Namespace listing exposes the
caller's active private namespace and shared namespace only if currently
readable. No owner/application IDs, other private namespaces or global counts.

Browse and search use latest revisions only with stable knowledge-ID keyset
pagination, maximum 50 rows plus one lookahead. History uses ascending numeric
revision cursors. Search is literal, ASCII case-insensitive using explicit C
collation, parameterized strpos and no wildcard expansion. Query input is
bounded and checked against current DLP. Search may scan content within the
authorized namespace; output never includes bodies, snippets, request keys
or request hashes. Full content and hash verification remain get() behavior.
Metadata listing does not verify body hashes.

Pages are live snapshots, not cross-request snapshot tokens. Cursors are
positions only, not permission grants. Every page checks current grants,
classification, membership, suspension, app status and archive policy.
Search is a bounded-result but potentially unindexed scan; performance needs
live measurement. No total counts or semantic/vector search.

Only native-authored records are supported. No source-bound imports,
promotions, retention/expiry, organization exports or vector index is routed
to this store. Future schema extensions must integrate current lineage and
retention checks before matching or exposing any additional records. SQLite,
HTTP/MCP and production configuration are unchanged. Six added fixture tests
exercise discovery isolation, keysets, literal matching, latest-only search,
history, revocation, DLP and input/commit failures. SQLite-shaped fixtures
are not evidence of real PostgreSQL collation, isolation or performance.
