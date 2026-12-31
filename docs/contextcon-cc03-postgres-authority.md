# CC.03i: PostgreSQL promotion-backed Meko authority

This increment connects the candidate Meko read adapter and export preview to
the existing PostgreSQL promotion runtime. It is read-only, not a PostgreSQL
outbox, durable export approval, deletion workflow, deployment or live-provider
acceptance.

## Trusted composition

Reuse a separately configured, verified PostgreSQL promotion-runtime
`PostgresDatabase` (not the migration owner). No migration or additional
database grants are introduced. The trusted operator pins a public shared
namespace, separate native service worker and isolated local datapack via
the existing `ExportScope`.

```python
from platform_core.postgres_meko import PostgresMekoAuthority, PostgresMekoProvider

authority = PostgresMekoAuthority(promotion_database, export_scope)
preview = authority.preview_export(authenticated_human, promotion_id)
# Review the native content separately. Preview returns hashes, not permission.
# A trusted live mapping authority must verify actual indexed receipt bindings.
provider = PostgresMekoProvider(
    meko_config,
    authority,
    token=server_side_token,
    mapping_guard=trusted_live_mapping_guard,
)
result = await provider.search(authenticated_reader, export_scope.project)
```

The human preview verifies current independent approver authority, enabled
public shared target, current dedicated service worker, the promoted source,
binding, retention, DLP and identical native reference for both human and
worker in one read-only serializable transaction. It returns only the same
canonical operation, promotion ID, content/promotion/payload hashes used
by the SQLite preview. No external content is sent; preview is not a
persistent human authorization or a dispatch approval.

The read candidate requires a callable live mapping guard supplied solely by
trusted composition. Do not use a permissive stub or static map as a real
receipt authority. The configuration and authority must match tenant,
project, namespace, datapack and endpoint. The existing pinned-reader and
literal loopback constraints still apply. Before and after the MCP lookup,
the provider reads every pinned reference within one native read-only
serializable transaction, checking both current reader and service worker.
It denies native-item ID collisions, non-public targets, missing/expired/
revoked promotions, worker permission changes, digest mismatch and unknown
provider IDs. Only native text is disclosed, tagged untrusted. The common
transport restrictions, response limits, pre/post comparison and error
redaction remain unchanged. No database transaction spans network I/O.

The default SQLite adapter continues using its existing native get and
mapping checks. The new class is not installed into an HTTP app by default.

## Verification

Run `PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_postgres_meko.py' -v`.
Seven offline tests use the repository's SQL-shaped PostgreSQL promotion
fixture and the real MCP SDK with synthetic wire responses. They demonstrate
two distinct native principals, bounded multi-document transactions, human
preview metadata, denial before egress, scope and collision denial, TTL,
revocation mid-lookup, mapping revocation, and sanitized driver failure.
The fixture does not exercise a real PostgreSQL server or Meko instance.

No live PostgreSQL execution or installed-provider contract was verified
locally; existing PostgreSQL CI remains required. A durable PostgreSQL
egress review/journal, verified mapping authority, distributed fencing,
lifecycle audit/retention and real Meko/two-agent acceptance are still gated.
Do not enable the candidate for production or provider dispatch on the
strength of this increment. CC.03 remains partial.
