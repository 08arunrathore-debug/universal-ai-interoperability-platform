# KB.07 synthetic independent-host acceptance and SQLite snapshot drill

This is a partial KB.07 delivery. It does not provision or launch AI products,
download models, use paid credentials, or migrate storage. Three actual products
and a production PostgreSQL/pgvector deployment are still required for full
acceptance.

## Local disposable run

Use the locked Python environment on a trusted Linux host. Choose a new
directory inside a private canonical parent owned by the current OS user:

```sh
python -m platform_core.knowledge_acceptance prepare --directory /PRIVATE/kb-test
```

The synthetic database and configuration files are private (0600, directory
0700). The generated configs correspond to A (Codex), B (Claude Code), C
(Cursor), and D (isolated tenant). Names are labels, not software attestation.
Adapt the config to installed client syntax without changing the principal.
The same-user OS is trusted; this is not a sandbox. Do not give clients the
operator plan, other configs, database access, or real project content.
Application registrations belong to a separate reviewer, as required by
private namespace binding. Application check-in currently requires the
registering principal; no service-bound check-in evidence is claimed here.

## Exchange

Keep operator-plan.json private. TAG is kb- followed by run_id. Give only A
the original and revised synthetic content. All clients discover namespaces
with knowledge_namespaces. The operator observes and records actual tool
results. Do not give B/C the content, ID, or receipt in advance.

1. A publishes the original content into its private namespace, title TAG,
   request_key publish. B/C/D must not retrieve A's private item even if
   given its ID for the negative test.
2. A requests promotion of version 1 to the discovered shared namespace
   using request_key promote. B searches TAG in shared knowledge: no result.
3. Operator previews via trusted KnowledgeStore.review_promotion with
   Principal("shared","reviewer"), project "knowledge-acceptance", target
   namespace and promotion ID. After inspecting exact content, explicitly
   approve the returned binding and revision with:
   python -m platform_core.knowledge_acceptance approve --directory /PRIVATE/kb-test
   --promotion-id ID --binding-hash HASH --expected-revision 1
   (one shell command). No automatic approval.
4. A appends private revision 2, title TAG, request_key update.
5. B and C independently search TAG in shared knowledge and retrieve the
   approved reference. Both should receive version 1 source content, never
   the private revision 2 or the private source IDs. Each publishes a private
   receipt, title TAG-receipt, request_key receipt, content consisting of the
   retrieved content_hash, one newline, then the retrieved shared knowledge_id.
   Both must fail to publish directly into the shared namespace.
6. D must fail to retrieve the shared reference by ID and find no TAG in
   its isolated shared namespace. Operator uses trusted KnowledgeStore
   set_grant("shared","knowledge-acceptance",SHARED,"c",None,expected_revision=1).
   C must now fail shared reads and discovery. A withdraws the promotion via
   knowledge_revoke with expected_revision 2. B must no longer read/search it.
7. Stop all clients. Review evidence:
   python -m platform_core.knowledge_acceptance review --directory /PRIVATE/kb-test

The read-only review verifies independent namespace bindings, exact publisher
revisions, revoked pinned reference, reader receipts, final grants, no extra
knowledge, mutation audit and SQLite integrity/foreign keys. It never proves
which actual products ran the calls or that negative read attempts occurred.
Record product/version, actual tool results, denial results, time and review
output separately without credentials. A trusted operator could fabricate
database evidence. The SDK regression runs four actual stdio subprocesses,
not independent AI products.

## Offline snapshot drill

After stopping all clients and passing review:
```sh
python -m platform_core.knowledge_acceptance backup --directory /PRIVATE/kb-test
python -m platform_core.knowledge_acceptance snapshot-review --directory /PRIVATE/kb-test
```

Creates a new mode-0600 SQLite snapshot via the backup API, verifies integrity
and exchange evidence, refuses overwrite, never replaces a running database.
No automatic restore, encryption, production disaster-recovery or stale-policy
replay acceptance. Historical snapshots can contain revoked or deleted
information: keep offline under operator control and do not serve snapshots.
Only synthetic runs are supported by this exercise; never copy real project
data into it. Clean up the dedicated disposable run after evidence review.

## Remaining KB.07 gates

- Three independently installed real hosts, actual supported configuration
  and recorded cross-host discovery, sharing and denial results.
- Remote OAuth/workload/TLS acceptance separately if required.
- PostgreSQL transactional adapter for identity, policies, sources and
  knowledge together, schema migrations, pgvector model/version binding,
  authorization before ranking, hold/erasure semantics, restore quarantine
  and measured load/backup recovery. Do not expose a vector sidecar that
  bypasses authoritative policy state.
- Real local Ollama retrieval quality and production-scale performance.
  No PostgreSQL or pgvector dependency added in this slice.
