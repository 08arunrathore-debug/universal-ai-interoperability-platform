# PostgreSQL artifact and handoff persistence (partial)

Migration 8 adds scoped immutable bytea artifacts (1 MiB maximum), structured
handoffs and ordered exact-context-revision references, with composite foreign
keys and newest-first indexes. Existing migration checksums remain unchanged.
DocumentRuntimeRole allows append-only document writes, current policy reads,
context revision SELECT and transactional audit; it cannot mutate contexts,
knowledge, organization collections, labels or documents. Other roles deny
the three document tables. Existing operator role profiles accept schema 8.

PostgresArtifactStore.publish/get/list and PostgresHandoffStore.create/get/list
use trusted Principals and one serializable transaction. Current membership,
project rules, archive/suspension, document classification and DLP apply.
Handoffs additionally require current context.read for every pinned revision,
source hash verification and source DLP, with a binding over ordered references,
source summaries/hashes and handoff fields. New context revisions do not replace
pinned ones. List validates before returning metadata or a cursor; binary bodies
and handoff instructions/references are omitted. Bounded internal batches are
not a performance guarantee; artifact list scans bodies for integrity/DLP.
A hidden or missing cursor is invalid. No automatic retry after unknown commit.

This is a trusted service, not RLS, a malware scanner, encryption or object
storage. Binary scanning cannot inspect all compressed/encrypted formats.
No native artifact/handoff ingestion into knowledge yet, no project-level purge
implementation, no transport/backend activation or real PostgreSQL acceptance.
Existing source foreign keys restrict deletion until dependents are handled.
Fixture tests do not establish PostgreSQL constraints, isolation or performance.
