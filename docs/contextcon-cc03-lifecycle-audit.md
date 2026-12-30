# CC.03e: durable local lifecycle audit catch-up

This increment records and imports Meko journal lifecycle metadata into native
namespace-scoped audit. It is additive to CC.03a–d: no new public API, automatic
approval, provider request, paid service or production activation.

## Trusted local composition

Use a fresh managed Linux SQLite journal with the native review callbacks and
worker fencing from CC.03c–d. Construct `MekoLifecycleAudit(review, sync)`
with the same trusted native review, knowledge store and enabled journal scope.
Only a current independent native human reviewer can invoke
`audit.import_batch(principal, limit=50)` (limit 1–100). This is a trusted
in-process method, not identity authentication. It must not be exposed to
untrusted clients. Legacy/unmanaged journals cannot be mirrored.

## Evidence and failure semantics

- Each new journal state event and its evidence row are written in the same
  journal transaction as its transition, including collision events. Evidence
  includes sequence, exact operation revision, recorded review reference where
  applicable, previous digest and current digest, bound to the managed journal
  identity. Export, deletion and interrupted-worker recovery record their
  actual approval references; no synthetic history is generated for prior
  events. A journal containing historical events from before this increment
  without their evidence cannot be fully imported. Keep it unchanged; do
  not replay provider actions to manufacture evidence.
- The importer authorizes the current reviewer before accessing the journal,
  acquires the existing local worker fence, reads the prior native checkpoint
  and a bounded consistent journal page, and re-authorizes inside the native
  write transaction. It verifies the anchor, contiguous sequence, forward
  digest chain, per-operation revision, legal state/reason and existence of
  corresponding native scoped review records where required. Historical review
  records need not still be active; their later revocation is separately audited.
  This verifies recorded provenance and linkage, not a reconstruction of all
  historical policy decisions or proof of remote provider activity.
- Native mirror rows and corresponding native audit records commit together.
  The mirror key pins scope, managed journal and event sequence, with a unique
  operation revision. An interrupted native import can be retried without
  duplicating audit entries or initiating provider actions. A stale checkpoint,
  invalid chain/transition, absent review or missing evidence denies the batch.
  The progress response gives bounded imported count, last sequence and whether
  the consistent snapshot contained another page. New events after the snapshot
  may require a subsequent import.
- The native mirror stores opaque operation/review hashes, journal binding,
  lifecycle state/reason and sequence/revision only, without source content,
  provider document IDs, tokens or raw provider response. The regular native
  audit actor is the authenticated **importer**, not an inferred remote worker;
  the native audit timestamp is import time and not the original event time.
  The mirror is scoped and deliberately has no project-wide read endpoint.

The local journal and native DB are independent, trusted SQLite stores; there
is no distributed atomic transaction, remote attestation, or tamper-proof
storage against a privileged filesystem/database administrator. An anchored
forward digest chain detects missing/changed current and next evidence, not
arbitrary retrospective tampering before the anchor. The local worker fence
does not fence other machines. Full PostgreSQL/distributed audit, authenticated
control-plane integration, lifecycle retention/operational policy and actual
isolated Meko and two-agent acceptance remain pending.

## Verification

```sh
python -m unittest discover -s tests -p 'test_meko*.py' -v
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

Twelve new tests cover paginated/reopened imports, exact historical review
linkage, interrupted recovery, transaction rollback/retry in both stores,
reviewer revocation, cross-scope and journal isolation, malformed/missing
evidence, altered anchor, illegal revisions, live worker exclusion and
collision/uncertainty. All provider behavior uses offline fixtures.
