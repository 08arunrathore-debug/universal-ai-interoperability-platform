# CC.03c — Native local Meko review authority (partial)

This incremental implementation replaces fixture-only review callbacks with an
opt-in native SQLite authority for separate egress and external-copy deletion
decisions. The native knowledge store, promotion, classification, subject,
membership, namespace grants and explicit human approver remain authoritative.
No public route or MCP tool, credential, provider activation or change to
existing platform approval policy is introduced.

## Trusted composition

Only a trusted operator or already-authenticated control plane may construct
`NativeMekoReview(kb, scope)` and pass
`approve_export=review.authorize_export` and
`approve_delete=review.authorize_delete` when creating `MekoSync`.
The scope must be the same explicitly approved isolated public datapack. Do not
use the provided methods as an identity provider; human Principals must already
be established by a trusted caller, never by a model or arbitrary request.

1. An independent currently authorized human inspects the public native
   promotion and calls `preview_export(principal, promotion_id)`.
2. The human explicitly approves the exact preview payload hash via
   `review_export(principal, promotion_id, expected_payload_hash=..., consent=True)`.
   A promotion approval alone never authorizes Meko egress.
3. The returned review ID and reviewer identity must be used with
   `sync.stage`. The authority rechecks current native promotion, the public
   classification, DLP, matching immutable envelope, worker service identity,
   reviewer permission and approver grant revision every time the callback
   is invoked. The digest comes from the same canonical envelope code used
   for actual export.
4. To remove a known quarantined external copy, an independent human inspects
   the journal and explicitly approves the exact document ID and revision
   using `review_delete`. The existing project retention policy must
   explicitly exist, be unheld and unarchived. Its revision is pinned and
   checked on every deletion authorization; even hold-enable/disable with
   a new revision invalidates an old approval. This concerns deletion of the
   external copy only, not native source purge or a change to item TTL.
5. A current native reviewer can revoke a review at its expected revision.
   The synchronized mapping guard denies affected results when review or
   native promotion becomes unavailable. No blind external retry.

Review identifiers, their scope and target hashes, grant/retention revision and
state are persisted in the existing native SQLite database. Approval and
revocation write native namespace-scoped knowledge audit records in the same
transaction, using only review ID, actor, action and revision; no payload or
provider secrets. Journal lifecycle events are still separately persisted in
the journal. This is not a distributed transactional audit or production
PostgreSQL migration; the operator remains responsible for a trusted private
database and journal directory. There is no atomic transaction spanning a
provider request, and existing immediate rechecks do not eliminate that race.

Recovery remains denied by default: an independent, revision-bound trusted
worker-stop/fencing authority is a separate outstanding requirement. Native
review approval is not a provider receipt and never implies successful
synchronization, deletion, live Meko compatibility or competition eligibility.

## Reproduce

```sh
python -m unittest discover -s tests -p 'test_meko*.py' -v
python -m unittest discover -s tests -p test_contextcon_preflight.py -v
```

Tests exercise persisted approval and native audit, forgery, cross-scope
denial, stale approver grant, native promotion revocation, explicit deletion
review, retention/hold changes, stale document/revision, review revocation
and fail-closed recovery, using actual native SQLite promotions, an offline
gateway and actual MCP SDK wire fixtures. No live provider is called. Actual Meko, two model-backed coding agents and PostgreSQL authority
integration remain unverified. CC.03 is partial.
