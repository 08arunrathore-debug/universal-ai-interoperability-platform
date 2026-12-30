# CC.03g: bounded, reviewed Meko retention and revocation maintenance

This is an explicit local maintenance increment on the existing authenticated
control plane and managed Linux SQLite journal. It is not a scheduler,
provider purge, distributed retention service, or live acceptance result.

Previously, the native search mapping guard could quarantine stale active
exports on reads, and the dispatch guard could quarantine stale queued exports
on claims. An idle journal could retain these states indefinitely. A maintenance
operator can now inspect or quarantine denied exports without performing
search or provider dispatch.

## Control and authorization

Use the existing [CC.03f authenticated control composition](contextcon-cc03-authenticated-control.md).
The additional endpoint is installed only with that explicit composition:

```text
POST /v1/projects/{project_id}/knowledge/{namespace_id}/meko/retention/sweep
Authorization: Bearer <access-token>
Content-Type: application/json

{"execute": false}
```

A strict boolean is required for HTTP calls. Preview is read-only in the
journal; `{"execute": true}` re-evaluates the current native decisions and
quarantines only then-denied queued/active exports. It does not blindly apply
a preview. The existing base scope, `knowledge.approve`, trusted identity map,
current project and namespace authorization, independent human approver, and
enabled public shared scope are required for both. An unauthorized caller is
rejected before the worker fence or journal is accessed. The same local
operation is available to a trusted caller as
`MekoRetentionSweep(review, sync).sweep(principal, execute=False)`.

The trusted composition requires the exact native review callbacks and a
managed journal. A busy worker returns generic HTTP 503 rather than racing
dispatch. The sweep scans the entire supported journal cap of 100 rows,
ordered by operation, with an over-cap check. This prevents healthy entries
from starving later denied ones. It locks the managed journal and its
transaction before opening the native transaction, checks the current reviewer
again, and evaluates exact native export authority in one native transaction.
The native policy is stable against concurrent native writes during assessment;
elapsed item expiry is evaluated at each native check. No provider I/O occurs.
Infrastructure failures roll back all journal state changes and event evidence,
rather than treating a temporary database failure as proof of policy denial.

## Result and workflow

The response contains only `executed`, `checked`, `quarantined` (number of
changes applied), and an `items` list of opaque operation digest, current
state, revision, disposition, and `would_quarantine: true` for newly identified
denials. In preview the state/revision remain observed values and disposition
describes the projected quarantine. No title, content, identity, datapack,
raw provider document ID or credential is returned.

| Disposition | Meaning |
| --- | --- |
| current | Current reviewed queued/active export; left unchanged |
| no_verified_document | Quarantined or would be quarantined, but no verified external document ID; do not infer remote deletion |
| independent_delete_review_required | Quarantined or would be quarantined, verified document exists, current explicit project policy permits seeking a separate deletion review |
| retention_policy_blocks_delete | Verified quarantined document, but explicit unheld non-archived retention policy is unavailable |
| manual_reconciliation_required | Interrupted, uncertain or collision state; never changed by this sweep |
| verified_deleted | Existing verified deletion; left unchanged |

Native promotion revocation, source TTL expiry or logical purge, revoked
export approval, and other native permission/policy denials are checked
against the existing immutable review and promotion binding. Quarantine is
a local read/dispatch denial, not deletion, and is allowed even under a
legal hold. A deletion-review disposition is not a deletion authorization:
use the existing exact operation preview, independent deletion review, and
separate worker, which recheck retention/hold and revision before dispatch.
Never retry an uncertain write automatically or assume a remote copy is gone.

Each quarantine increments the journal revision and adds the existing
`authorization_changed` lifecycle reason with durable evidence. The audit
importer now accepts this reason from queued as well as active states.
Use the existing bounded audit import separately; the journal remains the
first durable evidence and the native audit importer records its own actor.
The existing HTTP audit records authenticated request admission/outcome.

## Verification and limitations

Run `PYTHONPATH=.:tests python -m unittest discover -s tests -p 'test_meko*.py' -v`.
The offline tests exercise expiry, revoked queued/active exports, native purge,
legal holds, no-copy/uncertain/deleted outcomes, managed lock contention,
scope/identity checks, strict HTTP input, restart/idempotence, audit import
and rollback on infrastructure failure.

This does not automatically schedule a sweep, revoke access outside the native
mapping guard, purge native or provider records, introduce multi-journal
enumeration, or change policy for archived projects (the existing reviewer
gate denies an archived project). Provider deletion must still be verified by
receipt. Direct access to Meko outside the governed adapter, real provider
retention semantics, PostgreSQL/distributed integration, deployment scheduling,
and two-real-agent acceptance remain open. No CC.03 completion claim.
