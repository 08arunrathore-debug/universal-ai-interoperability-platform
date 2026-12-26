# Native external effect recovery and reconciliation

The opt-in human action listener exposes a separate /action-recovery console,
linked from /action-review. Enter the project and exact action ID discovered
through the action inventory. Supply a human action-service token and review
one of two distinct operations:

- Quarantine an expired, unresolved **claimed** action as unknown. An expired
  approval without a claim is not eligible.
- Record a reported-applied or reported-not-applied observation with nonempty
  evidence up to 4096 UTF-8 bytes, only for an unreconciled unknown outcome.

The preview does not write, execute, fetch credentials or contact the provider.
It shows the exact claim, worker, deadline, destination, pinned configuration
and intent binding, operation, operator and (when applicable) outcome binding,
finding and evidence. The preview digest binds the tenant, project, action,
human actor, original intent, decision, claim, outcome and proposed operation
and evidence. The confirmation requires literal true consent and the matching
digest; the server recomputes the digest and checks current authorization,
human identity, current classification/DLP, record integrity and eligible state
in the same write transaction as the existing append-only mutation and audit.
Concurrent changes, replay, unauthorized actors and altered evidence fail closed.
The digest is not an execution approval credential or a provider receipt.

## API and browser boundaries

- POST /v1/action-recovery/projects/{project_id}/actions/{action_id}/preview
  with operation recover or reconcile, optional finding/evidence (required for
  reconcile and forbidden for recover).
- POST on the same resource with /confirm, including review_digest and consent.
- Both require platform.access, action.read, action.manage, the human action
  listener audience and current project permission. The worker listener has
  neither the page nor the browser endpoints. The existing explicit native
  management API remains compatible.
- The console uses exact HTTPS loopback host/origin, rejects cross-site requests,
  has no-store/CSP/frame restrictions, keeps the token in memory and renders
  untrusted values as text. Any edit invalidates prior consent and preview;
  disconnect clears evidence and token. No automatic retries.

Both operations leave the external effect **unknown** and dispatch disabled.
An operator report is not independent provider verification, even if reported
not applied. Never repeat a previously claimed effect based on this finding.
No schema, grants, workflow gates or external provider calls are added.

## Verification

SQL-shaped HTTP tests exercise the operation lifecycle, consent, mismatched
digest/actor/evidence, current labels, DLP, denial and no-provider/no-replay
semantics. The existing real PostgreSQL/TLS/Vault supervised action fixture
now creates a synthetic interrupted claim without invoking the provider; a
test-only clock offset makes it expire without sleeping. Its Chromium path
reviews and confirms quarantine and reconciliation, tests evidence edits and
text-only rendering, while the HTTP path verifies the equivalent operations.
Hosted integration and browser CI must pass for real-service evidence.
Independent provider verification, live third-party effect acceptance and
broader browser/accessibility acceptance remain separate.
