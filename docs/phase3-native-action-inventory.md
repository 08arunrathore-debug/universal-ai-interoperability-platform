# Native external action inventory

The existing private human action listener now exposes a metadata-only,
project-scoped inventory. The browser at `/action-review` can discover
visible actions and select an ID for the existing independent review.
Discovery and selection do not approve, run, retry, recover or reconcile
an action. Known-ID inspection remains available.

## API and authorization

- `GET /v1/projects/{project_id}/actions?limit=25&after=...` on the human
  listener; the same-origin browser alias is
  `GET /v1/action-review/projects/{project_id}/actions`.
- Both require the human action service's configured audience,
  `platform.access` and `action.read`, live mapped human identity and
  current native project authorization. The worker listener retains its
  existing submit and known-ID read operations, not enumeration.
- The response is `{"items":[...],"next_cursor":null}` or a next cursor
  corresponding to the last returned visible action ID. The only row
  fields are action_id, kind, created_at and status. There is no total
  count, requester, destination, payload, binding, result, reconciliation
  evidence or credential descriptor. Limit is 1–50, default 25.
- In a single serializable read-only transaction, enumerate exact
  tenant/project IDs in ascending order, then apply the same per-action
  current label, DLP, intent/decision/claim/outcome and reconciliation
  integrity checks as known-ID inspection. Hidden or DLP-rejected actions
  are omitted, including from cursors. Integrity failure aborts the page.
  The scan checks at most 256 candidate IDs per request (one additional
  ID detects overflow). If an authorized page cannot be determined within
  the bound, fail closed with a sanitized 503; use known-ID inspection or
  a narrower authorized cursor. This is not unbounded search or a
  persistent snapshot across pages.
- Status uses the existing recorded state semantics at a single database
  clock observation per page. In particular, expired does not imply an
  external effect failed; unknown remains unknown after reconciliation.
  Inventory status does not establish credential validity or readiness
  to execute. An approval preview still revalidates current authority
  and fixed credential configuration.

## Browser

Enter the project and a short-lived action-service token; select Browse
actions, optionally Next page, then the exact visible action ID. Inspect
the current details and use the existing explicit worker assignment
review and decision consent. Selection itself never enables approval.
Tokens are in memory, same-origin fetches omit cookies and redirects,
and rendered data uses text nodes. Edits to the project/token, request
errors and disconnect clear the inventory; decisions also clear it so a
previous page is not presented as current. No automatic retry or provider
call is added.

## Verification and limits

SQL-shaped HTTP regression checks bounded pagination, metadata projection,
cross-project and scope denial, suspension, hidden labels and historical
DLP, scan overflow, recorded lifecycle status and corrupt binding failure.
The required real PostgreSQL/TLS/Vault fixture exercises inventory before
and after the existing separately approved mock effect and ensures worker
enumeration is unavailable. The existing Chromium review scenario begins
by discovering and selecting the action instead of supplying its ID.
Hosted integration CI must pass before this is accepted as real-service
evidence. No new grants, schema, paid model usage or security gate changes.

The separate [native external-effect recovery console](phase3-native-action-recovery.md)
handles explicit quarantine and unverified findings. Cross-browser/accessibility
acceptance and live production integrations remain separate.
