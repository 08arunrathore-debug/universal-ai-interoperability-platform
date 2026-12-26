# Native human knowledge workspace

The existing supervised human content launcher supports an explicit fixed four-role configuration: `context`, `document`, `knowledge` and `promotion`. All four role names and private password files must be distinct. The existing two-role content profile is unchanged and does not expose the workspace. The knowledge pair is all-or-nothing, verified by the existing deployment checks and role contracts before serving. No schema migration, new grants or paid provider are required.

With the four-role configuration, open `https://127.0.0.1:<configured-port>/knowledge-workspace`.

- Enter a human content-service token and authorized project; select one of the visible namespaces. Browse/search metadata using bounded pages, open a pinned revision, inspect the paginated revision history. A browser rejects revisions outside its exact integer range.
- Publish a new item or explicitly update a selected native revision. The form resets consent when edited and passes a unique request key and the exact expected revision to the existing CAS publication API. An interrupted mutation is never automatically retried; reload current state before another action.
- Load the metadata-only pending promotion queue. An independently authorized reviewer can open the exact source content, source version, hash and approval binding, choose approval or rejection and explicitly confirm. Changing the decision clears consent. Approval exposes only the existing live reference and does not copy private source content.
- All text is rendered literally and remains untrusted. Same-origin browser aliases use exact loopback Host, exact Origin for writes/search, CSP, no-store, no browser credential storage and disconnection clears displayed data and in-memory token. Every alias delegates to the existing native authorization, classification, DLP, source integrity and revision checks.

The human workspace cannot access service-owned private namespaces, request promotions, ingest service context or invoke destructive retention. Promotion revocation continues through the separately authorized native API; semantic and organization controls, service-owned private workspace and production accessibility acceptance are outside this slice.

## Verification

SQL-shaped HTTP tests cover scope and private/cross-project denial, read/search/history, strict confirmation, current revision conflicts, independent bound approval/rejection, replay and origin/host restrictions. The required real PostgreSQL fixture uses the same native browser aliases over disposable TLS with real Chromium when CI enables browser acceptance. Live IdP, cross-browser and production rollout remain separate evidence gates.
