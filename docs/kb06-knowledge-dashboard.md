# KB.06 knowledge workspace

Open the existing /setup page on a trusted loopback or HTTPS deployment.
Use an existing hub access token (not a provider API key). Choose a project
and Load knowledge bases. The namespace selector groups authorized shared
and caller-private namespaces; it does not impersonate other tools.
The trusted operator still provisions separate identities, namespace grants,
reviewer grants and model configuration. No automatic setup or credential
creation is performed.

Browse with a blank literal query, or search title/content. Semantic/hybrid
search requires configured local KnowledgeSemantic. Choose an exact revision
to display content/provenance, inspect paginated history, or index the current
revision. Publish or append with a deliberate request key; source imports and
promoted references are not editable. Import a pinned context, handoff summary
or completed task text with explicit consent and knowledge.write plus
knowledge.ingest scopes. Imports remain restricted to a private namespace.
No automatic extraction, source discovery or provider history synchronization.

Private sharing requests target an authorized shared namespace. Human reviewer
uses a separate token with knowledge.approve and an explicit operator reviewer
grant. Pending queue is metadata-only, checks current source/target rights
and inherits original source restrictions. Preview exact content, then confirm
the decision bound to that revision and hash. Requester/reviewer can withdraw
an eligible promotion using the ID and expected revision. No review authority
is granted in the browser. Other tool identities remain inaccessible.

The page clears knowledge content/drafts on disconnect, project reload/change,
namespace change, pagehide and request failure. Responses from prior selections
are ignored; requests already sent may complete. All displayed content uses text
nodes, no client storage; browser/proxy administrators remain trusted. Already
displayed data cannot be recalled and authorization changes take effect on
subsequent requests. Avoid browser extensions or shared workstation sessions.
The API retains existing authentication, no-store dashboard assets and CSP.
HTTP server-side source ingestion needs initialized source subsystems; missing optional source tables return not found. Dual ingestion scopes are checked against one verified token.

New API endpoints: GET /v1/projects/{project}/knowledge/{namespace}/items
with limit/after; GET .../promotions with knowledge.approve; POST .../ingest
with explicit consent and dual scopes. Get includes configured expires_at
as Unix seconds for accessible native entries. Actual expiry configuration,
hold changes and purge dry-run/execute remain trusted local Python operations
as documented in KB.05. No destructive browser route.

Fixture tests verify asset headers, DOM ID references, plain-text rendering
contract, authenticated browse/import/approval/expiry flow and denial.
No interactive browser or real AI provider acceptance is claimed.
