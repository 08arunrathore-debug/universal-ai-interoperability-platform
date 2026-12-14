# Native policy restriction and independent approval consoles (partial)

Two separate browser interfaces on existing supervised TLS policy-admin
and policy-expansion listeners; no new write role, shared bearer or proxy.
Use operator-issued audience-specific tokens. Both require platform.access,
project.manage and policy.manage, plus policy.console.manage or
policy-expansion.console.manage respectively. Expansion additionally
requires policy.expand.propose or policy.expand.approve per operation.

Open /policy-console. Load current policy, edit the exact JSON draft
(classification, permissions, subject_types, expected_revision as decimal
string, expected_tenant), then Review. POST preview validates monotonic
restrictions, clearance and revision in a read-only transaction. The UI
displays full current/proposed values and submits only the reviewed
canonical fields with explicit consent. POST restrict independently
rechecks live authorization, revision and restrictive semantics, committing
audit and policy together. Tenant is compared, never selected.

Open /policy-expansion-console to propose or review/approve. Proposer
loads current policy, specifies an assigned reviewer and submits a
read-only preview with the same live two-person checks. Confirm creates
the existing durable digest-bound proposal, not a policy change. Transfer
package contains project, proposal ID and canonical proposed policy,
expected revision/tenant and binding, never credentials or consent.
Relay manually over an approved secure channel to the assigned reviewer.
Reviewer selects approve mode, enters project and pastes package, then
Review invokes existing server-side exact binding validation. Confirm
invokes existing independent approval with explicit consent. Current
authority, clearance, distinct identities, ten-minute expiration,
tampering and stale/replay checks remain authoritative. No automatic
delivery, durable full proposal payload, or rejection workflow.

The UI shows full JSON rather than a graphical policy diff. No implicit
wildcard expansion or automatic retry. A lost response requires checking
current state. Expansion can restore old eligible access and consents;
reviewers must assess the impact. Browser consent is not signed proof
of a human click. Fixed same-origin assets, exact Host/Origin boundary,
CSP, no-store, no cookies or persistent storage. Separate short-lived
tokens are kept only in page memory, cleared on disconnect/401/pagehide.
Input change invalidates review. Existing API contracts stay unchanged.
Tests extend real TLS/PostgreSQL fixtures for preview without mutation,
consent, scope, origin, tenant, revision, transfer and independent approval.
No live identity provider or browser automation, deployment, SSO or paid
dependencies. Document/DLP and identity consoles remain separate work.
