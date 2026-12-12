# PostgreSQL agent and model registry (partial)

Migration 11 adds tenant/project-scoped immutable model/agent descriptors and
revisioned enablement. Composite FK prevents a cross-project model binding.
DeploymentAdmin is trusted owner-only, uses version-11 migration ledger and
serializable transactions, validates explicit local model tag/SHA-256 digest,
token cap and local capability allowlist. IDs cannot be overwritten. Disable
is allowed for archived projects; enable/provision require non-archived projects.
State changes use expected revision and atomic operator audit. No-op toggles
do not change revision. Runtime RegistryRuntimeRole has SELECT on policy and
registry tables only, no audit or context data access, no mutation or sequence.
Existing roles deny registry tables.

PostgresDeploymentRegistry provides scoped model resolution and model/agent
lists. Transaction-local resolve_deployment checks current membership,
suspension, archive and agent/model read or execute policies, enabled flags,
capability subset and token cap. Binding includes both descriptor revisions,
tenant/project, requested capability subset and max tokens. Disabling then
reenabling changes the binding; old approvals must not be automatically reused.
Bindings are configuration descriptors, NOT credentials or authorization
tokens. Caller must recheck within the actual claim/finish transaction.
No provider endpoint, secret or untrusted model parameter is accepted.
Model digest is configured, not live-verified here. No real model calls.

Version-10 task intents remain non-executable; their approval does not bind
the model configuration. A later execution slice requires explicit fresh
configuration-bound approval, current requester/reviewer authorization,
budget reservation, worker fencing, provenance checks and outbox delivery.
No automatic promotion of previous intents, provider fallback, backend switch
or production database changes. Fixtures do not establish real PG constraints,
concurrency, or model availability.

## Test skip visibility

Python and dependency-audit workflows now run unittest in verbose mode so
each skip reason is recorded, not merely an aggregate count. Keep opt-in
guards for tests that require real isolated services or host controls.
A skip is a coverage gap, not a passing integration test. Do not set opt-in
flags on production databases/hosts or silently replace live tests with mocks.
