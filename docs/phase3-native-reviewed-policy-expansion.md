# Independently reviewed native policy expansion (partial)

Separate opt-in human TLS listener and dedicated v18 policy-expansion role.
The existing restrictive policy service is unchanged. Provision an independent
non-root uaip-policy-expansion account, exact private service configuration
with only policy-expansion, separate OAuth client/audience, and reviewed
human administrator identities. Perform separate owner/runtime preflight.
Both project.manage and policy.manage plus base scope are required, and
policy.expand.propose or policy.expand.approve for the respective operation.

POST /v1/admin/projects/{project}/policy-expansions takes classification,
permissions, subject_types, expected_revision and reviewer (native user ID).
Only configured existing policies may be expanded. Two distinct mapped
same-tenant human administrators must have live project writer/project.read
access, no suspension and sufficient clearance for both current and
proposed classifications. The proposal must actually widen effective access,
and preserve human writer management access. Proposal creation does not
change policy. It returns exact current/proposed policies, assigned reviewer,
proposal ID, digest and expiry. The durable audit event commits a SHA-256
digest of scope, proposal ID, both principals, exact current and proposed
canonical policies and database timestamp. No arbitrary payload stored in
audit; operators must relay the returned exact proposal to the assigned
reviewer via a trusted channel. No listing or persistent full proposal
payload/rejection workflow in this slice.

POST .../policy-expansions/{proposal}/review takes the same policy fields
and revision plus binding (digest), without reviewer. This independently
revalidates the exact proposal and returns current/proposed policy. POST
.../{proposal}/approve requires those fields plus consent=true. Only the
assigned reviewer can approve; self approval, other reviewers, tampering,
stale revision, expired proposals (10 minutes), revoked current authority
and replay are denied. Proposal-time OAuth authorization is recorded by
the service; approval rechecks native authority, not the original bearer
token's current validity. Policy mutation and approval audit commit
atomically; the successful revision is the one-shot fence. No retry.
Proposal/approval metadata is retained; full request payload recovery and
durable notification are future work. Trusted direct SQL and operator
restoration of old membership/policy snapshots are outside this boundary.

Widening is sensitive: it can restore access under independently existing
memberships/grants and may make older still-valid approvals eligible
again. The reviewer must assess previously approved work before enabling
access; this slice does not invalidate all historical task/action consents.
Current suspension, membership, document/namespace labels and execution
checks remain authoritative. No credentials, identity attributes, grants,
document labels or DLP settings are changed. No production activation,
schema migration or monitor inventory update. Application-enforced
isolation, not RLS. The restricted role reads authorization/audit
metadata, inserts audit events and updates existing project policies only.

Required disposable TLS/PostgreSQL tests cover two-person review,
digest tampering, expiry, stale and replay denial, current suspension,
scope/tenant checks, audit rollback, and resulting native access.
Mocked OAuth; no live identity provider or production approval.
