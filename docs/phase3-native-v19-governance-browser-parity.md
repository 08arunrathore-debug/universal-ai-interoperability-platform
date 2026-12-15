# Native v19 governance and browser acceptance

The v19 disposable reference database previously exercised the actual
administration listeners only through readiness probes. This phase
reuses the existing full native governance fixtures with an explicit
reviewed schema_version=19, while preserving their version-18 default
and all existing authorization, mutation, negative and browser checks.

The required PostgreSQL integration job already enables real Chromium
through UAI_TEST_NATIVE_BROWSER=1. Both schema versions exercise the
same acceptance contracts:

- Project creation and tenant/clearance boundaries, atomic audit and
  explicit browser confirmation.
- Membership management, independent tenant/project authority, live
  suspension and browser grant confirmation.
- Application registration and revocation, dedicated private knowledge
  access, current application discovery and browser confirmation.
- Identity deprovisioning, durable tenant-wide suspension, atomic
  membership removal, preapproved dispatch denial and browser review.
- Restrictive policy changes, live authorization, revision and consent
  checks and browser confirmation.
- Independently reviewed policy expansion, stale proposal and
  self-approval denial and browser proposal/approval.
- Document classification and DLP administration, scoped live context,
  artifact, handoff, knowledge and task denial and browser confirmation.
- Read-only management dashboard with scoped metadata, denied
  restricted-role payload access and browser rendering.

Each fixture runs the actual private TLS launcher with the same fixed
runtime role inventory and v19 owner/runtime preflight. Owner setup
calls use the explicit v19 schema version where required; the identity
dispatch fixture also selects the v19 accounting path. No migrations,
schema defaults, runtime grants, readiness gate, browser requirement,
test timeout or merge gate are relaxed. The standalone content
readiness probe remains, and the eight former administration readiness
smoke probes are replaced by their stronger existing lifecycle tests.

This is ordinary (non-recovered) v19 acceptance against the independently
migrated disposable reference database. It does not establish complete
governance mutation parity on recovered/promoted v19 databases, external
identity-provider interoperability, cross-browser or accessibility
acceptance, or production readiness. Those remain separate work.
No production database or real external effect is involved.
