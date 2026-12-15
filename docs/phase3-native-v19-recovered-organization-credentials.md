# Recovered v19 organization knowledge and connector credentials

Trusted organization and connector credential owner APIs accept an explicit
recovery_activation digest only with schema_version=19. The common owner
preflight verifies the reviewed migration inventory, direct owner identity,
absence of offline hold, signed activation receipt, approved grants and
historical fence inventory. The organization API checks the collection's
source project before provisioning, preview, export, grant or revocation,
and the receiving project before creating, changing or disabling a grant.
No historical scope is eligible, even when disabling an existing grant.
The checks run in the operation's transaction. Existing classification,
namespace, curator, receiving membership, DLP, exact revision, consent and
CAS rules are unchanged. Ordinary v18 and v19 defaults are preserved.

Connector credential provisioning and rotation/disable use the same
activation-bound fresh-scope gate. Historical descriptors cannot be
reactivated or edited. Owner configuration retains the existing reviewed
provider, fixed connector destination, revision and audit controls. The
activation identifier is not a secret. Provider material remains outside
PostgreSQL; rotating a descriptor is not itself rotation of the provider's
secret.

The disposable real PostgreSQL recovery fixture adds the organization and
broker profiles to its independently signed exact inventory. It tests
fresh organization sharing across separate projects, source revision
binding, explicit receiving consent, historical source and recipient
denial, no direct source membership expansion, grant and export revocation.
The supervised action fixture, when Vault integration is enabled, runs
the existing real TLS/mTLS, AppRole/KV, independent approval and replay
checks on a promoted v19 database with a synthetic connector effect.
It checks missing/wrong activation rejection, historical provisioning and
disable denial, descriptor rotation, stale revision refusal and disable.
No real external GitHub action or production credential is used. The
second recovery fixture continues to freeze the expanded set of formerly
active project scopes.

Complete v19 governance/browser parity, prepared-only archival, provider
invoice authentication and durable financial settlement remain pending.
Production recovery and live external identity/provider acceptance are
not established by these tests.
