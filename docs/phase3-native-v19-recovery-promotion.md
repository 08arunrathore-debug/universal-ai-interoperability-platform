# Native v19 recovered runtime promotion: grant preparation

The first stage of recovered v19 promotion is the trusted offline
prepare_runtime_grants operation. It deliberately does not grant CONNECT
or activate a listener. Normal v19 deployment and role configuration
continue rejecting recovered databases. Historical projects remain fenced.

An independent operator and reviewer sign the canonical promotion policy
using distinct administrator-pinned Ed25519 public keys. The policy binds
the exact PostgreSQL endpoint, owner and target database, authenticated
post-release platform and fence manifests, release receipt, challenge,
fixed sorted profile/role inventory and an authorization window of at
most one day. The trusted caller supplies the policy, verification time,
backup key and explicit isolation/consent. Neither private signing keys
nor owner credentials are passed to a native listener. Signatures attest
the policy; they do not establish the truth of external recovery evidence.
The operator must independently verify that evidence and old host fencing.

Preparation acquires the migration advisory lock, checks the verified TLS
endpoint and owner-only CONNECT with no other sessions, authenticates
the exact released state and verifies every project remains fenced.
The role inventory rejects unexpected preexisting nonowner grants,
privileged or inherited roles, excessive privileges and recovery sidecar
access. Only missing grants from the reviewed v19 profiles are applied.
The owner-only uai_recovery_promotion.prepared receipt consumes the
challenge on this target in the same transaction. Repeat preparation
is rejected. A separate postcommit check reauthenticates the manifest,
historical guard inventory, receipt and grants and confirms owner-only
CONNECT. An uncertain outcome must remain isolated for operator review.

The existing v3 archive path refuses a prepared database rather than
silently omitting the new receipt; empty-target restore checks also
reject a preexisting promotion schema. A future controlled promotion
and archival contract must explicitly address this receipt's lifecycle.
No historical data, receipt, reservation or token report is rewritten.
No production operation is performed by the implementation.

Required CI adds independent signature, scope and expiry unit tests and
a disposable real PostgreSQL TLS rehearsal after successful held release.
The rehearsal checks failed authorization, wrong manifest key, atomic
rollback after object grants, exact prepared grants, sidecar isolation,
one-use receipt, continued CONNECT denial and backup refusal.

Remaining: a separate independently reviewed CONNECT/readiness activation
step, fresh-project-only runtime acceptance, and promotion-aware backup
and re-quarantine. No recovered v19 listener is authorized by preparation.
