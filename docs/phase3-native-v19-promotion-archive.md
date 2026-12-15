# Promotion-aware v19 backup and second recovery

The authenticated v4 archive is an explicit offline path for an already
promoted v19 database. The operator must independently fence all writers,
DDL and sequence activity, revoke every nonowner direct CONNECT grant,
and stop all other sessions. The source is not changed by backup.
The actual verified TLS endpoint and owner identity, activation receipt,
historical guard inventory and exact approved object grants are checked
before and after the fixed-schema dump.

The v4 AES-GCM envelope carries inert preparation and activation digest
metadata, the old release digest, challenge and approved role inventory.
The authenticated promotion evidence binds the v4 logical platform and
fence manifest keys. This records prior receipt evidence, not the
original signatures or a new authorization. The custom archive includes
only the platform and historical fence schemas and never carries the
promotion/activation schemas, runtime credentials or runtime ACLs.
Older archive readers refuse v4; the v3 writer rejects either promotion
sidecar. Existing formats retain their existing key domains.

Restore authenticates the whole archive before installing a durable hold
or calling the trusted archive tool. It independently verifies the exact
platform and fence manifests, owner-only CONNECT and absence of promotion
authority. Failed or uncertain restores stay isolated. A fresh release
requires new independent evidence and an independently migrated empty
v19 reference. Every previously active project becomes permanently
historical, with the existing cancellation, disablement, authorization and
historical write barriers. The new release receipt binds the authenticated
v4 manifest and fresh evidence. The same verified postcommit snapshot
produces a v3-domain manifest for any later independently signed promotion.
No old activation digest is transferable; the target has no preparation
or activation schema, no runtime grants and no nonowner CONNECT.

Required tests cover authenticated metadata, domain separation and format
refusal, and a real disposable second restore after the promoted context,
knowledge and supervised task lifecycle. The fixture verifies exact token
records, hold persistence on stale release evidence, fresh receipt, all
scopes fenced, no old activation authority, and historical ledger write
denial. The encrypted archive must be retained for inert promotion evidence.

External writer fencing, source/target identity, trusted archive tools,
credential rotation and evidence truth remain operator responsibilities.
This path is not a live backup, does not automatically revoke source
access or start target services, and has not been production accepted.
A subsequent fresh promotion must use a new independent authorization.
Prepared-only targets remain unsupported by v4; keep them isolated.
