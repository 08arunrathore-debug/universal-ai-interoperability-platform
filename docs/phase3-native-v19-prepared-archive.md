# Prepared-only v19 archival and recovery

The v5 authenticated archive supports an isolated v19 database with a
completed independently signed grant preparation and no activation.
The operator supplies the exact trusted original PromotionPolicy and
prepared approval digest. Backup verifies the original v3 manifest,
release receipt, TLS endpoint, direct owner identity, absence of hold
and activation, owner-only CONNECT and no other sessions, exact
preparation receipt/ACL and approved runtime object grants. Unexpected
promotion routines are rejected. These checks are repeated after the
fixed-schema dump. The original policy identifies prior evidence; it
does not renew an expired authorization or authorize new grants.

The v5 envelope uses separate encryption and evidence-bound manifest
domains. It carries inert preparation digests and the role inventory,
not signatures, credentials, executable sidecars or runtime ACLs.
The custom archive contains platform and historical fence schemas only.
Legacy and v4 readers refuse v5; v5 rejects their formats.

The authority-free restore and independent release machinery is shared
privately with v4, with distinct authenticated decoders. Restore verifies
the whole archive before installing a durable hold and invoking the
trusted archive tool. No activation or preparation schema is restored.
Fresh independent release evidence and an independently migrated empty
v19 reference are required. Existing historical projects remain fenced;
the new receipt binds the authenticated v5 manifest and fresh evidence.
The postcommit snapshot supplies a v3-domain manifest for later separate
promotion. Old signed approvals are not transferable to the restored
target. No runtime grant, CONNECT or service activation is performed.

The disposable PostgreSQL fixture performs a real prepared-only dump
and restore before activating the original source, verifying wrong
approval rejection, unexpected routine refusal, wrong key and legacy
format rejection before restore, durable hold on stale evidence, exact
token accounting, historical fences, absence of old grants and sidecars,
new receipt, and old approval replay denial on the restored target.

Source isolation, external effect reconciliation, credential rotation,
trusted tooling and evidence truth remain operator responsibilities.
The archive must be retained for inert prior evidence. No production
acceptance or live source operation is established by this rehearsal.
