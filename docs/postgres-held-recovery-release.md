# Fresh-evidence release of a held v2 PostgreSQL restore

A v2 fence-aware archive preserves old historical barriers and may contain
projects created after the source's previous recovery release. Those projects
are also historical on the next restore. A previously valid release receipt
does not authorize the new database.

## Offline operator procedure

1. Fence the original source's hosts, workers, credentials, external effects,
   writer and DDL access. Keep the new target owner-only, with no other sessions.
   Preserve the encrypted source archive and independently verify the source
   database identity. The API accepts that identity as an operator assertion.
2. Restore using `restore_fenced`. Retain its authenticated `FenceManifest`.
   The new target remains under durable offline hold; runtime grants are denied.
3. Prepare an independently migrated, isolated, empty v18 reference database
   with the same PostgreSQL major version and reconciled owner/ACL policy.
4. Collect fresh, target-specific external records for host fencing, external
   effect reconciliation and identity/credential rotation. The operator and
   independent reviewer must attest to these records. The SHA-256 digests must
   differ from the previous release's corresponding evidence digests.
5. Call the operator-only Python API:

   ```python
   from platform_core.postgres_held_recovery_release import release_held
   from platform_core.postgres_recovery_release import ReleaseEvidence

   evidence = ReleaseEvidence(operator_id, reviewer_id,
       hosts_evidence_digest, effects_evidence_digest, credentials_evidence_digest)
   result = release_held(restored_database, independent_reference,
       restored_manifest, backup_key, evidence,
       source_database=verified_source_name, isolated=True, consent=True)
   ```

   Supply real trusted database objects, the original authenticated manifest,
   the independently protected key and the external evidence digests.

## Transaction and invariants

The operation compares the full authenticated platform and fence manifests in
one isolated transaction, then compares the platform catalog and privileges
against the independently migrated reference. Only the exact historical
guard triggers, separately verified, are excluded from that reference
comparison. Existing historical projects are not rewritten.

Previously unfenced restored scopes have pending approvals cancelled, project
memberships removed, active model/agent/connector/application configuration
disabled and a deny-all access policy installed. A quarantine audit marker is
recorded before each scope joins the existing permanent fence. The ALWAYS
triggers are never disabled. The new owner-only receipt cryptographically binds
the previous receipt, restored manifest, asserted source name, target name
and fresh attestation values. Retain the original archive for the previous
receipt and its history.

The hold is removed using DROP SCHEMA RESTRICT only after every restored
scope is verified as fenced. The transaction commits the new receipt and
barriers together with hold removal. An independent postcommit read-only
transaction checks the resulting row and fence fingerprints again.

Only genuinely new project scopes become eligible for later runtime
provisioning. No CONNECT permission is granted, no role is created, no
historical scope is reopened and no workload or external action is activated.
The result explicitly reports these limits. The released database can be
archived again using backup_fenced.

## Failure and operational limits

Treat any error, unknown commit outcome or postcommit mismatch as a reason
to keep the target isolated and inspect it offline. Never retry automatically.
PostgreSQL sequence increments are not transactional; a failed write attempt
can consume an audit sequence value, making the previous archive manifest
inapplicable even though the transactional hold remains. Do not reset the
sequence or drop the hold to work around this.

The code verifies shape, separation and non-reuse of the prior evidence
digests, not the truth, signatures or timestamps of the external records.
It does not independently identify the external source host, fence real
workers, rotate credentials or reconcile real external effects. A trusted
operator must perform and independently verify these prerequisites. The
reference is an independently controlled catalog comparison, not proof of
physical database integrity or production readiness.

The native PostgreSQL CI fixture exercises wrong-key rejection, stale
attestation rejection, retained hold, preservation of older audit history,
permanent fencing of both restored scopes, no automatic CONNECT grant,
fresh scope provisioning and a subsequent encrypted v2 backup.
