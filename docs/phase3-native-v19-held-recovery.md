# Native v19 held recovery compatibility (staged)

The active v18 backup, recovery and deployment interfaces remain unchanged.
This staged transaction is not a public recovery release operation.

The candidate checks the exact v19 ledger and permanent historical guard
inventory, a version-specific authenticated fence digest, a keyed platform
manifest and the durable offline hold. It compares the restored catalog and
privileges against an independently migrated empty v19 reference with no
recovery sidecars. Source, reference and target database names must differ.
Fresh operator/reviewer attestations are bound to the prior receipt, both
manifests and target identity using a distinct v19 HMAC domain. Prior evidence
cannot be reused. External attestations remain operator trust boundaries.

The transaction freezes every previously unfenced restored tenant/project
scope, preserves completed token usage and records schema version 19 in new
quarantine audit events. It verifies all historical scopes before removing
the hold with DROP RESTRICT. It returns resulting logical and fence
manifests and receipt evidence, not runtime authorization. No CONNECT grants,
runtime grants, external calls, deployment activation or independent commit
are performed by the helper.

Required disposable PostgreSQL CI creates an independently migrated v19
reference and rehearses a subsequent held recovery on the existing
authenticated candidate restore. It checks stale evidence, tampered
platform/fence digests, reference schema drift, a simulated failure after
hold removal, atomic rollback and successful fencing of an initially fresh
scope. It verifies the token counts survive unchanged and the new scope
cannot subsequently mutate accounting records. The entire rehearsal rolls
back; audit sequence gaps are expected after rollback, so old fence
manifests must not be reused. The successful transaction is not committed.
Unit tests cover receipt binding and invalid inputs.

Remaining: integrate the candidate into a reviewed versioned fence-aware
encrypted archive format with pre-restore durable hold and independent
postcommit verification; coordinate migration registration, release and
deployment pins, runtime accounting and model-level reporting. No v19
production recovery or migration is active.
