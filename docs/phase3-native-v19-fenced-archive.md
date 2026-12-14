# Native v19 fence-aware encrypted archive (staged)

The active migration and native deployment remain v18. The staged v19
workflow is not connected to the production CLI or service entry points.

A distinct UAIPPG03 archive magic and independent encryption, platform
and fence key domains prevent legacy readers accepting v19 archives.
The authenticated metadata binds the source database, exact schema
version, PostgreSQL major, logical platform digest and permanent fence
digest. Backup requires explicit writer/DDL/sequence fencing and an
owner-isolated source, validates both manifests before and after the
archive command and publishes without overwriting existing files.

Restore authenticates the entire archive before committing the durable
offline hold on an empty owner-only target. It restores exactly once,
reapplies private function ACLs and verifies the platform and fence
inventories. A failed or uncertain restore retains the hold; no automatic
retry or cleanup is performed.

The candidate release reauthenticates the original archive rather than
accepting a caller-supplied source name or digest. It compares an
independently migrated empty reference, requires fresh independent
evidence and freezes every restored scope before atomically removing the
hold. A new read-only transaction verifies the committed scope inventory,
receipt and both manifests. Postcommit verification failure means the
outcome is uncertain and the target must remain isolated. Neither
restoration nor release grants CONNECT, runtime access or activation.

Required PostgreSQL CI adds real fenced pg_dump/pg_restore, legacy format
rejection, wrong-key rejection before hold creation, durable hold after
a simulated restore failure, preservation of token counts and committed
release of only future scopes with independent postcommit verification.
Unit tests cover v3 metadata and independent key domains. All tests remain
subject to CI verification. No production backup or recovery was run.

Next: coordinated migration registration, active deployment and recovery
version pins, atomic dispatch accounting and model-level usage reporting.
Existing v18 archive/recovery contracts must remain compatible or fail
closed explicitly. Provider billing reconciliation remains separate.
