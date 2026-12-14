# Native identity, document classification and DLP consoles (partial)

Existing supervised private TLS listeners mount three same-origin pages:
- Identity administration: /identity-console, with platform.access, project.manage, identity.manage and identity.console.manage.
- Document governance: /document-console, with platform.access, project.manage, policy.manage, document.policy.manage and document.console.manage.
- Document governance: /dlp-console, with platform.access, project.manage, policy.manage, dlp.manage and dlp.console.manage.

Use only the corresponding short-lived audience-specific operator token. The read-only management dashboard does not proxy requests or forward credentials. No new database role, migration, grant, listener or automatic activation is required. The existing raw administration API contracts remain unchanged.

Identity review takes an explicit audit-anchor project and target identity. Read-only preview checks current administrator authority, clearance, tenant, target attributes and bounded membership inventory. It returns metadata, count and an exact digest of the actor, tenant, anchor, target, subject attributes and ordered memberships (including roles), not project membership IDs. Explicit confirmation rechecks that digest inside the same suspension transaction. Changes or repeated confirmation conflict rather than automatically retry. Suspension is one-way and tenant-wide: membership removals and audit remain atomic. External directory/IdP revocation, restoration and in-flight effects are not handled.

Document review takes project, resource kind (context, artifact or handoff), ID and proposed classification. The server checks current clearance and restrictive semantics in a read-only transaction. Only increases are offered by the console. Confirmation compares the reviewed tenant, project, kind, resource and exact decimal-string revision and independently rechecks live authorization. Context labels cover all revisions; inherited restrictions remain authoritative. No content is displayed, no label reduction or new grant.

DLP review compares the current personal-data setting and revision; explicit confirmation can only enable it. Mandatory secret scanning cannot be disabled. Existing bounded pattern checks and historical retrieval enforcement are unchanged. This is not comprehensive classification, retrospective deletion, remediation or regulatory compliance.

All pages use fixed same-origin assets, exact Host/Origin validation, restrictive CSP, no-store, no cookies or persistent browser storage, no automatic retries. The UI clears review on input changes and tokens on disconnect, expiry or pagehide; it submits a frozen server-reviewed confirmation only after explicit consent. Consent is not cryptographic evidence of a human click. Existing store authorization and atomic audit remain authoritative.

Regression coverage extends the existing real TLS/PostgreSQL scenarios and strict model tests. Full browser automation, live external identity provider and production acceptance remain separate gates.
