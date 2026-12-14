# Native v19 service compatibility

All fixed native PostgreSQL listener configurations may explicitly select
`schema_version: 19` in their private operator configuration. Omitting the
field still selects v18. The version is not a request parameter. The existing
fixed role inventory, distinct identities, pinned endpoint, TLS/mTLS,
OAuth scopes, private files, loopback binding and readiness latch are unchanged.

Before startup the operator must use the reviewed isolated v19 migration
and role configuration procedure, independently verify the exact ledger and
the corresponding grants, and explicitly authorize CONNECT. Runtime
credentials never acquire owner or migration authority. Held, fenced and
quarantined v19 targets remain outside this activation contract.

KnowledgeNamespaceAdmin, PromotionAdmin, KnowledgeRetentionAdmin,
OrganizationKnowledgeAdmin and ConnectorCredentialAdmin accept an explicit
`schema_version=19` for trusted owner operations. The exact reviewed
migration inventory and non-recovered target are required. Existing
authorization, classification, retention, promotion, grant and credential
rotation constraints remain unchanged. Legacy default versions are retained.

The disposable PostgreSQL TLS acceptance extends the existing v19 task,
accounting and FinOps rehearsal with every native role profile, including
registry. It exercises the supervised human/workload MCP exchanges,
knowledge workload authorization, outbox/consumer lifecycle and supervised
action lifecycle with the disposable Vault fixture when enabled (connector
effects remain mocked). It verifies knowledge namespace and grant creation,
independent promotion approver configuration, organization collection
provisioning and retention of an actual knowledge revision.

The human content and eight governance/management launchers are checked by
starting each actual configured private TLS server and verifying /readyz
and no-store. This is startup compatibility evidence; the complete
governance mutation and Chromium scenarios continue to run against v18.
Full cross-browser, external IdP, production acceptance and recovered-v19
runtime promotion remain pending. No production service is started and
no live database is changed.
