# PostgreSQL private-to-shared promotion workflow (partial)

Migration 4 adds shared-only reviewer grants, immutable promotion requests with
composite foreign keys to private source revisions, and append-only decision
events. Prior migration digests remain unchanged. Context and authored knowledge
roles deny the new tables. Explicitly configure a separate PromotionRuntimeRole
on version 4 with the existing operator grant inspector. It can read native
knowledge and policy, append promotion requests/events and scoped audit, but
cannot write authored revisions, mutate grants, or update/delete decisions.

PromotionAdmin is trusted owner-only provisioning for independent human
reviewers with live shared writer/read and knowledge.approve authority.
PostgresKnowledgePromotion uses the restricted service connection. A requester
needs source private read/write, target shared write, knowledge.share and
classification compatible with the destination. Request keys bind exact
source revision, content hash, title, classification and destination. Review
only previews the pinned revision, without revealing the private namespace
or source item ID. Decisions require explicit binding and expected revision;
independent human-classified reviewer, current grants and policies are checked.
Rejection and revocation are terminal. State transitions append events and
audit in one serializable transaction. No automatic retry. Approval/revocation
races conflict on the revision key.

get_approved is a separate opt-in read of an approved reference. It checks
current reader target authority, original requester's source authority,
reviewer authority, current DLP and exact source binding. A source edit never
changes the approved revision. Revoked or invalid references are unavailable.
Temporary policy restoration can restore visibility unless explicitly revoked.
Already disclosed copies cannot be recalled. Human classification is trusted
identity metadata, not evidence of physical human review or step-up MFA.

This slice is not full local-store parity: no pending queue, unified browse,
search/get/history integration, derived source lineage, retention, semantic
index invalidation, API/MCP, operator dashboard or organization exports.
Do not expose this backend to production or import derived records before
those controls exist. The service has trusted cross-tenant database access,
not RLS. No live PostgreSQL, provider or production database was used.
Fixture tests cover pinned approval, independent reviewers, CAS, revocation,
classification, rollback and source integrity; live concurrency and privilege
acceptance remain pending.
