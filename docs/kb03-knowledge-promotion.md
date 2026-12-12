# KB.03 revision-bound knowledge promotion

The local store supports private-to-shared promotion using a durable reference,
not a detached copy. Requesters need current source read/write, target writer
grant, project knowledge.share and a private namespace bound to their identity.
Source classification must not exceed the target classification. An operator
explicitly grants review authority to an independent human-classified principal
using set_approver(..., enabled=True, expected_revision=0). Review authority
requires current target write access, clearance and knowledge.approve project
policy. A service principal cannot review. Human classification is a trusted
identity attribute, not proof of physical human presence or fresh MFA.

Request returns a promotion ID, target namespace, revision, state and binding
hash. The binding includes exact source revision, title, content hash,
source/target namespace and classifications. The reviewer explicitly previews
that revision through the REST review endpoint; it exposes no private namespace
or source item IDs and grants no other private access. The decision requires
the same binding hash and revision. Reject or revoke is terminal. Repeated
request keys are payload-bound. Approvals and revocations are transactional
with separate knowledge audit records.

MCP stdio and remote expose knowledge_promote_request and knowledge_revoke.
Remote scope: knowledge.share. Approval deliberately remains outside MCP to
avoid exposing an approval tool to model callers. Trusted REST operator UI
or operator client:
- POST /v1/projects/{project_id}/knowledge/{target}/promotions (knowledge.share)
- GET .../promotions/{promotion_id} (knowledge.approve; preview pending content)
- POST .../promotions/{promotion_id}/decision (knowledge.approve; approved,
  expected_revision, binding_hash)
- POST .../promotions/{promotion_id}/revoke (knowledge.share; expected_revision)

Review/decision require separately provisioned human identities and explicit
operator grants, not just a token scope. Do not give AI agents reviewer tokens.
No approval dashboard or step-up MFA has been implemented.

Approved references appear in target search, get and history with an independent
public ID (the promotion ID), version 1, opaque binding hash and source version.
The reference is read-only; source edits never change it. Current source rights,
source classification, DLP, content integrity, target grant and reviewer rights
are checked on each read and before search matching; invalid references are
hidden. Temporary policy or membership restoration can restore visibility;
explicit promotion revocation is permanent. No cache or vector index is
introduced here. Search pagination bounds results, not total scan cost.

Already disclosed copies cannot be recalled. A principal authorized to read
private data and directly write shared entries can manually copy information;
this feature governs references, not general information-flow enforcement.
Derived artifacts, persistent vector invalidation, retention, explicit
reviewer UI, real product integration and external acceptance are future work.
No native provider memory access or paid provider calls.
