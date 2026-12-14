# Native project policy administration (partial)

Dedicated private human TLS listener and restricted v18 policy-admin
profile. Provision an independent non-root uaip-policy-admin account,
private service config with only policy-admin, separate OAuth audience
and reviewed operator identity mappings. Owner and runtime preflight
remain mandatory. Both project.manage and policy.manage plus base scope
are required. The current human administrator needs live writer
membership, project.read permission, clearance and no suspension.

GET /v1/admin/projects/{project}/policy reads the configured policy
and revision. PUT to the same path accepts exactly classification
(integer 0–3), permissions (operation to viewer/writer role list,
empty denies), subject_types (human/service) and expected_revision.
No tenant selector, arbitrary operations or identity grants. Legacy
unconfigured projects report the existing membership baseline at
revision zero; a restrictive initial overlay may be installed.

This slice intentionally allows only monotonic access reduction:
classification cannot decrease or exceed the administrator clearance;
subject types must be a subset; effective role permissions for every
native operation and wildcard must be subsets of current permissions.
Removing a deny override cannot expose wildcard access. Preserve human
writer project.read to avoid removing the acting administrator's own
management path. Every other operation can be denied. Strict parsing
rejects unsupported stored policies for separate operator inspection.
No-op updates preserve revision; mutations use compare-and-set and
atomic audit metadata. No automatic retry. Existing membership,
namespace, label and execution checks remain independently authoritative.
Current transactions observe the new policy on subsequent authorization;
in-flight effects and previously disclosed data cannot be recalled.

This endpoint cannot broaden access, lower classification, add subject
types, modify principal attributes, labels or DLP settings, or remove
the policy overlay. Independent reviewed widening, document labels,
subject administration and DLP policy administration are future slices.
The application role can read authorization metadata, insert/update
project policies and append audit only. Direct SQL compromise is outside
the application trust boundary; no database RLS claimed. No migration
or production activation. Monitor inventory remains unchanged.

Required disposable PostgreSQL/TLS fixture covers classification and
subject revocation, operation-specific denial, wildcard widening denial,
cross-tenant and scope checks, revision conflicts, legacy initialization,
role grants and atomic rollback. OAuth mocked; no production acceptance.
