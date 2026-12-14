# Native document classification and DLP governance (partial)

Separate opt-in human TLS service, reviewed v18 document-governance
profile, distinct private service account/configuration and OAuth audience.
Owner/runtime preflight is unchanged. Require explicit administrator
mapping, active human writer with current project.read access, clearance,
and project.manage plus policy.manage scopes. Document operations also
require document.policy.manage and the current resource-kind read permission;
DLP operations require dlp.manage. No tenant supplied by request.

GET/PUT /v1/admin/projects/{project}/document-labels/{kind}/{ident}
supports context, artifact, handoff. PUT requires classification (0–3)
and expected_revision. Unconfigured label reports revision zero and
classification zero; project policy and inherited restrictions still
apply. Only existing resources may be labeled. Current label visibility
and handoff source authorization are checked, then classification may
only increase up to administrator clearance. All context revisions
share the label; existing handoff and task pinned-source checks inherit
current context restrictions. Independent artifact/handoff labels
also restrict reads. No relabeling downward, payload changes or
new grants. CAS and audit commit atomically; no-op retains revision.

GET/PUT /v1/admin/projects/{project}/dlp-policy reads or enables
personal_data with explicit true and expected_revision. Disablement
is not exposed. Existing secret-pattern rules remain always enabled.
The existing bounded scanner checks limited recognizable personal-data
formats (payment cards and US SSNs), not all personal data. The new
setting affects publication and those native read/derived paths
already rechecking DLP. Direct context get/list/search and some knowledge
retrieval paths do not universally rescan historical data; enabling
DLP is not retrospective sanitization, quarantine, full-text search
filtering or deletion. Existing data remediation, archive/OCR scanning,
broader personal-data detection and uniform read-path enforcement need
separate work. No claim of regulatory compliance.

The role has table-level SELECT on resource existence tables including
artifacts and handoffs (which contain payloads); HTTP governance queries
only existence, metadata, references and labels. Context revision bodies,
credential tables and task data are not granted. SQL-level column
isolation of document payloads is a remaining hardening item.
Only document_labels and project_dlp_policies may be inserted/updated,
and audit appended. Direct SQL compromise is outside the application
trust boundary; no RLS claimed. No schema migration or automatic activation.
The illustrative systemd unit is not installed; monitoring inventory
expansion remains pending.

Disposable PostgreSQL/TLS tests verify classification and revision checks,
tenant/role/scope denial, current context version/list visibility, pinned
handoff/task inheritance, independent labels, DLP enablement and scanner
enforcement on selected read/write paths, and atomic rollback. OAuth
mocked; no production or independent external acceptance.
