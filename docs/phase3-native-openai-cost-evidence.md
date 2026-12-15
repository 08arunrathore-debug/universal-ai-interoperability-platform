# OpenAI provider-native aggregate cost evidence

Reviewed against the official [OpenAI Costs API reference](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/usage/methods/costs) on 2026-12-15.

The documented GET /v1/organization/costs endpoint returns paginated daily
cost buckets with project and line-item grouping. It is not an invoice
download or an execution-level billing receipt. This stage implements
one provider-specific read-only adapter, OpenAICostEvidence, without
claiming support for other providers or inventing execution bindings.

A trusted operator explicitly supplies the local tenant/project mapping,
provider organization and provider project identifiers, and an authorized
admin credential. No environment credentials are discovered. The caller
must establish the account mapping and authority outside the adapter.
The request requires explicit consent and a closed UTC day-aligned
window of at most 31 days. It filters by the configured provider project
and requests project/line-item grouping. The adapter rejects missing,
null or mismatched project attribution rather than assigning charges to
an arbitrary project.

Every request is a GET to the fixed HTTPS costs endpoint, using the
existing DNS-validation and IP-pinning egress transport. Exact query
URLs require a new explicit transport opt-in; all other clients retain
the original query-denying default. Each request remains pinned to the
entire expected URL including query, with TLS hostname verification,
no inherited proxies, no redirects and no automatic retries. Pagination
cursors are bounded, validated and used only as encoded query values;
the original filter and grouping never change. Total duration, page
count, response bytes and row count are bounded. Errors omit remote
diagnostics and credentials. The admin credential is not returned,
persisted or passed to any model. Host firewall controls and trusted
operator secret handling remain necessary.

Provider-reported USD amounts are parsed as bounded exact decimals, not
binary floats. Signed amounts (including credits) are retained; amounts
outside the supported precision/magnitude are refused rather than
rounded. Unknown line items are preserved as nullable labels. Duplicate
daily buckets/group labels, malformed documents and cursor cycles fail
closed. Missing requested buckets are reported explicitly, not treated
as confirmed zero costs. Coverage indicates only the presence of
requested time buckets, not finalized provider accounting.

The normalized report includes scope, period, daily line-item costs,
exact total, page SHA-256 digests, coverage and a deterministic report
digest. These are TLS-retrieved aggregate observations, not signed
invoices. No raw response, secret, invoice identifier, execution binding
or settlement decision is fabricated. The report is explicitly
invoice_eligible=false, settlement_performed=false and
billing_status=not_accounted. The authenticated normalized invoice
import and settlement APIs remain separate and unchanged.

Tests use synthetic HTTP responses and pinned-egress fixtures; no
live account, API credential or inference spend is required. Actual
provider account connectivity and entitlements remain unverified.
Additional providers, provider-issued invoice retrieval and normalization
with independently established execution attribution, full evidence
retention and accounting integration remain pending.
