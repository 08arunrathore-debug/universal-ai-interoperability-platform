# Native v19 billing evidence reconciliation

PostgresBillingReconciliation.compare is a trusted Python operator-only,
read-only comparison. It is not a provider integration, invoice importer,
settlement ledger, write endpoint or automatic budget adjustment. No paid
inference or provider credentials are enabled. The existing local model
reports and FinOps billing_status remain not_accounted.

The caller must authenticate two distinct same-tenant human reviewers
out of band, obtain independently reviewed exact SHA-256 digests of the
tariff and invoice evidence, and explicitly consent. Both principals must
have live task.read and audit.read access to the same project. The digest
check verifies bytes, not issuer authenticity or reviewer signatures.
The existing v19 attempt role is sufficient; no new grants are needed.

Supply bounded raw UTF-8 JSON documents (maximum 1 MiB each, no duplicate
fields, at most 1,000 rates/lines) with these exact common fields:

- version: 1
- tenant_id, project_id, source_id, provider, account
- currency: USD, EUR, GBP or INR (one currency only; no FX)
- period_start, period_end: explicit UTC ISO timestamps, half-open window,
  at most 366 days

The tariff additionally has rates: objects containing model, model_digest,
prompt_micro_per_million and completion_micro_per_million. The operator
attests that each rate applies throughout the selected period. The invoice
additionally has lines: objects containing line_id, usage_binding,
prompt_tokens, completion_tokens and amount_micro. Each line and usage
binding must be unique. Both documents must match scope, provider, account,
currency and period, with distinct source identifiers and digests.
All monetary inputs are nonnegative integer currency microunits, not
minor units (cents, paise), floating point or independently sourced prices.

The bounded database query uses terminal outcome time, not provider invoice
posting time. It reads at most 1,000 scoped terminal records, verifies
each measured usage binding from its metadata and immutable reservation,
and excludes task text. Costs use exact integer arithmetic, half-up to
one currency microunit per execution, with no floating point or hidden
exchange rate. The report identifies missing tariff, missing invoice line,
token mismatch, amount mismatch and unmatched invoice lines. Unknown
outcomes and record-only completions remain explicitly unmeasured.
Only matched observed records count toward matched totals. A full match
does not prove provider activity outside the observed records was absent.

Reports carry evidence digests, period, currency, source identifiers,
operator/reviewer identities, deterministic comparison SHA-256 and
settlement_performed=false. The fingerprint is not a signature or durable
receipt. No data is written, no reservation released and no historical
tokens fabricated. A trusted operator may retain the report externally
under appropriate access controls. Actual provider-native invoice import,
signature verification, complex tariffs (tiers, credits, taxes, cached
tokens), invoice posting-time reconciliation, durable approval/settlement,
and financial budget enforcement are not implemented by this comparison.

Tests include strict evidence validation, exact rounding, mismatch and
coverage cases, duplicate/tamper rejection, reviewer separation and a
real restricted PostgreSQL TLS comparison of synthetic invoice evidence
against one measured and one record-only completion. No actual invoice
or live provider account was supplied or accessed.
