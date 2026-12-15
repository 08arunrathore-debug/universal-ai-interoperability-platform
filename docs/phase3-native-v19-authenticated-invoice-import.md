# Authenticated normalized invoice import

This stage adds the trusted owner-only `PostgresAuthenticatedInvoiceImport`
API to the explicit reviewed v19 schema. It does not implement a network
provider connector, a provider-native invoice format, an accounting ledger,
or financial settlement.

The operator supplies an out-of-band `BillingIssuerPolicy` pinned to one
tenant, project, provider, account, currency, issuer identity, issuer kind
(provider or trusted adapter), raw Ed25519 public key and bounded UTC
trust window (at most 366 days). The operator is responsible for obtaining
and authenticating the real issuer key, establishing the adapter's trust,
and replacing/revoking policies when appropriate. Synthetic signing keys
used in tests do not establish trust in any real provider.

Each normalized tariff and invoice document is independently signed over a
domain-separated canonical payload containing the policy fingerprint,
document purpose, exact SHA-256 of the raw bytes and signing timestamp.
The API validates the existing bounded evidence format, signature purpose,
scope, matching period, provider/account/currency, and current issuer
trust window against the PostgreSQL transaction timestamp. Signature
verification authenticates the normalized bytes to the configured key;
it does not prove that an adapter's translation of an external invoice
is correct.

Import requires a verified TLS endpoint, direct database owner, reviewed
v19 schema, no offline hold, and (for a recovered database) the explicit
valid activation identifier and a fresh unfenced project. Two distinct
same-tenant human reviewers must have live task.read and audit.read
authorization; reviewer authentication and consent remain out-of-band
trusted operator responsibilities. The existing exact integer
reconciliation runs in the same serializable transaction as receipt
creation, including its incomplete/disputed and unmatched-line statuses.

The receipt identifier is domain-separated SHA-256 over the exact
provider, account and invoice source ID. The existing unique audit event
ID rejects duplicate imports across projects in the same database,
including after key rotation or service restart; concurrent uniqueness
conflicts are not retried automatically. Different source IDs and
overlapping invoice periods are not automatically treated as duplicates.
An audit event records the report commitment, not raw invoice or tariff
bytes, signing material or amounts. The returned report contains evidence
and signature digests, issuer fingerprint, timestamps, the original
comparison hash and import receipt hash. Retain the exact report,
signed evidence and trusted policy externally to verify the commitment.
This is an audit commitment under the existing database trust model,
not a provider-issued receipt, signed settlement authority or tamper-proof
external ledger. No new schema or runtime grants are required.

Imports may record incomplete/disputed comparisons for review. They
never settle an invoice, create payment obligations, change budgets or
modify the usage ledger. Provider-specific retrieval and normalization,
issuer discovery/revocation, durable full evidence storage, credit/tax
and tiered tariffs, cross-database duplicate reconciliation and durable
settlement remain subsequent work.

Tests exercise wrong-key/purpose/scope/signature/bytes/window rejection,
owner-only import, human reviewer checks, durable duplicate refusal
including altered re-signed evidence with the same invoice ID, exact
receipt digest and preserved usage, using a disposable PostgreSQL TLS
fixture and synthetic issuer. No real account is contacted or charged.
