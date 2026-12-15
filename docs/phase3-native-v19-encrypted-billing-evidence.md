# Native v19 encrypted billing evidence retention

The optional BillingEvidenceKey (an explicit identifier and externally
managed 32-byte key) enables PostgresAuthenticatedInvoiceImport to retain
the original signed tariff, signed invoice, exact issuer policy and
comparison report atomically with the original invoice import receipt.
Without a key, the prior import behavior remains unchanged. The
raw_evidence_stored flag refers to encrypted retention at import time.
PostgresBillingEvidenceVault.retain can append a verified bundle for a
previous import without changing that immutable historical import report.

The vault serializes bounded canonical evidence including original raw
document bytes, signature bytes, public issuer key and exact report.
AES-256-GCM uses a random 96-bit nonce and domain-separated associated
data binding tenant, project, invoice receipt ID, receipt commitment and
key ID. The envelope contains ciphertext, nonce, version and key ID only.
No plaintext documents, private signing keys, encryption keys or provider
credentials are stored. The key is supplied explicitly by trusted
operator wiring; there is no environment or database key discovery.
Keep the original keys separately in trusted secret management and
recover them independently of database backups. This phase does not
implement key rotation, re-encryption, escrow or remote KMS integration.

A single unique, project-scoped append-only billing.evidence_retained
audit event stores the bounded encrypted envelope under the existing v19
inventory (4 MiB canonical plaintext, 6 MiB envelope). No schema
migration or new runtime grants are needed. The existing audit row
uniqueness and serializable transaction prevent duplicate retention.
This is an interim storage design, not a dedicated evidence table:
authorized direct audit readers may observe ciphertext, event metadata,
and approximate bundle length, and large volumes increase audit and
backup size. Dedicated evidence/accounting schema, scalable retention,
deletion and legal-hold lifecycle remain separate work.

New imports with encryption enabled fail atomically if retention fails.
Legacy retention verifies the original durable scoped receipt and
signature/issuer policy at the recorded import timestamp before appending
ciphertext. It does not rerun current reconciliation or grant settlement
authority. Retrieval requires explicit consent, direct TLS database owner,
reviewed v19 schema, current same-tenant distinct human reviewers with
task.read and audit.read permissions, and a valid fresh-scope activation
on recovered targets. The bounded query obtains the envelope only after
authorization. Decryption authenticates scope, receipt and key; then the
original evidence, report and receipt commitment are reverified. Archived
issuer validity is checked at import time, not confused with a currently
valid key for new approval. No plaintext is returned on integrity failure.
The API returns the exact retained policy, documents and report for
operator use; the caller must protect these values and avoid logging them.

Existing settlement checks reconstruct the exact original import report
including the retention flag and still require current issuer trust,
live authorization, current usage comparison and independent settlement
signatures. Retention neither pays nor approves an invoice.

The encrypted evidence row participates in the reviewed existing audit
inventory, logical manifest, physical dump/restore and historical scope
fences. The recovered-target rehearsal imports and retrieves fresh
evidence under separate signed activation. The subsequent second
recovery verifies identical ciphertext bytes and denial of historical
writes. A held or historical project cannot be decrypted via this live
API; historical forensic access, key management and a dedicated offline
review workflow remain pending. Backups alone do not recover evidence
keys. Tests use synthetic evidence and random disposable keys, test
wrong key/scope, tampering, legacy retention, atomic rollback, settlement
from retrieved evidence and real disposable PostgreSQL recovery. No
actual provider invoice, paid call, live deployment or payment is used.
