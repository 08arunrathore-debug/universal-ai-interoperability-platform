# Native v20 dedicated billing schema candidate

This phase stages a reviewed additive Migration(20) in
postgres_billing_schema_candidate.py. It is not appended to
SUPPORTED_MIGRATIONS. Default v18 and explicit v19 migration/activation,
backup formats, runtime role grants and billing APIs are unchanged.

The proposed dedicated inventory is:

| Relation | Purpose |
| --- | --- |
| billing_invoice_imports | Scoped original import receipt, source identity, policy/document/comparison hashes, period, currency and integer invoice amount |
| billing_evidence_bundles | Receipt-linked encrypted evidence, key identifier, 96-bit nonce, ciphertext and verified ciphertext SHA-256 |
| billing_settlement_decisions | Receipt-linked approved/disputed decisions, integer totals, canonical signed decision, two signatures and policy digest |
| billing_settled_usage | One approved settlement per measured usage binding, including the scoped original usage row and audit marker |

The candidate adds exact scoped foreign-key references to existing
audit events (including operation) and measured token usage. Duplicate
provider/account/source identifiers, invoice IDs, settlement IDs,
evidence IDs, key-ID/nonce pairs and settled usage bindings are refused.
Amounts use bounded integer currency microunits. A decision must match
its import amount and currency and either approve the complete amount
or hold the complete amount; a disputed decision cannot receive an
approved execution allocation. Evidence ciphertext is bounded and its
SHA-256 is checked by PostgreSQL. PUBLIC receives no grants. Candidate
tables receive no runtime grants.

These constraints do not authenticate signatures, verify AEAD or prove
that a supplied digest matches an original audit resource value. The
existing trusted v19 import/evidence/settlement code remains the
authority for cryptographic verification. Dedicated v20 write/read
paths must repeat those checks, rather than treating foreign keys
alone as approval. There is no new payment engine, double-entry general
ledger, credit adjustment or automatic migration of old audit rows.

The candidate logical manifest covers the exact twenty-step ledger
and all reviewed relations, including the four new billing tables.
It fails closed on unexpected inventory. Existing v19 manifest readers
reject the staged v20 ledger. No active archive format can yet capture
or restore v20. Future work must integrate exact schema/ACL verification,
durable migration, physical backup/restore, historical fences, release
and native runtime gates before making this migration available.

Disposable TLS PostgreSQL tests exercise the staged schema twice,
using existing synthetic approved and disputed v19 imports and encrypted
evidence. They test invalid scoped receipts, duplicate imports, malformed
nonce and ciphertext hash, incorrect settlement totals/currency,
duplicate settled usage, disputed parent refusal, restricted-role
privileges, deterministic manifest and sensitivity to changed billing
rows. The complete transaction is rolled back and the prior v19 logical
manifest and absence of candidate relations are verified. The synthetic
disputed marker uses an explicit temporary sequence value so it does not
advance the audit sequence. No actual provider invoice, credentials,
production data or external payment is involved.

Next stages: implement the trusted v19-to-v20 evidence transition
and explicit isolated upgrade after cryptographic validation; establish
v20 recovery manifest, archive and fence compatibility; review all runtime
profiles before enabling dedicated storage APIs. Keep original audit
receipts intact for provenance. Rotation, evidence lifecycle and financial
adjustment workflows require subsequent independent review.

## Verified legacy transition input

The staged rehearsal now obtains the legacy receipt, retained encrypted
evidence and recorded settlement from the same caller-owned transaction.
It requires an independently pinned issuer, historical settlement policy
and external evidence key, authenticates the encrypted bundle and original
receipt, revalidates the historical issuer and dual settlement signatures,
and verifies the exact approved usage-marker inventory against measured
usage. Missing evidence or mismatched trust fails closed. Approved and
disputed fixture rehearsals exercise these checks before any candidate DDL;
wrong-key and wrong-issuer inputs are refused.

This is an internal, read-only per-settlement verifier, not authorization
for a durable upgrade, a full inventory migration, or historical access.
The owner transaction must still establish TLS, isolation, schema and
recovery authorization. Durable transition orchestration, complete
inventory validation (including unsettled imports), explicit upgrade
approval, role review and v20 physical recovery remain pending.

## Exact inventory preflight

An internal read-only preflight now compares the complete set of the four
legacy billing audit operations with explicitly pinned imports, retained
evidence, expected decisions and approved usage markers. Unsettled imports
require authenticated evidence and an explicit absence of settlement policy;
they cannot silently omit an existing decision. It rejects missing or extra
pins, orphan events, duplicate key/nonce pairs and excessive inventories.
The output is a deterministic scoped commitment and counts, without returning
raw evidence or keys. The owner must supply all independently trusted
historical pins; the verifier does not discover trust from stored evidence.

The default inventory scope is database-wide. Project scope is diagnostic
only and cannot authorize a database migration. The disposable v19 fixtures
exercise approved and unsettled imports together, retained legacy evidence,
tampered evidence, extra markers, omission, bounded inventory and rejection
of a scoped pin set as database-wide. A full database-wide positive rehearsal,
signed upgrade authorization, durable copying, committed migration and
physical recovery remain pending. No production schema or role is changed.

## Database-wide approval rehearsal

The ordinary disposable v19 lifecycle now passes independently configured
historical fixture pins from legacy retention and settlement rehearsals
into one global inventory verification: four imports, four evidence
bundles, one approved settlement, one disputed settlement, two unsettled
imports and one settled usage marker. The new offline approval helper
binds the exact global inventory and keyed full v19 logical manifest to
the pinned TLS endpoint, direct database owner, source server major,
reviewed candidate migration digest and independent Ed25519 approval
identities. Both signatures cover role-separated canonical plan bytes.
It recomputes the plan in a serializable transaction within an explicit
approval window of at most one hour and rejects changed plans, omitted
imports, wrong keys, expired approval, wrong owner and absent consent.

This is read-only cryptographic preflight and not an execution grant.
It does not establish offline recovery/ACL eligibility, reserve a
single-use approval, lock the target against concurrent writes, commit
a migration or perform a durable copy. Those are explicit requirements
for the next executor; v20 recovery and activation remain pending.

## Locked transactional copy rehearsal

An owner-only rehearsal now checks direct CONNECT isolation and absence
of other database sessions, rejects recovery holds, fences, quarantined
history and promotion/activation sidecars, acquires the existing schema
migration advisory lock and takes NOWAIT exclusive locks on the reviewed
source tables. Under the caller's serializable transaction it revalidates
the exact signed global approval, stages Migration 20, authenticates and
copies every pinned invoice, encrypted evidence bundle, settlement and
approved usage binding, checks row counts and owner-only candidate ACLs,
and fingerprints both source rows and the staged candidate inventory.

All candidate DDL and data are unconditionally rolled back in a savepoint;
the original v19 manifest and absence of candidate relations are checked
afterward. Disposable TLS fixtures temporarily revoke their runtime CONNECT
grants, verify denial before fencing, test a recovery hold and invalid
signature, inject a failure after copying all rows, and rehearse successful
copy and rollback before restoring the fixture grants.

This is not a durable upgrade. The enclosing transaction retains locks
until exit. Operators must independently fence privileged and inherited
access. Durable single-use approval consumption, committed offline copy,
full schema/ACL acceptance, v20 archive/restore and runtime activation
remain pending. Supported migrations and default schema are unchanged.

## Explicit isolated committed transition and consumption receipt

The candidate migration now includes a fifth owner-only relation,
`billing_upgrade_receipts`. The supported migration chain still ends
at v19; normal deployment and migration APIs refuse v20. The new
explicit offline commit helper requires independently signed
`commit_billing_upgrade` approval (a rehearsal signature cannot authorize
a commit), a pinned TLS target, direct owner identity, explicit isolation
and consent, recovery-sidecar denial, no other sessions and existing
advisory/exclusive table locks. It recomputes the approved source
manifest and complete billing inventory under the locks. The same
verified copy path used by the rollback rehearsal stages the candidate,
preserves legacy rows and checks new-table privileges and row counts.
The approval window is checked using the server clock again before
recording completion.

The canonical plan, its SHA-256, both signatures, copied-inventory
manifest and completion time are inserted in the same transaction as
the v20 migration and data. The target-version primary key prevents
multiple completion receipts; a later attempt against the same database
fails closed on the receipt relation or changed migration ledger.
The final keyed manifest includes the receipt; the separate copied
manifest excludes it to avoid circularity. This is single-use per target
and ledger, not a distributed replay registry across independently
restored or rolled-back databases.

The last step of the disposable TLS reference fixture runs the real
commit only after all v19 runtime exercises and CONNECT grant revocation.
It tests purpose separation, injected copy failure with original v19
manifest preserved, successful durable receipt and data readback in a
fresh transaction, replay refusal and v19 migrator rejection.
This does not expose a network migration endpoint or enable v20 runtime
access. Independent fencing of privileged/inherited access, physical
archive/restore acceptance, comprehensive schema and ACL verification,
dedicated APIs and runtime activation remain separate requirements.
Do not automatically retry an uncertain commit; keep the target offline
and inspect the ledger, receipt and manifest.

## Authenticated physical offline v20 archive

The distinct UAIPPG06 archive format uses a domain-separated AES-GCM
key. The backup helper requires the original independently pinned
upgrade policy and manifest key, a committed owner-only TLS target,
explicit writer fencing and no recovery sidecars. It revalidates both
historical commit signatures, the canonical receipt, the copied manifest,
the full v20 logical inventory, bounded catalog fingerprints and the
safe next audit sequence value before and after a fixed physical dump.

Restore authenticates the complete archive before invoking pg_restore,
requires a distinct empty owner-only database on the same PostgreSQL
major, and compares the restored logical manifest, receipt, catalog and
sequence to the authenticated metadata. The archived receipt remains
historical evidence of the original target only. Dump/restore omit
ownership and grants; the target is checked for owner-only candidate
relations, unexpected role grants and public data privileges. Source v19
runtime object grants may remain inert behind revoked CONNECT; they
are not transferred. The ordinary legacy restore API rejects this
distinct format.

Disposable PostgreSQL tests exercise encrypted physical round-trip,
wrong keys, ciphertext tampering, non-overwrite and repeat-restore
denial, exact billing receipt and invoice/evidence counts, and absence
of runtime access. The original approval and manifest key are required
out of band; no raw evidence keys or approval private keys are stored
in archive metadata. This is offline preservation, not release or
activation. The catalog comparison detects source-to-restore drift;
an independent clean v20 reference and full privilege/recovery
reconciliation remain future acceptance gates. Privileged/inherited
access must be independently fenced. A failed restore may leave an
unverified committed target; keep it isolated and do not auto-retry.

## Independent offline recovery reconciliation

A separate read-only reconciliation helper reauthenticates UAIPPG06
and requires three distinct database identities: original source,
restored target, and independently migrated empty v20 reference.
Both target and reference must remain owner-only, TLS-verified and
externally fenced. The reference must have the exact reviewed migration
ledger and no operational or approval rows. The target must match the
authenticated archive, original signed upgrade receipt and copied
manifest. Bounded catalog inventories compare exact relation, column,
constraint, index, routine, trigger, policy, type, extension, sequence
and normalized ACL fingerprints against the independent reference.
The comparison rejects nonowner grants and repeats snapshots before
returning evidence. The fixed migration denial of PUBLIC access to
the execution event trigger routine is reinstated after grant-free
physical restore; no new privileges are granted.

The disposable acceptance fixture independently builds the v20 reference
from bundled DDL and tests authenticated recovery comparison, duplicate
target rejection, corrupted archive rejection, unexpected PUBLIC
privilege denial and reference schema drift denial. A successful
reconciliation is not release or runtime authorization; the helper
returns both flags false. Independently signed target-specific recovery
authorization, durable historical fencing and runtime activation remain
pending. Continuous external isolation, privileged/inherited role
fencing and trusted reference provenance are operator responsibilities.

## Signed historical recovery quarantine and durable fencing

The new offline v20 fence helper requires an independent target-specific
recovery policy, distinct Ed25519 keys from the original migration,
fresh bounded approval window, and two signatures in a dedicated
recovery-fence domain. The signed plan binds the reconciled source,
restored and reference database identities, reference endpoint, original
upgrade policy, authenticated archive manifest, exact schema and ACL
fingerprints, sequence state and external evidence digests for old-host
fencing, effects reconciliation and credential rotation. External
attestations remain independently verified operator responsibilities.

The helper repeats reconciliation and signature verification before the
transaction, then locks the fixed v20 table inventory and rechecks
the signed snapshot and approval window. It applies the existing
quarantine policy (removes old memberships, denies historical scopes,
disables execution configuration and cancels eligible unfinished
intents), preserves historical billing rows, and installs always-enabled
row and truncate guards for every reviewed project-scoped table,
including all four dedicated billing tables. The database-wide migration
receipt is not project-scoped and remains owner-only. The owner-only
fence sidecar stores a v20 receipt with the canonical approved plan,
both signatures, evidence digests and completion timestamp. The helper
verifies the committed receipt, guards and logical manifest after commit
without granting any runtime permissions or CONNECT. Replay fails closed
on the presence of the fence or changed archive snapshot.

The disposable TLS integration fixture checks signature purpose and
expiry, injected failure rollback on a separate restored database,
persistent receipt, preserved invoices and evidence, write/truncate
denial and replay rejection. A failed transaction can advance PostgreSQL
sequences despite rolling back rows and DDL; keep an uncertain target
offline and inspect rather than resetting a sequence or retrying it.

The v6 ordinary archive deliberately does not back up a newly quarantined
v20 target or its fence sidecar. A dedicated fence-aware archive,
recovery re-reconciliation and separately authorized runtime activation
remain pending. The helper does not transfer historical execution
authority, verify external effects by itself or permit live deployment.

## Fenced v20 archive and held subsequent recovery

The distinct UAIPPG07 AES-GCM format archives both the platform and
permanent recovery fence namespaces, using domain-separated encryption
and fence-manifest keys. The original pinned migration and recovery
policies and migration manifest key remain required outside the archive.
Both signed receipts are checked as historical evidence at their
original completion times, not as authority to operate a new database.
The authenticated metadata binds the quarantined platform manifest,
historical scope inventory, signed receipt, guard and sidecar catalog,
audit sequence state and normalized owner-only ACL inventory. Source
snapshots must remain identical across the physical dump.

Restore authenticates the entire ciphertext before any archive tool,
requires a distinct empty owner-only TLS target and commits an offline
hold before pg_restore. It reinstates the reviewed PUBLIC function
denials omitted by grant-free dumps, checks the full fence and exact
archive inventory, and leaves the hold present even after successful
verification. A failed restore must stay held and isolated; no implicit
cleanup or retry is permitted. Old approvals cannot authorize release
on the restored target. The test fixture covers physical round-trip,
wrong key, corrupt ciphertext, legacy format refusal, failed-restore
hold, exact historical receipt preservation, runtime privilege denial,
historical write denial and repeated restore refusal.

This format intentionally supports only the original, unchanged
quarantined v20 source. A newly held restoration cannot be archived as
a released source. A fresh independently authorized second-recovery
reconciliation and hold-release workflow, dedicated billing runtime
APIs and activation remain pending. No external host fencing or
credential rotation is performed by the archive helper.

## Second recovery: independent reconciliation and signed hold removal

The held v20 restore must match the authenticated UAIPPG07 archive,
both original signed receipts, exact permanent guard inventory, sequence
state and owner-only ACLs. A separately migrated empty reference must
match the underlying platform catalog and the original signed catalog
fingerprints. Only the previously verified, fixed historical guard
triggers are excluded from the base-schema comparison. The original
fence and historical billing data remain unchanged.

A fresh, target-specific recovery policy requires new independent
operator and reviewer keys, distinct from both previous approval
policies, and fresh external evidence digests. Signatures use a distinct
hold-release domain and bind all four database identities, TLS endpoints,
archive evidence and reference fingerprints through the plan and policy
digests. The helper rechecks the approved snapshot under fixed table
locks, writes an owner-only signed receipt in uai_recovery_v20_release,
and removes only the empty offline hold in the same transaction.
Postcommit verification checks the receipt, original fence, unchanged
platform manifest and continued isolation. No historical project is
released and no runtime CONNECT or other privileges are granted.

Disposable real PostgreSQL acceptance covers old approval/key reuse,
stale evidence, expiry, bad signatures, changed reference schema,
injected receipt-write failure and rollback, exact historical receipt
preservation, successful hold removal and repeated release refusal.
External host fencing and credential rotation are independently verified
operator responsibilities, not actions performed by this helper.
Earlier archive formats reject the new release sidecar rather than
silently omitting the fresh receipt. Further archival support for this
new state, dedicated billing runtime APIs and separately authorized
runtime activation remain pending.

## Dedicated v20 verified billing read persistence

PostgresV20BillingReadStore provides scoped read-only invoice summaries
on the original, still-offline committed v20 migration source. It requires
an independently pinned migration policy, verification key, issuer and
evidence encryption key, two distinct human principals with current
task.read and audit.read permissions, and explicit retrieval consent.
The source must retain its exact committed row manifest and historical
signed migration receipt. Recovery holds, fences and activation
sidecars are refused; this is not historical runtime access.

The read service verifies normalized signed evidence and compares
every dedicated import, ciphertext, settlement and usage-marker row
against the original audit commitments, pinned policies and measured
usage. An omitted settlement pin does not imply an unsettled invoice
if any settlement decision or usage markers exist. It returns only a
verified scoped summary with integer currency microunits, disposition,
approved/held amounts and usage count, not raw documents, ciphertext,
signatures or encryption keys. It performs no payment or mutation.

The disposable committed v20 acceptance fixture covers all four
existing imports (one approved, one disputed, two unsettled), exact
usage count, repeat reads, wrong scope, same reviewer, lack of consent,
wrong keys, omitted settlement trust and dedicated-row drift denial.
The injected drift rolls back and the source remains unchanged before
archive verification. This is the initial persistence service, not a
public API or an enabled runtime. Transactional v20 import/settlement
writes, restricted runtime permissions, authenticated HTTP interfaces,
activation and subsequent release-state archival remain pending.

## Transactional v20 billing write rehearsal

The trusted owner-only rehearse_v20_billing_writes context verifies the
exact committed migration receipt and original row manifest under
explicit offline isolation and fixed table locks. Within a savepoint it
accepts only scoped independently human-reviewed signed invoice and
tariff documents and mandatory externally keyed encrypted evidence.
It records the audit commitment and dedicated invoice and evidence
projections atomically and re-verifies every projection against the
authenticated originals. Migration and rehearsal share the same fixed
projection insertion functions.

For newly rehearsed invoices it recomputes current usage reconciliation,
previews a disposition and verifies both pinned settlement signatures
before appending the decision and approved usage markers atomically
to audit and dedicated tables. Global invoice identifiers and usage
bindings prevent replay and overlapping settlements; an incomplete
comparison cannot be approved. Per-operation savepoints prevent
partial import or settlement persistence after errors.

The outer savepoint always rolls back all row changes, closes the
session and rechecks the original committed logical manifest on normal
exit. Audit sequence values can advance despite rollback, and must not
be reset. The real PostgreSQL fixture exercises signed import,
encrypted evidence, injected import and settlement projection failures,
duplicate invoice and already-settled usage rejection, bad signatures,
successful disputed disposition and final row rollback. The separate approved-usage acceptance now uses the existing
native-task-api measured HTTP execution, which has no historical
settlement marker. This rehearsal is not a live writer, public endpoint,
payment operation or production deployment. Durable write activation,
runtime permissions, HTTP authorization and later-state backup support
remain pending.

## Positive approved-usage acceptance

The disposable native-task-api scope has one measured completion and no
previous usage settlement. The rehearsal imports two independently
signed invoice documents covering that same measured usage. It checks
full closed-period reconciliation and approved microunit amounts,
forces failure after the dedicated usage marker is inserted, and
verifies both audit and dedicated settlement/marker rows roll back.
The subsequent successful approval is read back through the dedicated
projection verifier; a second invoice covering the same usage and
repeated approval are denied. The overlapping invoice remains unsettled,
original measured execution data remains unchanged, and the outer
rollback restores the complete original logical manifest and marker
inventory. Sequence gaps remain intentionally untouched. This is
rollback-only acceptance, not durable billing activation or payment.

## Single-use signed durable invoice import

The next offline write stage permits exactly one invoice import on the
original committed ordinary v20 database. A fresh pinned operator/reviewer
approval policy uses independent Ed25519 keys distinct from the migration
and issuer keys. The read-only preview binds the exact original migration
receipt, committed logical manifest, schema and ACL fingerprints, audit
sequence, TLS target, issuer and human project scope, signed document
digests and timestamps, comparison result, currency, amount, encryption
key identifier and a domain-separated keyed commitment to the evidence key.
Both reviewers must have current scoped human authorization. The reviewed
plan is signed in a distinct durable-import domain.

The executor recomputes the plan under fixed table locks, verifies both
signatures and explicit consent, and uses the reviewed transactional
import logic to persist the audit commitment, invoice and encrypted
evidence projections. The single-use owner-only receipt in
uai_billing_v20_write records the signed plan, both signatures, completion
time, exact post-write logical manifest and verified result in the same
transaction. It rechecks the receipt, original migration signature,
unchanged platform schema/ACL, dedicated projections and continued
isolation inside and after commit. No runtime role or CONNECT is granted.

The real disposable PostgreSQL acceptance runs after all existing
archive tests. It checks stale or wrong approvals, evidence key binding,
expired consent, injected failure after receipt insertion, rollback,
fresh authorization after a consumed sequence gap, committed invoice and
ciphertext readback, exact row counts, old archive refusal and replay
denial. Do not automatically retry an uncertain commit. No settlement
commit, public API, live listener or payment operation is enabled.

The original immutable-source readers and v6/v7 archive paths explicitly
refuse the new sidecar. The post-write database is a new offline state;
it requires reviewed archive/recovery and durable read support before
any deployment. Later steps must implement repeatable durable operation
authorization, settlement commits, receipt chaining, new-state backup
and recovery, and restricted runtime privilege/activation profiles.

## Single-use durable settlement and receipt chain

After the independently authorized offline import, the next transition
permits exactly one settlement of that imported invoice. The caller
must independently retain and pin the prior approval digest and
post-import manifest digest, original import policy, issuer policy and
evidence key. The executor reauthenticates the original migration and
import signatures, compares the entire current platform manifest with
the pinned post-import state, verifies the owner-only receipt inventory,
and reconstructs the original invoice from authenticated retained
evidence. Fresh settlement signing keys must differ from the migration,
import and issuer keys. The original human reviewers must still hold
the scoped permissions.

The preview binds the full prior receipt commitment, original policy
fingerprints, manifest, catalog/ACL, audit sequence, exact settlement
decision and bounded approved usage bindings. Each reviewer signs both
the state-transition plan and the existing settlement decision in
separate domains. The executor repeats all checks under fixed locks,
uses the reviewed transactional settlement logic, and atomically
persists the decision, approved usage markers and separate owner-only
settlement receipt. The original import receipt is not updated.
Independent postcommit verification checks the full chain, unchanged
original receipt, new logical manifest, measured usage, dedicated
projections and continued owner-only database isolation.

The disposable PostgreSQL acceptance runs after the durable import and
checks wrong prior pins, reused signing keys, expiry, signature and plan
tampering, injected receipt failure, complete logical rollback, stale
sequence rejection, fresh authorization, positive approved settlement,
original receipt/usage preservation and replay denial. No payment,
CONNECT grant, listener or automatic retry is enabled. The state is
still intentionally rejected by older archive paths. This is a bounded
two-transition chain; generalized repeatable operation receipts, durable
readback after restart, new-state archive/recovery and runtime privilege
profiles remain pending.

## Durable billing readback and receipt-chain checkpoint

The read_durable_billing_chain helper reconstructs either the single
durable import or the bounded import-to-settlement chain in a fresh
read-only owner connection. Callers must independently retain the
approval and post-write manifest digests for each completed operation,
the original policies, issuer and encryption key. Both currently
authorized human reviewers and explicit isolation and retrieval consent
are mandatory. Historical approval windows are verified against recorded
completion and evidence timestamps, not interpreted as live authorization.

The verifier authenticates the historical migration/import/settlement
signatures, checks the exact platform catalog and latest independently
pinned logical manifest, and verifies the stored import documents,
comparison, settlement, usage markers and reconstructed result against
the signed plans. The settlement plan binds the entire prior receipt.
Unexpected receipt relations, nonowner ACLs, triggers, routines and
other executable receipt-schema objects are rejected. The result exposes
only a verified summary and checkpoint commitments, including a full
receipt digest and receipt catalog fingerprint for future chain
extension. Neither ciphertext, signatures nor secret keys are returned.
These newly returned catalog and receipt digests must be retained
independently before being used as trust pins by subsequent operations;
they are not independently authenticated solely by reading them.

Disposable PostgreSQL acceptance exercises both persisted states,
repeated fresh-connection reads, wrong checkpoint/key inputs, absent
settlement trust, consent/reviewer denial, deliberate receipt corruption
and unexpected table denial, and unchanged final platform manifest.
This is fresh-connection readback, not a full PostgreSQL server restart
test. Generalized repeatable writes, new-state archives and recovery,
restricted runtime roles and activation remain separate pending tasks.

## Repeatable offline invoice authorization journal

The journal extends a verified settled two-transition root. An operator
must independently retain the root readback checkpoint and each later
successful commit checkpoint outside the database. Conversion of a
readback result to a checkpoint is not itself authentication. The
checkpoint binds the original import and settlement receipts, latest
full receipt digest, logical platform manifest, exact receipt catalog
and append ordinal. The verifier compares the entire current snapshot,
owner-only receipt inventory/ACL, original migration signature, root
receipt hashes and bounded journal chain before every preview or commit.
Historical journal signatures are revalidated using their pinned
receipt-committed public keys; the root receipts rely on the independently
verified and retained root checkpoint.

Each subsequent import uses a signed plan binding its predecessor,
checkpoint, exact input documents, issuer, comparison, evidence key
commitment and audit sequence. The transaction rechecks the plan under
fixed locks, uses the reviewed scoped import routine and appends the
invoice/evidence and new receipt atomically. Approval keys must be
independent of the current issuer and migration keys, and cannot be
reused between journal entries. The original single-use root receipts
are preserved. The new checkpoint is reverified before and after commit.
Capacity is deliberately limited to 128 additional imports. The journal
is append-only through this API; the trusted offline database owner
can still mutate tables, which independently pinned checkpoints detect.

Disposable PostgreSQL acceptance covers two successive durable imports,
wrong keys and checkpoints, missing consent, injected failure after
journal append, stale sequence denial, duplicate invoice and journal key
replay, earlier receipt preservation, deliberate historical summary
tampering and a third preview from the final independently retained
checkpoint. This is not a general multi-operation runtime ledger: journal
settlement entries, root approval-key nonreuse across subsequent stages,
standalone historical journal readback, archive/recovery for journal
states, and restricted runtime profiles remain pending. No payment or
runtime permission is granted, and ambiguous outcomes must not be
automatically retried.

## Mixed offline import and settlement journal

The existing bounded journal now accepts signed settlement operations
for an independently verified prior journal import. Both the journal
transition and settlement decision require distinct signature domains.
The preview binds the previous checkpoint, original import receipt,
issuer/key commitment, decision and exact usage bindings. The original
import policy and both root approval policies must be supplied and
verified. Settlement approval keys cannot reuse the migration, root,
current issuer, original import or existing journal approval keys.

The locked transaction rejects previously settled imports and usage
already consumed by any approved settlement. It atomically appends the
audit decision, dedicated settlement projection, applicable usage
markers and journal receipt. The existing journal table remains
unchanged; historical import and settlement entries are verified by
operation type and linked to their originating import. The bounded
capacity is 128 total journal operations, not 128 imports plus
settlements. Each new checkpoint is verified before and after commit.

Disposable acceptance records two disputed settlements for invoices
whose usage was already approved at the root, verifies overlapping
approval denial, distinct approval domains, root key separation,
injected append rollback, replay denial, original receipt preservation
and a subsequent import preview. Positive approved journal settlement
with independently unconsumed usage remains a separate acceptance
case. Full historical issuer-key independence, standalone
journal readback, archive/recovery and runtime profiles remain pending.
No payment, automatic retry or runtime privileges are introduced.

## Root approval key separation throughout the journal

Import preview and commit now require independently retained
`root_import_policy` and `root_settlement_policy`, just as the settlement
path does. Both root receipt signatures are reauthenticated against the
original policies during every checkpoint verification, including fresh
postcommit readback. The six migration and root approval keys must be
distinct. Every historical journal approval pair must be disjoint from
these root keys and all preceding journal approval pairs. New import and
settlement operations also reject an active issuer key matching any of
these approval keys. Historical policy validity is not treated as a new
approval window; new approvals still require current server-clock validity.

The original journal receipt format remains unchanged. Callers must supply
both root policies; previously accepted journals with reused root approval
keys are rejected rather than silently repaired. This does not prove
independence from every historical issuer key, which is not explicitly
recorded in older journal plans. Complete historical issuer trust inventory,
positive approved journal settlement acceptance, standalone readback and
archive/recovery remain pending. No new privileges or payment authority.

## Positive approved journal settlement acceptance

The disposable v19 native task HTTP fixture now executes a separate
`native-journal-approved` project through the normal consent, claim,
dispatch and measured-usage path before the signed v20 migration. The
new scope remains unconsumed through migration, archive/recovery drills
and the settled journal root. Two independently approved journal imports
cover the same closed period and genuinely measured execution. A positive
journal settlement must record the exact approved microunits and one
usage marker, preserve earlier receipts and measured usage, and verify
its checkpoint in a fresh owner-only transaction. An injected failure
after append must roll back the decision, marker, audit and journal rows;
sequence gaps require a new signed approval. The second invoice remains
unsettled, and approval of it or replay of the first is rejected. This
extends disposable acceptance, not runtime activation or payment authority.
Historical issuer trust inventory, standalone journal readback and journal
archive/recovery remain pending.

## Independent standalone journal readback

The owner-only read-only verifier accepts an independently retained final
checkpoint, original migration/root policies and issuer/evidence key, plus
an exact ordinal-indexed trust inventory for each journal import and
settlement. Each import pin includes the original approval policy,
issuer policy, evidence key and independent current human reviewers.
Settlement pins must match the original scoped decision policy. The
verifier checks the authenticated root and complete journal chain,
revalidates historical signing windows and encrypted invoice evidence,
compares dedicated projections and signed decisions with historical
receipts, and requires current task/audit read access in every scope.
All pinned issuer keys must be disjoint from migration, root and journal
approval keys, even across different journal operations. Repeated issuer
keys are allowed. Missing or extra trust pins, stale checkpoints, incorrect
evidence keys, changed summaries and issuer/approval overlap fail closed.

The bounded response contains verified summaries only, not raw invoice
contents, ciphertext, signatures or key material. Disposable acceptance
covers the settled root and seven subsequent operations across two scopes,
including disputed, approved and still-unsettled invoices. This verifies
the root and journal, not independently decrypted pre-migration imports
outside that chain. Full historical issuer enforcement at write time,
new-state archive/recovery and production runtime activation remain pending.
No payment, new grant, mutation or recovery release is authorized.

## Authenticated complete billing journal archive

The UAIPPG08 format uses a separate AES-GCM encryption domain and a
fixed physical dump of both uai_persistence and uai_billing_v20_write,
including extension dependencies. The owner-only source is independently
verified before and after the dump with exact historical trust pins and
current authorized reviewers. Authenticated metadata binds the original
migration policy, independently retained journal checkpoint, verified
readback, platform manifest/catalog, source ACLs and safe audit sequence.
Writers must remain externally fenced throughout; before/after comparison
is not proof of continuous fencing. The CLI connection configuration must
independently identify the same trusted source. Old privileges are omitted
from the dump; the source ACL digest is evidence, not restore authority.

The backup is private and published without overwrite. Archive inspection
authenticates the entire ciphertext and checks the retained checkpoint and
original policy without invoking a restore tool. Disposable acceptance
checks actual pg_dump table-of-contents entries, incorrect keys, corrupt
ciphertext, stale checkpoints, nonoverwrite and intervening receipt drift.
This step does not restore a target. A held, grant-free restore with
independent catalog/ACL reconciliation and historical database identity
verification remains a separate task; no runtime or recovery authority
is transferred. Pre-migration invoices outside the journal are not
independently decrypted by the archive verifier.

## Held physical restore of the authenticated journal

The UAIPPG08 restore authenticates all archive bytes and the independently
retained checkpoint and original migration policy before tool invocation.
A distinct, pinned TLS, owner-only empty target receives a committed
owner-only recovery hold before pg_restore runs. The hold survives uncertain
or failed restores, and subsequent restore attempts are denied. No source
runtime ACL is replayed; the reviewed PUBLIC execution denial is reapplied.
The restored logical manifest, catalog, original migration signature,
audit sequence and complete receipt chain are compared against authenticated
metadata and retained root/tip commitments in both the write and fresh
read-only transactions. The restored ACL digest records the actual held
permissions, not the original source's inert grants.

Disposable acceptance covers wrong key/checkpoint, source and consent
rejection, tool failure leaving a durable hold, a real two-schema restore,
receipt drift, nonowner grant stripping and replay refusal. Physical
verification is not independent recovery reconciliation: decrypting and
reverifying each historical invoice/settlement under the original database
identity on the held target, comparing an independently migrated reference
catalog and authorizing any new recovery fence remain separate tasks.
No hold removal, runtime activation, grants, payment or recovery release
is performed.

## Independent held journal recovery reconciliation

The read-only reconciliation authenticates the UAIPPG08 archive against
its externally retained checkpoint and original migration policy, compares
the held target's platform schema and ACL with a separately migrated empty
v20 reference, and verifies the restored receipt catalog and chain against
the checkpoint. It reauthenticates all historical root and journal approvals,
decrypts their pinned invoice evidence, verifies original settlement
signatures and usage markers, and compares the verified summary digest with
the authenticated archive. Historical settlement database identity remains
the original signed source name. A private read-only held-owner verifier
checks that identity without making old approvals valid on the new target;
ordinary settlement and source readback gates remain unchanged. Authorization
checks inspect the preserved historical project membership and policy snapshot,
not a new grant of runtime access. The operator must independently authenticate
the reviewers and maintain isolation of both targets throughout reconciliation.

Disposable acceptance constructs the reference from migrations, never an
archive copy; exercises all seven journal operations, wrong evidence keys,
unauthorized review, catalog drift, PUBLIC privilege drift and ordinary
source-only read refusal. Repeated fresh snapshots must match. Only bounded
verification commitments are returned. The journal sidecar catalog is pinned
by the archive/checkpoint rather than independently migrated reference DDL.
Pre-migration invoices outside the journal are not independently decrypted.
No hold removal, new grants, payment or runtime activation is authorized.
A new independently signed recovery fencing operation remains pending.

## Independently signed historical fencing of the held billing journal

A fresh recovery policy binds two independent Ed25519 approval keys and
external evidence attestations to the exact reconciled held target,
original migration policy, reference identity and retained journal checkpoint.
Recovery signing keys must differ from every pinned historical migration,
root and journal approval key and issuer key. The signature domain is
specific to held journal fencing, not ordinary recovery or billing writes.
A fresh independent reconciliation precedes approval comparison. Under
fixed platform and journal table locks, the exact restored manifest,
receipt chain, catalog, ACL and audit sequence are rechecked before the
atomic quarantine and historical guard installation. All historical project
memberships are removed, policies deny access, execution configuration is
disabled, and unfinished approval states are cancelled using the existing
quarantine semantics. Billing records, measured usage and original journal
receipts are preserved exactly. A separately signed recovery receipt and
postcommit manifest/sequence are verified in a fresh owner connection.
The original recovery hold is deliberately retained, including after success.

Disposable PostgreSQL acceptance covers invalid signatures, tampered plans,
expired approvals, historical key reuse, injected rollback on a separate
held target, stale approval denial, preserved billing evidence, permanent
project write/truncate barriers and no runtime CONNECT. An aborted
quarantine can advance the nontransactional audit sequence; do not reset it
or retry the old authorization. External host fencing, effects reconciliation
and credential rotation are attestations, not actions performed by this code.
The receipt sidecar remains owner-only and checkpoint-verified; the scoped
historical guards apply to platform tables, not the receipt sidecar. No
production activation, payment, new project grants or hold removal occurs.
Independent post-fence historical verification, fenced journal archival and
subsequent recovery remain separate work. Original pre-migration invoices
outside the root and journal are not independently decrypted by this path.

## Independent committed fenced journal readback

Successful journal fencing now exports a separately retainable checkpoint
that binds the approved plan, original journal checkpoint, post-fence
logical manifest and sequence, preserved billing/usage rows, fence rows
and catalog, fence ACL and hold ACL. It is compared before and after the
fencing commit. Retain this checkpoint independently; do not reconstruct
it from the database under verification. The standalone readback checks
both the original authenticated UAIPPG08 archive and the original signed
recovery receipt against that checkpoint and pinned recovery policy. It
checks the historical receipt chain, exact committed manifest, preserved
billing commitments, guard inventory, hold and ACL in two independent
read-only transactions. Approval expiry does not invalidate a historical
signature recorded within its approved window.

No historical project membership is reinstated. This verifies the exact
previously reconciled state and preserved evidence commitments, not a new
decryption or live project-authorized invoice retrieval. The original
pre-migration evidence outside the journal was not independently decrypted.
Disposable acceptance covers stale or modified checkpoints, wrong manifest
key, mismatched policy, invalid receipt signatures, disabled guards and
hold ACL drift. It preserves all holds and grants no runtime or payment
authority. Authenticated archival and subsequent restore of the fenced
journal are separate pending tasks. Earlier fencing results without this
independently retained checkpoint are not retroactively certified.

## Authenticated three-schema archive of the fenced billing journal

UAIPPG09 uses a separate derived encryption key and strictly validated
metadata to bind the independently retained original journal and committed
fence checkpoints, original authenticated archive metadata, both historical
policy fingerprints, signed recovery approval, verified readback and audit
sequence. The trusted fixed pg_dump command captures the platform, billing
write receipt and recovery fence schemas with vector dependencies and no
source ownership, runtime ACLs or tablespaces. The hold schema is deliberately
excluded: any subsequent restore must establish its own committed hold
before invoking pg_restore. Independently verified readback and authenticated
original metadata must match before and after the dump. The operator must
keep the writers fenced throughout. Temporary plaintext is private and the
encrypted file is published atomically without overwriting an existing file.

Disposable acceptance exercises actual three-schema archive contents,
missing consent, incorrect keys and checkpoints, corruption, nonoverwrite,
and a source hold ACL change during backup. Authentication is evidence only;
it does not authorize a restore, release, runtime connection or payment.
The original UAIPPG08 archive, its key and independently retained trust
remain required. The archive commitment binds original authenticated metadata,
not the original ciphertext bytes. Independent restoration into a new held
target, ACL reconstruction, verification of historical source identity and
subsequent recovery authorization remain separate pending operations.

## Second held restoration of the authenticated fenced journal

The UAIPPG09 restore authenticates both archive generations and binds the
original and fenced checkpoints before any destination mutation or tool
invocation. A distinct pinned TLS database receives a committed owner-only
hold before the three-schema restore. Only the fixed reviewed PUBLIC
function denials are reconstructed; source runtime grants are never copied.
Historical recovery signatures still bind their original database identities.
The destination identity is checked separately, and the complete fenced
checkpoint, guard inventory, preserved billing/usage rows, receipt chain,
ACLs, sequence, and authenticated historical readback must match in both
restore and fresh postcommit transactions. Standalone restored verification
repeats this check in independent read-only transactions. Historical
approval is inert evidence, not permission to activate a new database.

Disposable PostgreSQL acceptance covers both archive keys, corrupt archive,
wrong checkpoint, consent, original database refusal, tool failure leaving
a committed hold, actual second restore, historical mutation/truncate denial,
no runtime CONNECT or schema access, replay refusal and disabled guard drift.
The original source-only readback remains bound to its original target.
This verifies retained commitments, not fresh historical invoice decryption
or independent production recovery acceptance. The second hold remains in
place. No grants, payment, new project provisioning or activation occur.
Any future recovery release requires a distinct independently approved
operation; no existing v20 gate is broadened to permit it.

## Independently signed second journal recovery release

A separately reviewed recovery policy authorizes only removal of the offline
hold from the independently restored UAIPPG09 target. Both authenticated
archives and independently retained journal/fence checkpoints remain required.
The target and independently migrated empty reference are distinct from both
historical source databases. Fresh signing keys are disjoint from pinned
historical migration, recovery, root/journal approval and issuer keys; the
historical policy fingerprints are checked against the preserved receipt
chain. External host fencing, effects reconciliation and identity/credential
rotation require new target-specific attestation digests. These attestations
are independently supplied, not external actions performed by the code.
The new signature domain binds the target, reference, archive commitments,
policy identities, and independently matched base schema/ACL. Under fixed
platform, fence and billing receipt locks the complete historical snapshot
is verified again. A separate owner-only signed receipt and hold removal
commit atomically; the same historical commitments and guard inventory are
verified before and after commit. The previous hold ACL commitment remains
historical evidence after removal, not a claim that the hold still exists.

Disposable acceptance exercises missing consent, invalid signatures, expired
approval, historical key reuse, reused external attestations, reference drift,
rollback after hold removal, exact preservation of historical platform and
journal evidence, replay refusal and continued historical write/CONNECT denial.
The original held readback continues to require a hold. No historical project
is reopened, no new project is provisioned, no role grants or runtime CONNECT
are issued, and no payment is performed. Production acceptance and runtime
compatibility remain separate. This operation does not decrypt historical
invoice evidence again or authorize runtime activation.


## Independent committed second journal release readback

The successful offline release now returns a separately retainable versioned
checkpoint binding the signed release approval, original fencing checkpoint,
complete release receipt (including both signatures and the recorded
completion timestamp), and the release receipt's catalog and ACL inventory.
The checkpoint is computed inside the release transaction and compared in
a fresh postcommit connection. It must be retained independently at
successful commit; existing releases without a retained checkpoint are not
retroactively certified by calculating one from the target.

The standalone readback repeats authentication of both archive generations
and verifies the original signed migration, journal and fencing commitments,
the distinct isolated destination, independently migrated reference, historical
trust pins, permanent guard inventory, absence of the hold and absence of
activation authority. It reconstructs the exact signed release plan, checks
the two historical release signatures at recorded completion, then compares
the entire release checkpoint in two independent read-only transactions.
It checks the independent reference again before returning. No historical
approval is treated as a new authorization window. The bounded report
exposes commitments only, never raw signatures, keys or invoice evidence.

Disposable acceptance verifies repeatable readback, consent and malformed
or stale checkpoint denial, completion timestamp and constraint drift,
signature tampering, PUBLIC receipt grants, and unchanged historical
billing/usage and quarantine state. This does not perform a PostgreSQL
server restart, independently decrypt pre-migration evidence, authorize
runtime access, grant CONNECT, open historical projects or perform payment.
The released target must remain offline; runtime compatibility and independent
production acceptance are separate pending tasks.


### Candidate runtime billing isolation

The offline `postgres_v20_role_inventory` review preserves each reviewed v19 profile and adds explicit empty permissions for all five v20 billing/upgrade tables. The owner-side check verifies the exact candidate ledger and relation inventory, unprivileged login identity, absence of role memberships and effective table/column privileges including grant options. Disposable PostgreSQL rehearsal injects and rolls back table and column grants. This is a narrow denial check, not a full runtime preflight or tenant isolation guarantee. No active profile, migration registration, CONNECT grant, recovery fence or listener activation changes. Dedicated billing service privileges and full deployment preflight remain pending.


### Staged billing service reader profiles

Two offline proposed inventories separate invoice/usage metadata from encrypted evidence and signed settlement records. Both deny all writes, audit and migration ledger access, upgrade receipts and sequence privileges. The exact effective privilege inspector reports missing grants and rejects excess permissions; it cannot configure grants or activate a runtime. Disposable rollback-only acceptance uses a fresh login and injects excessive access. These are trusted service-level inventories, not tenant isolation or user-facing authorization. Existing owner-only cryptographic verification remains unchanged. Scoped APIs, full deployment preflight, recovery-aware activation and production acceptance remain pending.


### Offline deployment compatibility preflight

`preflight_v20` requires explicit version 20, consent, original signed migration trust, pinned TLS endpoint and complete distinct role inventory. It verifies the ordinary committed source manifest before and after inspection, rejects recovery sidecars and direct CONNECT grants, checks billing denials for all reviewed runtime profiles and reports missing proposed reader grants. It does not certify ordinary runtime permissions, grant access, authorize deployment or release recovered databases. Journal-mutated and recovered targets remain outside this preflight. Disposable acceptance covers missing consent, wrong version, incomplete inventory, recovery hold and CONNECT refusal.


### Independent signed recovered v20 readiness review

`preview_recovered_v20_readiness` is a distinct offline review for a second
journal recovery whose release checkpoint was independently retained at commit.
It requires both authenticated archive generations, the historical trust
inventory and independent empty reference, explicit consent and isolation, and
a fresh target-bound review policy with keys distinct from every historical
migration, invoice issuer, settlement, fence and second-release key. It repeats
the exact committed release readback and role inspection in two read-only
transactions, then rechecks the reference.

All 23 ordinary runtime profiles and both proposed billing readers must map to
distinct dedicated unprivileged login roles with no memberships, effective
CONNECT or platform/fence/receipt schema access. Role names and OIDs are bound
to the reviewed snapshot; historical catalog and ACL verification rejects
direct grants. The separately domain-bound operator and reviewer signatures
are verified against a fresh exact preview within the new policy window.
The result is evidence of continued isolation, not a durable single-use
authorization or permission to grant access. Role OIDs detect replacement
within the inspected cluster; they are not globally unique identity proofs.

Disposable review acceptance exercises incomplete or duplicate roles, reused
historical keys, both valid signatures, edited plans, swapped signatures,
elevated role and schema-grant denial, unchanged historical snapshots and
continued hold removal. All roles are cleaned up on the disposable target.
Neither historical read access nor any runtime/billing service grant, CONNECT,
activation, release or payment is performed. A separately reviewed
project-scoped authorization mechanism and controlled grant/activation
protocol remain prerequisites; this review cannot be used as an activation token.


### Rollback-only project-scoped metadata grant preparation

The raw table-wide reader inventories are proposals, not a project-scoped
authorization mechanism. `rehearse_scoped_billing_metadata` exercises a more
restrictive alternative on the original immutable ordinary committed v20
source under explicit disposable operator consent. It verifies the migration
receipt and copied manifest, owner-only CONNECT, the current scoped
`task.read` and `audit.read` permissions of two independent human reviewers,
and a separate inert login with no database CONNECT/CREATE, role memberships,
platform schema usage, base relations, columns or sequence privileges.

Within a single locked transaction it creates a security-barrier view with
literal, validated tenant/project scope. The projection includes only import
ID, currency, invoice micro-unit amount, the period/import timestamps and
settlement disposition; it excludes provider/account/source identifiers,
raw evidence, ciphertext, signatures, approval data and usage bindings.
The role receives only schema USAGE and view SELECT, with exact ACL
inspection and no grant option. Under SET LOCAL ROLE the projection is
compared with the authorized owner query, a known foreign-scope invoice is
probed, raw base-table reads and view DELETE are denied. The probe verifies
that the join view is intrinsically non-updatable and that effective DML and
SELECT grant-option privileges are absent. Only its DELETE probe accepts
PostgreSQL's non-updatable-view rewrite error as well as ACL denial; raw
base-table probes still require ACL denial. Results are bounded; only
commitments and row counts are returned.

On success the whole probe is intentionally rolled back, then the original
manifest, schema, receipt, role OID, ACL fingerprint and absence of the
projection schema are checked afresh. Access denial or failure also rolls
back the transaction. The disposable integration exercises a populated
scope, a known foreign scope, missing consent, repeated reviewer,
cross-tenant denial and preexisting schema privileges.

This is neither a credential nor a deployable persistent view. The role is
assumed by the isolated disposable owner (not a separately authenticated
service connection), and the temporary view is valid only within the
authorized serializable transaction. The owner-side project policy is
checked at the point of use; a long-lived view would require a separately
reviewed live authorization/revocation mechanism. Recovered, held,
quarantined and journal-mutated sources remain rejected. No role creation,
base-table grant, persistent projection, CONNECT, actual runtime activation,
historical access or payment is authorized. A production-ready project-bound
service identity and durable controlled grant/activation protocol remain
pending.


### Independently retained scoped service authorization receipt

`ScopedMetadataPolicy` binds one explicit tenant, project, service principal,
candidate PostgreSQL role, response bound and a fresh independent dual-review
policy. `preview_metadata_service_authority` verifies the original immutable
ordinary v20 source, signed migration and copied manifest, exact catalog/ACL,
no recovery/write sidecars, no quarantine, and the candidate role's inert
full platform privilege inventory. Both human reviewers must currently hold
task-read and audit-read authority in that scope. The separately designated
service must be an active service subject authorized for project task reads;
the signed scoped policy supplies its additional, metadata-only permission,
not either reviewer's audit privilege.

The versioned, domain-separated signatures bind the exact projection and
row bound, scope policy, migration policy, database/role OIDs and original
manifest/catalog/ACL commitments. `seal_metadata_service_receipt` produces
bounded canonical bytes; the trusted operator retains these bytes, policy
and SHA-256 commitment independently. `read_authorized_metadata` requires
the independently pinned receipt digest and an independently authenticated
matching service principal. It verifies both signatures and repeats all
authorization, expiry, snapshot and inert-role checks inside the same
serializable read-only owner transaction before returning only the
approved projection. There is no implicit pagination, unbounded export,
raw evidence, account identifiers, ciphertext or signature disclosure.

Disposable acceptance covers consent, historical migration key reuse,
expired review, both signatures, wrong service or tenant, receipt tampering,
current service subject denial, minimal fields and same-name replacement
role denial. The receipt is durable as an externally retained artifact;
it is intentionally reusable only within its bounded validity window and
exact immutable snapshot, not a persisted grant ledger or single-use
activation receipt. Any source or ACL drift requires a new reviewed plan.
The owner-mediated API is not itself authentication, a live listener,
a persistent view, or a production-ready service connection. No CONNECT,
grant, historical access, payment or runtime activation occurs. A durable
revocable grant lifecycle and independently authenticated limited service
connection remain separate prerequisites.


### Durable scoped metadata revocation authority

`postgres_v20_metadata_revocation` defines canonical versioned checkpoints
bound to the exact scoped policy, signed independently by both designated
reviewers with domain separation. Each checkpoint carries a bounded sorted
inventory of revoked receipt SHA-256 commitments. A trusted caller retains
the latest checkpoint digest independently; a valid older signature alone
does not demonstrate freshness.

`MetadataRevocationStore` persists a signed head per scope in SQLite inside
a trusted owner-only local directory. Publication requires signed genesis
and a compare-and-swap transition from the current head with exactly one
additional revocation. It verifies both stored signatures and the head
digest on each read. SQLite's immediate transaction serializes publication
with the complete owner-mediated metadata read. Missing authority, stale
pins, invalid signatures, nonmonotonic publication and revoked receipts fail
closed. All service reads must use this store rather than bypass it by
calling the underlying offline reader directly.

The disposable native PostgreSQL archive acceptance exercises the actual
scoped owner-mediated reader through a reopened SQLite authority: it
compares the authorized projection with the independently verified original
read, rejects unprovisioned scopes and invalid service/receipt inputs, then
publishes a signed revocation, reopens the authority and rejects stale pins
and the revoked receipt before opening a PostgreSQL transaction. A separate
concurrency regression covers serialized read and publication using
independent SQLite connections.

This is a local offline authorization and revocation rehearsal. It does not
provide a distributed revocation protocol, independent authentication, a
production listener, PostgreSQL role grants, CONNECT permissions or active
billing runtime. The private filesystem and independently retained current
head are mandatory trust boundaries; whole-store rollback is not solved by
SQLite alone. No production access or payments are enabled.


### Pinned publication and acknowledgement recovery

`prepare_revocation_publication` creates a bounded canonical publication
record containing the exact signed checkpoint, proposed head digest, prior
head digest and the two checkpoint signatures. The record is separately
committed by SHA-256; it is not a third signature or a new source of
authority. Before publishing, the trusted caller must independently and
durably retain the record and its digest, and switch all readers to the
proposed head pin (or suspend all reads). While the store still holds the
prior head, reads requiring the proposed pin fail closed.

`MetadataRevocationStore.resume_publication` verifies the retained record,
its independent digest, the checkpoint signatures and canonical encoding.
Under the same SQLite writer lock it either commits the exact monotonic
transition from the specified predecessor, or confirms that the identical
head is already committed. This supports retry when the caller crashes
before publication or loses acknowledgement after commit, without a second
revocation. Competing, superseded, missing-predecessor and corrupted
publications are rejected rather than accepting the local database as a
freshness oracle. The original strict `publish` API still rejects repeats.

The external pin and publication record must be retained by a trusted
authority; clients cannot select their own pins or resume a historical
intent. This recovery API does not implement that external authority, fix
whole-store rollback, or provide distributed consensus or authenticated
live access. Only the current independently retained publication may be
resumed. Tests exercise reopen, pre-commit failure, post-commit retry,
read denial during the pending handoff, competing and later heads, invalid
signatures and incorrect commitments.


### Independently retained local pin coordinator

`MetadataRevocationCoordinator` uses two explicitly configured, distinct
owner-only directories: an independent trusted anchor and the enforcement
SQLite store. The anchor retains the exact signed publication record and
its commitment, not merely the local database's current head. Privileged
publishers stage a monotonic signed transition first; this commits the
pending intent in the anchor, blocks all coordinated reads and leaves the
enforcement store untouched. Reconciliation applies or confirms only the
anchored intent and commits confirmation separately. An interruption after
enforcement commits but before anchor confirmation is recoverable without
opening a read window or publishing a second transition.

Coordinated reads hold the anchor writer lock before acquiring the
enforcement lock, require confirmed state and use the retained pin, never
a caller-selected digest. Staging is serialized with in-flight reads and
requires the prior enforcement head to match the anchor. A rolled-back
enforcement store fails closed; reconciliation can repair it if the
retained publication's exact predecessor is present. Missing or older
predecessors beyond that transition require separate trusted recovery; the
coordinator does not invent a replacement history.

This is an offline, single-authority two-store protocol. The anchor must
be independently retained outside the enforcement store's backup and
rollback boundary, and protected from untrusted writes. Separate local
directories alone do not guarantee independent storage durability or
resistance to simultaneous rollback. All callers must route through the
coordinator, with trusted scope configuration and independently
authenticated identities; the lower-level APIs are not public endpoints.
No distributed consensus, production listener, DB grants or payments
are enabled. Unit acceptance uses actual SQLite stores and simulated
confirmation interruption, local rollback, and concurrent read/staging.


### Authenticated offline coordinator-bound reader

`AuthenticatedMetadataReader` accepts a fixed, operator-pinned scope,
signed receipt, manifest key and coordinator, with explicit consent.
The only per-read inputs are an access token and trusted verified TLS peer
metadata. It resolves the peer through the existing live workload
certificate registry and independently introspects the token for the
configured dedicated audience, platform.access and billing.metadata.read.
The immutable OAuth identity binding and the registered certificate must
both identify the exact service in the reviewed scope. No request can
choose a tenant, project, role, receipt, database or revocation pin.
Token expiry and current certificate registration are rechecked on the
worker thread before and after the coordinated read; the actual native
service role and project authorization are rechecked inside the isolated
PostgreSQL transaction. An authentication outage or denial, pending
publication, revoked receipt or enforcement rollback returns no metadata.

The disposable PostgreSQL acceptance calls the actual reader with real
SQLite anchor/enforcement and certificate registry, the actual OAuth
verifier against a mock issuer, and synthetic trusted peer metadata. It
compares the successful projection to the independently verified direct
read and asserts invalid identities, expired or disabled certificates,
missing scopes, wrong audiences, issuer outage, pending/revoked receipts
and rollback denial before a PostgreSQL transaction is opened. No
production TLS listener is introduced. VerifiedPeer must come from a
trusted TLS adapter, never caller fields; existing real transport tests
cover that adapter separately. This remains an offline owner-mediated
rehearsal, not a live production endpoint, external IdP acceptance,
dedicated runtime database grant or instant in-flight effect revocation.
Independent retention of the anchor and the receipt, trusted operator
provisioning and a reviewed authenticated transport remain prerequisites.
