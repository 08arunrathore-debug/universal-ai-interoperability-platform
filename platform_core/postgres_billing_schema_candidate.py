"""Reviewed v20 billing schema candidate; not installed by SchemaMigrator.

This additive inventory is exercised only in a disposable rollback drill.
Do not append it to SUPPORTED_MIGRATIONS or grant runtime roles until the
migration, recovery, authorization and evidence transition are reviewed.
"""
from .postgres_migrations import Migration, SUPPORTED_MIGRATIONS
from .postgres_recovery_verification import (
    RecoveryVerificationError, _migration_tables, _capture_rows,
)

CANDIDATE = Migration(20, (
    """ALTER TABLE uai_persistence.audit_events ADD CONSTRAINT billing_audit_scope_ref
        UNIQUE(tenant_id,project_id,event_id,operation)""",
    """ALTER TABLE uai_persistence.execution_token_usage ADD CONSTRAINT billing_usage_scope_ref
        UNIQUE(tenant_id,project_id,usage_binding)""",
    """CREATE TABLE uai_persistence.billing_invoice_imports (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        import_id TEXT COLLATE "C" NOT NULL CHECK(import_id ~ '^billing-invoice-[a-f0-9]{64}$'),
        receipt_sha256 TEXT COLLATE "C" NOT NULL CHECK(receipt_sha256 ~ '^[a-f0-9]{64}$'),
        audit_operation TEXT COLLATE "C" NOT NULL DEFAULT 'billing.invoice_import'
            CHECK(audit_operation='billing.invoice_import'),
        provider TEXT COLLATE "C" NOT NULL CHECK(char_length(provider) BETWEEN 1 AND 128),
        account TEXT COLLATE "C" NOT NULL CHECK(char_length(account) BETWEEN 1 AND 128),
        source_id TEXT COLLATE "C" NOT NULL CHECK(char_length(source_id) BETWEEN 1 AND 128),
        currency TEXT COLLATE "C" NOT NULL CHECK(currency IN ('USD','EUR','GBP','INR')),
        issuer_policy_sha256 TEXT COLLATE "C" NOT NULL CHECK(issuer_policy_sha256 ~ '^[a-f0-9]{64}$'),
        tariff_sha256 TEXT COLLATE "C" NOT NULL CHECK(tariff_sha256 ~ '^[a-f0-9]{64}$'),
        invoice_sha256 TEXT COLLATE "C" NOT NULL CHECK(invoice_sha256 ~ '^[a-f0-9]{64}$'),
        comparison_sha256 TEXT COLLATE "C" NOT NULL CHECK(comparison_sha256 ~ '^[a-f0-9]{64}$'),
        period_start TIMESTAMPTZ NOT NULL, period_end TIMESTAMPTZ NOT NULL,
        imported_at TIMESTAMPTZ NOT NULL,
        invoice_micro BIGINT NOT NULL CHECK(invoice_micro BETWEEN 0 AND 2000000000000000000),
        CHECK(period_end>period_start AND period_end-period_start<=interval '366 days'),
        CHECK(tariff_sha256<>invoice_sha256),
        PRIMARY KEY(tenant_id,project_id,import_id),
        UNIQUE(import_id), UNIQUE(provider,account,source_id),
        UNIQUE(tenant_id,project_id,import_id,receipt_sha256),
        UNIQUE(tenant_id,project_id,import_id,receipt_sha256,currency,invoice_micro),
        FOREIGN KEY(tenant_id,project_id) REFERENCES uai_persistence.projects(tenant_id,project_id),
        FOREIGN KEY(tenant_id,project_id,import_id,audit_operation)
            REFERENCES uai_persistence.audit_events(tenant_id,project_id,event_id,operation)
    )""",
    """CREATE TABLE uai_persistence.billing_evidence_bundles (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        import_id TEXT COLLATE "C" NOT NULL,
        receipt_sha256 TEXT COLLATE "C" NOT NULL,
        evidence_id TEXT COLLATE "C" NOT NULL CHECK(evidence_id ~ '^billing-evidence-[a-f0-9]{64}$'),
        audit_operation TEXT COLLATE "C" NOT NULL DEFAULT 'billing.evidence_retained'
            CHECK(audit_operation='billing.evidence_retained'),
        key_id TEXT COLLATE "C" NOT NULL CHECK(key_id ~ '^[A-Za-z0-9_.-]{1,64}$'),
        nonce BYTEA NOT NULL CHECK(octet_length(nonce)=12),
        ciphertext BYTEA NOT NULL CHECK(octet_length(ciphertext) BETWEEN 17 AND 4194320),
        ciphertext_sha256 TEXT COLLATE "C" NOT NULL CHECK(ciphertext_sha256 ~ '^[a-f0-9]{64}$'),
        retained_at TIMESTAMPTZ NOT NULL,
        CHECK(ciphertext_sha256=pg_catalog.encode(pg_catalog.sha256(ciphertext),'hex')),
        CHECK(evidence_id='billing-evidence-'||substring(import_id from 17)),
        PRIMARY KEY(tenant_id,project_id,import_id), UNIQUE(evidence_id),
        UNIQUE(key_id,nonce),
        FOREIGN KEY(tenant_id,project_id,import_id,receipt_sha256)
            REFERENCES uai_persistence.billing_invoice_imports(tenant_id,project_id,import_id,receipt_sha256),
        FOREIGN KEY(tenant_id,project_id,evidence_id,audit_operation)
            REFERENCES uai_persistence.audit_events(tenant_id,project_id,event_id,operation)
    )""",
    """CREATE TABLE uai_persistence.billing_settlement_decisions (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        import_id TEXT COLLATE "C" NOT NULL, receipt_sha256 TEXT COLLATE "C" NOT NULL,
        settlement_id TEXT COLLATE "C" NOT NULL CHECK(settlement_id ~ '^billing-settlement-[a-f0-9]{64}$'),
        audit_operation TEXT COLLATE "C" NOT NULL DEFAULT 'billing.settlement_decision'
            CHECK(audit_operation='billing.settlement_decision'),
        disposition TEXT COLLATE "C" NOT NULL CHECK(disposition IN ('approved','disputed')),
        currency TEXT COLLATE "C" NOT NULL CHECK(currency IN ('USD','EUR','GBP','INR')),
        invoice_micro BIGINT NOT NULL CHECK(invoice_micro BETWEEN 0 AND 2000000000000000000),
        approved_micro BIGINT NOT NULL, held_micro BIGINT NOT NULL,
        policy_sha256 TEXT COLLATE "C" NOT NULL CHECK(policy_sha256 ~ '^[a-f0-9]{64}$'),
        decision_json TEXT NOT NULL CHECK(octet_length(decision_json) BETWEEN 2 AND 8192),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        recorded_at TIMESTAMPTZ NOT NULL,
        CHECK(settlement_id='billing-settlement-'||substring(import_id from 17)),
        CHECK((disposition='approved' AND approved_micro=invoice_micro AND held_micro=0)
            OR (disposition='disputed' AND approved_micro=0 AND held_micro=invoice_micro)),
        CHECK(operator_signature<>reviewer_signature),
        PRIMARY KEY(tenant_id,project_id,import_id), UNIQUE(settlement_id),
        UNIQUE(tenant_id,project_id,settlement_id,disposition),
        FOREIGN KEY(tenant_id,project_id,import_id,receipt_sha256,currency,invoice_micro)
            REFERENCES uai_persistence.billing_invoice_imports
            (tenant_id,project_id,import_id,receipt_sha256,currency,invoice_micro),
        FOREIGN KEY(tenant_id,project_id,settlement_id,audit_operation)
            REFERENCES uai_persistence.audit_events(tenant_id,project_id,event_id,operation)
    )""",
    """CREATE TABLE uai_persistence.billing_settled_usage (
        tenant_id TEXT COLLATE "C" NOT NULL, project_id TEXT COLLATE "C" NOT NULL,
        settlement_id TEXT COLLATE "C" NOT NULL,
        disposition TEXT COLLATE "C" NOT NULL DEFAULT 'approved' CHECK(disposition='approved'),
        usage_binding TEXT COLLATE "C" NOT NULL CHECK(usage_binding ~ '^[a-f0-9]{64}$'),
        marker_id TEXT COLLATE "C" NOT NULL CHECK(marker_id='billing-settled-usage-'||usage_binding),
        audit_operation TEXT COLLATE "C" NOT NULL DEFAULT 'billing.settled_usage'
            CHECK(audit_operation='billing.settled_usage'),
        PRIMARY KEY(tenant_id,project_id,usage_binding), UNIQUE(usage_binding), UNIQUE(marker_id),
        FOREIGN KEY(tenant_id,project_id,usage_binding)
            REFERENCES uai_persistence.execution_token_usage(tenant_id,project_id,usage_binding),
        FOREIGN KEY(tenant_id,project_id,settlement_id,disposition)
            REFERENCES uai_persistence.billing_settlement_decisions(tenant_id,project_id,settlement_id,disposition),
        FOREIGN KEY(tenant_id,project_id,marker_id,audit_operation)
            REFERENCES uai_persistence.audit_events(tenant_id,project_id,event_id,operation)
    )""",
    """CREATE TABLE uai_persistence.billing_upgrade_receipts (
        target_version INTEGER PRIMARY KEY CHECK(target_version=20),
        source_version INTEGER NOT NULL CHECK(source_version=19),
        plan_sha256 TEXT COLLATE "C" NOT NULL UNIQUE CHECK(plan_sha256 ~ '^[a-f0-9]{64}$'),
        plan_json TEXT NOT NULL CHECK(octet_length(plan_json) BETWEEN 2 AND 8192),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        copied_manifest_sha256 TEXT COLLATE "C" NOT NULL CHECK(copied_manifest_sha256 ~ '^[a-f0-9]{64}$'),
        completed_at TIMESTAMPTZ NOT NULL,
        CHECK(operator_signature<>reviewer_signature),
        CHECK(plan_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(plan_json,'UTF8')),'hex'))
    )""",
    "REVOKE ALL ON TABLE uai_persistence.billing_invoice_imports, uai_persistence.billing_evidence_bundles, uai_persistence.billing_settlement_decisions, uai_persistence.billing_settled_usage, uai_persistence.billing_upgrade_receipts FROM PUBLIC",
))

# Candidate-only manifest inventory. Existing v19 readers reject these
# relations; no active backup format is permitted to silently omit them.
_CHAIN=(*SUPPORTED_MIGRATIONS,CANDIDATE)
_TABLES=tuple(_migration_tables(_CHAIN))
_NEW_TABLES=tuple(sorted(set(_TABLES)-set(_migration_tables(SUPPORTED_MIGRATIONS))))


def capture_candidate_connection(conn,key,max_rows=100000):
    """Fingerprint exact staged v20 ledger and relation inventory in caller transaction."""
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("32-byte verification key required")
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    if tuple(m.version for m in _CHAIN)!=tuple(range(1,21)):
        raise RecoveryVerificationError("billing candidate migration chain changed")
    ledger=conn.execute("SELECT version,digest FROM uai_persistence.schema_migrations ORDER BY version").fetchall()
    if [tuple(row) for row in ledger]!=[(m.version,m.digest) for m in _CHAIN]:
        raise RecoveryVerificationError("billing candidate migration ledger mismatch")
    relations=conn.execute("""SELECT c.relname,c.relkind FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""").fetchall()
    expected={(name.split(".")[1],"r") for name in _TABLES}|{("audit_events_seq_seq","S")}
    if {tuple(row) for row in relations}!=expected:
        raise RecoveryVerificationError("billing candidate relation inventory mismatch")
    return _capture_rows(conn,20,key,max_rows,_TABLES)
),
        plan_json TEXT NOT NULL CHECK(octet_length(plan_json) BETWEEN 2 AND 8192),
        operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
        reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
        copied_manifest_sha256 TEXT COLLATE "C" NOT NULL CHECK(copied_manifest_sha256 ~ '^[a-f0-9]{64}, uai_persistence.billing_evidence_bundles, uai_persistence.billing_settlement_decisions, uai_persistence.billing_settled_usage FROM PUBLIC",
))

# Candidate-only manifest inventory. Existing v19 readers reject these
# relations; no active backup format is permitted to silently omit them.
_CHAIN=(*SUPPORTED_MIGRATIONS,CANDIDATE)
_TABLES=tuple(_migration_tables(_CHAIN))
_NEW_TABLES=tuple(sorted(set(_TABLES)-set(_migration_tables(SUPPORTED_MIGRATIONS))))


def capture_candidate_connection(conn,key,max_rows=100000):
    """Fingerprint exact staged v20 ledger and relation inventory in caller transaction."""
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("32-byte verification key required")
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    if tuple(m.version for m in _CHAIN)!=tuple(range(1,21)):
        raise RecoveryVerificationError("billing candidate migration chain changed")
    ledger=conn.execute("SELECT version,digest FROM uai_persistence.schema_migrations ORDER BY version").fetchall()
    if [tuple(row) for row in ledger]!=[(m.version,m.digest) for m in _CHAIN]:
        raise RecoveryVerificationError("billing candidate migration ledger mismatch")
    relations=conn.execute("""SELECT c.relname,c.relkind FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""").fetchall()
    expected={(name.split(".")[1],"r") for name in _TABLES}|{("audit_events_seq_seq","S")}
    if {tuple(row) for row in relations}!=expected:
        raise RecoveryVerificationError("billing candidate relation inventory mismatch")
    return _capture_rows(conn,20,key,max_rows,_TABLES)
),
        completed_at TIMESTAMPTZ NOT NULL,
        CHECK(operator_signature<>reviewer_signature),
        CHECK(plan_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(plan_json,'UTF8')),'hex'))
    )""",
    "REVOKE ALL ON TABLE uai_persistence.billing_invoice_imports, uai_persistence.billing_evidence_bundles, uai_persistence.billing_settlement_decisions, uai_persistence.billing_settled_usage FROM PUBLIC",
))

# Candidate-only manifest inventory. Existing v19 readers reject these
# relations; no active backup format is permitted to silently omit them.
_CHAIN=(*SUPPORTED_MIGRATIONS,CANDIDATE)
_TABLES=tuple(_migration_tables(_CHAIN))
_NEW_TABLES=tuple(sorted(set(_TABLES)-set(_migration_tables(SUPPORTED_MIGRATIONS))))


def capture_candidate_connection(conn,key,max_rows=100000):
    """Fingerprint exact staged v20 ledger and relation inventory in caller transaction."""
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("32-byte verification key required")
    if type(max_rows) is not int or not 1<=max_rows<=1000000:
        raise ValueError("bounded row limit required")
    if tuple(m.version for m in _CHAIN)!=tuple(range(1,21)):
        raise RecoveryVerificationError("billing candidate migration chain changed")
    ledger=conn.execute("SELECT version,digest FROM uai_persistence.schema_migrations ORDER BY version").fetchall()
    if [tuple(row) for row in ledger]!=[(m.version,m.digest) for m in _CHAIN]:
        raise RecoveryVerificationError("billing candidate migration ledger mismatch")
    relations=conn.execute("""SELECT c.relname,c.relkind FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""").fetchall()
    expected={(name.split(".")[1],"r") for name in _TABLES}|{("audit_events_seq_seq","S")}
    if {tuple(row) for row in relations}!=expected:
        raise RecoveryVerificationError("billing candidate relation inventory mismatch")
    return _capture_rows(conn,20,key,max_rows,_TABLES)
