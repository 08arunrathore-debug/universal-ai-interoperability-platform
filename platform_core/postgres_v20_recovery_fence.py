"""Dual-approved durable v20 historical recovery fence; no activation."""
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_backup import _check_isolated_connection
from .postgres_persistence import LOCK_KEY, PostgresDatabase
from .postgres_recovery_quarantine import _quarantine, _verify_fence
from .postgres_recovery_release import (
    ReleaseEvidence, _create_release_sidecar, _install_guards, _verify_release_inventory,
)
from .postgres_v19_fence_candidate import _SCOPED_V19, _EXCLUDED
from .postgres_v20_offline_archive import _isolate
from .postgres_v20_recovery_reconciliation import _catalog, reconcile_offline_v20
from .recovery import RecoveryError


_SCOPED_V20=tuple(sorted((*_SCOPED_V19,
    "uai_persistence.billing_invoice_imports",
    "uai_persistence.billing_evidence_bundles",
    "uai_persistence.billing_settlement_decisions",
    "uai_persistence.billing_settled_usage")))
_UNSCOPED=frozenset((*_EXCLUDED,"uai_persistence.billing_upgrade_receipts"))


@dataclass(frozen=True)
class RecoveryApprovalPolicy:
    # Reuse the reviewed identity, key and one-hour window validation,
    # not its migration signature domain or authorization.
    approval: BillingUpgradePolicy
    evidence: ReleaseEvidence

    def __post_init__(self):
        if type(self.approval) is not BillingUpgradePolicy or type(self.evidence) is not ReleaseEvidence:
            raise ValueError("independent pinned recovery approval and evidence required")
        if (self.approval.operator,self.approval.reviewer)!=(self.evidence.operator,self.evidence.reviewer):
            raise ValueError("recovery evidence signers must match pinned identities")

    def fingerprint(self):
        return _sha(_canonical(dict(approval=self.approval.fingerprint(),evidence=asdict(self.evidence))))


def _check_policy(restored,policy,upgrade_policy):
    if (not isinstance(restored,PostgresDatabase) or type(policy) is not RecoveryApprovalPolicy
            or type(upgrade_policy) is not BillingUpgradePolicy
            or restored.target!=policy.approval.target
            or restored.target.database==upgrade_policy.target.database
            or {policy.approval.operator_key,policy.approval.reviewer_key}&
               {upgrade_policy.operator_key,upgrade_policy.reviewer_key}):
        raise ValueError("distinct recovery target and fresh independent recovery keys required")


def _window(conn,policy):
    now=conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
    if not _utc(policy.approval.valid_from)<=now<=_utc(policy.approval.valid_until):
        raise AccessDenied("recovery approval window expired")
    return now


def preview_v20_recovery(restored,reference,source,key,*,policy,upgrade_policy,
        reference_endpoint,manifest_key,isolated=False,max_rows=100000):
    _check_policy(restored,policy,upgrade_policy)
    report=reconcile_offline_v20(restored,reference,source,key,
        endpoint=policy.approval.endpoint,reference_endpoint=reference_endpoint,
        policy=upgrade_policy,manifest_key=manifest_key,isolated=isolated,max_rows=max_rows)
    with restored.transaction(read_only=True) as conn:
        _isolate(conn,policy.approval.endpoint,report["server_major"])
        _window(conn,policy)
        _verify_snapshot(conn,report,manifest_key,max_rows)
    return dict(version=1,operation="fence_v20_recovery",policy_sha256=policy.fingerprint(),
        upgrade_policy_sha256=upgrade_policy.fingerprint(),
        reference=dict(database=reference.target.database,role=reference.target.role,
            host=reference_endpoint.host,port=reference_endpoint.port),reconciliation=report)


def recovery_approval_payload(policy,plan,role):
    if type(policy) is not RecoveryApprovalPolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit recovery policy, plan and signer role required")
    return b"uai-v20-recovery-fence-approval-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _verify_signatures(policy,plan,operator_signature,reviewer_signature):
    for role,key,signature in (("operator",policy.approval.operator_key,operator_signature),
            ("reviewer",policy.approval.reviewer_key,reviewer_signature)):
        if type(signature) is not bytes or len(signature)!=64:
            raise ValueError("two explicit recovery signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature,recovery_approval_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("invalid recovery approval signature") from None


def _verify_snapshot(conn,report,key,max_rows):
    manifest=capture_candidate_connection(conn,key,max_rows)
    schema,acl=_catalog(conn)
    last,called=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
    receipt=conn.execute("SELECT plan_sha256 FROM uai_persistence.billing_upgrade_receipts").fetchall()
    if (manifest.digest!=report["archive_manifest_sha256"] or manifest.server_major!=report["server_major"]
            or _sha(_canonical(schema))!=report["schema_sha256"] or acl!=report["acl_sha256"]
            or last+int(called)!=report["sequence_next"] or receipt!=[(report["receipt_sha256"],)]):
        raise IntegrityError("approved restored v20 snapshot changed")
    return manifest


def _verify_committed(conn,policy,plan,operator_signature,reviewer_signature,manifest,key,max_rows):
    if capture_candidate_connection(conn,key,max_rows)!=manifest:
        raise RecoveryError("committed v20 recovery manifest changed")
    _verify_fence(conn)
    if _verify_release_inventory(conn,_SCOPED_V20)!=len(_SCOPED_V20):
        raise RecoveryError("v20 historical guard inventory changed")
    if conn.execute("""SELECT 1 FROM uai_persistence.projects p
        WHERE NOT EXISTS (SELECT 1 FROM uai_recovery_fence.historical_projects h
        WHERE (p.tenant_id,p.project_id)=(h.tenant_id,h.project_id)) LIMIT 1""").fetchone():
        raise RecoveryError("unfenced historical project")
    raw=_canonical(plan).decode("ascii")
    row=conn.execute("""SELECT schema_version,manifest_digest,approval_sha256,approval_json,
        operator_signature,reviewer_signature,completed_at
        FROM uai_recovery_fence.release_receipt WHERE singleton=1""").fetchone()
    if (not row or tuple(row[:6])!=(20,manifest.digest,_sha(raw.encode("ascii")),raw,
            operator_signature,reviewer_signature)
            or not _utc(policy.approval.valid_from)<=row[6]<=_utc(policy.approval.valid_until)):
        raise RecoveryError("committed v20 recovery approval receipt mismatch")
    attestations=conn.execute("""SELECT operator,reviewer,hosts_digest,effects_digest,credentials_digest
        FROM uai_recovery_fence.release_receipt WHERE singleton=1""").fetchone()
    if attestations!=(policy.evidence.operator,policy.evidence.reviewer,policy.evidence.old_hosts_fenced,
            policy.evidence.external_effects_reconciled,policy.evidence.identity_and_credentials_rotated):
        raise RecoveryError("v20 committed recovery attestations changed")
    _verify_signatures(policy,plan,bytes(row[4]),bytes(row[5]))


def fence_offline_v20(restored,reference,source,key,*,policy,upgrade_policy,
        reference_endpoint,manifest_key,plan,operator_signature,reviewer_signature,
        isolated=False,consent=False,max_rows=100000):
    """Commit only a historical fence; keep the entire target offline.

    Source-host fencing, effects reconciliation and credential rotation
    are independently attested, not performed or proven by this helper.
    Never retry an ambiguous commit or grant access to restored history.
    """
    _check_policy(restored,policy,upgrade_policy)
    if consent is not True or isolated is not True or type(plan) is not dict:
        raise AccessDenied("explicit isolated recovery consent required")
    if set(_SCOPED_V20)!=set(_TABLES)-_UNSCOPED:
        raise RecoveryError("v20 historical table inventory changed")
    try:
        approved=preview_v20_recovery(restored,reference,source,key,policy=policy,
            upgrade_policy=upgrade_policy,reference_endpoint=reference_endpoint,
            manifest_key=manifest_key,isolated=True,max_rows=max_rows)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved v20 recovery plan changed")
        _verify_signatures(policy,approved,operator_signature,reviewer_signature)
        report=approved["reconciliation"]
        with restored.transaction() as conn:
            _isolate(conn,policy.approval.endpoint,report["server_major"])
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            conn.execute("LOCK TABLE "+", ".join(_TABLES)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
            _isolate(conn,policy.approval.endpoint,report["server_major"])
            _window(conn,policy)
            before=_verify_snapshot(conn,report,manifest_key,max_rows)
            summary=_quarantine(conn,before)
            _verify_fence(conn)
            post=capture_candidate_connection(conn,manifest_key,max_rows)
            _create_release_sidecar(conn,post,policy.evidence)
            conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt
                ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 20 CHECK(schema_version=20),
                ADD COLUMN approval_sha256 TEXT,
                ADD COLUMN approval_json TEXT,
                ADD COLUMN operator_signature BYTEA,
                ADD COLUMN reviewer_signature BYTEA,
                ADD COLUMN completed_at TIMESTAMPTZ""")
            _install_guards(conn,_SCOPED_V20)
            now=_window(conn,policy)
            raw=_canonical(approved)
            conn.execute("""UPDATE uai_recovery_fence.release_receipt SET approval_sha256=%s,
                approval_json=%s,operator_signature=%s,reviewer_signature=%s,completed_at=%s
                WHERE singleton=1""",(_sha(raw),raw.decode("ascii"),operator_signature,reviewer_signature,now))
            for column in ("approval_sha256","approval_json","operator_signature","reviewer_signature","completed_at"):
                conn.execute("ALTER TABLE uai_recovery_fence.release_receipt ALTER COLUMN "+column+" SET NOT NULL")
            _verify_committed(conn,policy,approved,operator_signature,reviewer_signature,post,manifest_key,max_rows)
        with restored.transaction(read_only=True) as conn:
            policy.approval.endpoint.check(conn)
            if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
                raise RecoveryError("direct v20 recovery owner required")
            _check_isolated_connection(conn,report["server_major"],require_empty=False)
            _verify_committed(conn,policy,approved,operator_signature,reviewer_signature,post,manifest_key,max_rows)
        return dict(summary,guarded_tables=len(_SCOPED_V20),approval_sha256=_sha(raw),
            manifest_sha256=post.digest,postcommit_verified=True,historical_projects_released=False,
            runtime_activated=False,connect_granted=False)
    except (AccessDenied,IntegrityError,RecoveryError):
        raise
    except Exception:
        raise RecoveryError("v20 recovery fence failed or outcome unknown; keep target isolated") from None
