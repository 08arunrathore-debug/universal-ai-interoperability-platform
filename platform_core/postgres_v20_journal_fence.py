"""Separately signed quarantine of an independently reconciled held journal.

Keep the restore hold permanently in this operation. Historical approval
receipts remain exact, owner-only evidence, not fresh authorization.
No release, grants, payment or automatic retry.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_backup import _check_isolated_connection
from .postgres_fence_backup import _verify_hold, _hash_fence_inventory
from .postgres_persistence import LOCK_KEY
from .postgres_recovery_quarantine import _quarantine, _verify_fence
from .postgres_recovery_release import _create_release_sidecar, _install_guards, _verify_release_inventory
from .postgres_v20_durable_import import _sequence
from .postgres_v20_journal_readback import _validate_pins
from .postgres_v20_journal_reconciliation import reconcile_billing_journal
from .postgres_v20_journal_restore import _receipts, _restored_snapshot
from .postgres_v20_recovery_fence import _check_policy, _window, _SCOPED_V20, _UNSCOPED, RecoveryApprovalPolicy
from .postgres_recovery_reconciliation import _ACL, _bounded, _fingerprint
from .postgres_recovery_verification import _capture_rows
from .recovery import RecoveryError


def _validate(restored,policy,trust,isolated,consent):
    _validate_pins(**trust,isolated=isolated,consent=consent)
    _check_policy(restored,policy,trust["upgrade_policy"])
    approval_policies=[trust["upgrade_policy"],trust["root_import_policy"],trust["root_settlement_policy"],
        *(p[0] for p in trust["import_pins"].values()),*trust["settlement_pins"].values()]
    historical={k for p in approval_policies for k in (p.operator_key,p.reviewer_key)}
    historical.add(trust["root_issuer"].public_key)
    historical.update(p[1].public_key for p in trust["import_pins"].values())
    if {policy.approval.operator_key,policy.approval.reviewer_key}&historical:
        raise AccessDenied("fresh recovery keys must differ from every historical issuer and approval key")
    if set(_SCOPED_V20)!=set(_TABLES)-_UNSCOPED:
        raise RecoveryError("reviewed v20 historical inventory changed")


def journal_recovery_payload(policy,plan,role):
    if type(policy) is not RecoveryApprovalPolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit journal recovery policy, plan and signer role required")
    return b"uai-v20-held-journal-fence-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def _signatures(policy,plan,op,rev):
    for role,key,sig in (("operator",policy.approval.operator_key,op),("reviewer",policy.approval.reviewer_key,rev)):
        if type(sig) is not bytes or len(sig)!=64:
            raise ValueError("two explicit journal recovery signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(sig,journal_recovery_payload(policy,plan,role))
        except InvalidSignature:
            raise IntegrityError("invalid journal recovery signature") from None


def _snapshot(conn,policy,report,trust):
    meta=dict(major=report["server_major"],digest=report["manifest_sha256"],
        schema_digest=report["schema_sha256"],sequence_next=report["sequence_next"])
    acl=_restored_snapshot(conn,policy.approval.endpoint,meta,trust["checkpoint"],
        trust["upgrade_policy"],trust["manifest_key"],trust["max_rows"])
    if acl!=report["restored_acl_digest"]:
        raise IntegrityError("approved held journal privileges changed")
    return capture_candidate_connection(conn,trust["manifest_key"],trust["max_rows"])


def preview_journal_recovery(restored,reference,source,key,*,policy,reference_endpoint,
        checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,
        isolated=False,consent=False,max_rows=100000):
    trust=dict(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,max_rows=max_rows)
    _validate(restored,policy,trust,isolated,consent)
    report=reconcile_billing_journal(restored,reference,source,key,endpoint=policy.approval.endpoint,
        reference_endpoint=reference_endpoint,**trust,isolated=True,consent=True)
    with restored.transaction(read_only=True) as conn:
        _window(conn,policy)
        _snapshot(conn,policy,report,trust)
    return dict(version=1,operation="fence_held_v20_journal",policy_sha256=policy.fingerprint(),
        upgrade_policy_sha256=upgrade_policy.fingerprint(),
        reference=dict(database=reference.target.database,role=reference.target.role,
            host=reference_endpoint.host,port=reference_endpoint.port),
        checkpoint=dict(checkpoint),reconciliation=report)


_PRESERVED=tuple(t for t in _TABLES if t.startswith("uai_persistence.billing_")
    or t=="uai_persistence.execution_token_usage")


def _fence_checkpoint(conn,plan,post,post_sequence,preserved,key,max_rows):
    acl=_fingerprint(_bounded(conn,_ACL.replace("'uai_persistence'","'uai_recovery_fence'")))
    hold_acl=_fingerprint(_bounded(conn,_ACL.replace("'uai_persistence'","'uai_recovery_hold'")))
    return dict(version=1,approval_sha256=_sha(_canonical(plan)),
        journal_checkpoint_sha256=_sha(_canonical(plan["checkpoint"])),
        manifest_sha256=post.digest,sequence_next=post_sequence,preserved_sha256=preserved.digest,
        fence_sha256=_hash_fence_inventory(conn,key=key,max_rows=max_rows,
            domain=b"uai-v20-held-journal-fence-checkpoint-v1"+bytes(1)),
        fence_acl_sha256=acl,hold_acl_sha256=hold_acl)


def _postcheck(conn,policy,plan,op,rev,post,post_sequence,preserved,key,max_rows,*,restored_endpoint=None,released=False):
    report=plan["reconciliation"]
    if restored_endpoint is None:
        policy.approval.endpoint.check(conn)
        if conn.execute("SELECT pg_catalog.current_database()").fetchone()!=(policy.approval.target.database,):
            raise RecoveryError("original fenced journal database required")
    else:
        from .native_deployment import NativeEndpoint
        if (type(restored_endpoint) is not NativeEndpoint
                or conn.execute("SELECT pg_catalog.current_database()").fetchone()[0] in
                    (report["source"],report["target"],report["reference"])):
            raise RecoveryError("distinct trusted restored fenced journal required")
        restored_endpoint.check(conn)
    if released and restored_endpoint is None:
        raise RecoveryError("separate released destination verification required")
    forbidden=("uai_recovery_promotion","uai_recovery_activation")
    if not released:
        forbidden+=("uai_recovery_v20_release",)
    for schema in forbidden:
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise RecoveryError("unexpected fenced journal activation authority")
    _check_isolated_connection(conn,report["server_major"],require_empty=False)
    if released:
        from .postgres_fence_backup import _hold_present
        if _hold_present(conn) or conn.execute("SELECT pg_catalog.to_regclass('uai_recovery_v20_release.receipt')").fetchone()==(None,):
            raise RecoveryError("released journal requires separate recovery receipt and no hold")
    else:
        _verify_hold(conn)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise RecoveryError("direct held journal owner required")
    if (capture_candidate_connection(conn,key,max_rows)!=post or _sequence(conn)!=post_sequence):
        raise RecoveryError("committed journal recovery state changed")
    if _capture_rows(conn,20,key,max_rows,_PRESERVED)!=preserved:
        raise RecoveryError("historical billing or measured usage changed during fencing")
    _verify_fence(conn)
    if _verify_release_inventory(conn,_SCOPED_V20)!=len(_SCOPED_V20):
        raise RecoveryError("journal historical guard inventory changed")
    if conn.execute("""SELECT 1 FROM uai_persistence.projects p WHERE NOT EXISTS (
        SELECT 1 FROM uai_recovery_fence.historical_projects h
        WHERE (p.tenant_id,p.project_id)=(h.tenant_id,h.project_id)) LIMIT 1""").fetchone():
        raise RecoveryError("unfenced historical project")
    _receipts(conn,plan["checkpoint"])
    inventories=[]
    for namespace in ("uai_persistence","uai_billing_v20_write"):
        acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+namespace+"'"))
        if any(not row[2] or row[3].startswith("role:") or row[4].startswith("role:")
                or (row[3]=="public" and row[0] in ("schema","relation","column"))
                or (namespace=="uai_billing_v20_write" and row[3]=="public" and row[0]=="routine")
                for row in acl):
            raise RecoveryError("unexpected journal recovery privileges")
        inventories.append(_fingerprint(acl))
    if _sha(_canonical(inventories))!=report["restored_acl_digest"]:
        raise RecoveryError("journal recovery ACL changed")
    raw=_canonical(plan).decode("ascii")
    rows=conn.execute("""SELECT schema_version,manifest_digest,approval_sha256,approval_json,
        operator_signature,reviewer_signature,completed_at,operator,reviewer,
        hosts_digest,effects_digest,credentials_digest,sequence_next
        FROM uai_recovery_fence.release_receipt LIMIT 2""").fetchall()
    expected=(20,post.digest,_sha(raw.encode("ascii")),raw,op,rev)
    evidence=policy.evidence
    if (len(rows)!=1 or tuple(rows[0][:6])!=expected
            or not _utc(policy.approval.valid_from)<=rows[0][6]<=_utc(policy.approval.valid_until)
            or tuple(rows[0][7:])!=(evidence.operator,evidence.reviewer,evidence.old_hosts_fenced,
                evidence.external_effects_reconciled,evidence.identity_and_credentials_rotated,post_sequence)):
        raise RecoveryError("committed journal recovery receipt changed")
    _signatures(policy,plan,bytes(rows[0][4]),bytes(rows[0][5]))
    return _fence_checkpoint(conn,plan,post,post_sequence,preserved,key,max_rows)


def fence_held_billing_journal(restored,reference,source,key,*,policy,reference_endpoint,
        checkpoint,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,
        root_issuer,root_evidence_key,actor,reviewer,import_pins,settlement_pins,
        plan,operator_signature,reviewer_signature,isolated=False,consent=False,max_rows=100000):
    """Apply one atomic historical quarantine while retaining the recovery hold."""
    trust=dict(checkpoint=checkpoint,upgrade_policy=upgrade_policy,manifest_key=manifest_key,
        root_import_policy=root_import_policy,root_settlement_policy=root_settlement_policy,
        root_issuer=root_issuer,root_evidence_key=root_evidence_key,actor=actor,reviewer=reviewer,
        import_pins=import_pins,settlement_pins=settlement_pins,max_rows=max_rows)
    _validate(restored,policy,trust,isolated,consent)
    if type(plan) is not dict:
        raise ValueError("explicit signed journal recovery plan required")
    try:
        approved=preview_journal_recovery(restored,reference,source,key,policy=policy,
            reference_endpoint=reference_endpoint,**trust,isolated=True,consent=True)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved journal recovery snapshot changed")
        _signatures(policy,approved,operator_signature,reviewer_signature)
        report=approved["reconciliation"]
        with restored.transaction() as conn:
            _snapshot(conn,policy,report,trust)
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            tables=(*_TABLES,"uai_billing_v20_write.receipt","uai_billing_v20_write.settlement_receipt")
            if checkpoint["ordinal"]:
                tables+=("uai_billing_v20_write.operation_journal",)
            conn.execute("LOCK TABLE "+", ".join(tables)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
            _window(conn,policy)
            before=_snapshot(conn,policy,report,trust)
            preserved=_capture_rows(conn,20,manifest_key,max_rows,_PRESERVED)
            summary=_quarantine(conn,before)
            _verify_fence(conn)
            post=capture_candidate_connection(conn,manifest_key,max_rows)
            post_sequence=_sequence(conn)
            _create_release_sidecar(conn,post,policy.evidence)
            conn.execute("""ALTER TABLE uai_recovery_fence.release_receipt
                ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 20 CHECK(schema_version=20),
                ADD COLUMN approval_sha256 TEXT,
                ADD COLUMN approval_json TEXT,
                ADD COLUMN operator_signature BYTEA,
                ADD COLUMN reviewer_signature BYTEA,
                ADD COLUMN completed_at TIMESTAMPTZ,
                ADD COLUMN sequence_next BIGINT""")
            _install_guards(conn,_SCOPED_V20)
            raw=_canonical(approved)
            conn.execute("""UPDATE uai_recovery_fence.release_receipt SET approval_sha256=%s,
                approval_json=%s,operator_signature=%s,reviewer_signature=%s,completed_at=%s,sequence_next=%s
                WHERE singleton=1""",(_sha(raw),raw.decode("ascii"),operator_signature,reviewer_signature,
                _window(conn,policy),post_sequence))
            for column in ("approval_sha256","approval_json","operator_signature","reviewer_signature","completed_at","sequence_next"):
                conn.execute("ALTER TABLE uai_recovery_fence.release_receipt ALTER COLUMN "+column+" SET NOT NULL")
            fence_checkpoint=_postcheck(conn,policy,approved,operator_signature,reviewer_signature,post,post_sequence,preserved,manifest_key,max_rows)
        with restored.transaction(read_only=True) as conn:
            if _postcheck(conn,policy,approved,operator_signature,reviewer_signature,post,post_sequence,preserved,manifest_key,max_rows)!=fence_checkpoint:
                raise RecoveryError("journal fence checkpoint changed after commit")
        return dict(summary,approval_sha256=_sha(raw),manifest_sha256=post.digest,sequence_next=post_sequence,
            guarded_tables=len(_SCOPED_V20),held=True,postcommit_verified=True,
            fence_checkpoint=fence_checkpoint,
            historical_projects_released=False,release_authorized=False,connect_granted=False,
            runtime_activated=False,payment_performed=False)
    except (AccessDenied,IntegrityError,RecoveryError):
        raise
    except Exception:
        raise RecoveryError("journal recovery fence failed or outcome unknown; keep target held and isolated") from None
