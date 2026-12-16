"""Bounded append-only offline authorization journal for repeated v20 imports.

Checkpoints are trusted only when independently retained from a verified
readback or successful commit. No automatic retry, settlement, payment,
runtime grant or recovery/backup authority is provided.
"""
import hashlib
import hmac
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, Conflict, IntegrityError
from .postgres_authenticated_invoice import _canonical, _receipt_id, _sha, _verify_signature
from .postgres_billing_reconciliation import _compare_connection, _evidence, _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import LOCK_KEY
from .postgres_recovery_reconciliation import _ACL, _SCHEMA, _bounded
from .postgres_v20_billing_read import verify_dedicated_invoice
from .postgres_v20_billing_write_rehearsal import _Session
from .postgres_v20_durable_import import _catalog, _sequence, _validate, _window, _signatures as _root_import_signatures
from .postgres_v20_durable_readback import _hash, _receipt_catalog
from .postgres_v20_durable_settlement import _isolate, _window as _settlement_window, _signatures as _root_settlement_signatures
from .postgres_billing_settlement import SettlementPolicy, _verify_approvals, _usage_id
from .postgres_v20_offline_archive import _verify_upgrade_receipt

_NAMESPACE="uai_billing_v20_write"
_MAX_OPERATIONS=128
_CHECKPOINT_FIELDS={"version","ordinal","root_receipt_sha256","root_import_sha256",
    "tip_sha256","manifest_sha256","catalog_sha256"}


def checkpoint_from_settled_readback(result):
    """Convert independently verified two-transition readback to a journal root.

    This function does not authenticate an arbitrary supplied result.
    Preserve the returned checkpoint outside the database.
    """
    if type(result) is not dict or result.get("chain_length")!=2:
        raise ValueError("verified settled root readback required")
    root=result.get("receipt_sha256")
    cp=dict(version=1,ordinal=0,root_receipt_sha256=root,
        root_import_sha256=result.get("prior_receipt_sha256"),tip_sha256=root,
        manifest_sha256=result.get("post_manifest_sha256"),
        catalog_sha256=result.get("receipt_catalog_sha256"))
    _check_checkpoint(cp)
    return cp


def _check_checkpoint(cp):
    if (type(cp) is not dict or set(cp)!=_CHECKPOINT_FIELDS or type(cp["version"]) is not int
            or cp["version"]!=1 or type(cp["ordinal"]) is not int or not 0<=cp["ordinal"]<=_MAX_OPERATIONS
            or not all(_hash(cp[k]) for k in _CHECKPOINT_FIELDS-{"version","ordinal"})
            or (cp["ordinal"]==0 and cp["tip_sha256"]!=cp["root_receipt_sha256"])):
        raise ValueError("independently retained bounded journal checkpoint required")


def _receipt_digest(row):
    ordinal,digest,raw,op,rev,post,summary,completed=row
    return _sha(_canonical([ordinal,digest,raw,bytes(op).hex(),bytes(rev).hex(),
        post,summary,completed.isoformat()]))


def _payload(fingerprint,plan,role):
    domain={"journal_invoice_import":b"uai-v20-journal-import-v1",
        "journal_settlement":b"uai-v20-journal-settlement-v1"}[plan["operation"]]
    return domain+bytes(1)+_canonical(
        dict(policy=fingerprint,role=role,plan=plan))


def journal_import_payload(policy,plan,role):
    if type(policy) is not BillingUpgradePolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit journal import policy, plan and signer role required")
    return _payload(policy.fingerprint(),plan,role)


def _verify_signatures(plan,op,rev):
    for role,sig in (("operator",op),("reviewer",rev)):
        if type(sig) is not bytes or len(sig)!=64:
            raise IntegrityError("invalid journal signature shape")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(plan[role+"_key"])).verify(
                sig,_payload(plan["policy_sha256"],plan,role))
        except (InvalidSignature,ValueError,KeyError,TypeError):
            raise IntegrityError("invalid journal import signature") from None


def _read_receipts(conn,table,limit,ordinal):
    # All identifiers are fixed internal literals. Bound JSON before retrieval.
    return conn.execute("SELECT "+ordinal+""",approval_sha256,
        CASE WHEN octet_length(approval_json)<=131072 THEN approval_json END,
        operator_signature,reviewer_signature,post_manifest_sha256,
        CASE WHEN octet_length(result_json)<=8192 THEN result_json END,completed_at
        FROM uai_billing_v20_write."""+table+" ORDER BY "+ordinal+" LIMIT %s",(limit,)).fetchall()


def _validate_root_policies(database,upgrade_policy,root_import_policy,root_settlement_policy):
    if (type(root_import_policy) is not BillingUpgradePolicy
            or type(root_settlement_policy) is not SettlementPolicy
            or root_import_policy.target!=database.target
            or root_import_policy.endpoint!=upgrade_policy.endpoint
            or root_settlement_policy.database!=database.target.database):
        raise ValueError("independently pinned root approval policies required")


def _root_keys(old,root,upgrade_policy,root_import_policy,root_settlement_policy):
    """Reauthenticate historical approval signatures without imposing current expiry."""
    policies=(upgrade_policy,root_import_policy,root_settlement_policy)
    keys={key.hex() for p in policies for key in (p.operator_key,p.reviewer_key)}
    if len(keys)!=6:
        raise AccessDenied("migration and root approval keys must be independent")
    for row,policy,verify in ((old,root_import_policy,_root_import_signatures),
            (root,root_settlement_policy,_root_settlement_signatures)):
        plan=json.loads(row[2])
        if plan["policy_sha256"]!=policy.fingerprint():
            raise IntegrityError("root approval policy mismatch")
        verify(policy,plan,bytes(row[3]),bytes(row[4]))
    return keys


def _inventory(conn,cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy):
    _isolate(conn,upgrade_policy)
    manifest=capture_candidate_connection(conn,manifest_key,max_rows)
    return _inventory_rows(conn,cp,upgrade_policy,manifest,root_import_policy,root_settlement_policy)


def _inventory_rows(conn,cp,upgrade_policy,manifest,root_import_policy,root_settlement_policy,*,held=False):
    # Held callers must first verify the restored physical snapshot and ACL.
    # Never compare a stripped restore ACL to historical source permissions.
    if held:
        from .postgres_fence_backup import _verify_hold
        _verify_hold(conn)
        if (conn.execute("SHOW transaction_read_only").fetchone()!=("on",)
                or conn.execute("SELECT pg_catalog.current_database()").fetchone()==(upgrade_policy.target.database,)):
            raise IntegrityError("distinct read-only held journal required")
    if manifest.digest!=cp["manifest_sha256"]:
        raise IntegrityError("journal platform checkpoint changed")
    names={"receipt","settlement_receipt"}|({"operation_journal"} if cp["ordinal"] else set())
    relations=_bounded(conn,_SCHEMA["relations"].replace("'uai_persistence'","'"+_NAMESPACE+"'"))
    if {r[0] for r in relations}!=names or any(r[1]!="r" or r[6] is not True for r in relations):
        raise IntegrityError("unexpected journal receipt relation inventory")
    acl=_bounded(conn,_ACL.replace("'uai_persistence'","'"+_NAMESPACE+"'"))
    if any(not r[2] or r[3].startswith("role:") or r[4].startswith("role:")
            or (r[3]=="public" and r[0] in ("schema","relation","column","routine")) for r in acl):
        raise IntegrityError("unexpected journal receipt privileges")
    if _receipt_catalog(conn)!=cp["catalog_sha256"]:
        raise IntegrityError("journal receipt catalog changed")
    old=_read_receipts(conn,"receipt",2,"singleton")
    root=_read_receipts(conn,"settlement_receipt",2,"singleton")
    if (len(old)!=1 or len(root)!=1 or _receipt_digest(old[0])!=cp["root_import_sha256"]
            or _receipt_digest(root[0])!=cp["root_receipt_sha256"]):
        raise IntegrityError("journal root receipts changed")
    initial=json.loads(old[0][2])
    settled=json.loads(root[0][2])
    upgrade_digest,_=_verify_upgrade_receipt(conn,upgrade_policy,manifest)
    if (initial["upgrade_policy_sha256"]!=upgrade_policy.fingerprint()
            or initial["upgrade_receipt_sha256"]!=upgrade_digest
            or initial["server_major"]!=manifest.server_major
            or _catalog(conn)[0]!=initial["schema_sha256"]
            or (not held and _catalog(conn)[1]!=initial["acl_sha256"])
            or settled["prior_receipt_sha256"]!=cp["root_import_sha256"]
            or settled["source_manifest_sha256"]!=old[0][5]):
        raise IntegrityError("journal migration or root binding changed")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
        raise AccessDenied("historical v20 billing scopes are not available")
    rows=_read_receipts(conn,"operation_journal",_MAX_OPERATIONS+1,"ordinal") if cp["ordinal"] else []
    if len(rows)!=cp["ordinal"]:
        raise IntegrityError("journal length differs from checkpoint")
    parent=cp["root_receipt_sha256"]
    source=root[0][5]
    last_sequence=settled["sequence_next"]
    used_keys=_root_keys(old[0],root[0],upgrade_policy,root_import_policy,root_settlement_policy)
    seen={}
    settled_imports=set()
    for index,row in enumerate(rows,1):
        ordinal,digest,raw,op,rev,post,summary,completed=row
        plan=json.loads(raw)
        result=json.loads(summary)
        keys={plan["operator_key"],plan["reviewer_key"]}
        if (ordinal!=index or plan["ordinal"]!=index or plan["operation"] not in ("journal_invoice_import","journal_settlement")
                or plan["version"]!=1 or plan["parent_receipt_sha256"]!=parent
                or plan["source_manifest_sha256"]!=source
                or plan["root_receipt_sha256"]!=cp["root_receipt_sha256"]
                or _sha(_canonical(plan))!=digest or _canonical(plan).decode("ascii")!=raw
                or _canonical(result).decode("ascii")!=summary
                or not _hash(post)
                or len(keys)!=2 or keys&used_keys or not all(_hash(k) for k in keys)
                or type(plan["sequence_next"]) is not int or plan["sequence_next"]<=last_sequence
                or not _utc(plan["valid_from"])<=completed<=_utc(plan["valid_until"])):
            raise IntegrityError("invalid journal entry or parent link")
        _verify_signatures(plan,bytes(op),bytes(rev))
        ident=plan["import_id"]
        if plan["operation"]=="journal_invoice_import":
            if (ident in seen or (result["import_receipt_id"],result["comparison_sha256"],result["invoice_micro"],
                    result["disposition"])!=(ident,plan["comparison_sha256"],plan["invoice_micro"],"unsettled")):
                raise IntegrityError("invalid journal import summary")
            seen[ident]=(_receipt_digest(row),plan,result)
        else:
            if ident not in seen or ident in settled_imports:
                raise IntegrityError("unknown or duplicate journal settlement")
            origin,import_plan,import_result=seen[ident]
            decision=plan["decision"]
            bindings=plan["usage_bindings"]
            if (plan["import_receipt_sha256"]!=origin
                    or (plan["tenant_id"],plan["project_id"],plan["issuer_policy_sha256"],plan["key_id"],plan["key_commitment"])!=
                    tuple(import_plan[k] for k in ("tenant_id","project_id","issuer_policy_sha256","key_id","key_commitment"))
                    or decision["import_receipt_id"]!=ident or decision["settlement_policy_sha256"]!=plan["policy_sha256"]
                    or type(bindings) is not list or len(bindings)>1000 or bindings!=sorted(set(bindings))
                    or not all(_hash(b) for b in bindings)
                    or (decision["disposition"] not in ("approved","disputed"))
                    or (decision["disposition"]=="disputed" and bindings)
                    or dict(result,disposition="unsettled",approved_micro=0,held_micro=0,settled_usage_count=0)!=import_result
                    or (result["disposition"],result["approved_micro"],result["held_micro"],result["settled_usage_count"])!=
                    (decision["disposition"],int(decision["approved_micro"]),int(decision["held_micro"]),len(bindings))):
                raise IntegrityError("invalid journal settlement summary or import link")
            settled_imports.add(ident)
        used_keys.update(keys)
        parent,source,last_sequence=_receipt_digest(row),post,plan["sequence_next"]
    if parent!=cp["tip_sha256"] or source!=manifest.digest or _sequence(conn)<=last_sequence:
        raise IntegrityError("journal tip or sequence differs from checkpoint")
    return manifest,used_keys,initial


def _verify_checkpoint(conn,cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy):
    try:
        return _inventory(conn,cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy)
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        raise IntegrityError("invalid journal checkpoint evidence") from None


def _plan(conn,cp,policy,upgrade_policy,manifest_key,issuer,key,actor,reviewer,tariff,invoice,max_rows,
        root_import_policy,root_settlement_policy):
    manifest,used_keys,initial=_verify_checkpoint(conn,cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy)
    if cp["ordinal"]>=_MAX_OPERATIONS:
        raise Conflict("offline import journal capacity reached")
    if {policy.operator_key.hex(),policy.reviewer_key.hex(),issuer.public_key.hex()}&used_keys:
        raise AccessDenied("journal requires unused independent approval keys")
    now=_window(conn,policy)
    for kind,doc in (("tariff",tariff),("invoice",invoice)):
        _verify_signature(issuer,kind,doc,now)
    td,idd=tariff.digest(),invoice.digest()
    evidence=_evidence(tariff.raw,invoice.raw,td,idd,issuer.tenant_id,issuer.project_id)
    if any(evidence[1][k]!=getattr(issuer,k) for k in ("provider","account","currency")):
        raise AccessDenied("billing issuer scope mismatch")
    ident=_receipt_id(evidence[1])
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE event_id=%s",(ident,)).fetchone() or conn.execute(
            "SELECT 1 FROM uai_persistence.billing_invoice_imports WHERE import_id=%s OR (provider,account,source_id)=(%s,%s,%s)",
            (ident,issuer.provider,issuer.account,evidence[1]["source_id"])).fetchone():
        raise Conflict("invoice import identifier already recorded")
    report=_compare_connection(conn,actor,issuer.project_id,reviewer,evidence,td,idd)
    commitment=hmac.new(manifest_key,b"uai-v20-journal-evidence-key-v1"+bytes(1)+key.key,
        hashlib.sha256).hexdigest()
    return dict(version=1,operation="journal_invoice_import",ordinal=cp["ordinal"]+1,
        checkpoint_sha256=_sha(_canonical(cp)),root_receipt_sha256=cp["root_receipt_sha256"],
        parent_receipt_sha256=cp["tip_sha256"],source_manifest_sha256=manifest.digest,
        catalog_sha256=cp["catalog_sha256"],schema_sha256=initial["schema_sha256"],
        acl_sha256=initial["acl_sha256"],upgrade_policy_sha256=upgrade_policy.fingerprint(),
        policy_sha256=policy.fingerprint(),operator_key=policy.operator_key.hex(),
        reviewer_key=policy.reviewer_key.hex(),valid_from=policy.valid_from,valid_until=policy.valid_until,
        sequence_next=_sequence(conn),tenant_id=issuer.tenant_id,project_id=issuer.project_id,
        issuer_policy_sha256=issuer.fingerprint(),import_id=ident,tariff_sha256=td,invoice_sha256=idd,
        tariff_signature_sha256=_sha(tariff.signature),invoice_signature_sha256=_sha(invoice.signature),
        tariff_signed_at=tariff.signed_at,invoice_signed_at=invoice.signed_at,
        key_id=key.key_id,key_commitment=commitment,comparison_sha256=report["comparison_sha256"],
        currency=report["currency"],invoice_micro=int(report["invoice_evidence_micro"]))


def preview_journal_import(database,*,checkpoint,policy,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,issuer,evidence_key,
        actor,reviewer,tariff,invoice,isolated=False,max_rows=100000):
    _check_checkpoint(checkpoint)
    _validate_root_policies(database,upgrade_policy,root_import_policy,root_settlement_policy)
    _validate(database,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        tariff,invoice,isolated,max_rows)
    with database.transaction(read_only=True) as conn:
        return _plan(conn,checkpoint,policy,upgrade_policy,manifest_key,issuer,evidence_key,
            actor,reviewer,tariff,invoice,max_rows,root_import_policy,root_settlement_policy)


def _append(conn,policy,plan,op,rev,post,result):
    if plan["ordinal"]==1:
        conn.execute("""CREATE TABLE uai_billing_v20_write.operation_journal (
            ordinal INTEGER PRIMARY KEY CHECK(ordinal BETWEEN 1 AND 128),
            approval_sha256 TEXT NOT NULL UNIQUE,
            approval_json TEXT NOT NULL CHECK(octet_length(approval_json) BETWEEN 2 AND 131072),
            operator_signature BYTEA NOT NULL CHECK(octet_length(operator_signature)=64),
            reviewer_signature BYTEA NOT NULL CHECK(octet_length(reviewer_signature)=64),
            post_manifest_sha256 TEXT NOT NULL CHECK(post_manifest_sha256 ~ '^[a-f0-9]{64}$'),
            result_json TEXT NOT NULL CHECK(octet_length(result_json) BETWEEN 2 AND 8192),
            completed_at TIMESTAMPTZ NOT NULL,
            CHECK(operator_signature<>reviewer_signature),
            CHECK(approval_sha256=pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(approval_json,'UTF8')),'hex')))""")
        conn.execute("REVOKE ALL ON TABLE uai_billing_v20_write.operation_journal FROM PUBLIC")
    raw=_canonical(plan)
    return conn.execute("""INSERT INTO uai_billing_v20_write.operation_journal
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        RETURNING ordinal,approval_sha256,approval_json,operator_signature,reviewer_signature,
        post_manifest_sha256,result_json,completed_at""",
        (plan["ordinal"],_sha(raw),raw.decode("ascii"),op,rev,post.digest,
         _canonical(result).decode("ascii"),(_settlement_window(conn,policy) if type(policy) is SettlementPolicy
            else _window(conn,policy)))).fetchone()


def commit_journal_import(database,*,checkpoint,policy,upgrade_policy,manifest_key,root_import_policy,root_settlement_policy,issuer,evidence_key,
        actor,reviewer,tariff,invoice,plan,operator_signature,reviewer_signature,
        isolated=False,consent=False,max_rows=100000):
    """Append one approved import and return a new independently retainable checkpoint."""
    _check_checkpoint(checkpoint)
    _validate_root_policies(database,upgrade_policy,root_import_policy,root_settlement_policy)
    _validate(database,policy,upgrade_policy,manifest_key,issuer,evidence_key,actor,reviewer,
        tariff,invoice,isolated,max_rows)
    if consent is not True or type(plan) is not dict:
        raise AccessDenied("explicit journal import consent required")
    with database.transaction() as conn:
        _isolate(conn,upgrade_policy)
        conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
        tables=(*_TABLES,"uai_billing_v20_write.receipt","uai_billing_v20_write.settlement_receipt")
        if checkpoint["ordinal"]:
            tables+=("uai_billing_v20_write.operation_journal",)
        conn.execute("LOCK TABLE "+", ".join(tables)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
        approved=_plan(conn,checkpoint,policy,upgrade_policy,manifest_key,issuer,evidence_key,
            actor,reviewer,tariff,invoice,max_rows,root_import_policy,root_settlement_policy)
        if _canonical(approved)!=_canonical(plan):
            raise IntegrityError("approved journal import snapshot changed")
        _verify_signatures(approved,operator_signature,reviewer_signature)
        session=_Session(conn,database.target.database,issuer,evidence_key,actor,reviewer)
        try:
            result=session.import_invoice(tariff=tariff,invoice=invoice,consent=True)
        finally:
            session._active=False
        if (result["import_receipt_id"],result["comparison_sha256"],result["invoice_micro"],
                result["disposition"])!=(approved["import_id"],approved["comparison_sha256"],
                approved["invoice_micro"],"unsettled"):
            raise IntegrityError("journal import differs from approved plan")
        post=capture_candidate_connection(conn,manifest_key,max_rows)
        row=_append(conn,policy,approved,operator_signature,reviewer_signature,post,result)
        next_cp=dict(checkpoint,ordinal=approved["ordinal"],tip_sha256=_receipt_digest(row),
            manifest_sha256=post.digest,catalog_sha256=_receipt_catalog(conn))
        _verify_checkpoint(conn,next_cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy)
        if verify_dedicated_invoice(conn,issuer=issuer,key=evidence_key,import_id=approved["import_id"])!=result:
            raise IntegrityError("journal import readback mismatch")
    with database.transaction(read_only=True) as conn:
        _verify_checkpoint(conn,next_cp,upgrade_policy,manifest_key,max_rows,root_import_policy,root_settlement_policy)
        if verify_dedicated_invoice(conn,issuer=issuer,key=evidence_key,import_id=approved["import_id"])!=result:
            raise IntegrityError("journal import postcommit mismatch")
    return dict(result,checkpoint=next_cp,approval_sha256=_sha(_canonical(approved)),
        committed=True,postcommit_verified=True,runtime_activated=False)
