"""Authenticated physical archive of a committed, still-offline v20 database.

No grants, release, production runtime, recovery authority transfer or retry.
The original approval policy and migration manifest key remain independently
trusted inputs. The archive key is separate and never stored with the archive.
"""
import hashlib
import hmac
import json
from pathlib import Path
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity_cli import _existing_private_path
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_backup import (
    _MAGIC_V6, _check_isolated_connection, _keys, _open_archive, _private_file, _seal,
)
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import CANDIDATE, _TABLES, _NEW_TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy, billing_upgrade_payload
from .postgres_persistence import PostgresDatabase
from .postgres_recovery_reconciliation import _SCHEMA, _ACL, _bounded, _schema_fingerprint
from .postgres_recovery_verification import _capture_rows
from .recovery import RecoveryError, _destination, _publish


def _archive_key(key):
    return hmac.new(_keys(key)[0],b"uai-pg-v20-offline-archive-v6",hashlib.sha256).digest()


def _isolate(conn,endpoint,major,*,empty=False):
    endpoint.check(conn)
    if conn.execute("SELECT session_user=current_user").fetchone()!=(True,):
        raise RecoveryError("direct offline owner required")
    _check_isolated_connection(conn,major,require_empty=empty)
    for schema in ("uai_recovery_hold","uai_recovery_fence",
            "uai_recovery_promotion","uai_recovery_activation","uai_recovery_v20_release","uai_billing_v20_write"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(schema,)).fetchone()!=(None,):
            raise RecoveryError("v20 archive refuses recovery sidecars")


def _verify_upgrade_receipt(conn,policy,manifest):
    """Verify historical signature and identity without interpreting it as live authority."""
    rows=conn.execute("""SELECT target_version,source_version,plan_sha256,plan_json,
        operator_signature,reviewer_signature,copied_manifest_sha256,completed_at
        FROM uai_persistence.billing_upgrade_receipts LIMIT 2""").fetchall()
    if len(rows)!=1 or rows[0][:2]!=(20,19):
        raise RecoveryError("exact committed billing upgrade receipt required")
    _,_,digest,raw,op_sig,rev_sig,copied_digest,completed=rows[0]
    plan=json.loads(raw)
    if (_canonical(plan).decode("ascii")!=raw or _sha(raw.encode("ascii"))!=digest
            or plan["operation"]!="commit_billing_upgrade"
            or plan["policy_sha256"]!=policy.fingerprint()
            or plan["database"]!=policy.target.database or plan["role"]!=policy.target.role
            or plan["host"]!=policy.endpoint.host or plan["port"]!=policy.endpoint.port
            or plan["source_version"]!=19 or plan["target_version"]!=20
            or plan["target_migration_sha256"]!=CANDIDATE.digest
            or plan["source_server_major"]!=manifest.server_major
            or not _utc(policy.valid_from)<=completed<=_utc(policy.valid_until)):
        raise RecoveryError("invalid historical v20 commit receipt")
    for role,key,signature in (("operator",policy.operator_key,op_sig),
            ("reviewer",policy.reviewer_key,rev_sig)):
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(bytes(signature),
                billing_upgrade_payload(policy,plan,role))
        except InvalidSignature:
            raise RecoveryError("historical v20 approval signature invalid") from None
    return digest,copied_digest


def _snapshot(database,endpoint,policy,manifest_key,max_rows,*,restored=False):
    with database.transaction(read_only=True) as conn:
        _isolate(conn,endpoint,conn.info.server_version//10000)
        manifest=capture_candidate_connection(conn,manifest_key,max_rows)
        if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
            raise RecoveryError("v20 archive refuses quarantined history")
        digest,copied_digest=_verify_upgrade_receipt(conn,policy,manifest)
        copied_tables=tuple(t for t in _TABLES if t!="uai_persistence.billing_upgrade_receipts")
        if _capture_rows(conn,20,manifest_key,max_rows,copied_tables).digest!=copied_digest:
            raise RecoveryError("committed v20 copy manifest mismatch")
        schema={name:_schema_fingerprint(name,_bounded(conn,query)) for name,query in _SCHEMA.items()}
        acl=_bounded(conn,_ACL)
        # Source can retain inert v19 role grants (CONNECT has been revoked).
        # Restore deliberately strips role grants; never transfer authority.
        new_names={t.split(".")[1] for t in _NEW_TABLES}
        for kind,name,owned,grantee,grantor,privilege,grantable in acl:
            if not owned:
                raise RecoveryError("unexpected v20 object owner")
            if kind in ("relation","column") and name.split(".")[0] in new_names and (
                    grantee!="owner" or grantor!="owner"):
                raise RecoveryError("unexpected candidate billing privileges")
            if restored and (grantee.startswith("role:") or grantor.startswith("role:")):
                raise RecoveryError("restored v20 nonowner role grant")
            if restored and grantee=="public" and kind in ("schema","relation","column"):
                raise RecoveryError("restored v20 public data privileges")
        last,called=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
        greatest=conn.execute("SELECT coalesce(max(seq),0) FROM uai_persistence.audit_events").fetchone()[0]
        next_value=last+int(called)
        if not 1<=next_value<=2**63-1 or next_value<=greatest:
            raise RecoveryError("unsafe v20 audit sequence")
        return dict(version=20,major=manifest.server_major,digest=manifest.digest,
            schema_digest=_sha(_canonical(schema)),receipt_digest=digest,sequence_next=next_value)


def _validate(database,endpoint,policy,manifest_key,max_rows,flag):
    if (not isinstance(database,PostgresDatabase) or type(endpoint) is not NativeEndpoint
            or type(policy) is not BillingUpgradePolicy or flag is not True
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("explicit offline v20 target, trust and bounds required")


def backup_committed_v20(database,destination,key,*,policy,manifest_key,tools,
        writers_fenced=False,max_rows=100000):
    """Seal an exact committed source, including ciphertext and receipt."""
    _validate(database,policy.endpoint if type(policy) is BillingUpgradePolicy else None,
        policy,manifest_key,max_rows,writers_fenced)
    if database.target!=policy.target:
        raise ValueError("original committed v20 target required")
    try:
        destination=_destination(destination)
        enc=_archive_key(key)
        before=_snapshot(database,policy.endpoint,policy,manifest_key,max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump(database.target,archive,20)
            if _snapshot(database,policy.endpoint,policy,manifest_key,max_rows)!=before:
                raise RecoveryError("v20 source changed during backup")
            _seal(archive,sealed,dict(source=database.target.database,**before),enc,magic=_MAGIC_V6)
            _publish(sealed,destination)
        return dict(before,source=database.target.database)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 backup rejected or publication outcome unknown") from None


def restore_committed_v20(database,source,key,*,endpoint,policy,manifest_key,tools,
        isolated=False,max_rows=100000):
    """Authenticate before restore; verify rows/catalog/receipt, never release."""
    _validate(database,endpoint,policy,manifest_key,max_rows,isolated)
    if database.target.database==policy.target.database:
        raise ValueError("distinct offline restore database required")
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v20-restore-",dir=source.parent) as tmp:
            plain=_private_file(Path(tmp)/"plain")
            archive=_private_file(Path(tmp)/"archive")
            meta=_open_archive(source,plain,archive,_archive_key(key),magic=_MAGIC_V6)
            if meta["source"]!=policy.target.database:
                raise RecoveryError("v20 archive source policy mismatch")
            with database.transaction(read_only=True) as conn:
                _isolate(conn,endpoint,meta["major"],empty=True)
            tools.restore(database.target,archive)
            # pg_restore --no-privileges does not replay the migration's
            # explicit PUBLIC revoke on this trigger routine. Restore that
            # fixed denial while still isolated, never grant any privileges.
            with database.transaction() as conn:
                _isolate(conn,endpoint,meta["major"])
                capture_candidate_connection(conn,manifest_key,max_rows)
                conn.execute("REVOKE ALL ON FUNCTION uai_persistence.capture_execution_event() FROM PUBLIC")
            actual=_snapshot(database,endpoint,policy,manifest_key,max_rows,restored=True)
            if actual!={k:v for k,v in meta.items() if k!="source"}:
                raise RecoveryError("restored v20 archive manifest or catalog mismatch")
        return dict(meta,restored=True,runtime_activated=False)
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("v20 restore rejected or outcome unknown; keep target isolated") from None
