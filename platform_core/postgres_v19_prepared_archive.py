"""Offline v19 prepared-only backup; never transfers or renews promotion authority."""
import hashlib
import hmac
from pathlib import Path
import re
import tempfile

from .native_deployment import _PROFILES
from .postgres_backup import _keys,_MAGIC_V5,_seal,_open_archive,_private_file
from .postgres_fence_backup import FenceManifest
from .postgres_persistence import PostgresTarget
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_fence_candidate import _verify_candidate_gate
from .postgres_v19_fenced_archive import _validate,_snapshot,_assert_manifest,_v3_keys
from .postgres_v19_promotion import PromotionPolicy,_canonical,_check_receipt,_verify_target
from .postgres_v19_runtime_activation import _check_platform_acl
from .postgres_v19_promotion_archive import _restore_authority_free,_release_authority_free
from .recovery import RecoveryError,_destination,_publish


def _validate_evidence(evidence,source):
    fields={"policy","prepared_approval","prepared_challenge","release","profiles"}
    if type(evidence) is not dict or set(evidence)!=fields:
        raise RecoveryError("invalid prepared archive evidence")
    for field in fields-{"profiles"}:
        if not isinstance(evidence[field],str) or not re.fullmatch(r"[a-f0-9]{64}",evidence[field]):
            raise RecoveryError("invalid prepared archive evidence digest")
    profiles=evidence["profiles"]
    if (type(profiles) is not dict or not profiles or not set(profiles)<=set(_PROFILES)
            or any(not isinstance(role,str) for role in profiles.values())
            or len(set(profiles.values()))!=len(profiles)):
        raise RecoveryError("invalid prepared archive role inventory")
    try:
        for role in profiles.values():
            PostgresTarget(source,role)
    except ValueError:
        raise RecoveryError("invalid prepared archive role name") from None
    return evidence


def _v5_keys(key,evidence=None):
    encryption,manifest=_keys(key)
    enc=hmac.new(encryption,b"uai-pg-archive-v5",hashlib.sha256).digest()
    if evidence is None:
        return enc,None,None
    binding=hashlib.sha256(_canonical(evidence)).digest()
    return (enc,hmac.new(manifest,b"uai-pg-platform-v5\0"+binding,hashlib.sha256).digest(),
        hmac.new(manifest,b"uai-pg-fence-v5\0"+binding,hashlib.sha256).digest())


def _capture_source(database,policy,evidence,key,max_rows):
    # Reverify the exact original prepared target and independently reviewed
    # manifest. The expired policy may identify evidence but cannot authorize
    # new grants; no preparation or activation API is invoked here.
    _,pk,fk=_v3_keys(key)
    _,archive_pk,archive_fk=_v5_keys(key,evidence)
    with database.transaction(read_only=True) as conn:
        _verify_target(conn,policy,pk,fk,max_rows)
        if conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_activation')").fetchone()!=(None,):
            raise RecoveryError("prepared archive requires absence of activation authority")
        _check_receipt(conn,policy,evidence["prepared_approval"])
        _check_platform_acl(conn,policy.profiles)
        # The prepared namespace is receipt-only. Do not accept executable
        # routines even when its receipt and table ACL are unchanged.
        if conn.execute("""SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n
            ON n.oid=p.pronamespace WHERE n.nspname='uai_recovery_promotion' LIMIT 1""").fetchone():
            raise RecoveryError("unexpected prepared promotion routine")
        for name,role in policy.profiles:
            if _PROFILES[name](database,role)._inspect(conn,version=19):
                raise RecoveryError("prepared archive runtime grants incomplete")
            _verify_candidate_gate(conn,role=role)
        return _snapshot(conn,archive_pk,archive_fk,held=False,max_rows=max_rows)


def backup_prepared(database,destination,key,*,policy,prepared_approval,tools,writers_fenced=False,max_rows=100000):
    """Back up an exact, previously prepared target with owner-only CONNECT.

    The trusted original policy and prepared approval digest are required.
    Preserve inert evidence, never executable preparation or runtime grants.
    """
    _validate(database,writers_fenced,max_rows)
    if type(policy) is not PromotionPolicy or database.target!=policy.target:
        raise ValueError("exact trusted prepared promotion policy required")
    evidence=_validate_evidence({"policy":policy.fingerprint(),"prepared_approval":prepared_approval,
        "prepared_challenge":policy.challenge,"release":policy.release_receipt,
        "profiles":dict(policy.profiles)},database.target.database)
    try:
        destination=_destination(destination)
        enc,_,_=_v5_keys(key,evidence)
        before=_capture_source(database,policy,evidence,key,max_rows)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-prepared-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_fenced(database.target,archive)
            _assert_manifest(_capture_source(database,policy,evidence,key,max_rows),before)
            _seal(archive,sealed,{"source":database.target.database,"version":19,
                "major":before.platform.server_major,"digest":before.platform.digest,
                "fence_digest":before.fence_digest,"preparation_evidence":evidence},enc,magic=_MAGIC_V5)
            _publish(sealed,destination)
        return {"manifest":before,"preparation_evidence":evidence}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("prepared backup failed or outcome unknown") from None


def _decode(source,plain,archive,key):
    enc,_,_=_v5_keys(key)
    meta=_open_archive(source,plain,archive,enc,magic=_MAGIC_V5)
    evidence=meta["preparation_evidence"]
    _,pk,fk=_v5_keys(key,evidence)
    manifest=FenceManifest(RecoveryManifest(meta["version"],meta["major"],meta["digest"]),meta["fence_digest"])
    return meta["source"],manifest,evidence,pk,fk


def restore_prepared(database,source,key,*,tools,isolated=False,max_rows=100000):
    report=_restore_authority_free(database,source,key,tools=tools,decode=_decode,
        isolated=isolated,max_rows=max_rows)
    report["preparation_evidence"]=report.pop("promotion_evidence")
    return report


def release_prepared(restored,reference,source,key,evidence,*,isolated=False,consent=False,max_rows=100000):
    report=_release_authority_free(restored,reference,source,key,evidence,decode=_decode,
        isolated=isolated,consent=consent,max_rows=max_rows)
    report["archived_preparation_evidence"]=report.pop("archived_promotion_evidence")
    return report
