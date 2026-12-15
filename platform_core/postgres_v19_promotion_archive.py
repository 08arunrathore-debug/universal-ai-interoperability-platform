"""Offline promoted v19 backup and second recovery; never copies runtime authorization."""
import hashlib
import hmac
from pathlib import Path
import re
import tempfile

from .identity_cli import _existing_private_path
from .postgres_backup import _keys,_MAGIC_V4,_seal,_open_archive,_private_file,_check_isolated_connection
from .postgres_fence_backup import FenceManifest,_install_hold,_hold_present
from .postgres_held_recovery_release import _verify_all_scopes_fenced
from .postgres_persistence import PostgresTarget
from .postgres_recovery_quarantine import _verify_fence
from .postgres_recovery_release import ReleaseEvidence
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_fence_candidate import _verify_candidate_gate
from .postgres_v19_fenced_archive import _snapshot,_assert_manifest,_validate,_restore_acl
from .postgres_v19_held_candidate import _candidate_reference,_release_candidate_transaction
from .postgres_v19_promotion import _canonical
from .postgres_v19_runtime_activation import verify_recovered_owner
from .recovery import RecoveryError,_destination,_publish


def _validate_evidence(evidence,source):
    from .native_deployment import _PROFILES
    fields={"policy","prepared_approval","prepared_challenge","release","activation","activation_approval","profiles"}
    if type(evidence) is not dict or set(evidence)!=fields:
        raise RecoveryError("invalid promoted archive evidence")
    for field in fields-{"profiles"}:
        if not isinstance(evidence[field],str) or not re.fullmatch(r"[a-f0-9]{64}",evidence[field]):
            raise RecoveryError("invalid promoted archive evidence digest")
    profiles=evidence["profiles"]
    if (type(profiles) is not dict or not profiles or not set(profiles)<=set(_PROFILES)
            or any(not isinstance(role,str) for role in profiles.values())
            or len(set(profiles.values()))!=len(profiles)):
        raise RecoveryError("invalid promoted archive role inventory")
    try:
        for role in profiles.values():
            PostgresTarget(source,role)
    except ValueError:
        raise RecoveryError("invalid promoted archive role name") from None
    return evidence


def _v4_keys(key,evidence=None):
    encryption,manifest=_keys(key)
    enc=hmac.new(encryption,b"uai-pg-archive-v4",hashlib.sha256).digest()
    if evidence is None:
        return enc,None,None
    binding=hashlib.sha256(_canonical(evidence)).digest()
    return (enc,hmac.new(manifest,b"uai-pg-platform-v4\0"+binding,hashlib.sha256).digest(),
        hmac.new(manifest,b"uai-pg-fence-v4\0"+binding,hashlib.sha256).digest())


def _absent(conn):
    for name in ("uai_recovery_promotion","uai_recovery_activation"):
        if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(name,)).fetchone()!=(None,):
            raise RecoveryError("restored promotion authority must be absent")


def _capture_source(database,endpoint,digest,key,max_rows):
    from .native_deployment import _PROFILES
    with database.transaction(read_only=True) as conn:
        endpoint.check(conn)
        _check_isolated_connection(conn,conn.info.server_version//10000,require_empty=False)
        if conn.execute("SELECT session_user,current_user").fetchone()!=(database.target.role,database.target.role):
            raise RecoveryError("promoted archive owner identity mismatch")
        if _hold_present(conn):
            raise RecoveryError("promoted archive cannot contain an offline hold")
        verify_recovered_owner(conn,digest,{},isolated=True)
        rows=conn.execute("""SELECT p.policy_digest,p.approval_digest,p.challenge,p.release_receipt,
            a.activation_digest,a.approval_digest,a.profiles
            FROM uai_recovery_promotion.prepared p
            JOIN uai_recovery_activation.receipt a USING(singleton)""").fetchall()
        if len(rows)!=1:
            raise RecoveryError("promotion evidence missing")
        evidence=dict(zip(("policy","prepared_approval","prepared_challenge","release",
            "activation","activation_approval","profiles"),rows[0]))
        _validate_evidence(evidence,database.target.database)
        for name,role in evidence["profiles"].items():
            if _PROFILES[name](database,role)._inspect(conn,version=19):
                raise RecoveryError("promoted archive runtime grants incomplete")
        _,pk,fk=_v4_keys(key,evidence)
        return evidence,_snapshot(conn,pk,fk,held=False,max_rows=max_rows)


def backup_promoted(database,destination,key,*,endpoint,activation_digest,tools,writers_fenced=False,max_rows=100000):
    """Source must be offline with owner-only direct CONNECT and no other sessions.

    Store inert receipt metadata in the authenticated envelope. The custom
    dump contains only platform and historical fence schemas, never executable
    activation functions or grant sidecars. No source mutations.
    """
    from .native_deployment import NativeEndpoint
    _validate(database,writers_fenced,max_rows)
    if type(endpoint) is not NativeEndpoint:
        raise ValueError("explicit verified TLS endpoint required")
    try:
        destination=_destination(destination)
        evidence,before=_capture_source(database,endpoint,activation_digest,key,max_rows)
        enc,_,_=_v4_keys(key,evidence)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-promoted-",dir=destination.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            sealed=_private_file(Path(tmp)/"sealed")
            tools.dump_fenced(database.target,archive)
            after,observed=_capture_source(database,endpoint,activation_digest,key,max_rows)
            if after!=evidence:
                raise RecoveryError("promotion evidence changed during backup")
            _assert_manifest(observed,before)
            _seal(archive,sealed,{"source":database.target.database,"version":19,
                "major":before.platform.server_major,"digest":before.platform.digest,
                "fence_digest":before.fence_digest,"promotion_evidence":evidence},enc,magic=_MAGIC_V4)
            _publish(sealed,destination)
        return {"manifest":before,"promotion_evidence":evidence}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("promoted backup failed or outcome unknown") from None


def _decode(source,plain,archive,key):
    enc,_,_=_v4_keys(key)
    meta=_open_archive(source,plain,archive,enc,magic=_MAGIC_V4)
    evidence=meta["promotion_evidence"]
    _,pk,fk=_v4_keys(key,evidence)
    manifest=FenceManifest(RecoveryManifest(meta["version"],meta["major"],meta["digest"]),meta["fence_digest"])
    return meta["source"],manifest,evidence,pk,fk


def _restore_authority_free(database,source,key,*,tools,decode,isolated=False,max_rows=100000):
    _validate(database,isolated,max_rows)
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-promoted-restore-",dir=source.parent) as tmp:
            archive=_private_file(Path(tmp)/"archive")
            source_name,manifest,evidence,pk,fk=decode(source,_private_file(Path(tmp)/"plain"),archive,key)
            _install_hold(database,source_name,manifest.platform.server_major)
            tools.restore(database.target,archive)
            _restore_acl(database,manifest.platform.server_major)
            with database.transaction(read_only=True) as conn:
                _check_isolated_connection(conn,manifest.platform.server_major,require_empty=False)
                _absent(conn)
                _assert_manifest(_snapshot(conn,pk,fk,held=True,max_rows=max_rows),manifest)
        return {"manifest":manifest,"promotion_evidence":evidence,"held":True,
            "runtime_grants_allowed":False,"activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("promoted restore failed or outcome unknown; keep target isolated") from None


def _release_authority_free(restored,reference,source,key,evidence,*,decode,isolated=False,consent=False,max_rows=100000):
    """Fresh independent release freezes all newly restored projects; no grants."""
    _validate(restored,isolated,max_rows)
    if consent is not True or type(evidence) is not ReleaseEvidence:
        raise ValueError("fresh independent release evidence and consent required")
    try:
        source=_existing_private_path(source)
        with tempfile.TemporaryDirectory(prefix="uai-pg-v19-promoted-release-",dir=source.parent) as tmp:
            name,manifest,prior,pk,fk=decode(source,_private_file(Path(tmp)/"plain"),
                _private_file(Path(tmp)/"archive"),key)
        expected=_candidate_reference(reference)
        with restored.transaction() as conn:
            _absent(conn)
            report=_release_candidate_transaction(conn,manifest=manifest,platform_key=pk,fence_key=fk,
                evidence=evidence,expected=expected,source=name,target=restored.target.database,max_rows=max_rows)
        from .postgres_v19_fenced_archive import _v3_keys
        _,new_pk,new_fk=_v3_keys(key)
        with restored.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,manifest.platform.server_major,require_empty=False)
            _absent(conn)
            _verify_fence(conn)
            _verify_all_scopes_fenced(conn,max_rows)
            if _verify_candidate_gate(conn)!=report["guarded_tables"]:
                raise RecoveryError("promoted restore guard inventory mismatch")
            _assert_manifest(_snapshot(conn,pk,fk,held=False,max_rows=max_rows),report["manifest"])
            # Use the same verified postcommit snapshot for the next promotion's
            # existing v3 manifest domains.
            if conn.execute("SELECT manifest_digest FROM uai_recovery_fence.release_receipt WHERE singleton=1").fetchone()!=(report["receipt"],):
                raise RecoveryError("promoted release receipt mismatch")
            next_manifest=_snapshot(conn,new_pk,new_fk,held=False,max_rows=max_rows)
        return {**report,"manifest":next_manifest,"archived_promotion_evidence":prior,
            "hold_removed":True,"postcommit_verified":True,"activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("promoted release failed or outcome unknown; keep target isolated") from None


def restore_promoted(database,source,key,*,tools,isolated=False,max_rows=100000):
    return _restore_authority_free(database,source,key,tools=tools,decode=_decode,
        isolated=isolated,max_rows=max_rows)


def release_promoted(restored,reference,source,key,evidence,*,isolated=False,consent=False,max_rows=100000):
    return _release_authority_free(restored,reference,source,key,evidence,decode=_decode,
        isolated=isolated,consent=consent,max_rows=max_rows)
