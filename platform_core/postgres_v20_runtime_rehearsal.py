"""Rollback-only v20 legacy service privilege compatibility on an empty reference.

Never uses a restored or operational target. No CONNECT, role creation,
listener activation, persistent grant, billing access or payment.
"""
import re

from .context_store import AccessDenied,IntegrityError
from .native_deployment import NativeEndpoint,_PROFILES
from .postgres_authenticated_invoice import _canonical,_sha
from .postgres_billing_schema_candidate import CANDIDATE,_TABLES,_NEW_TABLES,capture_candidate_connection
from .postgres_persistence import LOCK_KEY,PostgresDatabase,PostgresTarget
from .postgres_v20_durable_import import _sequence
from .postgres_v20_offline_archive import _isolate
from .postgres_v20_recovery_reconciliation import _catalog
from .recovery import RecoveryError


class _Rollback(Exception):
    pass


def _inventory(profile):
    legacy,sequence=profile._profile(19)
    new={table.split(".")[1] for table in _NEW_TABLES}
    expected={table.split(".")[1] for table in _TABLES}
    if set(legacy)&new or set(legacy)|new!=expected or len(new)!=5:
        raise IntegrityError("v20 runtime relation inventory differs from reviewed v19 plus billing")
    # Keep all existing service permissions unchanged. Even read access
    # to any dedicated billing relation or the upgrade receipt is denied.
    return dict(legacy,**dict.fromkeys(sorted(new),())),sequence


def _grants(tables,sequence):
    return {("SCHEMA","uai_persistence","USAGE")} | {
        ("TABLE","uai_persistence."+table,privilege)
        for table,allowed in tables.items() for privilege in allowed
    } | {("SEQUENCE","uai_persistence.audit_events_seq_seq",privilege) for privilege in sequence}


def _snapshot(conn,endpoint,key,max_rows,schema_sha256,acl_sha256):
    _isolate(conn,endpoint,conn.info.server_version//10000)
    manifest=capture_candidate_connection(conn,key,max_rows)
    for table in _TABLES:
        if table!="uai_persistence.schema_migrations" and conn.execute(
                "SELECT 1 FROM "+table+" LIMIT 1").fetchone():
            raise RecoveryError("v20 runtime rehearsal requires an independently migrated empty reference")
    schema,acl=_catalog(conn)
    if (_sha(_canonical(schema)),acl)!=(schema_sha256,acl_sha256):
        raise IntegrityError("independent v20 reference catalog commitment mismatch")
    return manifest,_sequence(conn),schema,acl


def _deny_connect(conn,profile):
    if profile._privilege(conn,"has_database_privilege",profile.database.target.database,"CONNECT"):
        raise AccessDenied("v20 rehearsal requires every runtime role to lack CONNECT")


def _verify_missing(conn,inventory):
    for profile,tables,sequence in inventory.values():
        _deny_connect(conn,profile)
        missing=profile._inspect_inventory(conn,tables,sequence)
        if set(missing)!=_grants(tables,sequence):
            raise RecoveryError("v20 reference must start without runtime grants")


def rehearse_v20_runtime_profiles(reference,endpoint,profiles,*,manifest_key,reference_schema_sha256,
        reference_acl_sha256,isolated=False,consent=False,max_rows=100000):
    """Stage only reviewed v19-equivalent service grants, then roll all back.

    The external reference pins must come from independent migration/catalog
    verification, not from the database under test. The explicit role map
    identifies preprovisioned, distinct login roles. Neither role credentials
    nor actual runtime connections are used. This is ACL compatibility only,
    not service behavior or activation acceptance.
    """
    if isolated is not True or consent is not True:
        raise AccessDenied("explicit isolated v20 runtime rehearsal consent required")
    if (not isinstance(reference,PostgresDatabase) or type(endpoint) is not NativeEndpoint
            or type(profiles) is not dict or not profiles or not set(profiles)<=set(_PROFILES)
            or any(type(role) is not str for role in profiles.values())
            or len(set(profiles.values()))!=len(profiles)
            or reference.target.role in profiles.values()
            or type(manifest_key) is not bytes or len(manifest_key)!=32
            or type(max_rows) is not int or not 1<=max_rows<=1000000
            or any(type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",digest)
                for digest in (reference_schema_sha256,reference_acl_sha256))):
        raise ValueError("explicit v20 reference, distinct runtime roles and catalog commitments required")
    inventory={}
    for name,role in sorted(profiles.items()):
        PostgresTarget(reference.target.database,role)
        profile=_PROFILES[name](reference,role)
        tables,sequence=_inventory(profile)
        inventory[name]=(profile,tables,sequence)

    def snapshot(conn):
        return _snapshot(conn,endpoint,manifest_key,max_rows,reference_schema_sha256,reference_acl_sha256)

    try:
        with reference.transaction() as conn:
            _isolate(conn,endpoint,conn.info.server_version//10000)
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            # A malformed/operational target is rejected before any grant.
            before=snapshot(conn)
            conn.execute("LOCK TABLE "+", ".join(_TABLES)+" IN ACCESS EXCLUSIVE MODE NOWAIT")
            if snapshot(conn)!=before:
                raise IntegrityError("v20 reference changed during locking")
            _verify_missing(conn,inventory)
            try:
                with conn.transaction():
                    for profile,tables,sequence in inventory.values():
                        role='"'+profile.role+'"'
                        for kind,resource,privilege in sorted(_grants(tables,sequence)):
                            conn.execute(f"GRANT {privilege} ON {kind} {resource} TO {role}")
                    for profile,tables,sequence in inventory.values():
                        _deny_connect(conn,profile)
                        if profile._inspect_inventory(conn,tables,sequence):
                            raise RecoveryError("staged v20 legacy service privileges incomplete")
                    _isolate(conn,endpoint,before[0].server_major)
                    raise _Rollback()
            except _Rollback:
                pass
            if snapshot(conn)!=before:
                raise IntegrityError("v20 runtime rehearsal changed reference state")
            _verify_missing(conn,inventory)
        with reference.transaction(read_only=True) as conn:
            if snapshot(conn)!=before:
                raise IntegrityError("v20 reference changed after rollback")
            _verify_missing(conn,inventory)
        profile_plan={name:dict(role=profile.role,tables=tables,sequence=sequence)
            for name,(profile,tables,sequence) in inventory.items()}
        return dict(version=20,migration_sha256=CANDIDATE.digest,
            reference_manifest_sha256=before[0].digest,reference_schema_sha256=reference_schema_sha256,
            reference_acl_sha256=reference_acl_sha256,profile_sha256=_sha(_canonical(profile_plan)),
            profiles=sorted(inventory),verified_profiles=len(inventory),denied_billing_tables=len(_NEW_TABLES),
            privilege_compatibility_verified=True,rolled_back=True,runtime_activated=False,
            connect_granted=False,billing_access_granted=False,payment_performed=False)
    except (AccessDenied,IntegrityError,RecoveryError,ValueError):
        raise
    except Exception:
        raise RecoveryError("v20 runtime privilege rehearsal rejected; keep reference isolated") from None
