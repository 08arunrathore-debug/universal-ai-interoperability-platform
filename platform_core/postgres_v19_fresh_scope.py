"""Trusted scoped owner administration after separately signed v19 activation."""
import re

from .postgres_persistence import PersistenceError


def validate_recovery_activation(schema_version,digest):
    if digest is not None and (schema_version!=19 or not isinstance(digest,str)
            or not re.fullmatch(r"[a-f0-9]{64}",digest)):
        raise ValueError("explicit v19 recovery activation digest required")


def verify_v19_owner_activation(conn,digest):
    from .postgres_v19_recovery_candidate import _verify_candidate_schema
    _verify_candidate_schema(conn)
    conn.execute("SET LOCAL row_security = off")
    if conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()!=(None,):
        raise PersistenceError("offline recovery hold")
    fence=conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_fence')").fetchone()
    if not fence:
        raise PersistenceError("recovery fence inventory unavailable")
    if digest is None:
        if fence!=(None,) or conn.execute(
                "SELECT 1 FROM uai_persistence.audit_events WHERE operation=%s LIMIT 1",
                ("recovery.quarantined",)).fetchone():
            raise PersistenceError("v19 recovery activation not authorized")
        return
    if fence==(None,):
        raise PersistenceError("recovered target required")
    # Require the actual database owner, not SET ROLE or a runtime credential.
    if conn.execute("""SELECT session_user=current_user,
        d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
        FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()""").fetchone()!=(True,True):
        raise PersistenceError("direct recovery owner required")
    from .postgres_v19_runtime_activation import verify_recovered_owner
    from .recovery import RecoveryError
    try:
        verify_recovered_owner(conn,digest,{})
    except RecoveryError:
        raise PersistenceError("recovered owner activation verification failed") from None



def verify_v19_project_scope(conn,tenant,project,digest):
    """After owner activation verification, reject every historical scope."""
    if digest is None:
        return
    if conn.execute("""SELECT 1 FROM uai_recovery_fence.historical_projects
        WHERE tenant_id=%s AND project_id=%s""",(tenant,project)).fetchone():
        raise PersistenceError("historical project permanently fenced")


def verify_v19_owner_scope(conn,tenant,project,digest):
    verify_v19_owner_activation(conn,digest)
    verify_v19_project_scope(conn,tenant,project,digest)
