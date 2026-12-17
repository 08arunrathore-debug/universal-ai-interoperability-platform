"""Offline v20 privilege review; never grants or enables runtime access."""
from .postgres_billing_schema_candidate import _CHAIN, _NEW_TABLES, _TABLES
from .postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError


def candidate_profile(profile):
    """Preserve reviewed v19 permissions and deny all new billing relations."""
    if not isinstance(profile, ContextRuntimeRole):
        raise TypeError("reviewed runtime profile required")
    tables, sequence = profile._profile(19)
    additions = {name.split(".")[1]: () for name in _NEW_TABLES}
    if set(tables) & set(additions):
        raise RuntimeRoleError("unexpected candidate overlap")
    result = dict(tables, **additions)
    if set(result) != {name.split(".")[1] for name in _TABLES}:
        raise RuntimeRoleError("candidate profile inventory mismatch")
    return result, sequence


def inspect_billing_denials(conn, profile):
    """Review effective table and column denials in an owner transaction.

    This is a narrow billing isolation check, not a deployment preflight.
    It does not authorize existing grants, CONNECT or recovery activation.
    """
    candidate_profile(profile)
    ledger = conn.execute(
        "SELECT version,digest FROM uai_persistence.schema_migrations ORDER BY version"
    ).fetchall()
    if [tuple(row) for row in ledger] != [(m.version,m.digest) for m in _CHAIN]:
        raise RuntimeRoleError("candidate migration ledger mismatch")
    role = conn.execute(
        "SELECT oid,rolsuper,rolcreaterole,rolcreatedb,rolreplication,rolbypassrls,rolcanlogin "
        "FROM pg_catalog.pg_roles WHERE rolname=%s", (profile.role,)
    ).fetchone()
    if not role or any(role[1:6]) or not role[6]:
        raise RuntimeRoleError("dedicated unprivileged login required")
    if conn.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members WHERE member=%s OR roleid=%s)",
        (role[0],role[0])
    ).fetchone()[0]:
        raise RuntimeRoleError("runtime role membership forbidden")
    rows = conn.execute(
        """SELECT n.nspname||'.'||c.relname,c.relkind,c.relowner
           FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
           WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')"""
    ).fetchall()
    expected = {(name,"r") for name in _TABLES} | {("uai_persistence.audit_events_seq_seq","S")}
    if {(name,kind) for name,kind,_ in rows} != expected or any(owner==role[0] for _,_,owner in rows):
        raise RuntimeRoleError("candidate relation inventory or ownership mismatch")
    privileges = ["SELECT","INSERT","UPDATE","DELETE","TRUNCATE","REFERENCES","TRIGGER"]
    if conn.info.server_version >= 170000:
        privileges.append("MAINTAIN")
    for table in _NEW_TABLES:
        for privilege in privileges:
            for suffix in (""," WITH GRANT OPTION"):
                if profile._privilege(conn,"has_table_privilege",table,privilege+suffix):
                    raise RuntimeRoleError("billing table privilege forbidden")
                if privilege in ("SELECT","INSERT","UPDATE","REFERENCES") and profile._privilege(
                    conn,"has_any_column_privilege",table,privilege+suffix
                ):
                    raise RuntimeRoleError("billing column privilege forbidden")
    return {"schema_version":20,"billing_denials_verified":True,"runtime_activated":False}
