"""Operator-controlled recovery release for NEW project scopes only.

Restored projects remain permanently read-only and inaccessible through runtime
authorization. This gate never reconnects old workers or grants CONNECT.
"""
from dataclasses import dataclass
import re

from .postgres_backup import _check_isolated_connection, _keys
from .postgres_persistence import PostgresDatabase, SchemaMigrator, LOCK_KEY
from .postgres_recovery_quarantine import _verify_fence, _OPERATION, _DENY, _SUBJECTS
from .postgres_recovery_reconciliation import reconcile
from .postgres_recovery_verification import RecoveryManifest, _tables, verify_manifest
from .recovery import RecoveryError

_NAMESPACE = "uai_recovery_fence"
# Every v18 project-scoped table, including outbox, claims, decisions and
# credentials. Tenant-level principal tables and the migration ledger are
# not project-scoped. Future schema versions require a reviewed new gate.
_SCOPED = tuple(t for t in _tables(18) if t not in (
    "uai_persistence.schema_migrations", "uai_persistence.principal_suspensions",
    "uai_persistence.principal_attributes"))
_GUARD = """BEGIN
    IF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'recovery fence forbids truncate';
    END IF;
    IF TG_OP IN ('UPDATE','DELETE') THEN
        IF EXISTS (SELECT 1 FROM uai_recovery_fence.historical_projects h
            WHERE (h.tenant_id,h.project_id)=(OLD.tenant_id,OLD.project_id)) THEN
            RAISE EXCEPTION 'historical project permanently fenced';
        END IF;
    END IF;
    IF TG_OP IN ('INSERT','UPDATE') THEN
        IF EXISTS (SELECT 1 FROM uai_recovery_fence.historical_projects h
            WHERE (h.tenant_id,h.project_id)=(NEW.tenant_id,NEW.project_id)) THEN
            RAISE EXCEPTION 'historical project permanently fenced';
        END IF;
    END IF;
    IF TG_OP='DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;"""


@dataclass(frozen=True)
class ReleaseEvidence:
    """Independent operator attestations; digests reference external records.

    Code validates shape and separation, not the truth of external evidence.
    """
    operator: str
    reviewer: str
    old_hosts_fenced: str
    external_effects_reconciled: str
    identity_and_credentials_rotated: str

    def __post_init__(self):
        for actor in (self.operator,self.reviewer):
            if not isinstance(actor,str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",actor):
                raise ValueError("explicit operator and reviewer identifiers required")
        if self.operator.casefold()==self.reviewer.casefold():
            raise ValueError("independent release reviewer required")
        for digest in (self.old_hosts_fenced,self.external_effects_reconciled,
                       self.identity_and_credentials_rotated):
            if not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest):
                raise ValueError("SHA256 evidence digests required")


def _verify_release_gate(conn, role=None):
    """Check durable owner-only receipt and all historical write barriers.

    Called before runtime grants. No release marker from runtime audit rows
    can substitute for this owner-controlled catalog and inventory.
    """
    present=conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(_NAMESPACE,)).fetchone()
    if not present or present[0] is None:
        raise RecoveryError("quarantined restore has no controlled release gate")
    if SchemaMigrator._ledger(conn)!=18:
        raise RecoveryError("release gate requires reviewed v18 schema")
    return _verify_release_inventory(conn, _SCOPED, role=role)


def _verify_release_inventory(conn, scoped, *, role=None):
    """Verify an already version-checked historical fence inventory."""
    owner=conn.execute("""SELECT n.nspowner=(SELECT oid FROM pg_catalog.pg_roles
        WHERE rolname=current_user), NOT EXISTS (
        SELECT 1 FROM pg_catalog.aclexplode(coalesce(n.nspacl,
            pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
        FROM pg_catalog.pg_namespace n WHERE n.nspname=%s""",(_NAMESPACE,)).fetchone()
    if tuple(owner or ())!=(True,True):
        raise RecoveryError("recovery fence schema ownership or ACL changed")
    relations=conn.execute("""SELECT c.relname,c.relkind,
        c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,
            pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=%s AND c.relkind IN ('r','p','v','m','f','S')""",(_NAMESPACE,)).fetchall()
    if {tuple(r) for r in relations}!={("historical_projects","r",True,True),("release_receipt","r",True,True)}:
        raise RecoveryError("recovery fence relations or ACL changed")
    if conn.execute("""SELECT 1 FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
        WHERE n.nspname=%s AND a.attnum>0 AND acl.grantee<>c.relowner LIMIT 1""",
        (_NAMESPACE,)).fetchone():
        raise RecoveryError("recovery sidecar column ACL changed")
    receipt=conn.execute("""SELECT manifest_digest,operator,reviewer,hosts_digest,
        effects_digest,credentials_digest FROM uai_recovery_fence.release_receipt
        WHERE singleton=1""").fetchall()
    if len(receipt)!=1 or not re.fullmatch(r"[0-9a-f]{64}",receipt[0][0]):
        raise RecoveryError("release receipt missing or invalid")
    ReleaseEvidence(*receipt[0][1:])
    # Historical inventory must equal the durable quarantine project markers.
    mismatch=conn.execute("""SELECT EXISTS (
        (SELECT tenant_id,project_id FROM uai_recovery_fence.historical_projects
         EXCEPT SELECT tenant_id,project_id FROM uai_persistence.audit_events WHERE operation=%s)
        UNION ALL
        (SELECT tenant_id,project_id FROM uai_persistence.audit_events WHERE operation=%s
         EXCEPT SELECT tenant_id,project_id FROM uai_recovery_fence.historical_projects))""",
        (_OPERATION,_OPERATION)).fetchone()
    if not mismatch or mismatch[0] or not conn.execute(
            "SELECT 1 FROM uai_recovery_fence.historical_projects LIMIT 1").fetchone():
        raise RecoveryError("historical scope inventory changed")
    if conn.execute("""SELECT 1 FROM uai_recovery_fence.historical_projects h
        LEFT JOIN uai_persistence.project_access_policies p USING (tenant_id,project_id)
        WHERE p.revision IS NULL OR p.classification<>3 OR p.permissions<>%s
        OR p.subject_types<>%s OR EXISTS (SELECT 1 FROM uai_persistence.memberships m
            WHERE (m.tenant_id,m.project_id)=(h.tenant_id,h.project_id)) LIMIT 1""",
        (_DENY,_SUBJECTS)).fetchone():
        raise RecoveryError("historical authorization fence changed")
    for table in ("agents","model_deployments","connector_credentials","applications"):
        condition="x.status='enabled'" if table=="applications" else "x.enabled=1"
        if conn.execute("SELECT 1 FROM uai_persistence."+table+
            " x JOIN uai_recovery_fence.historical_projects h USING (tenant_id,project_id)"
            " WHERE "+condition+" LIMIT 1").fetchone():
            raise RecoveryError("historical execution configuration changed")
    proc=conn.execute("""SELECT p.prosrc,p.prosecdef,p.proconfig,
        p.proowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(p.proacl,
            pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
        FROM pg_catalog.pg_proc p WHERE p.oid=
            'uai_recovery_fence.guard_historical()'::regprocedure""").fetchone()
    if not proc or (proc[0],proc[1],list(proc[2] or ()),proc[3],proc[4])!=(
            _GUARD,True,["search_path=pg_catalog"],True,True):
        raise RecoveryError("historical trigger function changed")
    triggers=conn.execute("""SELECT c.relname,t.tgname,t.tgtype,t.tgenabled,
        t.tgfoid='uai_recovery_fence.guard_historical()'::regprocedure,
        t.tgqual IS NULL,t.tgnargs,c.relowner=(SELECT oid FROM pg_catalog.pg_roles
            WHERE rolname=current_user)
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND t.tgname IN
            ('recovery_guard_row','recovery_guard_truncate')""").fetchall()
    expected={(t.split(".")[1],name,kind,"A",True,True,0,True)
              for t in scoped for name,kind in (("recovery_guard_row",31),("recovery_guard_truncate",34))}
    if {tuple(r) for r in triggers}!=expected:
        raise RecoveryError("historical replay trigger inventory changed")
    if role is not None:
        # The ordinary grant profile independently rejects privileged roles
        # and role memberships. Sidecar access is never part of that profile.
        for function,resource,privileges in (
                ("has_schema_privilege",_NAMESPACE,("USAGE","CREATE")),
                ("has_table_privilege",_NAMESPACE+".historical_projects",
                 ("SELECT","INSERT","UPDATE","DELETE","TRUNCATE","REFERENCES","TRIGGER")),
                ("has_table_privilege",_NAMESPACE+".release_receipt",
                 ("SELECT","INSERT","UPDATE","DELETE","TRUNCATE","REFERENCES","TRIGGER")),
                ("has_function_privilege",_NAMESPACE+".guard_historical()",("EXECUTE",))):
            for privilege in privileges:
                row=conn.execute("SELECT pg_catalog."+function+"(%s::name,%s::text,%s::text)",
                                 (role,resource,privilege)).fetchone()
                if not row or row[0] is not False:
                    raise RecoveryError("runtime role has recovery sidecar privileges")
    return len(scoped)


def _create_release_sidecar(conn, manifest, evidence):
    """Create the owner-only historical inventory and initial receipt."""
    conn.execute("CREATE SCHEMA uai_recovery_fence")
    conn.execute("REVOKE ALL ON SCHEMA uai_recovery_fence FROM PUBLIC")
    conn.execute("""CREATE TABLE uai_recovery_fence.historical_projects (
        tenant_id text COLLATE "C" NOT NULL,project_id text COLLATE "C" NOT NULL,
        PRIMARY KEY(tenant_id,project_id))""")
    conn.execute("""INSERT INTO uai_recovery_fence.historical_projects
        SELECT tenant_id,project_id FROM uai_persistence.projects""")
    conn.execute("""CREATE TABLE uai_recovery_fence.release_receipt (
        singleton integer PRIMARY KEY CHECK(singleton=1),
        manifest_digest text NOT NULL,operator text NOT NULL,reviewer text NOT NULL,
        hosts_digest text NOT NULL,effects_digest text NOT NULL,credentials_digest text NOT NULL)""")
    conn.execute("""INSERT INTO uai_recovery_fence.release_receipt VALUES (1,%s,%s,%s,%s,%s,%s)""",
        (manifest.digest,evidence.operator,evidence.reviewer,evidence.old_hosts_fenced,
         evidence.external_effects_reconciled,evidence.identity_and_credentials_rotated))
    conn.execute("REVOKE ALL ON ALL TABLES IN SCHEMA uai_recovery_fence FROM PUBLIC")
    conn.execute("CREATE FUNCTION uai_recovery_fence.guard_historical() RETURNS trigger "
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $guard$"+_GUARD+"$guard$")
    conn.execute("REVOKE ALL ON FUNCTION uai_recovery_fence.guard_historical() FROM PUBLIC")


def _install_guards(conn, scoped):
    """Install the fixed row and truncate barriers on reviewed relations."""
    for table in scoped:
        conn.execute("CREATE TRIGGER recovery_guard_row BEFORE INSERT OR UPDATE OR DELETE ON "+
            table+" FOR EACH ROW EXECUTE FUNCTION uai_recovery_fence.guard_historical()")
        conn.execute("CREATE TRIGGER recovery_guard_truncate BEFORE TRUNCATE ON "+
            table+" FOR EACH STATEMENT EXECUTE FUNCTION uai_recovery_fence.guard_historical()")
        for trigger in ("recovery_guard_row","recovery_guard_truncate"):
            conn.execute("ALTER TABLE "+table+" ENABLE ALWAYS TRIGGER "+trigger)


def arm_release(restored, reference, manifest, backup_key, evidence, *,
                isolated=False, consent=False, max_rows=100000):
    """Install permanent historical-scope barriers on an isolated v18 restore.

    Requires a freshly captured authenticated post-quarantine manifest,
    clean reference reconciliation and explicit independent attestations.
    New projects may be provisioned later; no old project can be reopened.
    Does not grant CONNECT, provision roles, or call external systems.
    """
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or isolated is not True or consent is not True
            or restored.target.database==reference.target.database
            or not isinstance(manifest,RecoveryManifest) or manifest.version!=18
            or not isinstance(evidence,ReleaseEvidence)):
        raise ValueError("isolated reconciled v18 restore, evidence and explicit consent required")
    _, key=_keys(backup_key)
    try:
        if not reconcile(restored,reference,isolated=True)["reconciled"]:
            raise RecoveryError("recovery reconciliation has outstanding drift")
        verify_manifest(restored,manifest,key=key,max_rows=max_rows)
        with restored.transaction() as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _check_isolated_connection(conn,manifest.server_major,require_empty=False)
            if SchemaMigrator._ledger(conn)!=18:
                raise RecoveryError("release schema changed")
            _verify_fence(conn)
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(_NAMESPACE,)).fetchone()[0] is not None:
                raise RecoveryError("release gate already exists; inspect offline")
            _create_release_sidecar(conn, manifest, evidence)
            _install_guards(conn, _SCOPED)
            count=_verify_release_gate(conn)
        with restored.transaction(read_only=True) as conn:
            _check_isolated_connection(conn,manifest.server_major,require_empty=False)
            if _verify_release_gate(conn)!=count:
                raise RecoveryError("release gate postcommit verification failed")
        return {"gate_armed":True,"historical_projects_released":False,
                "guarded_tables":count,"new_project_grants_eligible":True,
                "connect_granted":False,"production_activated":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("release gate failed or outcome unknown; keep target isolated") from None
