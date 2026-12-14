"""Read-only recovery reconciliation against an independently migrated reference.

No grant, sequence mutation, repair, release or execution authority.
Both databases must remain independently isolated and operator-controlled.
"""
import hashlib
import json

from .postgres_backup import _check_isolated_connection
from .postgres_persistence import PostgresDatabase, SchemaMigrator
from .postgres_recovery_quarantine import _verify_fence
from .recovery import RecoveryError

# Compare stable names and definitions, not database-local OIDs or data.
_SCHEMA = {
    "relations": """SELECT c.relname,c.relkind,c.relpersistence,c.relrowsecurity,
        c.relforcerowsecurity,c.relreplident,c.relowner=(SELECT oid FROM pg_catalog.pg_roles
        WHERE rolname=current_user),c.reloptions::text
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')""",
    "columns": """SELECT c.relname,a.attnum,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),
        a.attnotnull,a.attidentity,a.attgenerated,
        coalesce(coll.collname,''),pg_catalog.pg_get_expr(d.adbin,d.adrelid),
        a.attisdropped
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        LEFT JOIN pg_catalog.pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
        LEFT JOIN pg_catalog.pg_collation coll ON coll.oid=a.attcollation
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f')
        AND a.attnum>0""",
    "constraints": """SELECT c.relname,k.conname,k.contype,k.convalidated,k.condeferrable,
        k.condeferred,pg_catalog.pg_get_constraintdef(k.oid)
        FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='uai_persistence'""",
    "indexes": """SELECT c.relname,i.relname,x.indisvalid,x.indisready,x.indislive,
        pg_catalog.pg_get_indexdef(i.oid)
        FROM pg_catalog.pg_index x JOIN pg_catalog.pg_class c ON c.oid=x.indrelid
        JOIN pg_catalog.pg_class i ON i.oid=x.indexrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='uai_persistence'""",
    "triggers": """SELECT c.relname,t.tgname,t.tgenabled,pg_catalog.pg_get_triggerdef(t.oid)
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND NOT t.tgisinternal""",
    "routines": """SELECT p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),
        p.prokind,p.proowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        p.prosecdef,p.proleakproof,p.provolatile,p.proparallel,p.proconfig::text,
        CASE WHEN p.prokind IN ('f','p') THEN pg_catalog.pg_get_functiondef(p.oid) ELSE NULL END
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='uai_persistence'""",
    "types": """SELECT t.typname,t.typtype,t.typcategory,t.typnotnull,t.typdefault,
        t.typowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
        FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
        WHERE n.nspname='uai_persistence'""",
    "extensions": """SELECT e.extname,e.extversion,e.extrelocatable,
        e.extowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user)
        FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
        WHERE n.nspname='uai_persistence'""",
    "policies": """SELECT c.relname,p.polname,p.polcmd,p.polpermissive,
        ARRAY(SELECT CASE WHEN r=0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(r) END
            FROM unnest(p.polroles) r ORDER BY 1)::text,
        pg_catalog.pg_get_expr(p.polqual,p.polrelid),
        pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid)
        FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='uai_persistence'""",
    "sequences": """SELECT c.relname,pg_catalog.format_type(s.seqtypid,NULL),s.seqstart,
        s.seqincrement,s.seqmax,s.seqmin,s.seqcache,s.seqcycle
        FROM pg_catalog.pg_sequence s JOIN pg_catalog.pg_class c ON c.oid=s.seqrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='uai_persistence'""",
    "sequence_ownership": """SELECT s.relname,t.relname,a.attname,d.deptype
        FROM pg_catalog.pg_depend d JOIN pg_catalog.pg_class s ON s.oid=d.objid
        JOIN pg_catalog.pg_class t ON t.oid=d.refobjid
        JOIN pg_catalog.pg_attribute a ON (a.attrelid,a.attnum)=(t.oid,d.refobjsubid)
        JOIN pg_catalog.pg_namespace n ON n.oid=s.relnamespace
        WHERE n.nspname='uai_persistence' AND s.relkind='S'
        AND d.classid='pg_catalog.pg_class'::regclass AND d.refclassid='pg_catalog.pg_class'::regclass
        AND d.deptype IN ('a','i')""",
}

# Normalize owner names only; PUBLIC and all nonowner grantees remain distinct.
# Effective default ACLs matter even when pg_dump --no-privileges omitted grants.
_ACL = """WITH objects AS (
    SELECT 'schema' AS kind,n.nspname AS name,n.nspowner AS owner,
        coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner)) AS acl
        FROM pg_catalog.pg_namespace n WHERE n.nspname='uai_persistence'
    UNION ALL SELECT 'relation',c.relname,c.relowner,
        coalesce(c.relacl,pg_catalog.acldefault(
            CASE WHEN c.relkind='S' THEN 's'::"char" ELSE 'r'::"char" END,c.relowner))
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND c.relkind IN ('r','p','v','m','f','S')
    UNION ALL SELECT 'column',c.relname||'.'||a.attname,c.relowner,a.attacl
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='uai_persistence' AND a.attnum>0 AND a.attacl IS NOT NULL
    UNION ALL SELECT 'routine',p.proname||'('||pg_catalog.pg_get_function_identity_arguments(p.oid)||')',
        p.proowner,coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='uai_persistence'
    UNION ALL SELECT 'type',t.typname,t.typowner,coalesce(t.typacl,pg_catalog.acldefault('T',t.typowner))
        FROM pg_catalog.pg_type t JOIN pg_catalog.pg_namespace n ON n.oid=t.typnamespace
        WHERE n.nspname='uai_persistence'
    UNION ALL SELECT 'database','current',d.datdba,
        coalesce(d.datacl,pg_catalog.acldefault('d',d.datdba))
        FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()
    UNION ALL SELECT 'default',coalesce(n.nspname,'global')||':'||d.defaclobjtype::text,
        d.defaclrole,d.defaclacl FROM pg_catalog.pg_default_acl d
        LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace
        WHERE n.nspname='uai_persistence' OR d.defaclnamespace=0
)
SELECT o.kind,o.name,o.owner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
    CASE WHEN a.grantee=0 THEN 'public' WHEN a.grantee=o.owner THEN 'owner' ELSE
        'role:'||pg_catalog.pg_get_userbyid(a.grantee) END,
    CASE WHEN a.grantor=o.owner THEN 'owner' ELSE 'role:'||pg_catalog.pg_get_userbyid(a.grantor) END,
    a.privilege_type,a.is_grantable
    FROM objects o CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) a"""


def _fingerprint(rows):
    encoded=sorted(json.dumps(list(row),ensure_ascii=False,separators=(",",":")) for row in rows)
    return hashlib.sha256(json.dumps(encoded,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()


# PostgreSQL's dump/reparse cycle flattens this reviewed CHECK's nested
# AND tree. Only these two exact deparsed forms of this specific constraint
# are equivalent; all other definitions and catalog flags stay verbatim.
_VECTOR_CHECK_NESTED = (
    "CHECK ((((uai_persistence.vector_dims(embedding) >= 1) AND "
    "(uai_persistence.vector_dims(embedding) <= 4096)) AND "
    "(uai_persistence.vector_norm(embedding) > (0)::double precision)))"
)
_VECTOR_CHECK_FLAT = (
    "CHECK (((uai_persistence.vector_dims(embedding) >= 1) AND "
    "(uai_persistence.vector_dims(embedding) <= 4096) AND "
    "(uai_persistence.vector_norm(embedding) > (0)::double precision)))"
)


def _schema_fingerprint(category, rows):
    if category == "constraints":
        rows = [
            (*row[:-1], _VECTOR_CHECK_FLAT)
            if tuple(row[:3]) == ("knowledge_vectors", "knowledge_vectors_embedding_check", "c")
            and row[-1] == _VECTOR_CHECK_NESTED
            else row
            for row in rows
        ]
    return _fingerprint(rows)


def _bounded(conn,query):
    rows=conn.execute("SELECT * FROM ("+query+") AS inventory LIMIT 20001").fetchall()
    if len(rows)>20000:
        raise RecoveryError("catalog inventory exceeds bound")
    return rows


def _snapshot(database, *, reference):
    with database.transaction(read_only=True) as conn:
        major=conn.info.server_version//10000
        _check_isolated_connection(conn,major,require_empty=False)
        if SchemaMigrator._ledger(conn)!=18:
            raise RecoveryError("version-18 reference and restored database required")
        return _snapshot_connection(conn, reference=reference, major=major)


def _snapshot_connection(conn, *, reference, major):
    """Compare catalog inventory after the caller verifies the schema version."""
    conn.execute("SET LOCAL row_security = off")
    if reference:
        if conn.execute("SELECT 1 FROM uai_persistence.projects LIMIT 1").fetchone():
            raise RecoveryError("reference must be independently migrated and empty")
    else:
        _verify_fence(conn)
    schema={name:_schema_fingerprint(name,_bounded(conn,sql)) for name,sql in _SCHEMA.items()}
    acl=_bounded(conn,_ACL)
    # Never expose raw catalog definitions or role names in the report.
    privileges={kind:_fingerprint([r for r in acl if r[0]==kind])
                for kind in ("schema","relation","column","routine","type","database","default")}
    nonowner_grants=sum(1 for r in acl if r[3].startswith("role:") or r[4].startswith("role:") or not r[2])
    config=conn.execute("""SELECT s.seqincrement,s.seqmax,s.seqmin,s.seqcycle
        FROM pg_catalog.pg_sequence s WHERE s.seqrelid=
        'uai_persistence.audit_events_seq_seq'::regclass""").fetchone()
    last,called=conn.execute("SELECT last_value,is_called FROM uai_persistence.audit_events_seq_seq").fetchone()
    greatest=conn.execute("SELECT coalesce(max(seq),0) FROM uai_persistence.audit_events").fetchone()[0]
    if (not config or config[0]!=1 or config[2]!=1 or config[3]
            or type(last) is not int or type(called) is not bool or type(greatest) is not int):
        raise RecoveryError("unsupported audit sequence configuration")
    next_value=last+int(called)
    sequence_safe=1<=next_value<=config[1] and next_value>greatest
    return {"major":major,"schema":schema,"privileges":privileges,
            "nonowner_grants":nonowner_grants,"sequence_safe":sequence_safe,
            "sequence_next":next_value,"sequence_minimum":greatest+1,
            "sequence_exhausted":greatest>=config[1] or next_value>config[1]}


def reconcile(restored, reference, *, isolated=False):
    """Compare quarantined v18 target to independently migrated empty v18 reference.

    Report mismatches without automatically changing any object or privilege.
    This is a bounded catalog comparison, not proof of physical or external state.
    """
    if (not isinstance(restored,PostgresDatabase) or not isinstance(reference,PostgresDatabase)
            or isolated is not True or restored.target.database==reference.target.database):
        raise ValueError("distinct trusted isolated target and reference required")
    try:
        expected=_snapshot(reference,reference=True)
        actual=_snapshot(restored,reference=False)
        if actual["major"]!=expected["major"]:
            raise RecoveryError("reference PostgreSQL major version mismatch")
        if expected["nonowner_grants"] or not expected["sequence_safe"]:
            raise RecoveryError("reference has unexpected grants or unsafe sequence")
        schema_drift=sorted(k for k,v in expected["schema"].items() if actual["schema"][k]!=v)
        privilege_drift=sorted(k for k,v in expected["privileges"].items() if actual["privileges"][k]!=v)
        return {"schema_drift":schema_drift,"privilege_drift":privilege_drift,
                "unexpected_nonowner_grants":actual["nonowner_grants"],
                "sequence_safe":actual["sequence_safe"],
                "sequence_next":actual["sequence_next"],
                "sequence_minimum":actual["sequence_minimum"],
                "sequence_exhausted":actual["sequence_exhausted"],
                "reconciled":not (schema_drift or privilege_drift or actual["nonowner_grants"]
                                  or not actual["sequence_safe"]),
                "activation_allowed":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("PostgreSQL recovery reconciliation failed; keep target isolated") from None
