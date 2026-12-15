"""Explicit second stage of v19 promotion. No historical scope release."""
from dataclasses import dataclass
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .postgres_persistence import PostgresDatabase, LOCK_KEY
from .postgres_recovery_acceptance import Approval
from .postgres_recovery_readiness import _digest, _utc
from .postgres_recovery_release import _GUARD
from .postgres_recovery_reconciliation import _ACL, _bounded
from .postgres_v19_fence_candidate import _SCOPED_V19, _verify_candidate_gate
from .postgres_v19_fenced_archive import _v3_keys
from .postgres_v19_promotion import (
    PromotionPolicy, _canonical, _verify_target, _check_receipt,
)
from .recovery import RecoveryError

_NS="uai_recovery_activation"
# The only runtime-visible interface. The session identity cannot be supplied
# by a caller. Receipt metadata and historical data are never returned.
_CHECK="""SELECT EXISTS (
    SELECT 1 FROM uai_recovery_activation.receipt r
    JOIN uai_recovery_promotion.prepared p ON p.singleton=r.singleton
    JOIN uai_recovery_fence.release_receipt f ON f.singleton=r.singleton
    WHERE r.singleton=1 AND r.activation_digest=$2
      AND r.profiles->>$1=session_user::text
      AND r.target_database=pg_catalog.current_database()
      AND r.policy_digest=p.policy_digest AND r.prepared_approval=p.approval_digest
      AND r.release_receipt=p.release_receipt AND r.release_receipt=f.manifest_digest
      AND f.schema_version=19
      AND pg_catalog.to_regnamespace('uai_recovery_hold') IS NULL
)"""


@dataclass(frozen=True)
class ActivationPolicy:
    promotion: PromotionPolicy
    prepared_approval: str
    challenge: str

    def __post_init__(self):
        if type(self.promotion) is not PromotionPolicy:
            raise ValueError("trusted promotion policy required")
        _digest(self.prepared_approval)
        _digest(self.challenge)
        if self.challenge==self.promotion.challenge:
            raise ValueError("distinct activation challenge required")

    def fingerprint(self):
        return hashlib.sha256(_canonical({"promotion":self.promotion.fingerprint(),
            "prepared_approval":self.prepared_approval,"challenge":self.challenge})).hexdigest()


def activation_payload(policy,role,*,signed_at):
    if type(policy) is not ActivationPolicy or role not in ("operator","reviewer"):
        raise ValueError("trusted activation policy required")
    when=_utc(signed_at)
    if not policy.promotion.valid_from<=when<=policy.promotion.valid_until:
        raise RecoveryError("activation signing window invalid")
    return b"uai-v19-recovery-connect-v1\0"+_canonical({"policy":policy.fingerprint(),
        "role":role,"signed_at":when.isoformat()})


def _verify_signatures(policy,approvals,now):
    p=policy.promotion
    now=_utc(now)
    if (not p.valid_from<=now<=p.valid_until or type(approvals) is not tuple or len(approvals)!=2
            or any(type(a) is not Approval for a in approvals)):
        raise RecoveryError("two current activation approvals required")
    by_role={a.role:a for a in approvals}
    if set(by_role)!={"operator","reviewer"} or not (
            p.valid_from<=by_role["operator"].signed_at<=by_role["reviewer"].signed_at<=now):
        raise RecoveryError("activation approval sequence invalid")
    for role,key in (("operator",p.operator_key),("reviewer",p.reviewer_key)):
        a=by_role[role]
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(a.signature,
                activation_payload(policy,role,signed_at=a.signed_at))
        except (InvalidSignature,ValueError):
            raise RecoveryError("activation signature invalid") from None
    return hashlib.sha256(_canonical({role:hashlib.sha256(a.signature).hexdigest()
        for role,a in by_role.items()})).hexdigest()


def _catalog(conn):
    # Compare exact historical trigger definition and owner even as a runtime
    # role, without granting access to the protected sidecar tables.
    row=conn.execute("""SELECT p.prosrc,p.prosecdef,p.proconfig,
        p.proowner=d.datdba
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        CROSS JOIN pg_catalog.pg_database d
        WHERE n.nspname='uai_recovery_fence' AND p.proname='guard_historical' AND p.pronargs=0
        AND d.datname=pg_catalog.current_database()""").fetchone()
    if not row or (row[0],row[1],list(row[2] or ()),row[3])!=(
            _GUARD,True,["search_path=pg_catalog"],True):
        raise RecoveryError("historical recovery guard drift")
    rows=conn.execute("""SELECT c.relname,t.tgname,t.tgtype,t.tgenabled,
        EXISTS (SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace pn ON pn.oid=p.pronamespace
            WHERE p.oid=t.tgfoid AND pn.nspname='uai_recovery_fence' AND p.proname='guard_historical' AND p.pronargs=0),
        t.tgqual IS NULL,t.tgnargs,c.relowner=d.datdba
        FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN pg_catalog.pg_database d
        WHERE d.datname=pg_catalog.current_database() AND n.nspname='uai_persistence'
        AND t.tgname IN ('recovery_guard_row','recovery_guard_truncate')""").fetchall()
    expected={(t.split(".")[1],name,kind,"A",True,True,0,True)
        for t in _SCOPED_V19 for name,kind in (("recovery_guard_row",31),("recovery_guard_truncate",34))}
    if {tuple(r) for r in rows}!=expected:
        raise RecoveryError("historical trigger inventory drift")


def _function(conn):
    row=conn.execute("""SELECT p.prosrc,p.prosecdef,p.proconfig,p.proowner=d.datdba,
        p.prorettype='bool'::regtype,p.provolatile,l.lanname
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
        CROSS JOIN pg_catalog.pg_database d
        WHERE d.datname=pg_catalog.current_database()
        AND p.oid=pg_catalog.to_regprocedure('uai_recovery_activation.authorized(text,text)')""").fetchone()
    if not row or (row[0],row[1],list(row[2] or ()),*row[3:])!=(
            _CHECK,True,["search_path=pg_catalog"],True,True,"s","sql"):
        raise RecoveryError("recovered runtime authorization function drift")


def verify_recovered_runtime(conn,profile,role,digest):
    _digest(digest)
    if conn.execute("SELECT session_user,current_user").fetchone()!=(role,role):
        raise RecoveryError("recovered runtime identity mismatch")
    if conn.execute("SELECT pg_catalog.to_regnamespace('uai_recovery_hold')").fetchone()!=(None,):
        raise RecoveryError("offline recovery hold")
    _function(conn)
    _catalog(conn)
    if conn.execute("SELECT uai_recovery_activation.authorized(%s,%s)",(profile,digest)).fetchone()!=(True,):
        raise RecoveryError("recovered runtime not authorized")


def _owner_check(conn,policy,approval_digest):
    p=policy.promotion
    _function(conn)
    _catalog(conn)
    rows=conn.execute("""SELECT activation_digest,approval_digest,policy_digest,prepared_approval,
        release_receipt,target_database,profiles FROM uai_recovery_activation.receipt""").fetchall()
    if rows!=[(policy.fingerprint(),approval_digest,p.fingerprint(),policy.prepared_approval,
              p.release_receipt,p.target.database,dict(p.profiles))]:
        raise RecoveryError("activation receipt mismatch")
    _check_receipt(conn,p,policy.prepared_approval)
    _inventory(conn,p.profiles)


def _check_platform_acl(conn,profiles):
    approved={"role:"+role for _,role in profiles}
    if any(not row[2] or row[4]!="owner" or
           (row[3].startswith("role:") and row[3] not in approved)
           for row in _bounded(conn,_ACL)):
        raise RecoveryError("unexpected platform grant or ownership drift")


def _inventory(conn,profiles,*,isolated=False):
    _check_platform_acl(conn,profiles)
    inventory=conn.execute("""SELECT 'schema',n.nspname,n.nspowner=d.datdba
        FROM pg_catalog.pg_namespace n CROSS JOIN pg_catalog.pg_database d
        WHERE n.nspname='uai_recovery_activation' AND d.datname=pg_catalog.current_database()
        UNION ALL SELECT 'relation',c.relname,c.relowner=d.datdba
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN pg_catalog.pg_database d WHERE n.nspname='uai_recovery_activation'
        AND d.datname=pg_catalog.current_database() AND c.relkind IN ('r','p','v','m','f','S')
        UNION ALL SELECT 'routine',p.proname,p.proowner=d.datdba
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        CROSS JOIN pg_catalog.pg_database d WHERE n.nspname='uai_recovery_activation'
        AND d.datname=pg_catalog.current_database()""").fetchall()
    if set(inventory)!={("schema","uai_recovery_activation",True),
            ("relation","receipt",True),("routine","authorized",True)} or len(inventory)!=3:
        raise RecoveryError("activation sidecar inventory mismatch")
    # The receipt is owner-only. The only extra runtime authority is USAGE
    # of this namespace and EXECUTE on the exact boolean function.
    acl=conn.execute("""WITH objects AS (
        SELECT 'schema' AS kind,n.nspowner AS owner,
          coalesce(n.nspacl,pg_catalog.acldefault('n',n.nspowner)) AS acl
          FROM pg_catalog.pg_namespace n WHERE n.nspname='uai_recovery_activation'
        UNION ALL SELECT 'table',c.relowner,coalesce(c.relacl,pg_catalog.acldefault('r',c.relowner))
          FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
          WHERE n.nspname='uai_recovery_activation' AND c.relkind IN ('r','p','v','m','f','S')
        UNION ALL SELECT 'function',p.proowner,coalesce(p.proacl,pg_catalog.acldefault('f',p.proowner))
          FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          WHERE n.nspname='uai_recovery_activation')
        SELECT o.kind,pg_catalog.pg_get_userbyid(a.grantee),a.privilege_type,a.is_grantable,
          a.grantor=o.owner FROM objects o CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) a
        WHERE a.grantee<>o.owner""").fetchall()
    expected={(kind,role,priv,False,True) for _,role in profiles
        for kind,priv in (("schema","USAGE"),("function","EXECUTE"))}
    if set(acl)!=expected or conn.execute("""SELECT 1 FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
        WHERE n.nspname='uai_recovery_activation' AND a.attnum>0 AND acl.grantee<>c.relowner LIMIT 1""").fetchone():
        raise RecoveryError("activation receipt ACL mismatch")
    # Exact direct CONNECT inventory: owner and approved roles only, never PUBLIC.
    rows=conn.execute("""SELECT pg_catalog.pg_get_userbyid(a.grantee),a.is_grantable
        FROM pg_catalog.pg_database d CROSS JOIN LATERAL pg_catalog.aclexplode(
          coalesce(d.datacl,pg_catalog.acldefault('d',d.datdba))) a
        WHERE d.datname=pg_catalog.current_database() AND a.privilege_type='CONNECT'
          AND a.grantee<>d.datdba""").fetchall()
    if set(rows)!=(set() if isolated else {(role,False) for _,role in profiles}):
        raise RecoveryError("activation CONNECT inventory mismatch")
    for name,role in profiles:
        _verify_candidate_gate(conn,role=role)


def verify_recovered_owner(conn,digest,requested,*,isolated=False):
    """Separate owner preflight checks durable activation and all approved grants."""
    from .native_deployment import _PROFILES
    from .postgres_persistence import PostgresTarget
    _digest(digest)
    _function(conn)
    _catalog(conn)
    rows=conn.execute("""SELECT activation_digest,policy_digest,prepared_approval,
        release_receipt,target_database,profiles FROM uai_recovery_activation.receipt""").fetchall()
    if len(rows)!=1:
        raise RecoveryError("activation receipt missing")
    actual,policy,approval,release,target,profiles=rows[0]
    if actual!=digest or conn.execute("SELECT pg_catalog.current_database()").fetchone()!=(target,):
        raise RecoveryError("activation target mismatch")
    for value in (policy,approval,release):
        _digest(value)
    if (type(profiles) is not dict or not profiles or not set(profiles)<=set(_PROFILES)
            or len(set(profiles.values()))!=len(profiles)
            or any(profiles.get(name)!=role for name,role in requested.items())):
        raise RecoveryError("activation role inventory mismatch")
    for role in profiles.values():
        PostgresTarget(target,role)
    if conn.execute("""SELECT policy_digest,approval_digest,release_receipt
            FROM uai_recovery_promotion.prepared WHERE singleton=1""").fetchall()!=[(policy,approval,release)]:
        raise RecoveryError("prepared promotion receipt mismatch")
    if conn.execute("""SELECT manifest_digest FROM uai_recovery_fence.release_receipt
            WHERE singleton=1 AND schema_version=19""").fetchall()!=[(release,)]:
        raise RecoveryError("activation release receipt mismatch")
    _inventory(conn,tuple(sorted(profiles.items())),isolated=isolated)


def activate_runtime_connections(database,policy,approvals,key,*,now,isolated=False,consent=False,max_rows=100000):
    """Grant exact signed CONNECT inventory once, under verified offline conditions.

    No listener startup. A failed postcommit check is ambiguous: fence the
    target externally and inspect; do not retry automatically.
    """
    if (not isinstance(database,PostgresDatabase) or type(policy) is not ActivationPolicy
            or database.target!=policy.promotion.target or isolated is not True or consent is not True
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("trusted isolated prepared target and explicit consent required")
    from .native_deployment import _PROFILES
    p=policy.promotion
    approval_digest=_verify_signatures(policy,approvals,now)
    _,platform_key,fence_key=_v3_keys(key)
    try:
        with database.transaction(migration=True) as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _verify_target(conn,p,platform_key,fence_key,max_rows)
            _check_receipt(conn,p,policy.prepared_approval)
            _check_platform_acl(conn,p.profiles)
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(_NS,)).fetchone()!=(None,):
                raise RecoveryError("activation already exists; inspect offline")
            for name,role in p.profiles:
                if _PROFILES[name](database,role)._inspect(conn,version=19):
                    raise RecoveryError("prepared runtime grants incomplete")
                _verify_candidate_gate(conn,role=role)
            conn.execute("CREATE SCHEMA uai_recovery_activation")
            conn.execute("REVOKE ALL ON SCHEMA uai_recovery_activation FROM PUBLIC")
            conn.execute("""CREATE TABLE uai_recovery_activation.receipt(
                singleton integer PRIMARY KEY CHECK(singleton=1),activation_digest text NOT NULL,
                approval_digest text NOT NULL,policy_digest text NOT NULL,prepared_approval text NOT NULL,
                release_receipt text NOT NULL,target_database text NOT NULL,profiles jsonb NOT NULL)""")
            conn.execute("REVOKE ALL ON TABLE uai_recovery_activation.receipt FROM PUBLIC")
            conn.execute("INSERT INTO uai_recovery_activation.receipt VALUES (1,%s,%s,%s,%s,%s,%s,%s::jsonb)",
                (policy.fingerprint(),approval_digest,p.fingerprint(),policy.prepared_approval,
                 p.release_receipt,p.target.database,_canonical(dict(p.profiles)).decode("ascii")))
            conn.execute("CREATE FUNCTION uai_recovery_activation.authorized(text,text) RETURNS boolean "
                "LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $check$"+_CHECK+"$check$")
            conn.execute("REVOKE ALL ON FUNCTION uai_recovery_activation.authorized(text,text) FROM PUBLIC")
            for _,role in p.profiles:
                quoted='"'+role+'"'
                conn.execute("GRANT USAGE ON SCHEMA uai_recovery_activation TO "+quoted)
                conn.execute("GRANT EXECUTE ON FUNCTION uai_recovery_activation.authorized(text,text) TO "+quoted)
                conn.execute('GRANT CONNECT ON DATABASE "'+p.target.database+'" TO '+quoted)
            _owner_check(conn,policy,approval_digest)
        with database.transaction(read_only=True) as conn:
            p.endpoint.check(conn)
            _owner_check(conn,policy,approval_digest)
            for name,role in p.profiles:
                if _PROFILES[name](database,role)._inspect(conn,version=19):
                    raise RecoveryError("activated grants incomplete")
        return {"connect_granted":True,"postcommit_verified":True,
            "activation_digest":policy.fingerprint(),"profiles":[n for n,_ in p.profiles],
            "historical_projects_released":False,"production_activated":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("runtime activation failed or outcome unknown; externally fence target") from None
