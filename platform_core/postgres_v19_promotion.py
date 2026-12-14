"""Offline first stage of recovered v19 promotion; never grants CONNECT or starts services."""
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .native_deployment import NativeEndpoint, _PROFILES
from .postgres_backup import _check_isolated_connection
from .postgres_fence_backup import FenceManifest
from .postgres_held_recovery_release import _verify_all_scopes_fenced
from .postgres_persistence import PostgresDatabase, PostgresTarget, LOCK_KEY
from .postgres_recovery_acceptance import Approval
from .postgres_recovery_readiness import _actor, _digest, _utc
from .postgres_recovery_reconciliation import _ACL, _bounded
from .postgres_recovery_verification import RecoveryManifest
from .postgres_v19_fence_candidate import _verify_candidate_gate
from .postgres_v19_fenced_archive import _v3_keys, _snapshot, _assert_manifest
from .recovery import RecoveryError

_NAMESPACE="uai_recovery_promotion"


def _canonical(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode("ascii")


@dataclass(frozen=True)
class PromotionPolicy:
    """Trusted out-of-band authorization, never loaded from an untrusted package."""
    target: PostgresTarget
    endpoint: NativeEndpoint
    manifest: FenceManifest
    release_receipt: str
    challenge: str
    profiles: tuple
    operator: str
    operator_key: bytes
    reviewer: str
    reviewer_key: bytes
    valid_from: object
    valid_until: object

    def __post_init__(self):
        if (type(self.target) is not PostgresTarget or type(self.endpoint) is not NativeEndpoint
                or type(self.manifest) is not FenceManifest
                or type(self.manifest.platform) is not RecoveryManifest
                or type(self.manifest.platform.version) is not int or self.manifest.platform.version!=19
                or type(self.manifest.platform.server_major) is not int):
            raise ValueError("explicit v19 target and release manifest required")
        for value in (self.manifest.platform.digest,self.manifest.fence_digest,
                      self.release_receipt,self.challenge):
            _digest(value)
        if type(self.profiles) is not tuple or not 1<=len(self.profiles)<=len(_PROFILES):
            raise ValueError("bounded reviewed role inventory required")
        for pair in self.profiles:
            if type(pair) is not tuple or len(pair)!=2 or pair[0] not in _PROFILES:
                raise ValueError("unknown native profile")
            PostgresTarget(self.target.database,pair[1])
        names,roles=zip(*self.profiles)
        if (len(set(names))!=len(names) or len(set(roles))!=len(roles)
                or self.target.role in roles or self.profiles!=tuple(sorted(self.profiles))):
            raise ValueError("sorted distinct native role inventory required")
        _actor(self.operator)
        _actor(self.reviewer)
        if self.operator.casefold()==self.reviewer.casefold():
            raise ValueError("independent promotion reviewer required")
        for key in (self.operator_key,self.reviewer_key):
            if type(key) is not bytes or len(key)!=32:
                raise ValueError("raw Ed25519 public key required")
            Ed25519PublicKey.from_public_bytes(key)
        if self.operator_key==self.reviewer_key:
            raise ValueError("independent signing keys required")
        start,end=_utc(self.valid_from),_utc(self.valid_until)
        if not timedelta(0)<end-start<=timedelta(days=1):
            raise ValueError("bounded promotion authorization window required")
        object.__setattr__(self,"valid_from",start)
        object.__setattr__(self,"valid_until",end)

    def fingerprint(self):
        return hashlib.sha256(_canonical({"version":19,"target":self.target.database,
            "owner":self.target.role,"host":self.endpoint.host,"port":self.endpoint.port,
            "major":self.manifest.platform.server_major,"platform":self.manifest.platform.digest,
            "fence":self.manifest.fence_digest,"release":self.release_receipt,
            "challenge":self.challenge,"profiles":self.profiles,"operator":self.operator,
            "operator_key":self.operator_key.hex(),"reviewer":self.reviewer,
            "reviewer_key":self.reviewer_key.hex(),"from":self.valid_from.isoformat(),
            "until":self.valid_until.isoformat()})).hexdigest()


def promotion_payload(policy,role,*,signed_at):
    if type(policy) is not PromotionPolicy or role not in ("operator","reviewer"):
        raise ValueError("trusted policy and signer role required")
    signed_at=_utc(signed_at)
    if not policy.valid_from<=signed_at<=policy.valid_until:
        raise RecoveryError("promotion signature outside authorization window")
    return b"uai-v19-recovery-promotion-v1\0"+_canonical({
        "policy":policy.fingerprint(),"role":role,"signed_at":signed_at.isoformat()})


def _verify_approvals(policy,approvals,now):
    now=_utc(now)
    if (not policy.valid_from<=now<=policy.valid_until or type(approvals) is not tuple
            or len(approvals)!=2 or any(type(a) is not Approval for a in approvals)):
        raise RecoveryError("two current independent promotion approvals required")
    by_role={a.role:a for a in approvals}
    if set(by_role)!={"operator","reviewer"} or not (
            policy.valid_from<=by_role["operator"].signed_at<=by_role["reviewer"].signed_at<=now):
        raise RecoveryError("invalid promotion approval sequence")
    for role,key in (("operator",policy.operator_key),("reviewer",policy.reviewer_key)):
        approval=by_role[role]
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(approval.signature,
                promotion_payload(policy,role,signed_at=approval.signed_at))
        except (InvalidSignature,ValueError):
            raise RecoveryError("promotion approval signature invalid") from None
    return hashlib.sha256(_canonical({role:hashlib.sha256(a.signature).hexdigest()
        for role,a in by_role.items()})).hexdigest()


def _verify_target(conn,policy,platform_key,fence_key,max_rows):
    policy.endpoint.check(conn)
    _check_isolated_connection(conn,policy.manifest.platform.server_major,require_empty=False)
    if conn.execute("SELECT session_user,current_user").fetchone()!=(policy.target.role,policy.target.role):
        raise RecoveryError("promotion owner identity mismatch")
    _assert_manifest(_snapshot(conn,platform_key,fence_key,held=False,max_rows=max_rows),
                     policy.manifest)
    if conn.execute("""SELECT manifest_digest FROM uai_recovery_fence.release_receipt
            WHERE singleton=1 AND schema_version=19""").fetchone()!=(policy.release_receipt,):
        raise RecoveryError("promotion release receipt mismatch")
    _verify_all_scopes_fenced(conn,max_rows)


def _check_receipt(conn,policy,approval_digest):
    owner=conn.execute("""SELECT n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(n.nspacl,
        pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner)
        FROM pg_catalog.pg_namespace n WHERE n.nspname=%s""",(_NAMESPACE,)).fetchone()
    relations=conn.execute("""SELECT c.relname,c.relkind,
        c.relowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        NOT EXISTS (SELECT 1 FROM pg_catalog.aclexplode(coalesce(c.relacl,
        pg_catalog.acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname=%s AND c.relkind IN ('r','p','v','m','f','S')""",(_NAMESPACE,)).fetchall()
    if owner!=(True,True) or relations!=[("prepared","r",True,True)]:
        raise RecoveryError("promotion receipt inventory or ACL mismatch")
    if conn.execute("""SELECT 1 FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid=a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
        WHERE n.nspname=%s AND a.attnum>0 AND acl.grantee<>c.relowner LIMIT 1""",
        (_NAMESPACE,)).fetchone():
        raise RecoveryError("promotion receipt column ACL mismatch")
    rows=conn.execute("""SELECT policy_digest,approval_digest,challenge,release_receipt
        FROM uai_recovery_promotion.prepared""").fetchall()
    if rows!=[(policy.fingerprint(),approval_digest,policy.challenge,policy.release_receipt)]:
        raise RecoveryError("promotion receipt mismatch")


def prepare_runtime_grants(database,policy,approvals,key,*,now,isolated=False,consent=False,max_rows=100000):
    """Atomically prepare approved object grants, consume the challenge on this target.

    The independent signatures attest the policy; they do not authenticate external
    facts. No role creation, CONNECT, runtime readiness authorization or retry.
    """
    if (not isinstance(database,PostgresDatabase) or type(policy) is not PromotionPolicy
            or database.target!=policy.target or isolated is not True or consent is not True
            or type(max_rows) is not int or not 1<=max_rows<=1000000):
        raise ValueError("trusted isolated target, policy and explicit consent required")
    approval_digest=_verify_approvals(policy,approvals,now)
    _,platform_key,fence_key=_v3_keys(key)
    try:
        with database.transaction(migration=True) as conn:
            conn.execute("SELECT pg_catalog.pg_advisory_xact_lock(%s)",(LOCK_KEY,))
            _verify_target(conn,policy,platform_key,fence_key,max_rows)
            if conn.execute("SELECT pg_catalog.to_regnamespace(%s)",(_NAMESPACE,)).fetchone()!=(None,):
                raise RecoveryError("promotion already prepared; inspect offline")
            if any(r[3].startswith("role:") or r[4].startswith("role:") or not r[2]
                   for r in _bounded(conn,_ACL)):
                raise RecoveryError("unexpected preexisting nonowner grants")
            plans=[]
            for name,role in policy.profiles:
                _verify_candidate_gate(conn,role=role)
                profile=_PROFILES[name](database,role)
                plans.append((profile,profile._inspect(conn,version=19)))
            conn.execute("CREATE SCHEMA uai_recovery_promotion")
            conn.execute("REVOKE ALL ON SCHEMA uai_recovery_promotion FROM PUBLIC")
            conn.execute("""CREATE TABLE uai_recovery_promotion.prepared(
                singleton integer PRIMARY KEY CHECK(singleton=1),policy_digest text NOT NULL,
                approval_digest text NOT NULL,challenge text NOT NULL,release_receipt text NOT NULL)""")
            conn.execute("REVOKE ALL ON TABLE uai_recovery_promotion.prepared FROM PUBLIC")
            conn.execute("INSERT INTO uai_recovery_promotion.prepared VALUES (1,%s,%s,%s,%s)",
                (policy.fingerprint(),approval_digest,policy.challenge,policy.release_receipt))
            for profile,missing in plans:
                role='"'+profile.role+'"'
                for kind,resource,privilege in missing:
                    conn.execute(f"GRANT {privilege} ON {kind} {resource} TO {role}")
                if profile._inspect(conn,version=19):
                    raise RecoveryError("promotion role inventory incomplete")
                _verify_candidate_gate(conn,role=profile.role)
            _check_receipt(conn,policy,approval_digest)
            _verify_target(conn,policy,platform_key,fence_key,max_rows)
        with database.transaction(read_only=True) as conn:
            _verify_target(conn,policy,platform_key,fence_key,max_rows)
            _check_receipt(conn,policy,approval_digest)
            for name,role in policy.profiles:
                if _PROFILES[name](database,role)._inspect(conn,version=19):
                    raise RecoveryError("promotion postcommit grants incomplete")
                _verify_candidate_gate(conn,role=role)
        return {"prepared":True,"postcommit_verified":True,"policy_digest":policy.fingerprint(),
            "approval_digest":approval_digest,"release_receipt":policy.release_receipt,
            "profiles":[name for name,_ in policy.profiles],"challenge_consumed_on_target":True,
            "connect_granted":False,"activation_allowed":False,"production_activated":False}
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("promotion preparation failed or outcome unknown; keep target isolated") from None
