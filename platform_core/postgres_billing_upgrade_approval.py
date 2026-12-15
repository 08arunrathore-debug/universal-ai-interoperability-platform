"""Offline dual approval of an exact staged v20 transition snapshot.

No migration execution, runtime grant or durable authorization consumption.
The trusted caller must independently establish offline isolation and recovery
fence/ACL eligibility. A later executor must repeat this check inside its
locked transaction and consume a durable, single-use authorization.
"""
from dataclasses import dataclass
from datetime import timedelta

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError, _identifier
from .native_deployment import NativeEndpoint
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import CANDIDATE
from .postgres_billing_transition_candidate import verify_transition_inventory
from .postgres_persistence import PostgresTarget
from .postgres_v19_recovery_candidate import _capture_candidate_connection


@dataclass(frozen=True)
class BillingUpgradePolicy:
    target: PostgresTarget
    endpoint: NativeEndpoint
    operator: str
    reviewer: str
    operator_key: bytes
    reviewer_key: bytes
    valid_from: str
    valid_until: str

    def __post_init__(self):
        if type(self.target) is not PostgresTarget or type(self.endpoint) is not NativeEndpoint:
            raise ValueError("explicit pinned TLS migration target required")
        for identity in (self.operator,self.reviewer):
            _identifier(identity,"approval identity")
        if self.operator.casefold()==self.reviewer.casefold() or self.operator_key==self.reviewer_key:
            raise ValueError("independent migration approval identities and keys required")
        for key in (self.operator_key,self.reviewer_key):
            if type(key) is not bytes or len(key)!=32:
                raise ValueError("pinned Ed25519 migration keys required")
            Ed25519PublicKey.from_public_bytes(key)
        start,end=_utc(self.valid_from),_utc(self.valid_until)
        if not timedelta(0)<end-start<=timedelta(hours=1):
            raise ValueError("bounded migration approval window required")
        object.__setattr__(self,"valid_from",start.isoformat())
        object.__setattr__(self,"valid_until",end.isoformat())

    def fingerprint(self):
        return _sha(_canonical(dict(database=self.target.database,role=self.target.role,
            host=self.endpoint.host,port=self.endpoint.port,operator=self.operator,
            reviewer=self.reviewer,operator_key=self.operator_key.hex(),
            reviewer_key=self.reviewer_key.hex(),valid_from=self.valid_from,
            valid_until=self.valid_until)))


def preview_billing_upgrade(conn, *, policy, pins, manifest_key, operation="stage_billing_upgrade"):
    """Bind an exact database-wide verified inventory and source manifest."""
    if type(policy) is not BillingUpgradePolicy:
        raise ValueError("pinned upgrade policy required")
    if operation not in ("stage_billing_upgrade","commit_billing_upgrade"):
        raise ValueError("explicit reviewed migration operation required")
    policy.endpoint.check(conn)
    row=conn.execute("""SELECT pg_catalog.current_database(),session_user,current_user,
        d.datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=current_user),
        pg_catalog.current_setting('transaction_isolation'),
        pg_catalog.clock_timestamp()
        FROM pg_catalog.pg_database d WHERE d.datname=pg_catalog.current_database()""").fetchone()
    if row is None or tuple(row[:5])!=(policy.target.database,policy.target.role,
            policy.target.role,True,"serializable"):
        raise AccessDenied("direct serializable migration owner required")
    if not _utc(policy.valid_from)<=row[5]<=_utc(policy.valid_until):
        raise AccessDenied("migration approval window expired")
    # Set fail-closed RLS and deterministic formatting before scanning events.
    manifest=_capture_candidate_connection(conn,manifest_key)
    inventory=verify_transition_inventory(conn,pins=pins)
    return dict(version=1,operation=operation,policy_sha256=policy.fingerprint(),
        database=policy.target.database,role=policy.target.role,
        host=policy.endpoint.host,port=policy.endpoint.port,
        source_version=manifest.version,source_server_major=manifest.server_major,
        source_manifest_sha256=manifest.digest,inventory_sha256=inventory["sha256"],
        counts=inventory["counts"],target_version=CANDIDATE.version,
        target_migration_sha256=CANDIDATE.digest)


def billing_upgrade_payload(policy,plan,role):
    if type(policy) is not BillingUpgradePolicy or type(plan) is not dict or role not in ("operator","reviewer"):
        raise ValueError("explicit migration policy, plan and signer role required")
    return b"uai-billing-upgrade-approval-v1\0"+_canonical(
        dict(policy=policy.fingerprint(),role=role,plan=plan))


def verify_billing_upgrade_approval(conn, *, policy, pins, manifest_key, plan,
        operator_signature, reviewer_signature, consent=False, operation="stage_billing_upgrade"):
    """Recompute the exact global snapshot and verify independent signatures."""
    if consent is not True or type(plan) is not dict:
        raise AccessDenied("explicit migration rehearsal consent required")
    current=preview_billing_upgrade(conn,policy=policy,pins=pins,manifest_key=manifest_key,
        operation=operation)
    if _canonical(current)!=_canonical(plan):
        raise IntegrityError("approved billing upgrade snapshot changed")
    for role,key,signature in (("operator",policy.operator_key,operator_signature),
            ("reviewer",policy.reviewer_key,reviewer_signature)):
        if type(signature) is not bytes or len(signature)!=64:
            raise ValueError("two explicit migration approval signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature,
                billing_upgrade_payload(policy,current,role))
        except InvalidSignature:
            raise IntegrityError("billing upgrade approval signature invalid") from None
    return current
