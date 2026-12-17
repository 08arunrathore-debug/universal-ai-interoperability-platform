"""Independent signed readiness review of an offline released v20 journal.

This is a read-only review, not a runtime grant or activation protocol.
The historical fence and all proposed service roles remain inaccessible.
"""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError
from .native_deployment import _PROFILES
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_billing_reconciliation import _utc
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import PostgresTarget
from .postgres_runtime_role import ExternalActionRuntimeRole
from .postgres_v20_journal_second_release import (
    _check_release_checkpoint, _plan, _prepare, _read_released_connection,
    _trust, _reference,
)
from .postgres_v20_recovery_fence import RecoveryApprovalPolicy
from .recovery import RecoveryError


_NAMES = frozenset(_PROFILES) | {"external", "billing-metadata", "billing-evidence"}
_SCHEMAS = ("uai_persistence", "uai_recovery_fence", "uai_billing_v20_write",
            "uai_recovery_v20_release")


def _roles(database, roles):
    if type(roles) is not dict or set(roles) != _NAMES:
        raise ValueError("complete recovered candidate role inventory required")
    if any(type(role) is not str for role in roles.values()):
        raise ValueError("explicit service role names required")
    if len(set(roles.values())) != len(roles) or database.target.role in roles.values():
        raise ValueError("distinct dedicated service roles required")
    for role in roles.values():
        PostgresTarget(database.target.database, role)
    return dict(sorted(roles.items()))


def _fresh_policy(database, readiness, policy, prior, trust):
    if (type(readiness) is not BillingUpgradePolicy
            or type(policy) is not RecoveryApprovalPolicy
            or type(prior) is not RecoveryApprovalPolicy
            or readiness.target != database.target or readiness.endpoint != policy.approval.endpoint):
        raise ValueError("pinned independent readiness policy required")
    historical = [policy.approval, prior.approval, trust["upgrade_policy"],
                  trust["root_import_policy"], trust["root_settlement_policy"],
                  *(p[0] for p in trust["import_pins"].values()), *trust["settlement_pins"].values()]
    keys = {key for p in historical for key in (p.operator_key, p.reviewer_key)}
    keys.add(trust["root_issuer"].public_key)
    keys.update(p[1].public_key for p in trust["import_pins"].values())
    if {readiness.operator_key, readiness.reviewer_key} & keys:
        raise AccessDenied("fresh independent readiness signing keys required")


def _inspect_roles(conn, roles):
    result = {}
    for profile, role in roles.items():
        row = conn.execute("""SELECT oid::bigint,rolsuper,rolcreaterole,rolcreatedb,
            rolreplication,rolbypassrls,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=%s""",
            (role,)).fetchone()
        if not row or any(row[1:6]) or not row[6]:
            raise RecoveryError("candidate service must be a dedicated unprivileged login")
        if conn.execute("""SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members
            WHERE member=%s::oid OR roleid=%s::oid)""", (row[0], row[0])).fetchone() != (False,):
            raise RecoveryError("candidate service role membership forbidden")
        if conn.execute("SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT')",
                        (role,)).fetchone() != (False,):
            raise RecoveryError("candidate service CONNECT forbidden")
        for schema in _SCHEMAS:
            if conn.execute("""SELECT pg_catalog.has_schema_privilege(%s,%s,'USAGE'),
                pg_catalog.has_schema_privilege(%s,%s,'CREATE')""",
                (role, schema, role, schema)).fetchone() != (False, False):
                raise RecoveryError("candidate service schema access forbidden")
        # Exact signed catalogue/ACL verification in this same transaction
        # already rejects direct relation/column/sequence/sidecar grants.
        result[profile] = {"role": role, "oid": row[0], "access": "denied"}
    return result


def preview_recovered_v20_readiness(database, reference, source, key, *, readiness_policy, roles,
        original_source, original_key, policy, prior, reference_endpoint, checkpoint, fence_checkpoint,
        release_checkpoint, upgrade_policy, manifest_key, root_import_policy, root_settlement_policy,
        root_issuer, root_evidence_key, actor, reviewer, import_pins, settlement_pins,
        isolated=False, consent=False, max_rows=100000):
    """Bind a fresh review to the independently verified released snapshot.

    Even the two proposed billing readers must be entirely inert. Neither
    historical project read access nor future service grants are authorized.
    """
    _check_release_checkpoint(release_checkpoint)
    roles = _roles(database, roles)
    trust = _trust(checkpoint, upgrade_policy, manifest_key, root_import_policy, root_settlement_policy,
        root_issuer, root_evidence_key, actor, reviewer, import_pins, settlement_pins, max_rows)
    try:
        original, meta, expected = _prepare(database, reference, source, key, original_source, original_key,
            policy, prior, reference_endpoint, trust, fence_checkpoint, isolated, consent)
        _fresh_policy(database, readiness_policy, policy, prior, trust)
        approved = _plan(database, reference, policy, prior, reference_endpoint, trust, fence_checkpoint, meta, expected)
        if (release_checkpoint["approval_sha256"] != _sha(_canonical(approved))
                or release_checkpoint["fence_checkpoint_sha256"] != approved["fence_checkpoint_sha256"]):
            raise IntegrityError("independent release approval changed")

        def inspect():
            with database.transaction(read_only=True) as conn:
                if conn.execute("SELECT current_database(),session_user,current_user").fetchone() != (
                        database.target.database, database.target.role, database.target.role):
                    raise RecoveryError("pinned direct readiness owner required")
                _read_released_connection(conn, policy, prior, original, meta, trust,
                    fence_checkpoint, expected, approved, release_checkpoint)
                now = conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
                if not _utc(readiness_policy.valid_from) <= now <= _utc(readiness_policy.valid_until):
                    raise AccessDenied("readiness approval window expired")
                return _inspect_roles(conn, roles)
        inventory = inspect()
        if inspect() != inventory or _reference(reference, reference_endpoint, meta["major"],
                manifest_key, max_rows) != expected:
            raise RecoveryError("recovered readiness snapshot changed")
        return dict(version=1, schema_version=20, operation="review_recovered_v20_readiness",
            policy_sha256=readiness_policy.fingerprint(), release_policy_sha256=policy.fingerprint(),
            release_checkpoint_sha256=_sha(_canonical(release_checkpoint)),
            journal_checkpoint_sha256=approved["journal_checkpoint_sha256"],
            fence_checkpoint_sha256=approved["fence_checkpoint_sha256"],
            archive_sha256=approved["archive_sha256"], target=approved["target"], reference=approved["reference"],
            base_schema_sha256=approved["base_schema_sha256"], base_acl_sha256=approved["base_acl_sha256"],
            roles=inventory, historical_access_authorized=False, runtime_activated=False,
            connect_granted=False, deployment_authorized=False)
    except (AccessDenied, IntegrityError, RecoveryError, ValueError):
        raise
    except Exception:
        raise RecoveryError("recovered readiness review rejected; keep target isolated") from None


def recovered_readiness_payload(policy, plan, role):
    if type(policy) is not BillingUpgradePolicy or type(plan) is not dict or role not in ("operator", "reviewer"):
        raise ValueError("explicit readiness policy, plan and signer role required")
    return b"uai-v20-recovered-readiness-v1"+bytes(1)+_canonical(
        dict(policy=policy.fingerprint(), role=role, plan=plan))


def verify_recovered_v20_readiness(database, reference, source, key, *, readiness_policy, plan,
        operator_signature, reviewer_signature, **kwargs):
    """Verify both signatures AND freshly repeat the full offline review.

    No approval is consumed, no receipt or permissions are written. This
    report is not an activation token and must never be used as one.
    """
    if type(readiness_policy) is not BillingUpgradePolicy or type(plan) is not dict:
        raise ValueError("explicit readiness approval required")
    for role, public_key, signature in (
        ("operator", readiness_policy.operator_key, operator_signature),
        ("reviewer", readiness_policy.reviewer_key, reviewer_signature),
    ):
        if type(signature) is not bytes or len(signature) != 64:
            raise ValueError("two explicit readiness signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature, recovered_readiness_payload(readiness_policy, plan, role))
        except InvalidSignature:
            raise IntegrityError("invalid recovered readiness signature") from None
    current = preview_recovered_v20_readiness(database, reference, source, key,
        readiness_policy=readiness_policy, **kwargs)
    if _canonical(current) != _canonical(plan):
        raise IntegrityError("signed recovered readiness snapshot changed")
    return dict(verified=True, readiness_sha256=_sha(_canonical(current)),
        schema_version=20, roles_checked=len(current["roles"]), historical_access_authorized=False,
        runtime_activated=False, connect_granted=False, deployment_authorized=False)
