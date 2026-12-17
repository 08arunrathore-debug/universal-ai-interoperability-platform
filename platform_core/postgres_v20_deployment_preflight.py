"""Read-only candidate deployment preflight; never authorizes activation."""
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_persistence import PostgresDatabase
from .postgres_v20_offline_archive import _snapshot, _isolate
from .postgres_v20_billing_service_profiles import inspect_billing_service
from .postgres_v20_role_inventory import inspect_billing_denials
from .native_deployment import _PROFILES
from .postgres_runtime_role import ExternalActionRuntimeRole
from .recovery import RecoveryError


def preflight_v20(database, *, policy, manifest_key, runtime_roles, billing_roles,
                  schema_version, consent=False, max_rows=100000):
    """Verify an ordinary committed offline source and proposed role inventory.

    Existing runtime profiles must deny billing access. Proposed billing
    readers must have no CONNECT and may still lack their proposed grants.
    A successful report is not a deployment approval or a recovery release.
    """
    profiles = dict(_PROFILES, external=ExternalActionRuntimeRole)
    if (not isinstance(database, PostgresDatabase)
            or type(policy) is not BillingUpgradePolicy or database.target != policy.target
            or type(schema_version) is not int or schema_version != 20 or consent is not True
            or type(manifest_key) is not bytes or len(manifest_key) != 32
            or type(max_rows) is not int or not 1 <= max_rows <= 1000000
            or type(runtime_roles) is not dict or set(runtime_roles) != set(profiles)
            or type(billing_roles) is not dict or set(billing_roles) != {"billing-metadata","billing-evidence"}):
        raise ValueError("explicit candidate version, complete role inventory and pinned trust required")
    roles = list(runtime_roles.values()) + list(billing_roles.values())
    if any(type(role) is not str for role in roles) or len(set(roles)) != len(roles):
        raise ValueError("distinct dedicated service roles required")
    instances = {name: profiles[name](database,role) for name,role in runtime_roles.items()}
    before = _snapshot(database,policy.endpoint,policy,manifest_key,max_rows)
    with database.transaction(read_only=True) as conn:
        _isolate(conn,policy.endpoint,before["major"])
        for role in roles:
            if conn.execute("SELECT pg_catalog.has_database_privilege(%s,current_database(),'CONNECT')",
                            (role,)).fetchone() != (False,):
                raise RecoveryError("candidate service CONNECT forbidden")
        for profile in instances.values():
            inspect_billing_denials(conn,profile)
        reports = {name: inspect_billing_service(conn,database,role,name=name)
                   for name,role in billing_roles.items()}
    if _snapshot(database,policy.endpoint,policy,manifest_key,max_rows) != before:
        raise RecoveryError("candidate source changed during preflight")
    return {"schema_version":20,"offline_verified":True,"runtime_profiles_checked":len(instances),
            "billing_profiles":reports,"manifest_sha256":before["digest"],
            "runtime_activated":False,"deployment_authorized":False,
            "recovery_release_authorized":False}
