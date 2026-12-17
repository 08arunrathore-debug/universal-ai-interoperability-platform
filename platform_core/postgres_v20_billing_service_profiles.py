"""Offline proposed billing service permissions, not runtime authorization.

No grants are issued here. Full evidence verification and signed settlement
remain owner-only until separately reviewed service authorization exists.
"""
from .postgres_billing_schema_candidate import _CHAIN, _TABLES
from .postgres_runtime_role import ContextRuntimeRole, RuntimeRoleError

_METADATA = ("billing_invoice_imports", "billing_settlement_decisions", "billing_settled_usage")
_EVIDENCE = ("billing_evidence_bundles",)


def billing_service_profile(name):
    """Return a fresh exact candidate inventory for a proposed reader."""
    if name not in ("billing-metadata", "billing-evidence"):
        raise ValueError("unknown billing service profile")
    tables = {table.split(".")[1]: () for table in _TABLES}
    # Settlement rows include signed decision JSON; do not expose them to
    # the metadata reader. Evidence review is a separate trusted service.
    allowed = ("billing_invoice_imports", "billing_settled_usage")
    if name == "billing-evidence":
        allowed = _METADATA + _EVIDENCE
    tables.update({table: ("SELECT",) for table in allowed})
    return tables, ()


class _OfflineInspection(ContextRuntimeRole):
    def __init__(self, database, role, name):
        super().__init__(database, role)
        self.name = name

    def _profile(self, version):
        if version != 20:
            raise RuntimeRoleError("explicit candidate version required")
        return billing_service_profile(self.name)

    def configure(self, **kwargs):
        raise RuntimeRoleError("offline profile cannot grant privileges")

    def verify_runtime(self, **kwargs):
        raise RuntimeRoleError("offline profile cannot activate runtime")


def inspect_billing_service(conn, database, role, *, name):
    """Inspect exact proposed privileges in an existing owner transaction.

    Missing grants are reported, never applied. Excess grants fail closed.
    This does not validate project authorization or permit deployment.
    """
    profile = _OfflineInspection(database, role, name)
    if conn.execute("SELECT current_database(),session_user,current_user").fetchone() != (
        database.target.database,database.target.role,database.target.role
    ):
        raise RuntimeRoleError("pinned owner session required")
    ledger = conn.execute(
        "SELECT version,digest FROM uai_persistence.schema_migrations ORDER BY version"
    ).fetchall()
    if [tuple(row) for row in ledger] != [(m.version,m.digest) for m in _CHAIN]:
        raise RuntimeRoleError("candidate migration ledger mismatch")
    missing = profile._inspect(conn,version=20)
    return {"profile":name,"schema_version":20,"missing":missing,
            "verified":not missing,"runtime_activated":False}
