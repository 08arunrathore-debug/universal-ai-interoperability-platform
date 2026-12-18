"""Signed project-bound metadata authority for an ordinary offline v20 source.

The independently retained receipt authorizes only this bounded owner-mediated
read. It is not authentication, a PostgreSQL grant, or runtime activation.
"""
from dataclasses import dataclass
import json
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .context_store import AccessDenied, IntegrityError, Principal, _identifier
from .postgres_authenticated_invoice import _canonical, _sha
from .postgres_authorization import authorize_project
from .postgres_billing_reconciliation import _utc
from .postgres_billing_schema_candidate import _TABLES, capture_candidate_connection
from .postgres_billing_upgrade_approval import BillingUpgradePolicy
from .postgres_knowledge_authorization import _subject
from .postgres_persistence import PostgresDatabase, PostgresTarget
from .postgres_recovery_verification import _capture_rows
from .postgres_v20_durable_import import _catalog
from .postgres_v20_offline_archive import _isolate, _verify_upgrade_receipt
from .postgres_v20_scoped_metadata_rehearsal import _COLUMNS, _PROJECTION, _InertRole, _authorize, _inert
from .recovery import RecoveryError


_OPERATION = "authorize_offline_v20_scoped_metadata"
_MAX_RECEIPT = 16384


@dataclass(frozen=True)
class ScopedMetadataPolicy:
    approval: BillingUpgradePolicy
    tenant_id: str
    project_id: str
    service_id: str
    candidate_role: str
    max_results: int = 1000

    def __post_init__(self):
        if type(self.approval) is not BillingUpgradePolicy:
            raise ValueError("pinned independent service approval required")
        for name in ("tenant_id", "project_id", "service_id"):
            _identifier(getattr(self, name), name)
        if self.service_id.casefold() in (self.approval.operator.casefold(), self.approval.reviewer.casefold()):
            raise ValueError("service and human reviewers must be distinct")
        PostgresTarget(self.approval.target.database, self.candidate_role)
        if self.candidate_role == self.approval.target.role:
            raise ValueError("separate candidate service role required")
        if type(self.max_results) is not int or not 1 <= self.max_results <= 1000:
            raise ValueError("bounded metadata result required")

    def fingerprint(self):
        return _sha(_canonical(dict(version=1, approval=self.approval.fingerprint(),
            tenant_id=self.tenant_id, project_id=self.project_id, service_id=self.service_id,
            candidate_role=self.candidate_role, max_results=self.max_results,
            operation=_OPERATION)))


def _validate(database, upgrade_policy, scope, manifest_key, consent, max_rows):
    if (not isinstance(database, PostgresDatabase) or type(upgrade_policy) is not BillingUpgradePolicy
            or type(scope) is not ScopedMetadataPolicy or database.target != upgrade_policy.target
            or database.target != scope.approval.target or upgrade_policy.endpoint != scope.approval.endpoint
            or type(manifest_key) is not bytes or len(manifest_key) != 32
            or type(max_rows) is not int or not 1 <= max_rows <= 1000000):
        raise ValueError("explicit pinned ordinary v20 source and scope required")
    if (consent is not True or {scope.approval.operator_key, scope.approval.reviewer_key}
            & {upgrade_policy.operator_key, upgrade_policy.reviewer_key}):
        raise AccessDenied("fresh independent service reviewers and explicit consent required")


def _window(conn, approval):
    now = conn.execute("SELECT pg_catalog.clock_timestamp()").fetchone()[0]
    if not _utc(approval.valid_from) <= now <= _utc(approval.valid_until):
        raise AccessDenied("scoped metadata approval expired")


def _service_allowed(conn, scope):
    service = Principal(scope.tenant_id, scope.service_id)
    # The signed policy grants only metadata; live membership and task-read
    # project policy remain independent prerequisites. The service does not
    # inherit either human's audit-read permission.
    authorize_project(conn, service, scope.project_id, operation="task.read")
    if _subject(conn, scope.tenant_id, scope.project_id, scope.service_id)[1] != "service":
        raise AccessDenied("current service subject required")


def _inspect(conn, database, upgrade_policy, scope, manifest_key, max_rows):
    from psycopg import sql
    _isolate(conn, upgrade_policy.endpoint, conn.info.server_version // 10000)
    _window(conn, scope.approval)
    manifest = capture_candidate_connection(conn, manifest_key, max_rows)
    receipt, copied = _verify_upgrade_receipt(conn, upgrade_policy, manifest)
    copied_tables = tuple(t for t in _TABLES if t != "uai_persistence.billing_upgrade_receipts")
    if _capture_rows(conn, 20, manifest_key, max_rows, copied_tables).digest != copied:
        raise IntegrityError("committed v20 source changed")
    if conn.execute("SELECT 1 FROM uai_persistence.audit_events WHERE operation='recovery.quarantined' LIMIT 1").fetchone():
        raise AccessDenied("historical billing scopes unavailable")
    schema, acl = _catalog(conn)
    _authorize(conn, Principal(scope.tenant_id, scope.approval.operator),
        Principal(scope.tenant_id, scope.approval.reviewer), scope.project_id)
    _service_allowed(conn, scope)
    role_oid = _inert(conn, _InertRole(database, scope.candidate_role))
    database_oid = conn.execute("""SELECT oid::bigint FROM pg_catalog.pg_database
        WHERE datname=current_database()""").fetchone()[0]
    projection = sql.SQL(_PROJECTION).format(sql.Placeholder(), sql.Placeholder())
    cursor = conn.execute(sql.SQL("SELECT * FROM ({}) AS scoped ORDER BY import_id LIMIT %s").format(projection),
        (scope.tenant_id, scope.project_id, scope.max_results + 1))
    if tuple(c.name for c in cursor.description) != _COLUMNS:
        raise RecoveryError("unexpected metadata projection")
    raw = cursor.fetchall()
    if len(raw) > scope.max_results:
        raise RecoveryError("scoped metadata result exceeds bound")
    rows = [dict(zip(_COLUMNS, (v.isoformat() if hasattr(v,"isoformat") else v for v in row))) for row in raw]
    _window(conn, scope.approval)
    plan = dict(version=1, schema_version=20, operation=_OPERATION,
        scope_policy_sha256=scope.fingerprint(), upgrade_policy_sha256=upgrade_policy.fingerprint(),
        database=database.target.database, database_oid=database_oid, role_oid=role_oid,
        manifest_sha256=manifest.digest, catalog_sha256=schema, acl_sha256=acl,
        upgrade_receipt_sha256=receipt, projection_sha256=_sha(_canonical(rows)),
        metadata_rows=len(rows), projection_columns=list(_COLUMNS), max_results=scope.max_results,
        connect_granted=False, runtime_activated=False)
    return plan, rows


def preview_metadata_service_authority(database, *, upgrade_policy, scope, manifest_key,
        consent=False, max_rows=100000):
    """Return an exact review plan, never the invoice rows or a grant."""
    _validate(database, upgrade_policy, scope, manifest_key, consent, max_rows)
    with database.transaction(read_only=True) as conn:
        plan, _ = _inspect(conn, database, upgrade_policy, scope, manifest_key, max_rows)
    return plan


def metadata_service_payload(scope, plan, signer):
    if (type(scope) is not ScopedMetadataPolicy or type(plan) is not dict
            or signer not in ("operator", "reviewer") or plan.get("operation") != _OPERATION
            or plan.get("scope_policy_sha256") != scope.fingerprint()):
        raise ValueError("explicit scoped metadata review plan and signer required")
    raw = _canonical(dict(scope=scope.fingerprint(), signer=signer, plan=plan))
    if len(raw) > _MAX_RECEIPT:
        raise ValueError("metadata review plan exceeds bound")
    return b"uai-v20-scoped-metadata-service-v1"+bytes(1)+raw


def _signatures(scope, plan, operator_signature, reviewer_signature):
    for signer, key, signature in (
            ("operator", scope.approval.operator_key, operator_signature),
            ("reviewer", scope.approval.reviewer_key, reviewer_signature)):
        if type(signature) is not bytes or len(signature) != 64:
            raise ValueError("two explicit scoped metadata signatures required")
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, metadata_service_payload(scope, plan, signer))
        except InvalidSignature:
            raise IntegrityError("invalid scoped metadata signature") from None


def seal_metadata_service_receipt(scope, plan, *, operator_signature, reviewer_signature):
    """Serialize dual approval for independent caller retention; no DB write."""
    _signatures(scope, plan, operator_signature, reviewer_signature)
    raw = _canonical(dict(version=1, plan=plan, operator_signature=operator_signature.hex(),
        reviewer_signature=reviewer_signature.hex()))
    if len(raw) > _MAX_RECEIPT:
        raise ValueError("metadata receipt exceeds bound")
    return raw


def _open_receipt(scope, raw, digest):
    if (type(raw) is not bytes or not 1 <= len(raw) <= _MAX_RECEIPT
            or type(digest) is not str or not re.fullmatch(r"[a-f0-9]{64}", digest)):
        raise ValueError("bounded receipt and independently retained digest required")
    if _sha(raw) != digest:
        raise IntegrityError("metadata receipt commitment mismatch")
    try:
        value = json.loads(raw)
        if (type(value) is not dict or set(value) != {"version", "plan", "operator_signature", "reviewer_signature"}
                or type(value["version"]) is not int or value["version"] != 1
                or _canonical(value) != raw or type(value["plan"]) is not dict
                or any(type(value[k]) is not str or not re.fullmatch(r"[a-f0-9]{128}",value[k])
                    for k in ("operator_signature","reviewer_signature"))):
            raise ValueError("malformed receipt")
        plan = value["plan"]
        _signatures(scope, plan, bytes.fromhex(value["operator_signature"]),
            bytes.fromhex(value["reviewer_signature"]))
        return plan
    except (ValueError, TypeError, RecursionError):
        raise IntegrityError("malformed scoped metadata receipt") from None


def read_authorized_metadata(database, *, upgrade_policy, scope, manifest_key, service,
        receipt, receipt_sha256, consent=False, max_rows=100000):
    """Serve the reviewed projection to an independently authenticated service.

    The caller must pin scope policy and receipt digest outside request
    input. Reverify all authority and data inside a fresh serializable
    read-only owner transaction; never grant the candidate role access.
    """
    _validate(database, upgrade_policy, scope, manifest_key, consent, max_rows)
    if type(service) is not Principal or service != Principal(scope.tenant_id, scope.service_id):
        raise AccessDenied("authenticated scoped billing service required")
    plan = _open_receipt(scope, receipt, receipt_sha256)
    with database.transaction(read_only=True) as conn:
        current, rows = _inspect(conn, database, upgrade_policy, scope, manifest_key, max_rows)
        if _canonical(current) != _canonical(plan):
            raise IntegrityError("signed scoped metadata snapshot changed")
    return dict(verified=True, receipt_sha256=receipt_sha256, metadata=rows,
        metadata_rows=len(rows), connect_granted=False, runtime_activated=False,
        grants_persisted=False, payment_performed=False)
